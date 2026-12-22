"""Interfaccia web e API. Legge solo il database; scrive watchlist, richieste per il worker e snapshot dei report."""

import csv
import io
import json
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import context, db, report, sbom, settings
from .pipeline import request_rescore
from .score import score

WEB = Path(__file__).parent / "web"
PAGE_SIZE = 50
MAX_API = 10_000
DEFAULT_DAYS = 90
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}", re.ASCII)
RowId = Annotated[int, PathParam(ge=1, le=2**63 - 1)]
SBOM_SLOT = threading.Semaphore(1)
PDF_SLOTS = threading.Semaphore(2)  # ogni PDF usa molta memoria: gli altri attendono il turno
COLUMNS = ("id, title, vendor, product, published, activity, cvss_score, severity, epss, kev, ransomware, exploit_sources, "
           "ssvc_exploitation, rce, auth_required, watched, confidence, score, tier, euvd")
TIERS = ("P1", "P2", "P3", "P4")
EXPLOITS = {"metasploit": "Metasploit", "exploitdb": "Exploit-DB", "nuclei": "Nuclei", "scanner": "Scanner Metasploit", "github": "GitHub"}
DEFAULT_ORDER = "tier, score DESC, activity DESC, id"
# Colonne ordinabili: solo questi testi entrano nella query. {d} è il verso; i valori mancanti restano sempre in fondo.
SORTS = {
    "priority": "tier {r}, score {d}, activity DESC, id",
    "cve": "substr(id, 5, 4) {d}, length(id) {d}, id {d}",
    "evidence": "(kev OR euvd) {d}, length(exploit_sources)-length(replace(exploit_sources, ',', ''))+(exploit_sources<>'') {d}, " + DEFAULT_ORDER,
    "cvss": "cvss_score {d} NULLS LAST, " + DEFAULT_ORDER,
    "epss": "epss {d} NULLS LAST, " + DEFAULT_ORDER,
    "activity": "activity {d}, " + DEFAULT_ORDER,
}
TLP = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
STALE_AFTER = timedelta(hours=26)
SOURCES = {"cisa_kev": "CISA KEV", "euvd": "EUVD (ENISA)", "epss": "FIRST EPSS", "cvelist": "CVE.org + CISA Vulnrichment", "osv": "OSV + GitHub Advisory", "metasploit": "Metasploit",
           "exploitdb": "Exploit-DB", "nuclei": "Nuclei templates", "github": "PoC GitHub (nomi-sec)"}

app = FastAPI(title="Priorità vulnerabilità", docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.ALLOWED_HOSTS)
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
pages = Jinja2Templates(directory=WEB / "templates")
pages.env.globals.update(epss_text=lambda v: (f"{v:.1%}" if v < .01 or v > .99 else f"{v:.0%}").replace(".", ","),
                         EXPLOITS=EXPLOITS, TLP=TLP, product_name=context.product_name)


@app.middleware("http")
async def protect(request: Request, call_next):
    """Blocca i POST da altri siti (non c'è login, quindi nessun token) e imposta gli header di sicurezza."""
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        # Sec-Fetch-Site lo scrive il browser e una pagina non può falsificarlo. Origin serve solo dove manca,
        # perché può valere "null" anche in un invio legittimo.
        site, origin = request.headers.get("sec-fetch-site"), request.headers.get("origin")
        if site not in ("same-origin", "none") if site else (origin and urlsplit(origin).netloc != request.headers.get("host")):
            return PlainTextResponse("Richiesta da un altro sito rifiutata.", status_code=403)
        length = request.headers.get("content-length", "")
        if not length.isdigit() or int(length) > sbom.MAX_BYTES + 10_000:
            return PlainTextResponse("File troppo grande: il limite è 10 MB.", status_code=413)
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                                "img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


def _days_ago(days: int) -> str:
    return (datetime.now(timezone.utc).date() - timedelta(days=days)).isoformat()


def _filters(tier: str, kev: bool, exploit: str, days: int, watched: bool, q: str) -> tuple[str, list]:
    where, args = ["state='PUBLISHED'"], []
    if tier in TIERS:
        where.append("tier=?")
        args.append(tier)
    if kev:
        where.append("(kev=1 OR euvd=1)")
    if exploit == "any":
        where.append("exploit_sources NOT IN ('', 'nuclei', 'scanner', 'nuclei,scanner')")  # quelli rilevano soltanto
    elif exploit in EXPLOITS:
        where.append("instr(exploit_sources, ?)>0")
        args.append(exploit)
    if days > 0:
        where.append("activity>=?")
        args.append(_days_ago(min(days, 36500)))
    if watched:
        where.append("watched=1")
    for word in q.split()[:6]:
        where.append("search LIKE ? ESCAPE '\\'")
        args.append("%" + re.sub(r"([\\%_])", r"\\\1", word) + "%")
    return " AND ".join(where), args


def _order(sort: str, direction: str) -> str:
    up = direction == "asc"
    return SORTS[sort].format(d="ASC" if up else "DESC", r="DESC" if up else "ASC") if sort in SORTS else DEFAULT_ORDER


def _cve_or_404(conn, cve_id: str):
    row = conn.execute("SELECT * FROM cve WHERE id=?", (cve_id,)).fetchone() if CVE_ID.fullmatch(cve_id) else None
    if not row:
        raise HTTPException(404, "CVE non presente nell'archivio")
    return row


def _source_status(conn) -> list[dict]:
    rows = {r["name"]: r for r in conn.execute("SELECT * FROM source_state")}
    limit = (datetime.now(timezone.utc) - STALE_AFTER).isoformat(timespec="seconds")
    out = []
    for name, label in SOURCES.items():
        row = rows.get(name)
        last = row["last_success"] if row else None
        error = row["error"] if row else None
        if name == "epss" and row and row["data_date"] and row["data_date"] < _days_ago(3):
            error = error or "La fonte non pubblica dati nuovi da più di 3 giorni."
        status = "waiting" if not last and not (row and row["error"]) else (
            "error" if not last or last < limit else "warning" if error else "ok")
        out.append({"name": name, "label": label, "status": status, "last_success": last,
                    "data_date": row["data_date"] if row else None, "records": row["records"] if row else None,
                    "error": error})
    return out


@app.get("/", response_class=HTMLResponse)
def index(request: Request, tier: str = "", kev: bool = False, exploit: str = "", days: int | None = None, watched: bool = False,
          q: str = "", page: int = 1, sort: str = "", dir: str = ""):
    q, page = q.strip()[:100], max(1, min(page, 100_000))
    exact = q.upper()
    if days is None:  # si parte da ciò che è successo di recente; una ricerca guarda tutto l'archivio
        days = 0 if q else DEFAULT_DAYS
    with db.session() as conn:
        if CVE_ID.fullmatch(exact):
            if conn.execute("SELECT 1 FROM cve WHERE id=?", (exact,)).fetchone():
                return RedirectResponse(f"/cve/{exact}", 303)
            queued = conn.execute("SELECT * FROM request_queue WHERE cve_id=?", (exact,)).fetchone()
            return pages.TemplateResponse(request, "missing.html", {"cve_id": exact, "queued": queued}, status_code=404)
        where, args = _filters(tier, kev, exploit, days, watched, q)
        any_tier, any_args = _filters("", kev, exploit, days, watched, q)
        counts = dict(conn.execute(f"SELECT tier, count(*) FROM cve WHERE {any_tier} GROUP BY tier", any_args).fetchall())
        total = counts.get(tier, 0) if tier in TIERS else sum(counts.values())
        page = min(page, max(1, -(-total // PAGE_SIZE)))
        order = _order(sort, dir)
        rows = conn.execute(
            # La scelta delle righe usa solo l'indice cve_order; la tabella si legge per le 50 da mostrare.
            f"SELECT {COLUMNS} FROM cve WHERE id IN (SELECT id FROM cve WHERE {where} ORDER BY {order} "
            f"LIMIT ? OFFSET ?) ORDER BY {order}",
            (*args, PAGE_SIZE, (page - 1) * PAGE_SIZE)).fetchall()
        older = 0
        if days > 0:
            where_all, args_all = _filters("P1", kev, exploit, 0, watched, q)
            older = conn.execute(f"SELECT count(*) FROM cve WHERE {where_all}", args_all).fetchone()[0] - counts.get("P1", 0)
        new_kev = conn.execute("SELECT count(*) FROM kev WHERE date_added>=?", (_days_ago(7),)).fetchone()[0]
        status = _source_status(conn)
        loading = db.get_meta(conn, "baseline") != "done"
        last_sync = db.get_meta(conn, "last_sync")
        sync_status = _sync_status(conn)
        sync_started = db.get_meta(conn, "sync_running")
        has_watchlist = bool(conn.execute("SELECT 1 FROM watchlist UNION ALL SELECT 1 FROM sbom LIMIT 1").fetchone())
    active = {k: v for k, v in {"tier": tier, "kev": "1" if kev else "", "exploit": exploit, "days": str(days),
                                "watched": "1" if watched else "", "q": q,
                                "sort": sort if sort in SORTS else "", "dir": "asc" if sort in SORTS and dir == "asc" else ""}.items() if v}

    def link(**changes):
        query = urlencode({k: v for k, v in {**active, **changes}.items() if v})
        return "/?" + query if query else "/"

    def sort_link(column):
        """Primo clic dal valore più alto, secondo dal più basso."""
        current = sort == column or (column == "priority" and sort not in SORTS)
        return link(sort=column, dir="asc" if current and dir != "asc" else "")

    return pages.TemplateResponse(request, "index.html", {
        "sort_link": sort_link, "sorted_by": sort if sort in SORTS else "priority", "ascending": sort in SORTS and dir == "asc",
        "rows": rows, "total": total, "page": page, "pages": max(1, -(-total // PAGE_SIZE)), "counts": counts,
        "new_kev": new_kev, "problems": [s for s in status if s["status"] in ("error", "warning")], "loading": loading,
        "last_sync": last_sync, "sync_status": sync_status, "sync_started": sync_started, "interval": settings.SYNC_INTERVAL_MINUTES, "active": active, "link": link, "export": urlencode(active), "tiers": settings.scoring()["tiers"],
        "has_watchlist": has_watchlist, "older_p1": older, "filtered": bool(tier or kev or exploit or watched or q or days != DEFAULT_DAYS)})


def _sync_status(conn) -> str:
    """running, requested, stuck (il processo di raccolta non ha preso in carico la richiesta) oppure vuoto."""
    limit = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
    if db.get_meta(conn, "sync_running") and (db.get_meta(conn, "sync_beat") or "") > limit:
        return "running"
    requested = db.get_meta(conn, "sync_request")
    if requested and requested > limit:
        return "requested"
    return "stuck" if requested or db.get_meta(conn, "sync_running") else ""


@app.post("/sync")
def request_sync():
    with db.session() as conn:
        if _sync_status(conn) not in ("running", "requested"):
            db.set_meta(conn, "sync_request", datetime.now(timezone.utc).isoformat())
    return RedirectResponse("/", 303)


@app.get("/cve/{cve_id}", response_class=HTMLResponse)
def detail(request: Request, cve_id: str):
    with db.session() as conn:
        row = _cve_or_404(conn, cve_id)
        ctx = context.build(conn, row, "it")
        reports = conn.execute("SELECT id, created_at, template, language, context, score FROM report WHERE cve_id=? "
                               "ORDER BY id DESC LIMIT 10", (cve_id,)).fetchall()
        # Il confronto si fa nella lingua dell'ultimo report, altrimenti i testi tradotti sembrerebbero novità.
        same = context.build(conn, row, reports[0]["language"]) if reports else None
    result = score(ctx, settings.scoring(), "it")
    changes = _changes(json.loads(reports[0]["context"]), json.loads(reports[0]["score"]), same, result) if reports else []
    templates = report.available_templates()
    labels = report.load_template("default")[0]["labels"]["it"]
    return pages.TemplateResponse(request, "detail.html", {
        "ctx": ctx, "score": result, "row": row, "reports": reports, "changes": changes, "templates": templates,
        "default_template": settings.REPORT_TEMPLATE, "L": labels})


def _changes(old: dict, old_score: dict, new: dict, new_score: dict) -> list[str]:
    def fixed(ctx):
        return {(a["product"], a["affected"], a["fixed"]) for a in ctx["affected"]}

    out = []
    if old_score["total"] != new_score["total"]:
        out.append(f"Punteggio da {old_score['total']} a {new_score['total']}")
    if not old["kev"]["cisa"]["listed"] and new["kev"]["cisa"]["listed"]:
        out.append("Inserita in CISA KEV")
    if not old["kev"].get("euvd", {}).get("listed") and new["kev"]["euvd"]["listed"]:
        out.append("Indicata come sfruttata da EUVD")
    if fixed(old) != fixed(new):
        out.append("Versioni vulnerabili o corrette aggiornate")
    if old["exploits"]["maturity"] != new["exploits"]["maturity"]:
        out.append("Cambiata la maturità degli exploit pubblici")
    if abs((new["epss"] or {}).get("score", 0) - (old["epss"] or {}).get("score", 0)) >= 0.05:
        out.append(f"EPSS da {(old['epss'] or {}).get('score', 0):.1%} a {(new['epss'] or {}).get('score', 0):.1%}")
    return out


@app.post("/cve/{cve_id}/report")
def create_report(cve_id: str, format: str = Form("html"), language: str = Form(""), template: str = Form(""),
                  classification: str = Form("TLP:CLEAR")):
    template = template or settings.REPORT_TEMPLATE
    if format not in ("html", "pdf") or classification not in TLP or template not in report.available_templates():
        raise HTTPException(422, "Opzioni del report non valide")
    try:
        language = language or report.load_template(template)[0]["language"]
    except ValueError as error:
        raise HTTPException(409, str(error)) from error
    if language not in context.TEXT:
        raise HTTPException(422, "Lingua del report non disponibile")
    with db.session() as conn:
        ctx = context.build(conn, _cve_or_404(conn, cve_id), language, classification)
        if ctx["watchlist_match"]:
            # Il report può uscire dall'azienda: non deve elencare i componenti che usate.
            ctx["watchlist_match"] = [context.TEXT[language]["your_environment"]]
        result = score(ctx, settings.scoring(), language)
        report_id = conn.execute(
            "INSERT INTO report(cve_id, created_at, template, language, context, score) VALUES(?,?,?,?,?,?)",
            (cve_id, db.now(), template, language, json.dumps(ctx, ensure_ascii=False), json.dumps(result))).lastrowid
    return RedirectResponse(f"/reports/{report_id}.{format}", 303)


@app.get("/reports/{report_id}.{format}")
def get_report(report_id: RowId, format: str, download: bool = False):
    if format not in ("html", "pdf"):
        raise HTTPException(404)
    with db.session() as conn:
        row = conn.execute("SELECT * FROM report WHERE id=?", (report_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Report non trovato")
    try:
        html = report.render_html(json.loads(row["context"]), json.loads(row["score"]), row["template"], row["language"])
    except ValueError as error:
        raise HTTPException(409, str(error)) from error
    name = f"{row['cve_id']}-{row['created_at'][:10]}.{format}"
    headers = {"Content-Disposition": f'{"attachment" if download else "inline"}; filename="{name}"'}
    if format == "html":
        return HTMLResponse(html, headers=headers)
    try:
        with PDF_SLOTS:
            content = report.render_pdf(html, row["template"])
        return Response(content, media_type="application/pdf", headers=headers)
    except (OSError, ImportError) as error:
        raise HTTPException(503, "Il PDF non è stato creato: su Windows serve Microsoft Edge (o Chrome) e l'azienda può averne "
                                 "bloccato l'uso automatico. Apri il report HTML e usa Stampa > Salva come PDF.") from error


@app.post("/requests")
def request_cve(cve_id: str = Form()):
    if not CVE_ID.fullmatch(cve_id):
        raise HTTPException(422, "Identificativo CVE non valido")
    with db.session() as conn:
        if conn.execute("SELECT count(*) FROM request_queue WHERE error IS NULL").fetchone()[0] >= 200:
            raise HTTPException(429, "Troppe richieste in coda")
        conn.execute("INSERT OR REPLACE INTO request_queue VALUES(?,?,NULL)", (cve_id, db.now()))
    return RedirectResponse(f"/?q={cve_id}", 303)


@app.get("/watchlist", response_class=HTMLResponse)
def watchlist(request: Request):
    with db.session() as conn:
        terms = [r[0] for r in conn.execute("SELECT term FROM watchlist ORDER BY term")]
        matched = conn.execute("SELECT count(*) FROM cve WHERE watched=1 AND state='PUBLISHED'").fetchone()[0]
        pending = db.get_meta(conn, "rescore")
    return pages.TemplateResponse(request, "watchlist.html", {"terms": terms, "matched": matched, "pending": pending,
                                                              "boost": settings.scoring()["context"]["watchlist_boost"]})


@app.post("/watchlist")
def save_watchlist(terms: str = Form("")):
    clean = {" ".join(t.split()).lower()[:80] for t in re.split(r"[\n,;]", terms)}
    clean = sorted(t for t in clean if len(t) >= 2)[:500]
    with db.session() as conn:
        conn.execute("DELETE FROM watchlist")
        conn.executemany("INSERT INTO watchlist VALUES(?)", [(t,) for t in clean])
        request_rescore(conn)
    return RedirectResponse("/watchlist", 303)


def _sbom_page(request: Request, error: str = "", status: int = 200):
    with db.session() as conn:
        sboms = conn.execute(
            "SELECT s.*, count(m.advisory) total, coalesce(sum(c.tier='P1'), 0) p1, coalesce(sum(c.tier='P2'), 0) p2 FROM sbom s "
            "LEFT JOIN sbom_match m ON m.sbom_id=s.id LEFT JOIN cve c ON c.id=m.cve_id AND c.state='PUBLISHED' "
            "GROUP BY s.id ORDER BY s.id DESC").fetchall()
        ready = conn.execute("SELECT 1 FROM source_state WHERE name='osv' AND last_success IS NOT NULL").fetchone()
    return pages.TemplateResponse(request, "sbom.html", {"sboms": sboms, "error": error, "ready": ready}, status_code=status)


@app.get("/sbom", response_class=HTMLResponse)
def sbom_list(request: Request):
    return _sbom_page(request)


@app.post("/sbom")
def sbom_upload(request: Request, file: UploadFile = File(), name: str = Form("")):
    if not SBOM_SLOT.acquire(timeout=30):
        raise HTTPException(503, "Un altro SBOM è in elaborazione: riprova tra poco.")
    try:
        found, kind, components, skipped = sbom.parse(file.file.read(sbom.MAX_BYTES + 1))
        with db.session() as conn:
            if conn.execute("SELECT count(*) FROM sbom").fetchone()[0] >= sbom.MAX_SBOMS:
                return _sbom_page(request, f"Hai già {sbom.MAX_SBOMS} SBOM: eliminane uno.", 422)
            matches = sbom.find(conn, components)
        title = " ".join(name.split())[:120] or found or Path(file.filename or "").stem[:120] or "SBOM"
        with db.session() as conn:
            sbom_id = sbom.save(conn, title, kind, components, skipped, matches)
            request_rescore(conn)
    except ValueError as error:
        return _sbom_page(request, str(error), 422)
    finally:
        SBOM_SLOT.release()
    return RedirectResponse(f"/sbom/{sbom_id}", 303)


@app.get("/sbom/{sbom_id}", response_class=HTMLResponse)
def sbom_detail(request: Request, sbom_id: RowId):
    with db.session() as conn:
        item = conn.execute("SELECT * FROM sbom WHERE id=?", (sbom_id,)).fetchone()
        if not item:
            raise HTTPException(404, "SBOM non trovato")
        rows = conn.execute(
            "SELECT m.*, c.tier, c.score, c.kev, c.euvd, c.exploit_sources FROM sbom_match m LEFT JOIN cve c ON c.id=m.cve_id "
            "AND c.state='PUBLISHED' WHERE m.sbom_id=? ORDER BY c.tier IS NULL, c.tier, c.score DESC, m.component, m.advisory",
            (sbom_id,)).fetchall()
        waiting = conn.execute("SELECT count(DISTINCT m.cve_id) FROM sbom_match m JOIN request_queue q ON q.cve_id=m.cve_id "
                               "AND q.error IS NULL WHERE m.sbom_id=?", (sbom_id,)).fetchone()[0]
    return pages.TemplateResponse(request, "sbom_detail.html", {"sbom": item, "rows": rows, "waiting": waiting})


@app.post("/sbom/{sbom_id}/delete")
def sbom_delete(sbom_id: RowId):
    with db.session() as conn:
        sbom.delete(conn, sbom_id)
        request_rescore(conn)
    return RedirectResponse("/sbom", 303)


@app.get("/sources", response_class=HTMLResponse)
def sources(request: Request):
    with db.session() as conn:
        return pages.TemplateResponse(request, "sources.html", {"sources": _source_status(conn)})


def _export_rows(tier, kev, exploit, days, watched, q, limit=-1, order=DEFAULT_ORDER):
    with db.session() as conn:
        where, args = _filters(tier, kev, exploit, days, watched, q.strip()[:100])
        yield from conn.execute(f"SELECT {COLUMNS} FROM cve WHERE {where} ORDER BY {order} LIMIT ?",
                                (*args, limit))


@app.get("/api/vulnerabilities")
def api_list(tier: str = "", kev: bool = False, exploit: str = "", days: int = 0, watched: bool = False, q: str = "",
             limit: int = 100, sort: str = "", dir: str = ""):
    rows = _export_rows(tier, kev, exploit, days, watched, q, max(1, min(limit, MAX_API)), _order(sort, dir))
    return [{**dict(r), "kev": bool(r["kev"]), "euvd": bool(r["euvd"]), "ransomware": bool(r["ransomware"]), "rce": bool(r["rce"]),
             "watched": bool(r["watched"]), "auth_required": None if r["auth_required"] is None else bool(r["auth_required"]),
             "exploit_sources": r["exploit_sources"].split(",") if r["exploit_sources"] else []} for r in rows]


@app.get("/api/vulnerabilities/{cve_id}")
def api_detail(cve_id: str, language: str = "en"):
    if language not in context.TEXT:
        raise HTTPException(422, "Lingua non disponibile")
    with db.session() as conn:
        ctx = context.build(conn, _cve_or_404(conn, cve_id), language)
    return {"score": score(ctx, settings.scoring(), language), "context": ctx}


@app.get("/export.csv")
def export_csv(tier: str = "", kev: bool = False, exploit: str = "", days: int = 0, watched: bool = False, q: str = "",
               sort: str = "", dir: str = ""):
    rows = _export_rows(tier, kev, exploit, days, watched, q, order=_order(sort, dir))

    def safe(value):  # le celle che iniziano così sarebbero eseguite come formule dai fogli di calcolo
        return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value

    def lines():
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([c.strip() for c in COLUMNS.split(",")])
        for row in rows:
            writer.writerow([safe(v) for v in row])
            if buffer.tell() > 1 << 16:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate()
        yield buffer.getvalue()
    return StreamingResponse(lines(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="vulnerabilita.csv"'})


@app.get("/health")
def health():
    with db.session() as conn:
        status = _source_status(conn)
        total = conn.execute("SELECT count(*) FROM cve").fetchone()[0]
        stuck = _sync_status(conn) == "stuck"
    states = {s["status"] for s in status}
    overall = "degraded" if stuck or states & {"error", "warning"} else "loading" if "waiting" in states else "ok"
    return JSONResponse({"status": overall, "vulnerabilities": total, "collector_stuck": stuck, "sources": status})


@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    with db.session() as conn:
        counts = conn.execute("SELECT tier, count(*) FROM cve WHERE state='PUBLISHED' GROUP BY tier").fetchall()
        status = _source_status(conn)
    lines = ["# TYPE vulnprio_vulnerabilities gauge"]
    lines += [f'vulnprio_vulnerabilities{{tier="{t}"}} {n}' for t, n in counts]
    lines.append("# TYPE vulnprio_source_up gauge")
    lines += [f'vulnprio_source_up{{source="{s["name"]}"}} {int(s["status"] == "ok")}' for s in status]
    lines.append("# TYPE vulnprio_source_last_success_timestamp_seconds gauge")
    lines += [f'vulnprio_source_last_success_timestamp_seconds{{source="{s["name"]}"}} '
              f'{int(datetime.fromisoformat(s["last_success"]).timestamp())}' for s in status if s["last_success"]]
    return "\n".join(lines) + "\n"


@app.exception_handler(RequestValidationError)
async def invalid_parameters(request: Request, error: RequestValidationError):
    return await http_error(request, HTTPException(422, "Parametri non validi"))


@app.exception_handler(sqlite3.OperationalError)
async def archive_busy(request: Request, error: sqlite3.OperationalError):
    if "locked" not in str(error):
        raise error
    return await http_error(request, HTTPException(503, "L'archivio è occupato da un aggiornamento. Riprova tra un minuto."))


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, error: StarletteHTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": error.detail}, status_code=error.status_code)
    return pages.TemplateResponse(request, "error.html", {"message": "Pagina non trovata" if error.detail == "Not Found" else error.detail, "code": error.status_code},
                                  status_code=error.status_code)
