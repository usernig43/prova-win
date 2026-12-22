"""Raccolta dati e calcolo della priorità. Ogni fonte è isolata: se una fallisce restano validi i suoi ultimi dati."""

import hashlib
import json
import logging
import re
import shutil
import sqlite3
import tempfile
import threading
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import httpx

from . import db, sbom, settings
from .context import load_signals, scoring_context
from .score import confidence, score
from .sources import cvelist, feeds, osv
from .sources.http import NotModified, client, fetch

log = logging.getLogger("vulnprio")
RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download"
LATEST_PAGE = "https://github.com/CVEProject/cvelistV5/releases/latest"
LATEST_RELEASE = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
RECORD_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{group}xxx/{id}.json"
BASELINE_MAX_BYTES = 2_000_000_000
MAX_GAP_DAYS = 14
BATCH = 500
MISSING_PER_CYCLE = 400
OSV_MAX_BYTES = 1_000_000_000
OSV_MAX_SINGLE = 300
RECORD_VERSION = "5"  # va cambiata quando cambia cvelist.normalize: al ciclo successivo si rileggono tutti i record


# --- stato delle fonti -------------------------------------------------------------------------------------------

def _state(conn, name):
    return conn.execute("SELECT * FROM source_state WHERE name=?", (name,)).fetchone()


def _mark(conn, name, **fields):
    fields = {"last_attempt": db.now(), **fields}
    columns = ", ".join(fields)
    updates = ", ".join(f"{k}=excluded.{k}" for k in fields)
    conn.execute(f"INSERT INTO source_state(name, {columns}) VALUES(?{', ?' * len(fields)}) "
                 f"ON CONFLICT(name) DO UPDATE SET {updates}", (name, *fields.values()))


def request_rescore(conn) -> None:
    db.set_meta(conn, "rescore", datetime.now(timezone.utc).isoformat())


def pending_rescore() -> str | None:
    with db.session() as conn:
        return db.get_meta(conn, "rescore")


def rescore_done(token: str | None) -> None:
    """Una richiesta arrivata durante il ricalcolo ha un valore diverso e resta in attesa."""
    with db.session() as conn:
        conn.execute("DELETE FROM meta WHERE key='rescore' AND value=?", (token,))


def _run_source(name: str, work) -> bool:
    """Esegue work(conn, stato) in una transazione. Restituisce True se i dati sono cambiati."""
    try:
        with db.session() as conn:
            fields = work(conn, _state(conn, name))
            _mark(conn, name, last_success=db.now(), error=None, **fields)
            request_rescore(conn)  # stessa transazione dei dati: un'interruzione non fa perdere il ricalcolo
        log.info("%s: aggiornata (%s record)", name, fields.get("records"))
        return True
    except NotModified:
        with db.session() as conn:
            _mark(conn, name, last_success=db.now(), error=None)
        return False
    except Exception as error:  # una fonte guasta non deve fermare le altre
        log.warning("%s: %s", name, error)
        with db.session() as conn:
            _mark(conn, name, error=f"{type(error).__name__}: {error}"[:300])
        return False


# --- fonti a file singolo ----------------------------------------------------------------------------------------

def sync_kev(http, tmp: Path) -> bool:
    def work(conn, state):
        etag = fetch(http, feeds.KEV_URL, tmp / "kev", state and state["etag"])
        released, rows = feeds.parse_kev(tmp / "kev")
        if len(rows) < 500:
            raise ValueError(f"catalogo KEV incompleto: {len(rows)} voci")
        conn.execute("DELETE FROM kev")
        conn.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?,?)", rows)
        return {"etag": etag, "records": len(rows), "data_date": released}
    return _run_source("cisa_kev", work)


def sync_euvd(http, tmp: Path, force: bool = False) -> bool:
    """Elenco ENISA delle vulnerabilità sfruttate: circa 20 pagine, quindi si rilegge due volte al giorno."""
    with db.session() as conn:
        state = _state(conn, "euvd")
    if not force and state and (state["cursor"] or "") > (datetime.now(timezone.utc) - timedelta(hours=12)).isoformat():
        return False

    def work(conn, state):
        rows, read, total, page = {}, 0, 1, 0
        while read < total and page < 200:
            fetch(http, feeds.EUVD_URL.format(page=page), tmp / "euvd")
            total, count, found = feeds.parse_euvd(tmp / "euvd")
            if not count:
                break
            rows.update({r[0]: r for r in found})
            read, page = read + count, page + 1
        if len(rows) < 500 or read < total:
            raise ValueError(f"elenco EUVD incompleto: {read} voci su {total}")
        conn.execute("DELETE FROM euvd")
        conn.executemany("INSERT INTO euvd VALUES(?,?,?)", rows.values())
        return {"records": len(rows), "data_date": db.now()[:10], "cursor": datetime.now(timezone.utc).isoformat()}
    return _run_source("euvd", work)


def sync_epss(http, tmp: Path) -> bool:
    def work(conn, state):
        etag = fetch(http, feeds.EPSS_URL.format(day="current"), tmp / "epss", state and state["etag"])
        day, rows = feeds.parse_epss(tmp / "epss")
        previous = {}
        try:
            week_ago = date.fromisoformat(day) - timedelta(days=7)
            fetch(http, feeds.EPSS_URL.format(day=week_ago), tmp / "epss7")
            previous = {cve: percentile for cve, _, percentile in feeds.parse_epss(tmp / "epss7")[1]}
        except (httpx.HTTPError, ValueError, OSError) as error:
            log.warning("EPSS di 7 giorni fa non disponibile, tendenza esclusa: %s", error)
        conn.execute("DELETE FROM epss")
        conn.executemany("INSERT INTO epss VALUES(?,?,?,?)", ((c, s, p, previous.get(c)) for c, s, p in rows))
        count = conn.execute("SELECT count(*) FROM epss").fetchone()[0]
        if count < 100_000:
            raise ValueError(f"file EPSS incompleto: {count} righe")
        return {"etag": etag, "records": count, "data_date": day}
    return _run_source("epss", work)


def sync_exploits(http, tmp: Path, source: str) -> bool:
    def work(conn, state):
        etag = fetch(http, feeds.EXPLOIT_URLS[source], tmp / source, state and state["etag"])
        rows = {(cve, name): (url, published) for cve, name, url, published in feeds.EXPLOIT_PARSERS[source](tmp / source)}
        if len(rows) < 500:
            raise ValueError(f"elenco {source} incompleto: {len(rows)} voci")
        return {"etag": etag, "data_date": db.now()[:10], "records": store_exploits(conn, source, rows, bool(state and state["last_success"]))}
    return _run_source(source, work)


def store_exploits(conn, source: str, rows: dict, known_before: bool) -> int:
    existing = {(r["cve_id"], r["name"]) for r in conn.execute("SELECT cve_id, name FROM exploit WHERE source=?", (source,))}
    conn.executemany("DELETE FROM exploit WHERE cve_id=? AND source=? AND name=?",
                     [(c, source, n) for c, n in existing - rows.keys()])
    # Al primo caricamento non sappiamo quando è comparso un exploit: first_seen resta nullo.
    seen = db.now() if known_before else None
    conn.executemany("INSERT INTO exploit VALUES(?,?,?,?,?,?)",
                     [(c, source, n, *rows[c, n], seen) for c, n in rows.keys() - existing])
    return len(rows)


# --- avvisi sui pacchetti (OSV e GitHub Advisory) ----------------------------------------------------------------------

def _store_advisories(conn, items) -> None:
    for _, advisory, rows in items:
        conn.execute("DELETE FROM package_advisory WHERE id=?", (advisory,))
        conn.executemany("INSERT OR REPLACE INTO package_advisory VALUES(?,?,?,?,?,?,?,?)",
                         [(e, n, i, cve, title, severity, ranges, versions) for e, n, i, cve, title, severity, ranges, versions in rows])


def _sync_ecosystem(http, tmp: Path, ecosystem: str, cursor: str | None) -> tuple[str, bool]:
    """Archivio completo la prima volta, poi solo gli avvisi cambiati. Restituisce (cursore, cambiato)."""
    if cursor:
        with http.stream("GET", f"{osv.BASE}/{ecosystem}/modified_id.csv") as response:
            response.raise_for_status()
            newest, changed = osv.changed_since(response.iter_lines(), cursor, OSV_MAX_SINGLE)
        if changed is not None:
            def get(advisory):
                response = http.get(f"{osv.BASE}/{ecosystem}/{advisory}.json").raise_for_status()
                data = response.json()
                return data.get("modified") or "", advisory, osv.parse_advisory(data)
            with ThreadPoolExecutor(8) as pool:
                items = list(pool.map(get, changed))
            with db.session() as conn:
                _store_advisories(conn, items)
            return newest, bool(items)
    archive = tmp / "osv.zip"
    fetch(http, f"{osv.BASE}/{ecosystem}/all.zip", archive, max_bytes=OSV_MAX_BYTES)
    newest, batch, seen = "", [], set()

    def flush():  # transazioni brevi: chi usa l'interfaccia non deve aspettare l'intero archivio
        with db.session() as conn:
            _store_advisories(conn, batch)
        batch.clear()

    for item in osv.read_archive(archive):
        newest = max(newest, item[0])
        seen.add(item[1])
        batch.append(item)
        if len(batch) >= BATCH:
            flush()
    flush()
    with db.session() as conn:
        old = {r[0] for r in conn.execute("SELECT DISTINCT id FROM package_advisory WHERE ecosystem=?", (ecosystem,))} - seen
        conn.executemany("DELETE FROM package_advisory WHERE ecosystem=? AND id=?", [(ecosystem, i) for i in old] if seen else [])
    archive.unlink()
    if not newest:
        raise ValueError(f"archivio OSV vuoto: {ecosystem}")
    return newest, True


def sync_osv(http, tmp: Path) -> None:
    with db.session() as conn:
        state = _state(conn, "osv")
    cursors = json.loads(state["cursor"]) if state and state["cursor"] else {}
    errors, changed = [], False
    for ecosystem in osv.ECOSYSTEMS:
        try:
            cursors[ecosystem], new = _sync_ecosystem(http, tmp, ecosystem, cursors.get(ecosystem))
            changed |= new
            with db.session() as conn:
                _mark(conn, "osv", cursor=json.dumps(cursors))
        except Exception as error:  # un ecosistema guasto non ferma gli altri
            log.warning("osv %s: %s", ecosystem, error)
            errors.append(f"{ecosystem}: {type(error).__name__}")
    with db.session() as conn:
        count = conn.execute("SELECT count(DISTINCT id) FROM package_advisory").fetchone()[0]
        fields = {"error": "; ".join(errors)[:300] or None, "records": count}
        if not errors:
            fields |= {"last_success": db.now(), "data_date": db.now()[:10]}
        _mark(conn, "osv", **fields)
    log.info("osv: %s avvisi in archivio%s", count, "" if changed else ", nessuna novità")
    if changed:
        rematch_sboms()


def rematch_sboms() -> None:
    with db.session() as conn:
        ids = [r[0] for r in conn.execute("SELECT id FROM sbom")]
    for sbom_id in ids:
        with db.session() as conn:
            before = {tuple(r)[1:] for r in conn.execute("SELECT * FROM sbom_match WHERE sbom_id=?", (sbom_id,))}
            matches = sbom.find(conn, sbom.components_of(conn, sbom_id))
        if set(matches) == before:
            continue
        with db.session() as conn:
            if conn.execute("SELECT 1 FROM sbom WHERE id=?", (sbom_id,)).fetchone():  # può essere stato eliminato nel frattempo
                sbom.store_matches(conn, sbom_id, matches)
                request_rescore(conn)


# --- record CVE --------------------------------------------------------------------------------------------------

def signal_ids(conn) -> set[str]:
    threshold = settings.scoring()["candidates"]["epss_percentile"]
    return {r[0] for r in conn.execute(
        "SELECT cve_id FROM kev UNION SELECT cve_id FROM euvd UNION SELECT cve_id FROM exploit UNION SELECT cve_id FROM sbom_match WHERE cve_id IS NOT NULL "
        "UNION SELECT cve_id FROM epss WHERE percentile>=?",
        (threshold,))}


def is_candidate(record: dict, signals: set[str]) -> bool:
    if record["id"] in signals or (record["ssvc"] or {}).get("exploitation") in ("active", "poc"):
        return True
    recent = settings.scoring()["candidates"]["cvss_recent"]
    limit = (datetime.now(timezone.utc).date() - timedelta(days=recent["days"])).isoformat()
    return bool(record["cvss"] and record["cvss"]["score"] >= recent["min"] and record["published"] >= limit)


def watch_terms(conn) -> list[tuple[str, re.Pattern]]:
    return [(r[0], re.compile(rf"(?<!\w){re.escape(r[0])}(?!\w)", re.I)) for r in conn.execute("SELECT term FROM watchlist")]


def store_record(conn, record: dict, terms, fetched_at: str | None = None) -> None:
    signals = load_signals(conn, record["id"])
    names = " | ".join([record["title"], signals["kev"]["vendor"] + " " + signals["kev"]["product"] if signals["kev"] else "",
                        *(f"{a['vendor']} {a['product']}" for a in record["affected"])])
    matches = [term for term, pattern in terms if pattern.search(names)] + signals["sbom"]
    ctx = scoring_context(record, signals, matches)
    result = score(ctx, settings.scoring())
    first = record["affected"][0] if record["affected"] else {}
    kev, ssvc, cvss = signals["kev"], record["ssvc"] or {}, record["cvss"] or {}
    vendor = first.get("vendor") if first.get("vendor") not in (None, "n/a") else (kev["vendor"] if kev else None)
    product = first.get("product") if first.get("product") not in (None, "n/a") else (kev["product"] if kev else None)
    values = {
        "id": record["id"], "state": record["state"], "title": record["title"], "vendor": vendor, "product": product,
        "published": record["published"], "updated": record["updated"], "cvss_score": cvss.get("score"),
        "severity": cvss.get("severity"), "rce": record["rce"], "auth_required": record["auth_required"],
        "ssvc_exploitation": ssvc.get("exploitation"), "ssvc_automatable": ssvc.get("automatable"),
        "record": json.dumps(record, ensure_ascii=False, separators=(",", ":")),
        "kev": bool(kev), "ransomware": bool(kev and kev["ransomware"] == "Known"),
        "exploit_sources": ",".join(sorted({e["source"] for e in signals["exploits"]})),
        "epss": signals["epss"]["score"] if signals["epss"] else None, "watched": bool(matches),
        "confidence": confidence(ctx), "score": result["total"], "tier": result["tier"]["id"],
        "fetched_at": fetched_at or db.now(),
        # Ultimo evento rilevante: pubblicazione, sfruttamento confermato, nuovo exploit o salto EPSS. Serve a distinguere il nuovo dallo storico.
        "activity": max(record["published"], kev["date_added"] if kev else "", (signals["euvd"] or {}).get("since") or "",
                        *((e["first_seen"] or "")[:10] for e in signals["exploits"] if e["source"] != "nuclei"),
                        db.now()[:10] if ctx["trend"].get("epss_percentile_delta_7d", 0) >= 0.20 else ""),
        "euvd": bool(signals["euvd"]),
        "search": " ".join(dict.fromkeys([record["id"], record["title"], vendor or "", product or "",
                                          *(f"{a['vendor']} {a['product']}" for a in record["affected"])]))[:1500],
    }
    columns = [c for c in values if c != "id"]
    # Si scrivono solo le righe davvero cambiate: un ricalcolo tocca tutto l'archivio ma ne modifica poche.
    conn.execute(f"INSERT INTO cve({', '.join(values)}) VALUES({', '.join('?' * len(values))}) ON CONFLICT(id) DO UPDATE SET "
                 + ", ".join(f"{c}=excluded.{c}" for c in columns) + " WHERE "
                 + " OR ".join(f"{c} IS NOT excluded.{c}" for c in columns if c != "fetched_at"), tuple(values.values()))


def rescore_all() -> int:
    with db.session() as conn:
        terms = watch_terms(conn)
        ids = [r[0] for r in conn.execute("SELECT id FROM cve")]
    for start in range(0, len(ids), BATCH):
        with db.session() as conn:
            for cve_id in ids[start:start + BATCH]:
                row = conn.execute("SELECT record, fetched_at FROM cve WHERE id=?", (cve_id,)).fetchone()
                store_record(conn, json.loads(row["record"]), terms, row["fetched_at"])
    return len(ids)


def import_records(raw_records, signals: set[str]) -> int:
    stored, batch = 0, []

    def flush():
        with db.session() as conn:
            terms = watch_terms(conn)
            for record in batch:
                store_record(conn, record, terms)
        batch.clear()

    with db.session() as conn:
        known = {r[0] for r in conn.execute("SELECT id FROM cve")}
    for raw in raw_records:
        try:
            record = cvelist.normalize(raw)
        except (KeyError, TypeError, AttributeError, IndexError) as error:
            log.warning("record CVE non leggibile (%s): %r", (raw.get("cveMetadata") or {}).get("cveId"), error)
            continue
        if record["id"] in known or is_candidate(record, signals):
            batch.append(record)
            stored += 1
            if len(batch) >= BATCH:
                flush()
    flush()
    return stored


def _zip_records(path: Path):
    with zipfile.ZipFile(path) as archive:
        # Dalle più recenti: la lista è utile già durante il primo caricamento.
        names = [n for n in archive.namelist() if re.search(r"(^|/)CVE-\d{4}-\d{4,}\.json$", n)]
        for name in sorted(names, key=lambda n: tuple(map(int, n.rsplit("/", 1)[-1][4:-5].split("-"))), reverse=True):
            yield json.loads(archive.read(name))


def _delta_url(day: str, label: str) -> str:
    return f"{RELEASES}/cve_{day}_{label}/{day}_delta_CVEs_at_{label.removeprefix('at_')}.zip"


def delta_plan(cursor: str | None, latest: str) -> list[str] | None:
    """URL da applicare per passare da cursor a latest ('AAAA-MM-GG_HHMMZ'). None se serve il caricamento completo."""
    if not cursor:
        return None
    start, end = date.fromisoformat(cursor[:10]), date.fromisoformat(latest[:10])
    if (end - start).days > MAX_GAP_DAYS:
        return None
    if cursor >= latest:
        return []
    days = [(start + timedelta(days=i)).isoformat() for i in range((end - start).days)]
    return [_delta_url(d, "at_end_of_day") for d in days] + [_delta_url(latest[:10], latest[11:])]


def _latest_release(http) -> dict:
    """Ultima release di CVE.org: etichetta e file. Senza API se il limite orario di GitHub, condiviso da tutta una rete aziendale, è esaurito."""
    response = http.get(LATEST_RELEASE)
    if response.status_code not in (403, 429):
        return response.raise_for_status().json()
    log.info("cvelist: limite orario di api.github.com esaurito, uso la pagina delle release")
    tag = http.head(LATEST_PAGE).raise_for_status().url.path.rsplit("/", 1)[-1]
    assets = []
    if re.match(r"cve_\d{4}-\d{2}-\d{2}_", tag):
        day = date.fromisoformat(tag[4:14])
        for archive_day in (day, day - timedelta(days=1)):
            url = f"{RELEASES}/{tag}/{archive_day}_all_CVEs_at_midnight.zip.zip"
            if http.head(url).is_success:
                assets = [{"name": url.rsplit("/", 1)[-1], "browser_download_url": url}]
                break
    return {"tag_name": tag, "assets": assets}


def sync_cvelist(http, tmp: Path) -> bool:
    name = "cvelist"
    with db.session() as conn:
        state = _state(conn, name)
        signals = signal_ids(conn)
        _mark(conn, name)
        outdated = db.get_meta(conn, "record_version") != RECORD_VERSION
    cursor = state["cursor"] if state and not outdated else None
    try:
        release = _latest_release(http)
        match = re.fullmatch(r"cve_(\d{4}-\d{2}-\d{2})_(\d{4}Z|at_end_of_day)", release["tag_name"])
        if not match:
            raise ValueError(f"etichetta di release inattesa: {release['tag_name']}")
        day, label = match.groups()
        latest = f"{day}_{'2359Z' if label == 'at_end_of_day' else label}"
        plan = delta_plan(cursor, latest)
        stored = 0
        if plan is None:
            count, archive_day = _baseline(http, tmp, day, signals)
            stored += count
            # Poco dopo mezzanotte la release contiene ancora l'archivio del giorno prima: si parte dalla sua data.
            plan = delta_plan(f"{archive_day}_0000Z", latest)
            if plan is None:
                raise ValueError(f"archivio completo troppo vecchio: {archive_day}")
        if plan and label == "at_end_of_day":
            plan[-1] = _delta_url(day, label)
        for url in plan:
            try:
                fetch(http, url, tmp / "delta.zip")
            except httpx.HTTPStatusError as error:
                if error.response.status_code == 404 and url.endswith("_0000Z.zip"):
                    continue  # a mezzanotte può non esserci ancora alcuna modifica
                raise
            stored += import_records(_zip_records(tmp / "delta.zip"), signals)
        with db.session() as conn:
            total = conn.execute("SELECT count(*) FROM cve").fetchone()[0]
            _mark(conn, name, last_success=db.now(), error=None, cursor=latest, data_date=day, records=total)
        log.info("cvelist: %s record aggiornati, %s in archivio", stored, total)
        return bool(stored)
    except Exception as error:
        log.warning("cvelist: %s", error)
        with db.session() as conn:
            _mark(conn, name, error=f"{type(error).__name__}: {error}"[:300])
        return False


def _baseline(http, tmp: Path, day: str, signals: set[str]) -> tuple[int, str]:
    with db.session() as conn:
        db.set_meta(conn, "baseline", "running")
    log.info("cvelist: primo caricamento, circa 700 MB da scaricare")
    outer = tmp / "baseline.zip"
    tag = _latest_release(http)["assets"]
    url = next(a["browser_download_url"] for a in tag if "_all_CVEs_at_midnight" in a["name"]) if any(
        "_all_CVEs_at_midnight" in a["name"] for a in tag) else (
        f"{RELEASES}/cve_{day}_2300Z/{day}_all_CVEs_at_midnight.zip.zip")
    fetch(http, url, outer, max_bytes=BASELINE_MAX_BYTES)
    stored = load_baseline(outer, tmp, signals)
    with db.session() as conn:
        db.set_meta(conn, "baseline", "done")
        db.set_meta(conn, "record_version", RECORD_VERSION)
    found = re.search(r"/(\d{4}-\d{2}-\d{2})_all_CVEs", url)
    return stored, found[1] if found else day


def load_baseline(outer: Path, tmp: Path, signals: set[str]) -> int:
    with zipfile.ZipFile(outer) as archive:
        inner_name = next(n for n in archive.namelist() if n.endswith(".zip"))
        inner = tmp / "cves-inner.zip"
        with archive.open(inner_name) as src, inner.open("wb") as dst:
            while chunk := src.read(1 << 20):
                dst.write(chunk)
    outer.unlink()
    return import_records(_zip_records(inner), signals)


def fetch_missing(http, limit: int = MISSING_PER_CYCLE, only_requested: bool = False) -> int:
    """Scarica singolarmente le CVE richieste dall'utente e quelle con segnali ma senza record."""
    retry_before = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat(timespec="seconds")
    with db.session() as conn:
        ids = [r[0] for r in conn.execute("SELECT cve_id FROM request_queue WHERE error IS NULL LIMIT ?", (limit,))]
        if not only_requested:
            known = {r[0] for r in conn.execute("SELECT id FROM cve")}
            failed = {r[0] for r in conn.execute(
                "SELECT cve_id FROM request_queue WHERE error IS NOT NULL AND requested_at>?", (retry_before,))}
            ids += sorted(signal_ids(conn) - known - failed - set(ids), reverse=True)[:limit - len(ids)]
    if not ids:
        return 0

    def get(cve_id):
        _, year, number = cve_id.split("-")
        try:
            response = http.get(RECORD_URL.format(year=year, group=number[:-3], id=cve_id))
            if response.status_code == 404:
                return cve_id, None, "not found"
            return cve_id, cvelist.normalize(response.raise_for_status().json()), None
        except httpx.HTTPError:
            return cve_id, None, None  # errore temporaneo: si riprova al prossimo ciclo
        except (KeyError, TypeError, AttributeError, ValueError):
            return cve_id, None, "unreadable record"

    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(get, ids))
    with db.session() as conn:
        terms = watch_terms(conn)
        for cve_id, record, error in results:
            if record:
                store_record(conn, record, terms)
                conn.execute("DELETE FROM request_queue WHERE cve_id=?", (cve_id,))
            elif error:
                conn.execute("INSERT OR REPLACE INTO request_queue VALUES(?,?,?)", (cve_id, db.now(), error))
    return sum(1 for r in results if r[1])


# --- ciclo completo ----------------------------------------------------------------------------------------------

def clean_leftovers() -> None:
    """Toglie ciò che un'interruzione ha lasciato: file scaricati a metà e lo stato 'in corso'."""
    for folder in settings.DATA_DIR.glob("sync-*"):
        shutil.rmtree(folder, ignore_errors=True)
    with db.session() as conn:
        conn.execute("DELETE FROM meta WHERE key='sync_running'")


def sync(force: bool = False) -> None:
    """Un ciclo completo. force rilegge anche le fonti che di norma si controllano più di rado."""
    db.init()
    with db.session() as conn:
        db.set_meta(conn, "sync_running", db.now())
        db.set_meta(conn, "sync_beat", db.now())
        conn.execute("DELETE FROM meta WHERE key='sync_request'")
    finished = threading.Event()

    def beat():  # segnale di vita: se il processo muore, l'interfaccia se ne accorge e il pulsante torna attivo
        while not finished.wait(20):
            try:
                with db.session() as conn:
                    db.set_meta(conn, "sync_beat", db.now())
            except sqlite3.OperationalError:
                pass  # archivio occupato da una scrittura lunga: si riprova al giro dopo

    threading.Thread(target=beat, daemon=True).start()
    try:
        _sync(force)
    finally:
        finished.set()
        with db.session() as conn:
            conn.execute("DELETE FROM meta WHERE key='sync_running'")


def _sync(force: bool) -> None:
    started = db.now()
    with db.session() as conn:  # se cambiano i pesi, i punteggi salvati vanno rifatti
        version = hashlib.sha256(settings.SCORING_FILE.read_bytes()).hexdigest()
        if db.get_meta(conn, "scoring_version") != version:
            db.set_meta(conn, "scoring_version", version)
            request_rescore(conn)
        had_records = conn.execute("SELECT 1 FROM cve LIMIT 1").fetchone()
    with client() as http, tempfile.TemporaryDirectory(dir=settings.DATA_DIR, prefix="sync-", ignore_cleanup_errors=True) as folder:
        tmp = Path(folder)
        sync_kev(http, tmp)
        sync_euvd(http, tmp, force)
        sync_epss(http, tmp)
        for source in feeds.EXPLOIT_URLS:
            sync_exploits(http, tmp, source)
        token = pending_rescore()
        sync_cvelist(http, tmp)
        sync_osv(http, tmp)  # dopo le CVE: la lista è già utile mentre arrivano gli avvisi sui pacchetti
        # Se il caricamento completo non è riuscito, i record mancanti sarebbero troppi per scaricarli uno a uno.
        with db.session() as conn:
            loaded = (_state(conn, "cvelist") or {"last_success": None})["last_success"]
        if loaded:
            fetch_missing(http)
        if token and had_records:
            log.info("punteggio ricalcolato per %s CVE", rescore_all())
        rescore_done(token)  # al primo caricamento i record nascono già con i segnali appena letti
        with db.session() as conn:
            if conn.execute("SELECT 1 FROM source_state WHERE last_success>=?", (started,)).fetchone():
                db.set_meta(conn, "last_sync", db.now())
            conn.execute("PRAGMA optimize")
