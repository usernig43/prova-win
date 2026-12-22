import csv
import io
import re
import shutil
import socket
import sys
from pathlib import Path

import pytest
from conftest import LOG4J, REACT, WORDPRESS, raw

from vulnprio import cli, db, pipeline, report, settings, worker
from vulnprio.sources import cvelist


def test_pages(web):
    for path in ("/", "/?days=0&q=wordpress", "/?tier=P1&exploit=any&kev=1&days=0", f"/cve/{WORDPRESS}", "/watchlist", "/sources",
                 "/health", "/metrics", "/api/vulnerabilities", f"/api/vulnerabilities/{WORDPRESS}?language=it"):
        response = web.get(path)
        assert response.status_code == 200, path
        assert "default-src 'none'" in response.headers["content-security-policy"]
    assert WORDPRESS in web.get("/?days=0&q=wordpress").text and REACT not in web.get("/?days=0&q=wordpress").text
    assert web.get("/cve/CVE-1999-0001").status_code == 404
    assert "Azzera" in web.get("/?q=100%25_nulla").text


@pytest.mark.parametrize("language, expected", [("it", "Perché è prioritaria"), ("en", "Executive summary")])
def test_report(web, language, expected):
    created = web.post(f"/cve/{WORDPRESS}/report", data={"format": "html", "language": language}, follow_redirects=False)
    assert created.status_code == 303
    page = web.get(created.headers["location"])
    assert expected in page.text and "&#34;Segoe" not in page.text
    assert not re.search(r"pwc|pricewaterhouse", page.text, re.I)
    assert "Nessun cambiamento rilevante" in web.get(f"/cve/{WORDPRESS}").text


def test_pdf(web):
    pytest.importorskip("weasyprint", exc_type=OSError, reason="Pango non installato")
    response = web.post(f"/cve/{REACT}/report", data={"format": "pdf"})
    assert response.status_code == 200 and response.content.startswith(b"%PDF")


def test_cvss4_and_missing_data_render(database, web):
    record = raw(WORDPRESS)
    cna = record["containers"]["cna"]
    cna["metrics"] = [{"cvssV4_0": {"version": "4.0", "baseScore": 9.3, "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}}]
    bare = raw(REACT)
    bare["cveMetadata"]["cveId"] = "CVE-2026-0001"
    bare["containers"] = {"cna": {"descriptions": [{"lang": "en", "value": "Minimal."}]}}
    with db.session() as conn:
        pipeline.store_record(conn, cvelist.normalize(record), [])
        pipeline.store_record(conn, cvelist.normalize(bare), [])
    assert "Attack requirements" in web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"}).text
    assert web.post("/cve/CVE-2026-0001/report", data={"format": "html"}).status_code == 200
    assert web.get("/cve/CVE-2026-0001").status_code == 200


def test_hostile_text_is_escaped(web):
    record = raw(WORDPRESS)
    record["containers"]["cna"]["title"] = "=cmd|calc <script>alert(1)</script>{{ 7*7 }}"
    with db.session() as conn:
        pipeline.store_record(conn, cvelist.normalize(record), [])
    pages = [web.get("/?days=0").text, web.get(f"/cve/{WORDPRESS}").text,
             web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"}).text]
    assert all("<script>" not in p and "{{ 7*7 }}" in p for p in pages)
    row = next(r for r in csv.DictReader(io.StringIO(web.get("/export.csv").text)) if r["id"] == WORDPRESS)
    assert row["title"].startswith("'=")


def test_requests_from_other_sites_are_refused(web):
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Origin": "null"}, {"Sec-Fetch-Site": "same-site"}):
        assert web.post("/watchlist", data={"terms": "x1"}, headers=headers).status_code == 403
    assert web.post("/watchlist", data={"terms": "Cisco, cisco\nnginx"}, headers={"Origin": "http://testserver"}).status_code == 200
    # Come un browser vero: invio dalla stessa pagina, con Origin anche "null".
    for origin in ("http://testserver", "null"):
        created = web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"}, headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"})
        assert created.status_code == 200
    with db.session() as conn:
        assert [r[0] for r in conn.execute("SELECT term FROM watchlist ORDER BY 1")] == ["cisco", "nginx"]
    assert web.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_invalid_input(web):
    assert web.post(f"/cve/{WORDPRESS}/report", data={"template": "../../etc"}).status_code == 422
    assert web.post(f"/cve/{WORDPRESS}/report", data={"language": "xx"}).status_code == 422
    assert web.post("/requests", data={"cve_id": "CVE-2020-1/../../x"}).status_code == 422
    assert web.get("/reports/999.html").status_code == 404


def test_custom_template_folder(web, tmp_path, monkeypatch):
    shutil.copytree(settings.TEMPLATES_DIR / "default", tmp_path / "tpl" / "default")
    shutil.copytree(settings.TEMPLATES_DIR / "default", tmp_path / "tpl" / "mio")
    config = tmp_path / "tpl" / "mio" / "template.yaml"
    config.write_text(config.read_text(encoding="utf-8").replace('organization: ""', 'organization: "Esempio Srl"', 1), encoding="utf-8")
    monkeypatch.setattr(settings, "TEMPLATES_DIR", tmp_path / "tpl")
    assert report.available_templates() == ["default", "mio"]
    assert "Esempio Srl" in web.post(f"/cve/{WORDPRESS}/report", data={"format": "html", "template": "mio"}).text
    assert "Esempio Srl" not in web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"}).text


def test_logo_stays_inside_the_template_folder(web, tmp_path, monkeypatch):
    shutil.copytree(settings.TEMPLATES_DIR / "default", tmp_path / "tpl" / "default")
    folder = tmp_path / "tpl" / "default"
    (folder / "assets").mkdir(exist_ok=True)
    (folder / "assets" / "logo.svg").write_text("<svg xmlns='http://www.w3.org/2000/svg'/>")
    monkeypatch.setattr(settings, "TEMPLATES_DIR", tmp_path / "tpl")
    original = (folder / "template.yaml").read_text(encoding="utf-8")
    for logo, status in (("assets/logo.svg", 200), ("../../t.db", 409)):
        (folder / "template.yaml").write_text(original.replace('logo: ""', f'logo: "{logo}"', 1), encoding="utf-8")
        report._load.cache_clear()
        response = web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"})
        assert response.status_code == status and ("data:image/svg+xml" in response.text) == (status == 200)


def test_list_puts_tiers_first_and_names_hidden_p1(web):
    with db.session() as conn:
        conn.execute("UPDATE cve SET score=54 WHERE id=?", (WORDPRESS,))
        conn.execute("UPDATE cve SET tier='P2', score=79 WHERE id=?", (REACT,))
    ids = [r["id"] for r in web.get("/api/vulnerabilities").json()]
    assert ids.index(WORDPRESS) < ids.index(REACT)
    with db.session() as conn:
        conn.execute("UPDATE cve SET activity='2020-01-01'")
    assert "P1 senza novità nel periodo scelto: 2." in web.get("/?days=7").text


def test_update_button(web, monkeypatch):
    assert "Aggiorna ora" in web.get("/").text
    assert "Aggiornamento richiesto" in web.post("/sync").text
    assert worker._sync_requested()
    seen = []
    monkeypatch.setattr(pipeline, "_sync", lambda force: seen.append((force, web.get("/").text)))
    pipeline.sync(True)
    assert seen[0][0] and "Aggiornamento in corso" in seen[0][1]
    assert not worker._sync_requested() and "Aggiorna ora" in web.get("/").text
    with db.session() as conn:
        db.set_meta(conn, "sync_request", "2020-01-01")
    assert "sembra fermo" in web.get("/").text


def test_labels_match_between_languages():
    labels = report.load_template("default")[0]["labels"]
    assert labels["en"].keys() == labels["it"].keys()


def test_default_report_has_no_italian(web):
    for cve_id in (WORDPRESS, REACT):
        page = web.post(f"/cve/{cve_id}/report", data={"format": "html"}).text
        assert 'lang="en"' in page
        text = re.sub(r"<style>.*?</style>|<[^>]+>", " ", page, flags=re.S)
        italian = r"\b(di|della|delle|del|dei|non|che|con|una|sono|alla|versione|versioni|vulnerabilità|giorni|fonti|nessun\w*|rete|alta)\b"
        assert not re.findall(italian, text, re.I)


def test_qa_edge_cases(web, database):
    assert web.get("/reports/99999999999999999999.html").status_code == 422
    assert "Pagina 1 di 1" in web.get("/?days=0&page=99999").text
    assert web.post("/requests", data={"cve_id": "CVE-2026-\u0661\u0662\u0663\u0664"}).status_code == 422
    with db.session() as conn:
        conn.execute("UPDATE cve SET record=json_set(record, '$.state', 'REJECTED') WHERE id=?", (REACT,))
    assert "rejected by the CVE Program" in web.post(f"/cve/{REACT}/report", data={"format": "html"}).text


def test_broken_template_is_explained(web, tmp_path, monkeypatch):
    shutil.copytree(settings.TEMPLATES_DIR / "default", tmp_path / "tpl" / "default")
    (tmp_path / "tpl" / "default" / "report.html.j2").write_text("{% if %}")
    monkeypatch.setattr(settings, "TEMPLATES_DIR", tmp_path / "tpl")
    response = web.post(f"/cve/{WORDPRESS}/report", data={"format": "html"})
    assert response.status_code == 409 and "contiene un errore" in response.text


def test_dead_collector_does_not_block_the_button(web, database):
    with db.session() as conn:
        db.set_meta(conn, "sync_running", "2020-01-01")
        db.set_meta(conn, "sync_beat", "2020-01-01")
    assert "sembra fermo" in web.get("/").text and web.get("/health").json()["collector_stuck"]
    assert "Aggiornamento richiesto" in web.post("/sync").text
    (database / "sync-vecchio").mkdir()
    pipeline.clean_leftovers()
    assert not (database / "sync-vecchio").exists()


def test_sorting(web):
    with db.session() as conn:
        for cve_id, cvss, epss, day in ((WORDPRESS, 5.0, .9, "2026-01-01"), (REACT, 9.0, .1, "2026-03-01"), (LOG4J, None, .5, "2026-02-01")):
            conn.execute("UPDATE cve SET cvss_score=?, epss=?, activity=? WHERE id=?", (cvss, epss, day, cve_id))

    def ids(query):
        page = [x for x in re.findall(r'<a href="/cve/(CVE-[\d-]+)"><b>', web.get("/?days=0&" + query).text)]
        assert page == [r["id"] for r in web.get("/api/vulnerabilities?" + query).json()]
        return page
    assert ids("sort=cvss") == [REACT, WORDPRESS, LOG4J]
    assert ids("sort=cvss&dir=asc") == [WORDPRESS, REACT, LOG4J]  # senza CVSS resta in fondo
    assert ids("sort=epss") == [WORDPRESS, LOG4J, REACT]
    assert ids("sort=activity&dir=asc") == [WORDPRESS, LOG4J, REACT]
    assert ids("sort=cve") == [WORDPRESS, REACT, LOG4J]
    assert ids("sort=id;DROP TABLE cve&dir=x") == ids("sort=priority")
    assert len(ids("sort=evidence")) == 3
    assert 'aria-sort="ascending"' in web.get("/?sort=epss&dir=asc&days=0").text


def test_windows_pdf_uses_the_browser(web, tmp_path, monkeypatch):
    """Senza Pango, su Windows il PDF nasce dalla stampa di Edge: qui si controlla il comando, senza avviarlo."""
    edge = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.touch()
    monkeypatch.setenv("ProgramFiles(x86)", str(tmp_path))
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    monkeypatch.setattr(report, "WINDOWS", True)
    seen = []

    def run(command, **options):
        seen.append(command)
        page = Path(next(c for c in command if c.startswith("--print-to-pdf=")).split("=", 1)[1]).with_name("report.html")
        assert "Content-Security-Policy" in page.read_text(encoding="utf-8")
        page.with_name("report.pdf").write_bytes(b"%PDF-1.4")

    monkeypatch.setattr(report.subprocess, "run", run)
    made = web.post(f"/cve/{REACT}/report", data={"format": "pdf"})
    assert made.status_code == 200 and made.content == b"%PDF-1.4"
    assert "--host-resolver-rules=MAP * ~NOTFOUND" in seen[0]

    def blocked(command, **options):
        raise report.subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(report.subprocess, "run", blocked)
    assert web.post(f"/cve/{REACT}/report", data={"format": "pdf"}).status_code == 503


def test_second_start_is_refused(monkeypatch):
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        monkeypatch.setattr(settings, "PORT", busy.getsockname()[1])
        monkeypatch.setattr(sys, "argv", ["vulnprio"])
        with pytest.raises(SystemExit, match="già in uso"):
            cli.main()
