import copy
import io
import json
import zipfile

import httpx
import pytest
from conftest import FIXTURES, LOG4J, REACT, WORDPRESS, raw
from hypothesis import given, strategies as st

from vulnprio import context, db, pipeline, settings, worker
from vulnprio.score import score
from vulnprio.sources import cvelist

EMPTY = {"vuln": {"rce": False, "auth_required": None}, "cvss": None, "ssvc": None, "epss": None,
         "kev": {"cisa": {"listed": False, "ransomware": None}}, "exploits": {"items": [], "github_repo_count": 0}}


def test_no_data_is_lowest_priority():
    result = score(EMPTY, settings.scoring())
    assert result["total"] == 0 and result["tier"]["id"] == "P4"


def test_kev_floors():
    ctx = copy.deepcopy(EMPTY)
    ctx["kev"]["cisa"]["listed"] = True
    assert score(ctx, settings.scoring())["tier"]["id"] == "P2"
    ctx["vuln"] = {"rce": True, "auth_required": False}
    result = score(ctx, settings.scoring())
    assert result["tier"]["id"] == "P1" and result["raised"]
    ctx["vuln"]["auth_required"] = None  # non noto non equivale a "senza autenticazione"
    assert score(ctx, settings.scoring())["tier"]["id"] == "P2"
    ctx["kev"] = {"cisa": {"listed": False}, "euvd": {"listed": True}}
    assert score(ctx, settings.scoring())["tier"]["id"] == "P2"


@given(st.floats(0, 1), st.floats(0, 10), st.integers(0, 50), st.booleans(), st.sampled_from(["active", "poc", "none", None]),
       st.sets(st.sampled_from(["metasploit", "nuclei", "exploitdb"])))
def test_score_bounds_and_kev_never_lowers(percentile, cvss, repos, ransomware, ssvc, sources):
    ctx = copy.deepcopy(EMPTY)
    ctx.update(epss={"score": percentile, "percentile": percentile}, ssvc={"exploitation": ssvc, "automatable": "yes"},
               cvss={"version": "3.1", "score": cvss, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
               exploits={"items": [{"source": s} for s in sources], "github_repo_count": repos})
    before = score(ctx, settings.scoring())
    ctx["kev"]["cisa"] = {"listed": True, "ransomware": "Known" if ransomware else "Unknown"}
    after = score(ctx, settings.scoring())
    assert 0 <= before["total"] <= after["total"] <= 100
    assert all(0 <= c["points"] <= c["max"] for c in after["components"])


def test_delta_plan():
    plan = pipeline.delta_plan
    assert plan(None, "2026-12-19_2200Z") is None and plan("2026-11-01_0100Z", "2026-12-19_2200Z") is None
    assert plan("2026-12-19_2200Z", "2026-12-19_2200Z") == []
    assert [u.rsplit("/", 1)[1] for u in plan("2026-12-17_1500Z", "2026-12-19_0200Z")] == [
        "2026-12-17_delta_CVEs_at_end_of_day.zip", "2026-12-18_delta_CVEs_at_end_of_day.zip", "2026-12-19_delta_CVEs_at_0200Z.zip"]


def test_stored_priorities_and_watchlist(database):
    with db.session() as conn:
        rows = {r["id"]: r for r in conn.execute("SELECT * FROM cve")}
        assert all(rows[i]["tier"] == "P1" for i in (WORDPRESS, REACT, LOG4J))
        conn.execute("INSERT INTO watchlist VALUES('wordpress')")
        conn.execute("INSERT INTO watchlist VALUES('press')")  # deve valere solo come parola intera
    pipeline.rescore_all()
    with db.session() as conn:
        after = {r["id"]: r for r in conn.execute("SELECT * FROM cve")}
        assert after[WORDPRESS]["watched"] and not after[REACT]["watched"]
        assert after[WORDPRESS]["score"] > rows[WORDPRESS]["score"]
        assert context.build(conn, after[WORDPRESS])["watchlist_match"] == ["wordpress"]


def test_exploit_first_seen_only_for_new_ones(database):
    with db.session() as conn:
        key = (WORDPRESS, "nuovo/repo")
        old = {(r["cve_id"], r["name"]): (r["url"], None) for r in conn.execute("SELECT * FROM exploit WHERE source='github'")}
        pipeline.store_exploits(conn, "github", {**old, key: ("https://github.com/nuovo/repo", None)}, True)
        seen = dict(conn.execute("SELECT name, first_seen FROM exploit WHERE source='github'").fetchall())
    assert seen["nuovo/repo"] and not seen["utente.due/poc"]


def test_one_broken_source_keeps_its_old_data(database):
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"vulnerabilities": []}))) as http:
        assert pipeline.sync_kev(http, database) is False
    with db.session() as conn:
        assert conn.execute("SELECT count(*) FROM kev").fetchone()[0] == 3
        assert "incompleto" in conn.execute("SELECT error FROM source_state WHERE name='cisa_kev'").fetchone()[0]


def test_incremental_update(database):
    changed = raw(WORDPRESS)
    changed["containers"]["cna"]["title"] = "Titolo aggiornato"
    irrelevant = raw(LOG4J)
    irrelevant["cveMetadata"].update(cveId="CVE-2020-99999", datePublished="2020-01-01T00:00:00Z")
    irrelevant["containers"].pop("adp", None)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"deltaCves/{WORDPRESS}.json", json.dumps(changed))
        archive.writestr("deltaCves/CVE-2020-99999.json", json.dumps(irrelevant))
        archive.writestr("deltaCves/CVE-2020-11111.json", "{}")  # record illeggibile: si salta
    with db.session() as conn:
        pipeline._mark(conn, "cvelist", last_success=db.now(), cursor="2026-12-19_0100Z")
        db.set_meta(conn, "record_version", pipeline.RECORD_VERSION)
    asked = []

    def answer(request):
        asked.append(str(request.url))
        if "api.github.com" in asked[-1]:
            return httpx.Response(200, json={"tag_name": "cve_2026-12-19_0200Z", "assets": []})
        return httpx.Response(200, content=buffer.getvalue())

    with httpx.Client(transport=httpx.MockTransport(answer)) as http:
        assert pipeline.sync_cvelist(http, database)
    assert len(asked) == 2
    with db.session() as conn:
        assert conn.execute("SELECT title FROM cve WHERE id=?", (WORDPRESS,)).fetchone()[0] == "Titolo aggiornato"
        assert conn.execute("SELECT count(*) FROM cve").fetchone()[0] == 3
        assert conn.execute("SELECT cursor FROM source_state WHERE name='cvelist'").fetchone()[0] == "2026-12-19_0200Z"


def test_requested_cve(database):
    with db.session() as conn:
        conn.execute("DELETE FROM cve WHERE id=?", (REACT,))
        conn.executemany("INSERT INTO request_queue VALUES(?,?,NULL)", [(REACT, db.now()), ("CVE-2020-0001", db.now())])
    with httpx.Client(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json=raw(REACT)) if REACT in str(r.url) else httpx.Response(404))) as http:
        assert pipeline.fetch_missing(http, only_requested=True) == 1
    with db.session() as conn:
        assert conn.execute("SELECT 1 FROM cve WHERE id=?", (REACT,)).fetchone()
        assert dict(conn.execute("SELECT cve_id, error FROM request_queue").fetchall()) == {"CVE-2020-0001": "not found"}


def test_report_text_never_invents_a_fix(database):
    with db.session() as conn:
        row = conn.execute("SELECT * FROM cve WHERE id=?", (WORDPRESS,)).fetchone()
        ctx = context.build(conn, row, "it")
    text = " ".join(ctx["actions"]["remediation"])
    assert "7.1.3 compresa" in text and "7.1.4" not in text


def test_several_branches_never_say_or_later(database):
    with db.session() as conn:
        ctx = context.build(conn, conn.execute("SELECT * FROM cve WHERE id=?", (LOG4J,)).fetchone(), "it")
    text = ctx["actions"]["remediation"][0]
    assert "o successiva" not in text and "da 2.4 a prima di 2.12.2: 2.12.2" in text and "da 2.13.0 a prima di 2.15.0: 2.15.0" in text


def quiet_sync(monkeypatch, work=lambda: None):
    for name in ("sync_kev", "sync_euvd", "sync_epss", "sync_cvelist"):
        monkeypatch.setattr(pipeline, name, lambda http, tmp, name=name: work() if name == "sync_cvelist" else None)
    monkeypatch.setattr(pipeline, "sync_exploits", lambda http, tmp, source: None)
    monkeypatch.setattr(pipeline, "fetch_missing", lambda http: 0)


def test_interrupted_rescore_is_repeated(database, monkeypatch):
    quiet_sync(monkeypatch)
    real = pipeline.rescore_all
    with db.session() as conn:
        conn.execute("DELETE FROM kev")
        pipeline.request_rescore(conn)

    def stopped():
        raise RuntimeError("worker fermato")
    monkeypatch.setattr(pipeline, "rescore_all", stopped)
    with pytest.raises(RuntimeError):
        pipeline.sync()
    monkeypatch.setattr(pipeline, "rescore_all", real)
    pipeline.sync()
    with db.session() as conn:
        assert conn.execute("SELECT sum(kev) FROM cve").fetchone()[0] == 0
    assert pipeline.pending_rescore() is None


def test_watchlist_saved_during_sync_is_applied(database, monkeypatch):
    def save():
        with db.session() as conn:
            conn.execute("INSERT INTO watchlist VALUES('wordpress')")
            pipeline.request_rescore(conn)
    quiet_sync(monkeypatch, save)
    pipeline.sync()
    worker._serve_requests()
    with db.session() as conn:
        assert conn.execute("SELECT id FROM cve WHERE watched=1").fetchall()[0][0] == WORDPRESS


def test_unreachable_cve_is_not_hammered(database, monkeypatch):
    calls = []
    with db.session() as conn:
        conn.execute("INSERT INTO request_queue VALUES('CVE-2026-777777',?,NULL)", (db.now(),))
    monkeypatch.setattr(worker, "client", lambda: httpx.Client(transport=httpx.MockTransport(
        lambda request: calls.append(1) or httpx.Response(429))))
    wait = 0
    for _ in range(5):
        wait = worker._serve_requests(wait)
    assert len(calls) == 1


def test_first_load_just_after_midnight(database, monkeypatch):
    asked = []
    release = {"tag_name": "cve_2026-12-18_0100Z", "assets": [
        {"name": "x_all_CVEs_at_midnight.zip.zip", "browser_download_url": "https://x.test/2026-12-17_all_CVEs_at_midnight.zip.zip"}]}
    monkeypatch.setattr(pipeline, "fetch", lambda http, url, *a, **k: asked.append(url.rsplit("/", 1)[1]))
    monkeypatch.setattr(pipeline, "load_baseline", lambda *a: 0)
    monkeypatch.setattr(pipeline, "import_records", lambda *a: 0)
    with httpx.Client(transport=httpx.MockTransport(lambda request: httpx.Response(200, json=release))) as http:
        pipeline.sync_cvelist(http, database)
    assert asked == ["2026-12-17_all_CVEs_at_midnight.zip.zip", "2026-12-17_delta_CVEs_at_end_of_day.zip",
                     "2026-12-18_delta_CVEs_at_0100Z.zip"]


def test_text_in_both_languages():
    assert context.TEXT["en"].keys() == context.TEXT["it"].keys()
    assert cvelist.severity(9.8) == "CRITICAL" and (FIXTURES / "kev.json").exists()


def test_latest_release_without_api():
    """Limite orario dell'API esaurito: etichetta e archivio si ricavano dalla pagina delle release."""
    tag = "cve_2026-12-22_0000Z"

    def answer(request):
        path = request.url.path
        if request.url.host == "api.github.com":
            return httpx.Response(403)
        if path.endswith("/releases/latest"):
            return httpx.Response(302, headers={"Location": f"https://github.com/CVEProject/cvelistV5/releases/tag/{tag}"})
        return httpx.Response(200 if "/tag/" in path or "2026-12-21_all" in path else 404)

    with httpx.Client(transport=httpx.MockTransport(answer), follow_redirects=True) as http:
        release = pipeline._latest_release(http)
    assert release["tag_name"] == tag
    assert release["assets"][0]["name"] == "2026-12-21_all_CVEs_at_midnight.zip.zip"
