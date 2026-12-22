import io
import json
import sqlite3
import zipfile

import httpx
import pytest
from conftest import LOG4J, WORDPRESS
from hypothesis import given, strategies as st

from vulnprio import context, db, pipeline, sbom
from vulnprio.sources import osv
from vulnprio.versions import affected_by, sort_key

ADVISORY = {"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2026-12-01T00:00:00Z", "aliases": [LOG4J], "summary": "Remote code injection in Log4j",
            "database_specific": {"severity": "CRITICAL"}, "affected": [
                {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]}]},
                {"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.4"}, {"fixed": "2.12.2"}]}]}]}
NO_CVE = {"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-12-02T00:00:00Z", "summary": "Solo GitHub <script>", "affected": [
    {"package": {"ecosystem": "npm", "name": "@acme/ui"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.2.0"}]}]}]}


def cyclonedx(*purls):
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "Portale <b>"}},
                       "components": [{"type": "library", "name": "x", "purl": p} for p in purls]}).encode()


@pytest.mark.parametrize("ecosystem, lower, higher", [
    ("npm", "1.0.0-beta.2", "1.0.0-beta.11"), ("npm", "1.0.0-rc.1", "1.0.0"), ("npm", "1.9.0", "1.10.0"),
    ("Go", "0.0.0-20220101000000-abcdef", "0.1.0"), ("PyPI", "1.0rc1", "1.0"), ("PyPI", "1.0", "1.0.post1"),
    ("Maven", "2.0-beta9", "2.0"), ("Maven", "1.0-SNAPSHOT", "1.0"), ("Maven", "1.0", "1.0.1"), ("Maven", "1.0.RELEASE", "1.1"),
    ("RubyGems", "3.0.0.pre", "3.0.0"), ("Packagist", "v1.2.3", "1.2.4"), ("NuGet", "1.2.3.4", "1.2.3.5")])
def test_version_order(ecosystem, lower, higher):
    assert sort_key(ecosystem, lower) < sort_key(ecosystem, higher)


@given(st.sampled_from(osv.ECOSYSTEMS), st.lists(st.integers(0, 99), min_size=1, max_size=4))
def test_trailing_zeros_are_equal(ecosystem, numbers):
    text = ".".join(map(str, numbers))
    assert sort_key(ecosystem, text) == sort_key(ecosystem, text + ".0")


@given(st.sampled_from(osv.ECOSYSTEMS), st.text(max_size=20), st.text(max_size=20))
def test_strange_versions_never_crash(ecosystem, a, b):
    affected_by(ecosystem, a, [{"introduced": "0", "fixed": b, "last": None}], [])


def test_range_limits():
    ranges = osv._ranges(ADVISORY["affected"][0])
    found = {v: bool(affected_by("Maven", v, ranges, [])) for v in ("2.12.9", "2.13.0", "2.14.1", "2.15.0", "strana")}
    assert found == {"2.12.9": False, "2.13.0": True, "2.14.1": True, "2.15.0": False, "strana": False}


def test_purl():
    assert sbom.parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar") == ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1")
    assert sbom.parse_purl("pkg:npm/%40acme/ui@1.0.0") == ("npm", "@acme/ui", "1.0.0")
    assert sbom.parse_purl("pkg:pypi/Foo_Bar@1.0") == ("PyPI", "foo-bar", "1.0")
    assert sbom.parse_purl("pkg:golang/golang.org/x/net@v0.1.0") == ("Go", "golang.org/x/net", "0.1.0")
    assert [sbom.parse_purl(p) for p in ("pkg:deb/debian/curl@7", "pkg:npm/x", "", "pkg:npm/@acme/ui")] == [None] * 4


def test_spdx_and_github_export():
    spdx = {"spdxVersion": "SPDX-2.3", "name": "app", "packages": [
        {"name": "x", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/x@1.0.0"}]}, {"name": "y"}]}
    for data in (spdx, {"sbom": spdx}):
        assert sbom.parse(json.dumps(data).encode()) == ("app", "SPDX-2.3", {("npm", "x", "1.0.0")}, 1)


@pytest.mark.parametrize("raw", [b"", b"[]", b"{}", b"<bom/>", b'{"bomFormat":"CycloneDX","components":["x"]}', b'{"bomFormat":"CycloneDX"}',
                                 b'{"spdxVersion":"SPDX-2.3","packages":[1]}', b"[" * 100_000])
def test_bad_files(web, raw):
    response = web.post("/sbom", files={"file": ("a.json", raw)})
    assert response.status_code == 422 and "note bad" in response.text


def archive(*items):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for item in items:
            z.writestr(item["id"] + ".json", json.dumps(item))
    return buffer.getvalue()


def test_osv_full_then_incremental(database, monkeypatch):
    monkeypatch.setattr(osv, "ECOSYSTEMS", ("Maven",))
    asked = []
    withdrawn = {**ADVISORY, "withdrawn": "2026-12-03T00:00:00Z", "modified": "2026-12-03T00:00:00Z"}

    def answer(request):
        path = request.url.path
        asked.append(path)
        if path.endswith("all.zip"):
            return httpx.Response(200, content=archive(ADVISORY))
        if path.endswith(".csv"):
            return httpx.Response(200, text=f"2026-12-03T00:00:00Z,{ADVISORY['id']}\n2026-12-02T00:00:00Z,MAL-2026-1\n2026-12-01T00:00:00Z,GHSA-old\n")
        return httpx.Response(200, json=withdrawn)

    def count():
        with db.session() as conn:
            return conn.execute("SELECT count(*) FROM package_advisory").fetchone()[0]
    with httpx.Client(transport=httpx.MockTransport(answer)) as http:
        pipeline.sync_osv(http, database)
        assert count() == 1
        pipeline.sync_osv(http, database)
    assert count() == 0 and asked == ["/Maven/all.zip", "/Maven/modified_id.csv", "/Maven/GHSA-jfh8-c2jp-5v3q.json"]


def test_upload_compare_and_delete(web):
    with db.session() as conn:
        pipeline._store_advisories(conn, [("", a["id"], osv.parse_advisory(a)) for a in (ADVISORY, NO_CVE)])
        conn.execute("DELETE FROM cve WHERE id=?", (WORDPRESS,))
    raw = cyclonedx("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/%40acme/ui@1.2.0", "pkg:npm/ok@1.0.0", "pkg:deb/debian/curl@7")
    page = web.post("/sbom", files={"file": ("a.json", raw)})
    assert page.status_code == 200 and LOG4J in page.text and "2.15.0" in page.text and "GHSA-aaaa-bbbb-cccc" in page.text
    assert "Altri 1 non sono confrontabili" in page.text and "<script>" not in page.text and "<b>Portale" not in page.text
    pipeline.rescore_all()
    assert [r["id"] for r in web.get("/api/vulnerabilities?watched=1").json()] == [LOG4J]
    detail = web.get(f"/cve/{LOG4J}").text
    assert "log4j-core 2.14.1" in detail
    made = web.post(f"/cve/{LOG4J}/report", data={"format": "html"}).text
    assert "log4j-core 2.14.1" not in made and "in use: your environment" in made and "log4j-core (Maven)" in made
    web.post("/sbom/1/delete")
    pipeline.rescore_all()
    assert web.get("/sbom/1").status_code == 404 and web.get("/api/vulnerabilities?watched=1").json() == []


def test_missing_cves_are_requested(web):
    other = {**ADVISORY, "aliases": ["CVE-2026-123456"]}
    with db.session() as conn:
        pipeline._store_advisories(conn, [("", other["id"], osv.parse_advisory(other))])
    assert "1 CVE sono in arrivo" in web.post("/sbom", files={"file": ("a.json", cyclonedx(
        "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))}).text


def test_upload_limits(web):
    assert web.post("/sbom", headers={"Content-Length": "99999999"}, content=b"x").status_code == 413
    assert web.post("/sbom", files={"file": ("a.json", cyclonedx("pkg:npm/x@1"))}, headers={"Origin": "https://evil.example"}).status_code == 403


def test_osv_fix_used_when_the_record_has_none(database):
    advisory = {**ADVISORY, "aliases": [WORDPRESS]}
    with db.session() as conn:
        pipeline._store_advisories(conn, [("", advisory["id"], osv.parse_advisory(advisory))])
        ctx = context.build(conn, conn.execute("SELECT * FROM cve WHERE id=?", (WORDPRESS,)).fetchone(), "en")
    assert "2.4 to before 2.12.2: 2.12.2" in ctx["actions"]["remediation"][0] and ctx["vuln"]["aliases"] == ["GHSA-jfh8-c2jp-5v3q"]


def test_hostile_sbom_stays_cheap(web):
    import time
    long = "pkg:maven/org.apache.logging.log4j/log4j-core@1" + ".1" * 200_000
    assert sbom.parse_purl(long) is None
    assert sbom.parse_purl("pkg:npm/" + "a" * 300 + "@1") is None
    start = time.perf_counter()
    sort_key("Maven", "1" + ".0" * 20_000 + ".1")
    assert time.perf_counter() - start < 1
    document = {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "x\ud800"}}, "components": [{"purl": "pkg:npm/a\ud800@1"}]}
    assert web.post("/sbom", files={"file": ("a.json", json.dumps(document))}, follow_redirects=False).status_code == 303


@pytest.mark.parametrize("a,b", [("1.0", "1"), ("1.0.0", "1.0"), ("1.0.1", "1.0.0.1")])
def test_trailing_zeros(a, b):
    same = sort_key("Maven", a) == sort_key("Maven", b)
    assert same is (a != "1.0.1")


def test_osv_list_that_is_not_a_list():
    with pytest.raises(ValueError):
        osv.changed_since(["<html>errore, pagina"], "2026-01-01T00:00:00Z", 10)
    assert osv.changed_since(["2026-01-01T00:00:00Z,GHSA-1"], "<html>errore", 10) == ("<html>errore", None)


def test_busy_archive_is_explained(web, monkeypatch):
    def busy(*_):
        raise sqlite3.OperationalError("database is locked")
    from vulnprio import app
    monkeypatch.setattr(app, "request_rescore", busy)
    response = web.post("/watchlist", data={"terms": "x1"})
    assert response.status_code == 503 and "occupato" in response.text
