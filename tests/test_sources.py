import gzip

import httpx
import pytest
from conftest import FIXTURES, LOG4J, REACT, WORDPRESS, raw
from hypothesis import given, strategies as st

from vulnprio.sources import cvelist, feeds
from vulnprio.sources import http as source_http


def test_kev():
    released, rows = feeds.parse_kev(FIXTURES / "kev.json")
    assert len(released) == 10 and {r[0] for r in rows} == {WORDPRESS, REACT, LOG4J}


def test_epss(tmp_path):
    path = tmp_path / "e.gz"
    path.write_bytes(gzip.compress((FIXTURES / "epss.csv").read_bytes()))
    day, rows = feeds.parse_epss(path)
    rows = list(rows)
    assert len(day) == 10 and len(rows) == 7 and all(0 <= s <= 1 and 0 <= p <= 1 for _, s, p in rows)
    path.write_bytes(gzip.compress(b"<html>errore</html>\n"))
    with pytest.raises(ValueError):
        feeds.parse_epss(path)


def test_exploit_lists():
    found = {s: list(feeds.EXPLOIT_PARSERS[s](FIXTURES / f)) for s, f in
             (("metasploit", "metasploit.json"), ("nuclei", "nuclei.json"), ("exploitdb", "exploitdb.csv"), ("github", "github.md"))}
    assert all(not name.startswith("post/") for _, name, _, _ in found["metasploit"])
    assert WORDPRESS in {r[0] for r in found["nuclei"]}
    assert LOG4J in {r[0] for r in found["exploitdb"]}
    # Solo voci dell'elenco che puntano davvero a GitHub, e mai sotto un titolo che non è una CVE.
    assert [r[1] for r in found["github"]] == ["utente-uno/CVE-2026-119977", "utente.due/poc"]
    assert all(r[2].startswith("https://") for rows in found.values() for r in rows)


def test_normalize_real_records():
    wordpress = cvelist.normalize(raw(WORDPRESS))
    assert wordpress["rce"] and wordpress["auth_required"] is False
    assert wordpress["cvss"]["score"] == 8.1 and wordpress["ssvc"]["exploitation"] == "active"
    log4j = cvelist.normalize(raw(LOG4J))
    assert log4j["rce"] and log4j["cwe"] and log4j["affected"]


@pytest.mark.parametrize("version, expected", [
    ({"version": "1.0", "lessThan": "1.5"}, [("1.0 to before 1.5", "1.5")]),
    ({"version": "0", "lessThan": "2.1"}, [("before 2.1", "2.1")]),
    ({"version": "7.1.0", "lessThanOrEqual": "7.1.3"}, [("7.1.0 – 7.1.3", None)]),
    ({"version": "3.0", "lessThan": "*", "changes": [{"at": "3.2", "status": "unaffected"}]}, [("3.0 to before 3.2", "3.2")]),
    ({"version": "n/a"}, [("see advisory", None)]),
    ({"version": "1.0", "lessThan": "unspecified"}, [("1.0", None)]),
    ({"version": "1.0", "lessThan": "https://x.test/fix"}, [("1.0", None)]),
    ({"version": "5.1", "lessThan": "5.*"}, [("5.1 – 5.*", None)]),
    ({"version": "a" * 40, "lessThan": "b" * 40, "versionType": "git"}, [("a" * 12 + " to before " + "b" * 12, "commit " + "b" * 12)]),
    ({"version": ">= 2.26.0, < 2.26.2"}, [("2.26.0 to before 2.26.2", "2.26.2")]),
    ({"version": "< 4.1"}, [("before 4.1", "4.1")]),
    ({"version": "<= 4.1"}, [("up to 4.1", None)]),
    ({"version": "= 4.1"}, [("4.1", None)]),
    ({"version": ">= RELEASE.2019-12-17T23-16-33Z, < RELEASE.2023-03-20T20-16-18Z"},
     [("RELEASE.2019-12-17T23-16-33Z to before RELEASE.2023-03-20T20-16-18Z", "RELEASE.2023-03-20T20-16-18Z")]),
    ({"version": "> 4.1"}, [("after 4.1", None)]),
    ({"version": ">= 1, < 2, >= 3, < 4"}, [(">= 1, < 2, >= 3, < 4", None)]),
    # correzioni di più rami in un solo intervallo: vale per tutti solo la più alta
    ({"version": "10.2.0", "lessThan": "10.2.9-h1", "changes": [
        {"at": "10.2.9-h1", "status": "unaffected"}, {"at": "10.2.7-h8", "status": "unaffected"}]}, [("10.2.0 to before 10.2.9-h1", "10.2.9-h1")]),
])
def test_version_ranges(version, expected):
    assert [(r["text"], r["fixed"]) for r in cvelist._version_ranges(version)] == expected


def test_log4shell_gaps():
    ranges = cvelist.normalize(raw(LOG4J))["affected"][0]["ranges"]
    assert [(r["text"], r["fixed"]) for r in ranges] == [
        ("2.0-beta9 to before 2.3.1", "2.3.1"), ("2.4 to before 2.12.2", "2.12.2"), ("2.13.0 to before 2.15.0", "2.15.0")]


def test_unaffected_versions_are_fixes_only_when_later():
    def fixed(good):
        return cvelist._affected({"affected": [{"product": "p", "versions": [
            {"version": "1.2", "lessThanOrEqual": "2.8", "status": "affected"}, {"version": good, "status": "unaffected"}]}]})[0]["ranges"][0]["fixed"]
    assert fixed("1.0") is None and fixed("2.9") == "2.9"


@pytest.mark.parametrize("text, vector, code, rce", [
    ("Reflected XSS lets attackers execute arbitrary JavaScript code", "AV:N", False, False),
    ("allows attackers to execute arbitrary web scripts", "AV:N", False, False),
    ("An app may execute arbitrary code with kernel privileges", "AV:L", True, False),
    ("allows remote attackers to execute arbitrary code", "AV:N", True, True),
    ("allows attackers to execute arbitrary commands", "AV:N", True, True)])
def test_code_execution(text, vector, code, rce):
    record = raw(WORDPRESS)
    record["containers"] = {"cna": {"descriptions": [{"lang": "en", "value": text}], "metrics": [{"cvssV3_1": {
        "version": "3.1", "baseScore": 7, "vectorString": f"CVSS:3.1/{vector}/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}
    result = cvelist.normalize(record)
    assert (result["code_execution"], result["rce"]) == (code, rce)


def test_euvd(tmp_path):
    (tmp_path / "e").write_text('{"total": 1, "items": [{"id": "EUVD-2026-1", "aliases": "GHSA-x\\nCVE-2026-155112\\n", '
                                '"exploitedSince": "Dec 2, 2026, 12:00:00 AM"}]}')
    assert feeds.parse_euvd(tmp_path / "e") == (1, 1, [("CVE-2026-155112", "EUVD-2026-1", "2026-12-02")])


def test_non_http_references_are_dropped():
    record = raw(WORDPRESS)
    record["containers"]["cna"]["references"] = [{"url": "javascript:alert(1)"}, {"url": "https://ok.example/"}]
    record["containers"]["adp"] = []
    assert [r["url"] for r in cvelist.normalize(record)["references"]] == ["https://ok.example/"]


@given(st.lists(st.fixed_dictionaries({"version": st.sampled_from(["4.0", "3.1", "3.0", "2.0"]),
                                       "score": st.floats(0, 10)}), min_size=1))
def test_newest_cvss_wins(metrics):
    assert cvelist.pick_cvss(metrics)["version"] == max(m["version"] for m in metrics)


def test_fetch(tmp_path, monkeypatch):
    monkeypatch.setattr(source_http.time, "sleep", lambda s: None)
    answers = iter([httpx.Response(503), httpx.Response(200, content=b"dati", headers={"ETag": "x"}), httpx.Response(304),
                    httpx.Response(200, content=b"troppi dati")])
    with httpx.Client(transport=httpx.MockTransport(lambda request: next(answers))) as http:
        assert source_http.fetch(http, "https://x.test/", tmp_path / "f") == "x"
        assert (tmp_path / "f").read_bytes() == b"dati"
        with pytest.raises(source_http.NotModified):
            source_http.fetch(http, "https://x.test/", tmp_path / "f", "x")
        with pytest.raises(ValueError):
            source_http.fetch(http, "https://x.test/", tmp_path / "f", max_bytes=5)


def test_a_fix_that_starts_another_vulnerable_range_is_not_a_fix():
    def ranges(*pairs):
        return cvelist._affected({"affected": [{"product": "p", "versions": [
            {"version": a, "lessThan": b, "status": "affected"} for a, b in pairs]}]})[0]["ranges"]
    assert [r["fixed"] for r in ranges(("0", "5.3"), ("5.3", "5.3.9"))] == ["5.3.9", "5.3.9"]
    assert [r["fixed"] for r in ranges(("0", "5.3"), ("5.3", "*"))] == [None, None]


def test_company_certificate(tmp_path, monkeypatch):
    import certifi

    from vulnprio import settings
    from vulnprio.sources import http
    ca = tmp_path / "ca.pem"
    monkeypatch.setattr(settings, "COMPANY_CA", ca)
    http.client().close()
    ca.write_text(open(certifi.where(), encoding="utf-8").read(), encoding="utf-8")
    http.client().close()
    ca.write_text("non un certificato", encoding="utf-8")
    with pytest.raises(ValueError, match="PEM"):
        http.client()
