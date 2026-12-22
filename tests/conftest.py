import json
import os
import tempfile
from pathlib import Path

# Prima di importare vulnprio: le prove non toccano mai il database vero.
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="vulnprio-test-")
os.environ["DB_PATH"] = str(Path(os.environ["DATA_DIR"]) / "test.db")
os.environ["ALLOWED_HOSTS"] = "testserver,localhost"

import httpx  # noqa: E402
import pytest  # noqa: E402

from vulnprio import db, pipeline, settings  # noqa: E402
from vulnprio.sources import cvelist, feeds  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
WORDPRESS, REACT, LOG4J = "CVE-2026-119977", "CVE-2025-55182", "CVE-2021-44228"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("una prova ha tentato di usare la rete")
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", blocked)


def raw(cve_id: str) -> dict:
    return json.loads((FIXTURES / f"{cve_id}.json").read_text(encoding="utf-8"))


def insert_signals(conn, seen_before=False):
    conn.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?,?)", feeds.parse_kev(FIXTURES / "kev.json")[1])
    conn.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?,?)",
                     [(WORDPRESS, .57, .9911, .9), (REACT, .99, .9999, .9999), (LOG4J, .94, .9999, .9999)])
    for source, name in (("metasploit", "metasploit.json"), ("nuclei", "nuclei.json"), ("exploitdb", "exploitdb.csv"),
                         ("github", "github.md")):
        rows = {(c, n): (u, d) for c, n, u, d in feeds.EXPLOIT_PARSERS[source](FIXTURES / name)}
        pipeline.store_exploits(conn, source, rows, seen_before)


@pytest.fixture
def database(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(settings, "DATA_DIR", tmp_path)
    db.init()
    with db.session() as conn:
        insert_signals(conn)
        for cve_id in (WORDPRESS, REACT, LOG4J):
            pipeline.store_record(conn, cvelist.normalize(raw(cve_id)), [])
    return tmp_path


@pytest.fixture
def web(database):
    from fastapi.testclient import TestClient
    from vulnprio.app import app
    return TestClient(app)
