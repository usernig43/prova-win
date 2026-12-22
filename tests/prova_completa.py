"""Prova del sistema acceso, con le fonti vere: uv run python tests/prova_completa.py [cartella per i report]

Usa http://localhost:8080, o la porta in PORT. Carica e poi elimina un SBOM di esempio.
"""

import os
import re
import socket
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
PORT = int(os.getenv("PORT", "8080"))
web = httpx.Client(base_url=f"http://localhost:{PORT}", timeout=120, follow_redirects=True, trust_env=False)
started = time.monotonic()


def step(text: str) -> None:
    print(f"[{time.monotonic() - started:5.0f}s] {text}", flush=True)


def wait(what: str, check, minutes: float):
    limit = time.monotonic() + minutes * 60
    while time.monotonic() < limit:
        try:
            if value := check():
                step(f"OK  {what}")
                return value
        except httpx.TransportError:
            pass
        time.sleep(5)
    raise SystemExit(f"FALLITA dopo {minutes} minuti: {what}\n{state()}")


def state() -> str:
    try:
        return web.get("/health").text
    except httpx.TransportError as error:
        return repr(error)


def expect(what: str, condition) -> None:
    if not condition:
        raise SystemExit(f"FALLITA: {what}")
    step(f"OK  {what}")


def loaded() -> bool:
    health = web.get("/health").json()
    idle = "Aggiornamento in corso" not in web.get("/").text
    failed = [s["name"] for s in health["sources"] if s["error"] or not s["last_success"]]
    if idle and failed:  # fonte momentaneamente non disponibile: si riprova come farebbe chi usa il sistema
        step("fonti da riprovare: " + ", ".join(f"{s['name']} ({s['error']})" for s in health["sources"] if s["name"] in failed))
        web.post("/sync")
        time.sleep(30)
    return idle and not failed


def main() -> None:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    wait("l'interfaccia risponde", lambda: web.get("/health").status_code == 200, 10)
    wait("tutte le fonti caricate", loaded, 45)
    total = web.get("/health").json()["vulnerabilities"]
    expect(f"archivio con {total} vulnerabilità", total > 10_000)
    for path in ("/", "/?tier=P1&days=0", "/?days=0&q=cisco", "/watchlist", "/sbom", "/sources", "/metrics", "/static/app.css"):
        expect(f"pagina {path}", web.get(path).status_code == 200)
    first = web.get("/api/vulnerabilities?tier=P1&limit=1").json()[0]["id"]
    expect(f"dettaglio di {first}", first in web.get(f"/cve/{first}").text)
    page = web.post(f"/cve/{first}/report", data={"format": "html"})
    expect("report HTML", page.status_code == 200 and "Executive summary" in page.text)
    pdf = web.post(f"/cve/{first}/report", data={"format": "pdf"})
    expect(f"report PDF ({len(pdf.content)} byte)", pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and len(pdf.content) > 20_000)
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.html").write_text(page.text, encoding="utf-8")
        (out / "report.pdf").write_bytes(pdf.content)
    expect("esportazione CSV", web.get("/export.csv?tier=P1").text.count("\n") > 10)
    sample = (ROOT / "examples" / "sbom-esempio.cdx.json").read_bytes()
    result = web.post("/sbom", files={"file": ("sbom.json", sample, "application/json")}, data={"name": "Prova"})
    expect("SBOM di esempio con vulnerabilità trovate", result.status_code == 200 and "CVE-" in result.text)
    web.post(f"/sbom/{re.search(r'/sbom/(\d+)', str(result.url))[1]}/delete")
    web.post("/sync")
    wait("Aggiorna ora: aggiornamento concluso", lambda: not re.search("Aggiornamento (richiesto|in corso)", web.get("/").text), 15)
    expect("nessuna fonte in errore dopo l'aggiornamento", not [s for s in web.get("/health").json()["sources"] if s["error"]])
    address = next((i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
                    if not i[4][0].startswith("127.")), None)
    if address:
        with socket.socket() as probe:
            probe.settimeout(3)
            expect("non risponde dalla rete", probe.connect_ex((address, PORT)) != 0)
    step("Tutte le prove superate")


if __name__ == "__main__":
    main()
