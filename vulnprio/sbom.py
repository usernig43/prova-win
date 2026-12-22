"""SBOM: lettura di CycloneDX e SPDX in JSON e confronto locale con gli avvisi OSV. Nessun dato esce dal computer."""

import json
from urllib.parse import unquote

from . import db
from .sources.osv import package_name
from .versions import affected_by

TYPES = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems",
         "cargo": "crates.io", "composer": "Packagist"}
MAX_BYTES = 10_000_000  # un JSON ostile occupa in memoria fino a 25 volte la sua dimensione
MAX_NAME, MAX_VERSION = 200, 100
MAX_COMPONENTS = 50_000
MAX_SBOMS = 50


def parse_purl(purl: str) -> tuple[str, str, str] | None:
    """(ecosistema, pacchetto, versione), oppure None se l'ecosistema non è coperto o manca la versione."""
    if not purl.startswith("pkg:"):
        return None
    path, _, version = purl[4:].split("#")[0].split("?")[0].strip("/").rpartition("@")
    kind, _, name = path.partition("/")
    ecosystem = TYPES.get(kind.lower())
    name, version = unquote(name), unquote(version)
    if not ecosystem or not name or not version or len(name) > MAX_NAME or len(version) > MAX_VERSION:
        return None
    if ecosystem == "Maven":
        name = name.replace("/", ":")
    if ecosystem == "Go":
        version = version.removeprefix("v")
    return ecosystem, package_name(ecosystem, name), version


def _text(value) -> str:
    """Toglie i caratteri Unicode incompleti, che l'archivio non accetta."""
    return str(value or "").encode("utf-8", "replace").decode()


def parse(raw: bytes) -> tuple[str, str, set[tuple[str, str, str]], int]:
    """(nome, formato, componenti confrontabili, numero di componenti non confrontabili). ValueError se non è un SBOM."""
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("Il file non è un JSON valido. Servono CycloneDX o SPDX in formato JSON.") from None
    if isinstance(data, dict) and isinstance(data.get("sbom"), dict):
        data = data["sbom"]  # così lo esporta GitHub
    purls, name = [], ""
    try:
        if data.get("bomFormat") == "CycloneDX":
            kind = f"CycloneDX {data.get('specVersion', '')}".strip()
            name = ((data.get("metadata") or {}).get("component") or {}).get("name") or ""
            stack = list(data.get("components") or [])
            while stack and len(purls) <= MAX_COMPONENTS:
                item = stack.pop()
                stack += item.get("components") or []
                if item.get("type") not in ("file", "data"):
                    purls.append(str(item.get("purl") or ""))
        elif str(data.get("spdxVersion") or "").startswith("SPDX-2"):
            kind, name = data["spdxVersion"], data.get("name") or ""
            for item in data.get("packages") or []:
                purls.append(next((str(r.get("referenceLocator") or "") for r in item.get("externalRefs") or []
                                   if r.get("referenceType") == "purl"), ""))
        else:
            raise ValueError("Formato non riconosciuto. Servono CycloneDX o SPDX 2 in formato JSON.")
    except (AttributeError, TypeError, KeyError):
        raise ValueError("Il file non rispetta il formato CycloneDX o SPDX.") from None
    if not purls:
        raise ValueError("L'SBOM non contiene componenti.")
    if len(purls) > MAX_COMPONENTS:
        raise ValueError(f"L'SBOM supera {MAX_COMPONENTS} componenti.")
    parsed = [parse_purl(_text(p)) for p in purls]
    return _text(name)[:120], _text(kind)[:40], {p for p in parsed if p}, sum(1 for p in parsed if not p)


def find(conn, components) -> list[tuple]:
    """Le vulnerabilità dei componenti. Legge soltanto: può durare a lungo senza fermare le scritture degli altri."""
    rows, package, advisories = {}, None, []
    for ecosystem, name, version in sorted(components):
        if package != (ecosystem, name):
            package = (ecosystem, name)
            advisories = [(a, json.loads(a["ranges"]), json.loads(a["versions"])) for a in conn.execute(
                "SELECT * FROM package_advisory WHERE ecosystem=? AND name=? ORDER BY id LIKE 'GHSA-%' DESC, id", package)]
        for a, ranges, versions in advisories:
            found = affected_by(ecosystem, version, ranges, versions)
            if found:  # lo stesso difetto può avere più avvisi (GHSA, PYSEC, GO): ne basta uno
                rows.setdefault((ecosystem, name, version, a["cve_id"] or a["id"]),
                                (ecosystem, name, version, a["id"], a["cve_id"], found["fixed"], a["severity"], a["title"]))
    return list(rows.values())


def save(conn, name: str, kind: str, components: set, skipped: int, matches: list[tuple]) -> int:
    sbom_id = conn.execute("INSERT INTO sbom(name, format, uploaded_at, components, skipped) VALUES(?,?,?,?,?)",
                           (name, kind, db.now(), len(components), skipped)).lastrowid
    conn.executemany("INSERT INTO sbom_component VALUES(?,?,?,?)", [(sbom_id, *c) for c in components])
    store_matches(conn, sbom_id, matches)
    return sbom_id


def components_of(conn, sbom_id: int) -> list[tuple]:
    return [tuple(r) for r in conn.execute("SELECT ecosystem, name, version FROM sbom_component WHERE sbom_id=?", (sbom_id,))]


def store_matches(conn, sbom_id: int, matches: list[tuple]) -> None:
    """Salva le vulnerabilità di un SBOM e mette in coda le CVE che mancano dall'archivio."""
    conn.execute("DELETE FROM sbom_match WHERE sbom_id=?", (sbom_id,))
    conn.executemany("INSERT INTO sbom_match VALUES(?,?,?,?,?,?,?,?,?)", [(sbom_id, *m) for m in matches])
    conn.execute("INSERT OR IGNORE INTO request_queue SELECT DISTINCT cve_id, ?, NULL FROM sbom_match WHERE sbom_id=? "
                 "AND cve_id IS NOT NULL AND cve_id NOT IN (SELECT id FROM cve)", (db.now(), sbom_id))


def delete(conn, sbom_id: int) -> None:
    for table, column in (("sbom_match", "sbom_id"), ("sbom_component", "sbom_id"), ("sbom", "id")):
        conn.execute(f"DELETE FROM {table} WHERE {column}=?", (sbom_id,))
