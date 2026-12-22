"""Avvisi OSV, che comprendono GitHub Advisory: per ogni pacchetto open source, versioni vulnerabili e corrette."""

import json
import re
import zipfile
from pathlib import Path

from ..versions import affected_by

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("npm", "PyPI", "Maven", "Go", "NuGet", "RubyGems", "crates.io", "Packagist")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def package_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in ("NuGet", "Packagist", "npm") else name


def _ranges(affected: dict) -> list[dict]:
    out = []
    for item in affected.get("ranges") or []:
        if item.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        current = None
        for event in item.get("events") or []:
            if "introduced" in event:
                current = {"introduced": event["introduced"], "fixed": None, "last": None}
                out.append(current)
            elif current and "fixed" in event:
                current["fixed"] = event["fixed"]
            elif current and "last_affected" in event:
                current["last"] = event["last_affected"]
    return out


def parse_advisory(data: dict) -> list[tuple]:
    """Righe (ecosistema, pacchetto, id, cve, titolo, gravità, intervalli, versioni). Vuoto se l'avviso è ritirato."""
    if data.get("withdrawn") or data["id"].startswith("MAL-"):
        return []
    names = [data["id"], *(data.get("aliases") or [])]
    cve = next((n for n in names if CVE_ID.fullmatch(n)), None)
    severity = str((data.get("database_specific") or {}).get("severity") or "").upper() or None
    packages = {}
    for affected in data.get("affected") or []:
        package = affected.get("package") or {}
        ecosystem = package.get("ecosystem")
        if ecosystem not in ECOSYSTEMS or not package.get("name"):
            continue
        ranges, versions = packages.setdefault((ecosystem, package_name(ecosystem, package["name"])), ([], []))
        found = _ranges(affected)
        ranges += [r for r in found if r not in ranges]
        # Di solito l'elenco ripete gli intervalli: si conserva solo ciò che gli intervalli non coprono.
        versions += [v for v in affected.get("versions") or [] if v not in versions and not affected_by(ecosystem, v, found, [])]
    title = " ".join((data.get("summary") or data.get("details") or "").split())[:200]
    return [(*key, data["id"], cve, title, severity, json.dumps(r), json.dumps(v)) for key, (r, v) in packages.items()]


def read_archive(path: Path):
    """Produce (modificato, righe) per ogni avviso dell'archivio completo di un ecosistema."""
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if name.endswith(".json") and not name.startswith("MAL-"):
                data = json.loads(archive.read(name))
                yield data.get("modified") or "", data["id"], parse_advisory(data)


DATE = re.compile(r"\d{4}-\d\d-\d\dT")


def changed_since(lines, cursor: str, limit: int) -> tuple[str, list[str] | None]:
    """Legge modified_id.csv, dal più recente. Restituisce (nuovo cursore, id cambiati), o None al posto degli id se sono troppi."""
    if not DATE.match(cursor):
        return cursor, None  # cursore rovinato: si riparte dall'archivio completo
    newest, changed = cursor, []
    for line in lines:
        modified, _, name = line.strip().partition(",")
        if not DATE.match(modified) or not name:
            raise ValueError("elenco delle modifiche OSV non valido")
        if modified <= cursor:
            break
        newest = max(newest, modified)
        if not name.startswith("MAL-") and re.fullmatch(r"[\w.:-]+", name):
            changed.append(name)
            if len(changed) > limit:
                return newest, None
    return newest, changed
