"""Connettori a file singolo. Ogni parser riceve un file e produce righe: nessuna rete, quindi testabile da solo.

Dagli elenchi di exploit si leggono solo metadati: nessun codice viene scaricato.
"""

import csv
import gzip
import json
import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/search?exploited=true&size=100&page={page}"
EXPLOIT_URLS = {
    "metasploit": "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json",
    "nuclei": "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json",
    "exploitdb": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
    "github": "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md",
}


def parse_kev(path: Path) -> tuple[str, list[tuple]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = [(v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"), v.get("dateAdded"),
             v.get("dueDate"), v.get("knownRansomwareCampaignUse"), v.get("requiredAction"), v.get("notes"))
            for v in data["vulnerabilities"] if CVE_ID.fullmatch(v["cveID"])]
    return data.get("dateReleased", "")[:10], rows


def parse_euvd(path: Path) -> tuple[int, int, list[tuple]]:
    """Una pagina dell'elenco ENISA delle vulnerabilità sfruttate: (totale dichiarato, voci lette, righe)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for item in data["items"]:
        try:
            since = datetime.strptime(item.get("exploitedSince") or "", "%b %d, %Y, %I:%M:%S %p").date().isoformat()
        except ValueError:
            since = None
        rows += [(cve, item["id"], since) for cve in (item.get("aliases") or "").split() if CVE_ID.fullmatch(cve)]
    return int(data["total"]), len(data["items"]), rows


def parse_epss(path: Path) -> tuple[str, Iterator[tuple[str, float, float]]]:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        match = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", f.readline())
    if not match:
        raise ValueError("intestazione EPSS non riconosciuta")

    def rows():
        with gzip.open(path, "rt", encoding="utf-8") as f:
            f.readline()
            for row in csv.DictReader(f):
                yield row["cve"], float(row["epss"]), float(row["percentile"])
    return match[1], rows()


def parse_metasploit(path: Path):
    for module in json.loads(path.read_text(encoding="utf-8")).values():
        if module.get("type") not in ("exploit", "auxiliary"):
            continue
        for ref in module.get("references") or []:
            if CVE_ID.fullmatch(ref):
                yield (ref, module["fullname"],
                       "https://github.com/rapid7/metasploit-framework/blob/master" + module["path"],
                       module.get("disclosure_date"))


def parse_nuclei(path: Path):
    with path.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            item = json.loads(line)
            if CVE_ID.fullmatch(item["ID"]):
                yield (item["ID"], item["file_path"],
                       "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + item["file_path"], None)


def parse_exploitdb(path: Path):
    with path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            for cve in set(CVE_ID.findall(row["codes"] or "")):
                yield (cve, f"EDB-{row['id']}: {row['description']}",
                       f"https://www.exploit-db.com/exploits/{int(row['id'])}", row["date_published"])


def parse_github(path: Path):
    cve = None
    link = re.compile(r"- \[([\w.-]+/[\w.-]+)\]\(https://github\.com/\1\)")
    with path.open(encoding="utf-8") as f:
        for line in f:
            if line.startswith("### "):
                found = CVE_ID.match(line[4:])
                cve = found[0] if found else None
            elif cve and (found := link.match(line)):
                yield cve, found[1], f"https://github.com/{found[1]}", None


EXPLOIT_PARSERS = {"metasploit": parse_metasploit, "nuclei": parse_nuclei,
                   "exploitdb": parse_exploitdb, "github": parse_github}
