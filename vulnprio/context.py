"""Costruisce il contratto dati del report (context_schema 1.0) dai dati raccolti. Nessuna frase senza un dato a supporto."""

import json
import re
from datetime import datetime, timedelta, timezone

from .sources.cvelist import pick_cvss, version_key

SOURCE_TYPE = {"metasploit": "Metasploit module", "scanner": "Metasploit scanner", "nuclei": "Nuclei template", "exploitdb": "Exploit-DB", "github": "GitHub PoC"}
SOURCE_ORDER = ["metasploit", "exploitdb", "scanner", "nuclei", "github"]
MAX_GITHUB = 8
MAX_PER_SOURCE = 5
MAX_PACKAGES = 10
MAX_UPGRADES = 5

TEXT = {
    "en": {
        "flaw_rce": "a remote code execution vulnerability", "flaw_code": "a code execution vulnerability that requires local access", "flaw": "a vulnerability",
        "noauth": " that can be attacked without authentication",
        "intro": "{id} is {flaw}{auth} in {product}", "cvss": " (CVSS {version} {score}, {severity})",
        "kev": "Exploitation is confirmed: CISA added it to the Known Exploited Vulnerabilities catalog on {date}.",
        "ransomware": "CISA reports its use in ransomware campaigns.",
        "euvd": "Exploitation is confirmed by ENISA: the EUVD lists it as exploited{since}. It is not in the CISA KEV catalog.", "since": " since {date}",
        "ssvc_active": "CISA Vulnrichment marks exploitation as active, but the CVE is in neither the KEV catalog nor the EUVD exploited list: treat this as a single-source signal to be confirmed.",
        "type": "Vulnerability Advisory", "your_environment": "your environment", "no_exploitation": "None of the sources consulted reports exploitation in the wild.",
        "exploits": "Public exploit material: {list}.",
        "no_exploits": "No public exploit was found in the sources consulted.",
        "epss": "EPSS estimates a {score:.1%} probability of exploitation in the next 30 days (higher than {percentile:.1%} of scored CVEs).",
        "f_noauth": "The attack works over the network, with no privileges and no user interaction.",
        "f_auto": "CISA rates the exploitation as automatable, so attacks can be launched at scale.",
        "f_complex": "The CVSS vector rates attack complexity as high: exploitation depends on conditions outside the attacker's control.",
        "f_impact": "Technical impact is rated total: a successful attacker gains full control of the vulnerable component.",
        "f_due": "CISA set {date} as the remediation deadline for US federal civilian agencies.",
        "f_epss_up": "The EPSS percentile rose by {delta:.0f} points in 7 days.",
        "f_pocs": "{n} new public repositories referencing the CVE appeared in the last 48 hours.",
        "f_cvss_gap": "Sources disagree on severity: {list}.",
        "a_fix": "Upgrade {product} to a fixed version: {versions}.",
        "a_branch": "Upgrade {product} to the fixed version of the branch in use: {list}.", "branch": "{range}: {fix}", "a_more": "see all branches under affected products",
        "a_commit": "{product}: the fix is in {versions}; check that your build includes it.",
        "a_others": "Other affected products with a fixed version: {n}. See the affected products table.",
        "a_nofix": "No fixed version could be read from the sources: check the vendor advisory in the references before planning the update.",
        "a_last": "The listed vulnerable ranges go up to version {version} included: check with the vendor which later release contains the fix.",
        "a_vendor": "Vendor guidance: {text}", "a_kev": "CISA required action: {text}",
        "m_network": "Until the update is applied, limit network access to the affected component to trusted sources.",
        "m_workaround": "Vendor workaround: {text}",
        "d_nuclei": "Use the Nuclei template for {id} to look for vulnerable instances, only on systems you are authorised to test.",
        "d_inventory": "Check inventories and SBOMs for {product} in the affected versions.",
        "d_compromise": "Exploitation is confirmed: review logs of exposed systems from {date} onwards and look for signs of compromise before and after the update.",
        "ransomware_use": {"Known": "known", "Unknown": "not known"},
        "reserved": "CVE ID reserved", "published": "CVE record published", "updated": "Last update of the CVE record",
        "kev_added": "Added to CISA KEV", "kev_due": "CISA KEV remediation due date (US federal civilian agencies)",
        "exploit_out": "First dated exploit: {name}", "ssvc_date": "CISA SSVC assessment",
        "s_cve": "{cvss}; {cwe}; affected product entries: {n}", "s_nocvss": "No CVSS score",
        "s_kev": "Listed on {date}, due {due}, ransomware use: {ransomware}", "s_kev_no": "Not listed",
        "s_euvd": "Listed as exploited, since {date}", "s_euvd_no": "Not listed as exploited",
        "s_ssvc": "Exploitation: {exploitation} · Automatable: {automatable} · Technical impact: {technical_impact}",
        "s_adp_cvss": "CVSS {version} {score}", "s_none": "No assessment for this CVE",
        "s_epss": "{score:.5f} (percentile {percentile:.2f})", "s_epss_none": "Not scored yet",
        "s_osv": "{ids}; affected packages: {n}", "s_exploit": "Entries: {n}", "s_exploit_no": "No entries", "later": "{v} or later", "see_vendor": "Not stated in the CVE record",
        "entries": {"metasploit": "Metasploit module", "scanner": "Metasploit scanner", "nuclei": "Nuclei detection template", "exploitdb": "Exploit-DB entry", "github": "GitHub repositories: {n}"},
    },
    "it": {
        "flaw_rce": "una vulnerabilità di esecuzione di codice da remoto", "flaw_code": "una vulnerabilità di esecuzione di codice che richiede accesso locale", "flaw": "una vulnerabilità",
        "noauth": " attaccabile senza autenticazione",
        "intro": "{id} è {flaw}{auth} in {product}", "cvss": " (CVSS {version} {score}, {severity})",
        "kev": "Lo sfruttamento è confermato: CISA l'ha inserita nel catalogo Known Exploited Vulnerabilities il {date}.",
        "ransomware": "CISA ne segnala l'uso in campagne ransomware.",
        "euvd": "Lo sfruttamento è confermato da ENISA: l'EUVD la indica come sfruttata{since}. Non è nel catalogo CISA KEV.", "since": " dal {date}",
        "ssvc_active": "CISA Vulnrichment indica lo sfruttamento come attivo, ma la CVE non è né nel catalogo KEV né tra le sfruttate di EUVD: è il segnale di una sola fonte, da confermare.",
        "type": "Avviso di vulnerabilità", "your_environment": "il vostro ambiente", "no_exploitation": "Nessuna delle fonti consultate segnala uno sfruttamento reale.",
        "exploits": "Materiale di exploit pubblico: {list}.",
        "no_exploits": "Nessun exploit pubblico trovato nelle fonti consultate.",
        "epss": "EPSS stima una probabilità di sfruttamento del {score:.1%} nei prossimi 30 giorni (più alta del {percentile:.1%} delle CVE valutate).",
        "f_noauth": "L'attacco avviene via rete, senza privilegi e senza interazione dell'utente.",
        "f_auto": "CISA valuta lo sfruttamento come automatizzabile: gli attacchi possono essere lanciati su larga scala.",
        "f_complex": "Il vettore CVSS indica una complessità di attacco alta: lo sfruttamento dipende da condizioni fuori dal controllo dell'attaccante.",
        "f_impact": "L'impatto tecnico è valutato totale: chi attacca con successo controlla completamente il componente vulnerabile.",
        "f_due": "CISA ha fissato al {date} la scadenza per le agenzie federali civili statunitensi.",
        "f_epss_up": "Il percentile EPSS è salito di {delta:.0f} punti in 7 giorni.",
        "f_pocs": "Nelle ultime 48 ore sono comparsi {n} nuovi repository pubblici che citano la CVE.",
        "f_cvss_gap": "Le fonti non concordano sulla gravità: {list}.",
        "a_fix": "Aggiornare {product} a una versione corretta: {versions}.",
        "a_branch": "Aggiornare {product} alla versione corretta del ramo in uso: {list}.", "branch": "{range}: {fix}", "a_more": "tutti i rami sono nella sezione sui prodotti interessati",
        "a_commit": "{product}: la correzione è in {versions}; verificare che la propria build la includa.",
        "a_others": "Altri prodotti con una versione corretta: {n}. Vedere la tabella dei prodotti interessati.",
        "a_nofix": "Dalle fonti non si ricava una versione corretta: verificare l'avviso del produttore nei riferimenti prima di pianificare l'aggiornamento.",
        "a_last": "Gli intervalli vulnerabili elencati arrivano alla versione {version} compresa: verificare con il produttore quale versione successiva contiene la correzione.",
        "a_vendor": "Indicazioni del produttore: {text}", "a_kev": "Azione richiesta da CISA: {text}",
        "m_network": "Fino all'aggiornamento, limitare l'accesso di rete al componente vulnerabile alle sole origini fidate.",
        "m_workaround": "Soluzione temporanea del produttore: {text}",
        "d_nuclei": "Usare il template Nuclei per {id} per cercare istanze vulnerabili, solo sui sistemi che si è autorizzati a verificare.",
        "d_inventory": "Cercare {product} nelle versioni vulnerabili in inventari e SBOM.",
        "d_compromise": "Lo sfruttamento è confermato: esaminare i log dei sistemi esposti dal {date} in poi e cercare segni di compromissione prima e dopo l'aggiornamento.",
        "ransomware_use": {"Known": "noto", "Unknown": "non noto"},
        "reserved": "ID CVE riservato", "published": "Record CVE pubblicato", "updated": "Ultimo aggiornamento del record CVE",
        "kev_added": "Inserita in CISA KEV", "kev_due": "Scadenza CISA KEV (agenzie federali civili USA)",
        "exploit_out": "Primo exploit datato: {name}", "ssvc_date": "Valutazione SSVC di CISA",
        "s_cve": "{cvss}; {cwe}; prodotti vulnerabili elencati: {n}", "s_nocvss": "Nessun punteggio CVSS",
        "s_kev": "Inserita il {date}, scadenza {due}, uso ransomware: {ransomware}", "s_kev_no": "Non presente",
        "s_euvd": "Indicata come sfruttata, dal {date}", "s_euvd_no": "Non indicata come sfruttata",
        "s_ssvc": "Sfruttamento: {exploitation} · Automatizzabile: {automatable} · Impatto tecnico: {technical_impact}",
        "s_adp_cvss": "CVSS {version} {score}", "s_none": "Nessuna valutazione per questa CVE",
        "s_epss": "{score:.5f} (percentile {percentile:.2f})", "s_epss_none": "Non ancora valutata",
        "s_osv": "{ids}; pacchetti colpiti: {n}", "s_exploit": "Voci: {n}", "s_exploit_no": "Nessuna voce", "later": "{v} o successiva", "see_vendor": "Non indicate nel record CVE",
        "entries": {"metasploit": "modulo Metasploit", "scanner": "scanner Metasploit", "nuclei": "template di rilevamento Nuclei", "exploitdb": "voce Exploit-DB", "github": "repository GitHub: {n}"},
    },
}


def load_signals(conn, cve_id: str) -> dict:
    kev = conn.execute("SELECT * FROM kev WHERE cve_id=?", (cve_id,)).fetchone()
    epss = conn.execute("SELECT * FROM epss WHERE cve_id=?", (cve_id,)).fetchone()
    exploits = conn.execute("SELECT * FROM exploit WHERE cve_id=?", (cve_id,)).fetchall()
    euvd = conn.execute("SELECT * FROM euvd WHERE cve_id=?", (cve_id,)).fetchone()
    exploits = [dict(e) for e in exploits]
    for e in exploits:  # uno scanner verifica la presenza della falla, non la sfrutta
        if e["source"] == "metasploit" and e["name"].startswith("auxiliary/scanner/"):
            e["source"] = "scanner"
    packages = conn.execute("SELECT * FROM package_advisory WHERE cve_id=? ORDER BY id LIKE 'GHSA-%' DESC, id, ecosystem, name",
                            (cve_id,)).fetchall()
    used = conn.execute("SELECT DISTINCT component, version FROM sbom_match WHERE cve_id=? ORDER BY 1, 2", (cve_id,)).fetchall()
    return {"packages": [dict(p) for p in packages], "sbom": [f"{u['component']} {u['version']}" for u in used],
            "euvd": dict(euvd) if euvd else None, "kev": {k: kev[k] or "" for k in kev.keys()} if kev else None, "epss": dict(epss) if epss else None,
            "exploits": exploits}


def scoring_context(record: dict, signals: dict, watch: list[str]) -> dict:
    """La parte del contratto che serve al punteggio."""
    kev, epss = signals["kev"], signals["epss"]
    github = [e for e in signals["exploits"] if e["source"] == "github"]
    recent = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat(timespec="seconds")
    trend = {"new_pocs_48h": sum(1 for e in github if (e["first_seen"] or "") >= recent)}
    if epss and epss["percentile_7d"] is not None:
        trend["epss_percentile_delta_7d"] = round(epss["percentile"] - epss["percentile_7d"], 4)
    return {
        "vuln": {"id": record["id"], "rce": record["rce"], "auth_required": record["auth_required"]},
        "cvss": record["cvss"], "ssvc": record["ssvc"],
        "epss": {"score": epss["score"], "percentile": epss["percentile"]} if epss else None,
        "kev": {"cisa": {"listed": bool(kev), "ransomware": kev["ransomware"] if kev else None},
                "euvd": {"listed": bool(signals["euvd"]), "since": (signals["euvd"] or {}).get("since"), "id": (signals["euvd"] or {}).get("euvd_id")}},
        "exploits": {"items": [{"source": e["source"]} for e in signals["exploits"]], "github_repo_count": len(github)},
        "watchlist_match": watch, "trend": trend,
    }


def _clean(text: str, limit: int = 400) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


def _kev_notes(notes: str) -> tuple[str, list[str]]:
    """Le note KEV mescolano indirizzi e testo separati da ' ; ': gli indirizzi vanno nei riferimenti."""
    parts = [p.strip() for p in notes.split(" ; ") if p.strip()]
    links = [p for p in parts if re.fullmatch(r"https?://\S+", p)]
    text = _clean("; ".join(p for p in parts if "://" not in p))
    return re.sub(r"\s*For more information,? please see:?\s*$", "", text, flags=re.I), links


def product_name(vendor: str | None, product: str | None) -> str:
    """'Microsoft' + 'Microsoft .NET' diventa 'Microsoft .NET'."""
    vendor, product = (x if x and x != "n/a" else "" for x in (vendor, product))
    return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}".strip()


def _affected_cells(items: list[dict]) -> list[dict]:
    return [json.loads(x) for x in dict.fromkeys(json.dumps(i) for i in items)]


def _range_text(text: str, language: str) -> str:
    """Gli intervalli di versione sono salvati in inglese: qui si traducono le sole parole fisse."""
    if language != "it":
        return text
    if text.startswith("after "):
        return "dopo " + _range_text(text[6:], language)
    for pattern, italian in ((r"^(\S+) to before (.+)$", r"da \1 a prima di \2"), (r"^before (.+)$", r"prima di \1"),
                             (r"^up to (.+)$", r"fino a \1"), (r"^(.+) and later$", r"\1 e successive"),
                             (r"^all versions$", "tutte le versioni"), (r"^see advisory$", "vedi avviso del produttore")):
        if re.match(pattern, text):
            return re.sub(pattern, italian, text)
    return text


def _packages(advisories: list[dict]) -> list[dict]:
    """Pacchetti open source colpiti secondo OSV e GitHub Advisory, nella forma usata per i prodotti del record CVE."""
    out = {}
    for a in advisories:
        ranges = []
        for r in json.loads(a["ranges"]):
            start = "" if r["introduced"] in (None, "0") else r["introduced"]
            text = (f"{start} to before {r['fixed']}" if start else f"before {r['fixed']}") if r["fixed"] else (
                (f"{start} – {r['last']}" if start else f"up to {r['last']}") if r["last"] else
                f"{start} and later" if start else "all versions")
            ranges.append({"text": text, "fixed": r["fixed"], "last": r["last"]})
        key = (a["ecosystem"], a["name"])
        if ranges and key not in out:  # il primo avviso è quello di GitHub, rivisto a mano
            ranges.sort(key=lambda r: version_key(r["text"]))
            out[key] = {"product": f"{a['name']} ({a['ecosystem']})", "ranges": ranges}
    return list(out.values())[:MAX_PACKAGES]


def _last_affected(affected: list[dict]) -> str | None:
    """La versione più alta indicata come vulnerabile, solo se c'è un prodotto e i numeri sono confrontabili."""
    ends = [r["last"] for r in affected[0]["ranges"] if r["last"]] if len(affected) == 1 else []
    return max(ends, key=version_key, default=None)


def _upgrade(item: dict, t: dict, language: str) -> str | None:
    """Indicazione di aggiornamento. 'o successiva' solo se c'è un unico intervallo: con più rami una versione
    più alta della correzione di un ramo può essere ancora vulnerabile in un altro."""
    fixed = [r for r in item["ranges"] if r["fixed"]]
    fixes = list(dict.fromkeys(r["fixed"] for r in fixed))
    product = item["product"]
    if not fixes:
        return None
    if all(f.startswith("commit ") for f in fixes):
        return t["a_commit"].format(product=product, versions=", ".join(fixes[:6]))
    if len(item["ranges"]) == 1:
        return t["a_fix"].format(product=product, versions=t["later"].format(v=fixes[0]))
    parts = [t["branch"].format(range=_range_text(r["text"], language), fix=r["fixed"]) for r in fixed if not r["fixed"].startswith("commit ")]
    return t["a_branch"].format(product=product, list="; ".join(parts[:10] + ([t["a_more"]] if len(parts) > 10 else [])))


def _exploit_items(cve_id: str, exploits: list[dict]) -> list[dict]:
    items = []
    for source in SOURCE_ORDER:
        group = [e for e in exploits if e["source"] == source]
        # Tra i repository GitHub, prima quelli dedicati alla CVE e poi le raccolte generiche.
        group.sort(key=lambda e: (cve_id.lower() not in e["name"].lower(), e["name"].lower()))
        limit = MAX_GITHUB if source == "github" else MAX_PER_SOURCE
        items += [{"source": source, "type": SOURCE_TYPE[source], "name": e["name"], "url": e["url"],
                   "date": e["published"]} for e in group[:limit]]
    return items


def _cvss_gap(metrics: list[dict]) -> list[dict]:
    """Punteggi della stessa versione che differiscono di più di un punto tra fonti diverse."""
    for metric in metrics:
        others = [m for m in metrics if m["version"] == metric["version"] and m["source"] != metric["source"]
                  and abs(m["score"] - metric["score"]) > 1]
        if others:
            return [metric, *others]
    return []


def build(conn, row, language: str = "en", classification: str | None = None) -> dict:
    record = json.loads(row["record"])
    if "code_execution" not in record:  # record della prima versione, in attesa di essere riletti: niente versioni corrette
        record["code_execution"] = record["rce"]
        for a in record["affected"]:
            a["ranges"] = [{"text": ", ".join(a["affected"]), "fixed": None, "last": None}]
    signals = load_signals(conn, record["id"])
    states = {s["name"]: s for s in conn.execute("SELECT name, data_date, last_success FROM source_state")}
    watch = []
    if row["watched"]:
        from .pipeline import watch_terms
        names = " | ".join([record["title"], *(f"{a['vendor']} {a['product']}" for a in record["affected"]),
                            f"{signals['kev']['vendor']} {signals['kev']['product']}" if signals["kev"] else ""])
        watch = [term for term, pattern in watch_terms(conn) if pattern.search(names)] + signals["sbom"]
    ctx = scoring_context(record, signals, watch)
    t = TEXT[language]
    kev, epss, ssvc, cvss = signals["kev"], ctx["epss"], record["ssvc"], record["cvss"]
    github_count = ctx["exploits"]["github_repo_count"]
    sources_found = {e["source"] for e in signals["exploits"]}
    product = row["product"] or row["vendor"] or record["id"]

    ctx.update(
        schema_version="1.0", generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        classification=classification, report_type=t["type"], organization={"name": "", "contact": ""})
    ctx["vuln"].update(
        aliases=[], title=record["title"], description=record["description"], cwe=record["cwe"],
        vendor=row["vendor"] or "n/a", product=row["product"] or "n/a",
        published=record["published"], updated=record["updated"], state=record["state"])
    if epss:
        epss["date"] = (states.get("epss") or {"data_date": None})["data_date"]
    if kev:
        ctx["kev"]["cisa"].update(date_added=kev["date_added"], due_date=kev["due_date"],
                                  required_action=kev["required_action"], notes=_kev_notes(kev["notes"])[0])
    dated = sorted((e for e in signals["exploits"] if e["published"]), key=lambda e: e["published"])
    ctx["exploits"].update(
        items=_exploit_items(record["id"], signals["exploits"]),
        maturity="weaponized" if "metasploit" in sources_found else "public" if sources_found & {"exploitdb", "github"}
        else "detection only" if sources_found else "none",
        first_public_poc=dated[0]["published"] if dated else None)

    def cell(ranges):
        pairs = [(_range_text(r["text"], language), r["fixed"]) for r in ranges]
        fixes = list(dict.fromkeys(f for _, f in pairs if f))
        per_branch = len(pairs) > 1 and len(fixes) > 1
        return {"affected": ", ".join(p for p, _ in pairs),
                "fixed": ("; ".join(f"{p}: {f or '–'}" for p, f in pairs) if per_branch else ", ".join(fixes)) or t["see_vendor"]}

    ctx["affected"] = [{"product": product_name(a["vendor"], a["product"]) or "n/a", **cell(a["ranges"])} for a in record["affected"]]
    packages = _packages(signals["packages"])
    ctx["affected"] += [{"product": p["product"], **cell(p["ranges"])} for p in packages]
    ctx["affected"] = _affected_cells(ctx["affected"])  # alcuni record ripetono la stessa riga
    ctx["vuln"]["aliases"] = list(dict.fromkeys(p["id"] for p in signals["packages"] if p["id"].startswith("GHSA-")))[:3]
    ctx["sources"] = _sources(record, signals, ctx, states, t)
    ctx["timeline"] = _timeline(record, kev, ssvc, dated, t)
    ctx["references"] = _references(record, kev, signals["euvd"], signals["packages"])

    # --- testi composti da regole ---
    listed = [t["entries"][s].format(n=github_count) for s in SOURCE_ORDER if s in sources_found]
    summary = [t["intro"].format(id=record["id"], flaw=t["flaw_rce" if record["rce"] else "flaw_code" if record["code_execution"] else "flaw"],
                                 auth=t["noauth"] if record["auth_required"] is False and not re.search(r"/AV:[LP]", (cvss or {}).get("vector", "")) else "", product=product)
               + (t["cvss"].format(**cvss) if cvss else "") + "."]
    if kev:
        summary.append(t["kev"].format(date=kev["date_added"]))
        if kev["ransomware"] == "Known":
            summary.append(t["ransomware"])
    elif signals["euvd"]:
        since = signals["euvd"]["since"]
        summary.append(t["euvd"].format(since=t["since"].format(date=since) if since else ""))
    elif ssvc and ssvc["exploitation"] == "active":
        summary.append(t["ssvc_active"])
    else:
        summary.append(t["no_exploitation"])
    summary.append(t["exploits"].format(list=", ".join(listed)) if listed else t["no_exploits"])
    if epss:
        text = t["epss"].format(**epss)
        summary.append(re.sub(r"(\d)\.(\d+%)", r"\1,\2", text) if language == "it" else text)
    ctx["summary"] = " ".join(summary)
    ctx["key_findings"] = _findings(record, kev, ssvc, cvss, ctx["trend"], t)
    ctx["actions"] = _actions(record, kev, signals["euvd"], cvss, sources_found, product, t, language, packages)
    return ctx


def _findings(record, kev, ssvc, cvss, trend, t) -> list[str]:
    vector = (cvss or {}).get("vector", "")
    out = [_clean(record["description"], 500)] if record["description"] else []
    if "/AV:N" in vector and "/PR:N" in vector and "/UI:N" in vector:
        out.append(t["f_noauth"])
    if "/AC:H" in vector:
        out.append(t["f_complex"])
    if ssvc and ssvc["automatable"] == "yes":
        out.append(t["f_auto"])
    if ssvc and ssvc["technical_impact"] == "total":
        out.append(t["f_impact"])
    if kev and kev["due_date"]:
        out.append(t["f_due"].format(date=kev["due_date"]))
    if trend.get("epss_percentile_delta_7d", 0) >= 0.20:
        out.append(t["f_epss_up"].format(delta=trend["epss_percentile_delta_7d"] * 100))
    if trend["new_pocs_48h"] >= 5:
        out.append(t["f_pocs"].format(n=trend["new_pocs_48h"]))
    if gap := _cvss_gap(record["metrics"]):
        out.append(t["f_cvss_gap"].format(list=", ".join(f"{m['source']} {m['score']}" for m in gap)))
    return out


def _actions(record, kev, euvd, cvss, sources_found, product, t, language, packages) -> dict:
    remediation = [text for a in record["affected"] if (text := _upgrade(a, t, language))]
    if not remediation:  # il record CVE non dice la correzione: si usano gli avvisi OSV e GitHub
        remediation = [text for p in packages if (text := _upgrade(p, t, language))]
    remediation = list(dict.fromkeys(remediation))
    if len(remediation) > MAX_UPGRADES:
        remediation = [*remediation[:MAX_UPGRADES], t["a_others"].format(n=len(remediation) - MAX_UPGRADES)]
    fixes = bool(remediation)
    remediation = remediation or [t["a_nofix"]]
    if not fixes and (last := _last_affected(record["affected"])):
        remediation.append(t["a_last"].format(version=last))
    remediation += [t["a_vendor"].format(text=_clean(s)) for s in record["solutions"][:2]]
    if kev and kev["required_action"]:
        remediation.append(t["a_kev"].format(text=_clean(kev["required_action"])))
    mitigation = [t["m_workaround"].format(text=_clean(w)) for w in record["workarounds"][:2]]
    if "/AV:N" in (cvss or {}).get("vector", ""):
        mitigation.append(t["m_network"])
    detection = [t["d_inventory"].format(product=product)]
    if "nuclei" in sources_found:
        detection.append(t["d_nuclei"].format(id=record["id"]))
    if kev or euvd:
        since = min(d for d in (record["published"], (kev or {}).get("date_added"), (euvd or {}).get("since")) if d)
        detection.append(t["d_compromise"].format(date=since))
    return {"remediation": remediation, "mitigation": mitigation, "detection": detection}


def _sources(record, signals, ctx, states, t) -> list[dict]:
    """agrees: True concorde, False in disaccordo con un'altra fonte, None se la fonte non si esprime."""
    def day(name):
        return (states[name]["data_date"] or states[name]["last_success"] or "")[:10] if name in states else None

    kev, ssvc = signals["kev"], record["ssvc"]
    gap = bool(_cvss_gap(record["metrics"]))
    euvd = signals["euvd"]
    exploited = bool(kev or euvd)
    own = pick_cvss([m for m in record["metrics"] if m["source"].startswith("CNA")])
    adp = pick_cvss([m for m in record["metrics"] if m["source"] == "CISA ADP"])
    active = bool(ssvc and ssvc["exploitation"] == "active")
    says_adp = [t["s_ssvc"].format(**ssvc)] if ssvc else []
    says_adp += [t["s_adp_cvss"].format(**adp)] if adp else []
    out = [
        {"name": f"CVE.org ({record['cna']})", "fetched": record["updated"], "agrees": not gap,
         "says": t["s_cve"].format(cvss=f"CVSS {own['version']} {own['score']}" if own else t["s_nocvss"],
                                   cwe=", ".join(w["id"] for w in record["cwe"]) or "CWE n/a", n=len(record["affected"]))},
        {"name": "CISA KEV", "fetched": day("cisa_kev"), "agrees": True if kev else (False if active or euvd else None),
         "says": t["s_kev"].format(date=kev["date_added"], due=kev["due_date"], ransomware=t["ransomware_use"].get(kev["ransomware"], kev["ransomware"])) if kev else t["s_kev_no"]},
        {"name": "CISA Vulnrichment", "fetched": (ssvc or {}).get("date") or None,
         "says": "; ".join(says_adp) or t["s_none"],
         "agrees": None if not says_adp else not (gap or (bool(ssvc) and active != exploited))},
        {"name": "EUVD (ENISA)", "fetched": day("euvd"), "agrees": True if euvd else (False if exploited else None),
         "says": t["s_euvd"].format(date=euvd["since"] or "n/a") if euvd else t["s_euvd_no"]},
        {"name": "FIRST EPSS", "fetched": day("epss"), "agrees": None if not ctx["epss"] else not exploited or ctx["epss"]["percentile"] >= 0.9,
         "says": t["s_epss"].format(score=ctx["epss"]["score"], percentile=ctx["epss"]["percentile"] * 100)
         if ctx["epss"] else t["s_epss_none"]},
    ]
    found = signals["packages"]
    out.append({"name": "OSV / GitHub Advisory", "fetched": day("osv"), "agrees": True if found else None,
                "says": t["s_osv"].format(ids=", ".join(dict.fromkeys(p["id"] for p in found[:3])),
                                          n=len({(p["ecosystem"], p["name"]) for p in found})) if found else t["s_exploit_no"]})
    labels = {"metasploit": "Metasploit", "scanner": "Metasploit (scanner)", "exploitdb": "Exploit-DB", "nuclei": "Nuclei templates", "github": "GitHub (nomi-sec)"}
    for source in SOURCE_ORDER:
        if source == "scanner" and not any(e["source"] == source for e in signals["exploits"]):
            continue
        count = sum(1 for e in signals["exploits"] if e["source"] == source)
        out.append({"name": labels[source], "fetched": day("metasploit" if source == "scanner" else source), "agrees": True if count else None,
                    "says": t["s_exploit"].format(n=count) if count else t["s_exploit_no"]})
    return out


def _timeline(record, kev, ssvc, dated, t) -> list[dict]:
    events = [(record["reserved"], t["reserved"]), (record["published"], t["published"]), (record["updated"], t["updated"])]
    if kev:
        events += [(kev["date_added"], t["kev_added"]), (kev["due_date"], t["kev_due"])]
    if ssvc:
        events.append((ssvc["date"], t["ssvc_date"]))
    if dated:
        events.append((dated[0]["published"], t["exploit_out"].format(name=dated[0]["name"])))
    return [{"date": d, "event": e} for d, e in sorted((x for x in events if x[0]), key=lambda x: x[0])]


def _references(record, kev, euvd, packages) -> list[dict]:
    rank = {"vendor-advisory": 0, "patch": 1, "release-notes": 2, "third-party-advisory": 3}
    refs = sorted(record["references"], key=lambda r: min((rank.get(x, 8) for x in r["tags"]), default=9))[:15]
    out = [{"label": ", ".join(r["tags"]) or r["url"].split("/")[2], "url": r["url"]} for r in refs]
    if kev:
        out += [{"label": "CISA KEV note: " + u.split("/")[2], "url": u} for u in _kev_notes(kev["notes"])[1]]
        out.append({"label": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=" + record["id"]})
    out += [{"label": a["id"], "url": "https://osv.dev/vulnerability/" + a["id"]}
            for a in {p["id"]: p for p in packages}.values()][:3]
    if euvd:
        out.append({"label": "EUVD (ENISA)", "url": "https://euvd.enisa.europa.eu/vulnerability/" + euvd["euvd_id"]})
    out += [{"label": "CVE.org", "url": "https://www.cve.org/CVERecord?id=" + record["id"]},
            {"label": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + record["id"]}]
    return list({r["url"]: r for r in out}.values())
