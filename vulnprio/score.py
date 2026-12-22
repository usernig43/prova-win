"""Motore di punteggio: deterministico, spiegabile, senza accesso alla rete."""


def cvss_parts(vector: str | None) -> dict[str, str]:
    return dict(p.split(":", 1) for p in (vector or "").split("/") if ":" in p and not p.startswith("CVSS:"))


def _exploitation(ctx, cfg):
    points, why = 0, []
    cisa = ctx["kev"]["cisa"]
    ssvc = (ctx.get("ssvc") or {}).get("exploitation")
    if cisa.get("listed"):
        points, why = cfg["cisa_kev"], ["CISA KEV"]
    elif ctx["kev"].get("euvd", {}).get("listed"):
        points, why = cfg["other_kev"], ["EUVD (ENISA)"]
    elif ssvc == "active":
        points, why = cfg["ssvc_active"], ["SSVC active"]
    elif ssvc == "poc":
        points, why = cfg["ssvc_poc"], ["SSVC poc"]
    if cisa.get("ransomware") == "Known":
        points += cfg["ransomware_known"]
        why.append("ransomware: Known")
    return points, ", ".join(why) or "no evidence"


def _maturity(ctx, cfg):
    sources = {i["source"] for i in ctx["exploits"]["items"]}
    repos = ctx["exploits"]["github_repo_count"]
    options = [(0, "none")]
    if "metasploit" in sources:
        options.append((cfg["metasploit"], "Metasploit module"))
    if "scanner" in sources:
        options.append((cfg["scanner"], "Metasploit scanner"))
    if "nuclei" in sources:
        options.append((cfg["nuclei"], "Nuclei template"))
    if "exploitdb" in sources:
        options.append((cfg["exploitdb"], "Exploit-DB"))
    if repos:
        options.append((cfg["github_poc_popular" if repos >= 10 else "github_poc"], f"{repos} GitHub PoC"))
    return max(options)


def _epss(ctx, cfg):
    epss = ctx.get("epss")
    if not epss:
        return 0, "not scored yet"
    points = next(p for threshold, p in cfg["bands"] if epss["percentile"] >= threshold)
    return points, f"{epss['score']:.3f} (p{epss['percentile'] * 100:.2f})"


def _severity(ctx, cfg):
    cvss = ctx.get("cvss")
    if not cvss:
        return 0, "no CVSS published"
    return round(cvss["score"] / 10 * cfg["max"], 1), f"CVSS {cvss['version']} {cvss['score']}"


def _exposure(ctx, cfg):
    points, why = 0, []
    if (ctx.get("ssvc") or {}).get("automatable") == "yes":
        points += cfg["automatable"]
        why.append("automatable")
    parts = cvss_parts((ctx.get("cvss") or {}).get("vector"))
    if parts.get("AV") == "N" and parts.get("PR") == "N" and parts.get("UI") == "N":
        points += cfg["network_noauth"]
        why.append("network, no auth, no user interaction")
    return points, ", ".join(why) or "limited"


def _context(ctx, cfg):
    points, why = 0, []
    if ctx.get("watchlist_match"):
        points += cfg["watchlist_boost"]
        why.append("in use: " + ", ".join(ctx["watchlist_match"]))
    trend = ctx.get("trend") or {}
    if trend.get("epss_percentile_delta_7d", 0) >= 0.20:
        points += cfg["trend"]["epss_jump"]
        why.append("EPSS rising fast")
    if trend.get("new_pocs_48h", 0) >= 5:
        points += cfg["trend"]["poc_burst"]
        why.append("burst of new PoCs")
    return points, ", ".join(why)


COMPONENTS = [
    ("exploitation", "Exploitation in the wild", _exploitation),
    ("exploit_maturity", "Public exploit maturity", _maturity),
    ("epss", "EPSS likelihood", _epss),
    ("severity", "Technical severity", _severity),
    ("exposure", "Mass-exploitation exposure", _exposure),
]


ITALIAN = {
    "no evidence": "nessuna evidenza", "SSVC active": "SSVC: attivo", "Metasploit module": "modulo Metasploit", "Metasploit scanner": "scanner Metasploit",
    "Nuclei template": "template Nuclei", "GitHub PoC": "PoC su GitHub", "none": "nessuno", "not scored yet": "non ancora valutata",
    "no CVSS published": "nessun CVSS pubblicato", "automatable": "automatizzabile",
    "network, no auth, no user interaction": "via rete, senza autenticazione né interazione", "limited": "limitata",
    "EPSS rising fast": "EPSS in forte crescita", "burst of new PoCs": "molti nuovi PoC in poche ore",
}


def _translate(reason: str, language: str) -> str:
    if language == "it":
        for english, italian in ITALIAN.items():
            if not reason.startswith("in use: "):  # contiene i termini scritti dall'utente
                reason = reason.replace(english, italian)
        reason = reason.replace("in use: ", "in uso: ", 1)
    return reason


def score(ctx: dict, cfg: dict, language: str = "en") -> dict:
    components = []
    for key, name, compute in COMPONENTS:
        maximum = cfg["components"][key]["max"]
        points, reason = compute(ctx, cfg["components"][key])
        points = min(points, maximum)
        components.append({"key": key, "name": name, "points": points, "max": maximum, "reason": _translate(reason, language),
                           "pct": round(points / maximum * 100)})
    extra, reason = _context(ctx, cfg["context"])
    if extra:
        components.append({"key": "context", "name": "Your context and trend", "points": extra, "max": extra,
                           "reason": _translate(reason, language), "pct": 100})

    total = round(min(100, sum(c["points"] for c in components)))
    tier = next(t for t in cfg["tiers"] if total >= t["min"])
    # Soglie minime con sfruttamento confermato (KEV o EUVD). auth_required None (non noto) non fa scattare la regola più alta.
    raised = False
    if ctx["kev"]["cisa"].get("listed") or ctx["kev"].get("euvd", {}).get("listed"):
        vuln, rules = ctx["vuln"], cfg["overrides"]
        unauth_rce = vuln["rce"] and vuln["auth_required"] is False and cvss_parts((ctx.get("cvss") or {}).get("vector")).get("UI", "N") == "N"
        floor_id = rules["kev_unauth_rce_min_tier"] if unauth_rce else rules["kev_min_tier"]
        floor = next(t for t in cfg["tiers"] if t["id"] == floor_id)
        if tier["min"] < floor["min"]:
            tier, raised = floor, True
    return {"total": total, "tier": tier, "raised": raised, "components": components}


def confidence(ctx: dict) -> int:
    """Quante fonti indipendenti indicano sfruttamento o exploit."""
    sources = {i["source"] for i in ctx["exploits"]["items"]}
    sources |= {"cisa_kev"} if ctx["kev"]["cisa"].get("listed") else set()
    sources |= {"euvd"} if ctx["kev"].get("euvd", {}).get("listed") else set()
    sources |= {"ssvc"} if (ctx.get("ssvc") or {}).get("exploitation") in ("active", "poc") else set()
    sources |= {"epss"} if (ctx.get("epss") or {}).get("percentile", 0) >= 0.95 else set()
    return len(sources)
