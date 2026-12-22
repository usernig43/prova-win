"""Record ufficiali CVE.org (cvelistV5). Il contenitore ADP di CISA porta anche i dati Vulnrichment (SSVC, CVSS)."""

import re

CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
# Il codice che gira nel browser della vittima (XSS) non è esecuzione di codice sul sistema.
CODE = r"(?!javascript|js\b|java ?script|(web )?scripts?\b|html)(\w+ )?(code|commands?)\b"
RCE_TEXT = re.compile(rf"remote(ly)? code execution|\bRCE\b|execut\w* (of )?(arbitrary|malicious|remote) {CODE}"
                      rf"|\brun\w* (arbitrary|malicious) {CODE}|arbitrary {CODE} execution|(command|code) injection|execute code", re.I)
XSS_ONLY = {"CWE-79", "CWE-80"}
VERSION = re.compile(r"v?\d[\w.+:~-]*( ?\w[\w.+-]*){0,3}", re.I)
COMMIT = re.compile(r"[0-9a-f]{12,40}", re.I)
NOT_A_VERSION = {"", "*", "-", "0", "n/a", "na", "none", "unspecified", "unknown", "publication", "patch"}
NO_AUTH_TEXT = re.compile(r"\bunauthenticated\b|pre-?auth|without authentication", re.I)
MAX_VERSIONS = 60


def _text(entries) -> str:
    entries = entries or []
    english = [e for e in entries if (e.get("lang") or "").lower().startswith("en")]
    return ((english or entries or [{}])[0].get("value") or "").strip()


def _metrics(container: dict, source: str) -> list[dict]:
    out = []
    for metric in container.get("metrics") or []:
        for key, value in metric.items():
            if not key.startswith("cvssV") or not isinstance(value, dict):
                continue
            score, vector = value.get("baseScore"), value.get("vectorString")
            if isinstance(score, (int, float)) and 0 <= score <= 10 and vector:
                out.append({"version": str(value.get("version") or key[5:].replace("_", ".")), "score": float(score),
                            "severity": (value.get("baseSeverity") or severity(score)).upper(),
                            "vector": vector, "source": source})
    return out


def severity(score: float) -> str:
    return ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4
            else "LOW" if score > 0 else "NONE")


def pick_cvss(metrics: list[dict]) -> dict | None:
    """4.0 prima di 3.x prima di 2.0; a parità, l'ordine di raccolta: CNA, poi CISA ADP."""
    rank = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}
    return min(metrics, key=lambda m: rank.get(m["version"], 9), default=None)


def _ssvc(container: dict) -> dict | None:
    for metric in container.get("metrics") or []:
        other = metric.get("other") or {}
        if other.get("type") == "ssvc":
            content = other.get("content") or {}
            options = {k: v for option in content.get("options") or [] for k, v in option.items()}
            return {"exploitation": options.get("Exploitation"), "automatable": options.get("Automatable"),
                    "technical_impact": options.get("Technical Impact"), "source": "CISA ADP Vulnrichment",
                    "date": (content.get("timestamp") or "")[:10]}
    return None


def _version(value) -> str:
    """Una versione leggibile, o stringa vuota: i record contengono anche 'unspecified', indirizzi e note."""
    text = str(value or "").strip()
    return "" if text.lower() in NOT_A_VERSION or "://" in text or len(text) > 60 else text


def version_key(text: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", text)]


def _fix(value) -> str | None:
    text = _version(value)
    if COMMIT.fullmatch(text) and not text.isdigit():
        return "commit " + text[:12]
    vague = re.search(r"\b(and|or|before|below|prior|earlier|later)\b", text, re.I)
    return text if VERSION.fullmatch(text) and not vague else None


def _range(start: str, below: str = "", upto: str = "", endless: bool = False, fixed: str | None = None) -> dict:
    if below:
        text = f"{start} to before {below}" if start and start != below else f"before {below}"
    elif upto:
        text = f"{start} – {upto}" if start and start != upto else f"up to {upto}"
    elif endless:
        text = f"{start} and later" if start else "all versions"
    else:
        text = start or "see advisory"
    last = upto or ("" if below or endless else start)
    return {"text": text, "fixed": fixed, "start": start,
            "last": last if re.fullmatch(r"v?\d+(\.\d+)*", last) else None}


def _operators(text: str) -> list[dict] | None:
    """Intervalli scritti come testo, per esempio '>= 2.26.0, < 2.26.2' (li usa GitHub). None se non è quel formato."""
    text = re.sub(r"^before\s*(?=<)", "", text.strip(), flags=re.I)
    if not re.fullmatch(r"(\s*(>=|<=|<|>|=)\s*[a-z]*[.-]?\d[\w.+:~-]*\s*,?)+", text, re.I):
        return None
    bounds = {}
    for sign, version in re.findall(r"(>=|<=|<|>|=)\s*([a-z]*[.-]?\d[\w.+:~-]*)", text, re.I):
        if sign in bounds:
            return None  # più intervalli nello stesso testo: meglio riportarlo com'è
        bounds[sign] = version
    start = bounds.get(">=") or bounds.get(">") or bounds.get("=") or ""
    fixed = _fix(bounds.get("<"))
    if not fixed and re.match(r"[a-z]+[.-]?\d", bounds.get("<", ""), re.I):
        fixed = bounds["<"]  # versioni con un prefisso, per esempio RELEASE.2023-03-20T20-16-18Z
    item = _range(start, bounds.get("<", ""), bounds.get("<=", ""), "=" not in bounds, fixed)
    if ">" in bounds:
        item["text"] = "after " + item["text"].removesuffix(" and later")
    item["start"] = start
    return [item]


def _drop_vulnerable_fixes(ranges: list[dict]) -> None:
    """'prima di 5.3' e 'da 5.3 a prima di 5.3.9': la 5.3 non è una correzione, lo è la 5.3.9."""
    starts = {r["start"]: r for r in ranges if r["start"]}
    for r in ranges:
        for _ in ranges:
            following = starts.get(r["fixed"])
            if not following:
                break
            r["fixed"] = following["fixed"] if following is not r else None
        else:
            r["fixed"] = None


def _version_ranges(v: dict) -> list[dict]:
    """Intervalli vulnerabili di una voce 'affected', ciascuno con la propria versione corretta (None se non detta).

    `changes` può alternare più volte corretto e vulnerabile (Log4Shell: corretta la 2.3.1, di nuovo vulnerabile la 2.4).
    """
    if (found := _operators(str(v.get("version") or ""))) is not None:
        return found
    start, below, upto = _version(v.get("version")), _version(v.get("lessThan")), _version(v.get("lessThanOrEqual"))
    endless = "*" in (v.get("lessThan"), v.get("lessThanOrEqual"))
    if below.endswith("*"):  # "5.15.*" è un ramo; "log4j-core*" non è un limite
        below, upto, endless = ("", below, endless) if re.fullmatch(r"[\d.]+\*", below) else ("", upto, True)
    if v.get("versionType") == "git":
        start, below = start[:12], below[:12]
    start = start.removesuffix(".*")
    if v.get("changes") and not re.match(r"v?\d", start, re.I):
        start = ""  # alcuni record mettono qui il nome del componente
    changes = [(c["status"], _version(c["at"])) for c in v.get("changes") or [] if c.get("status") and _version(c.get("at"))]
    if all(version_key(at) for _, at in changes):
        changes.sort(key=lambda c: version_key(c[1]))
    out, vulnerable, fixed_at = [], True, ""
    for status, at in changes:
        if status == "unaffected":
            # Correzioni consecutive sono pacchetti di rami diversi: vale per tutti solo la più alta.
            fixed_at = at
        elif fixed_at:
            out.append(_range(start, below=fixed_at, fixed=_fix(fixed_at)))
            start, fixed_at = at, ""
    if fixed_at:
        if below and version_key(below) > version_key(fixed_at):
            fixed_at = below
        out.append(_range(start, below=fixed_at, fixed=_fix(fixed_at)))
    else:
        out.append(_range(start, below, upto, endless, _fix(v.get("lessThan")) if below else None))
    return out


def _affected(container: dict) -> list[dict]:
    out = []
    for item in container.get("affected") or []:
        versions = item.get("versions") or []
        ranges = [r for v in versions if v.get("status") == "affected" for r in _version_ranges(v)]
        clean = [v for v in versions if v.get("status") == "unaffected" and _version(v.get("version"))]
        if item.get("defaultStatus") == "affected":
            # Kernel Linux: tutto vulnerabile dalla versione indicata, con una correzione per ramo ("5.15.100" fino a "5.15.*").
            branches = [v for v in clean if str(v.get("lessThanOrEqual") or "").endswith("*") and _fix(v["version"])]
            if branches:
                since = ranges[0]["text"] if len(ranges) == 1 and ranges[0]["last"] else ""
                ranges = [_range(str(v["lessThanOrEqual"]).removesuffix(".*") if v["lessThanOrEqual"] != "*" else since,
                                 below=v["version"], fixed=_fix(v["version"])) for v in branches]
            if not ranges:
                ranges = [_range("", endless=True)]
                if clean:
                    ranges[0]["text"] += " except " + ", ".join(_version(v["version"]) for v in clean[:6])
        if not ranges:
            continue
        _drop_vulnerable_fixes(ranges)
        if len(ranges) == 1 and not ranges[0]["fixed"] and ranges[0]["last"]:
            # Una versione "non vulnerabile" è una correzione solo se viene dopo l'ultima vulnerabile.
            later = [f for v in clean if (f := _fix(v["version"])) and version_key(f) > version_key(ranges[0]["last"])]
            ranges[0]["fixed"] = min(later, key=version_key, default=None)
        out.append({"vendor": item.get("vendor") or "n/a", "product": item.get("product") or item.get("packageName") or "n/a",
                    "ranges": list({r["text"]: r for r in ranges}.values())[:MAX_VERSIONS]})
    return out[:40]


def _first_sentence(text: str, limit: int = 160) -> str:
    text = text.split(". ")[0]
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "…"


def _actions(container: dict, key: str) -> list[str]:
    return [t for t in (_text([e]) for e in container.get(key) or []
                        if (e.get("lang") or "en").lower().startswith("en")) if t][:5]


def normalize(raw: dict) -> dict:
    meta, containers = raw["cveMetadata"], raw["containers"]
    cna = containers.get("cna") or {}
    adps = containers.get("adp") or []
    cisa = next((a for a in adps if (a.get("providerMetadata") or {}).get("orgId") == CISA_ADP), {})
    description = _text(cna.get("descriptions"))
    name = (cna.get("providerMetadata") or {}).get("shortName") or meta.get("assignerShortName") or "CNA"
    metrics = _metrics(cna, f"CNA ({name})") + _metrics(cisa, "CISA ADP")
    cvss = pick_cvss(metrics)

    cwes = {}
    for container in (cna, cisa):
        for problem in container.get("problemTypes") or []:
            for d in problem.get("descriptions") or []:
                if re.fullmatch(r"CWE-\d+", d.get("cweId") or ""):
                    cwes.setdefault(d["cweId"], re.sub(r"^CWE-\d+:?\s*", "", d.get("description") or ""))

    affected = _affected(cna) or next((a for a in map(_affected, adps) if a), [])
    title = (cna.get("title") or "").strip()
    text = f"{title}\n{description}"
    privileges = re.search(r"/PR:([NLH])", (cvss or {}).get("vector", ""))
    code_execution = bool(RCE_TEXT.search(text)) and not (cwes and cwes.keys() <= XSS_ONLY)
    local = bool(re.search(r"/AV:[LP]", (cvss or {}).get("vector", "")))
    auth = privileges[1] != "N" if privileges else (False if NO_AUTH_TEXT.search(text) else None)
    references = {}
    for container in (cna, *adps):
        for ref in container.get("references") or []:
            url = ref.get("url") or ""
            if url.startswith(("https://", "http://")):
                entry = references.setdefault(url, {"url": url, "tags": []})
                entry["tags"] = sorted({*entry["tags"], *(ref.get("tags") or [])})
    return {
        "id": meta["cveId"], "state": meta.get("state") or "PUBLISHED",
        "title": title or _first_sentence(description) or meta["cveId"],
        "description": description, "cna": name,
        "reserved": (meta.get("dateReserved") or "")[:10], "published": (meta.get("datePublished") or "")[:10],
        "updated": (meta.get("dateUpdated") or "")[:10],
        "cwe": [{"id": k, "name": v} for k, v in cwes.items()], "metrics": metrics, "cvss": cvss,
        "ssvc": _ssvc(cisa), "affected": affected, "references": list(references.values())[:40],
        "solutions": _actions(cna, "solutions"), "workarounds": _actions(cna, "workarounds"),
        "code_execution": code_execution, "rce": code_execution and not local, "auth_required": auth,
    }
