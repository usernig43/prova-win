"""Confronto tra versioni dei pacchetti, con le regole di ogni ecosistema."""

import re
from functools import lru_cache

from packaging.version import InvalidVersion, Version

SEMVER = {"npm", "Go", "crates.io", "NuGet"}
# Qualificatori che vengono prima della versione finale, in ordine.
BEFORE_RELEASE = {"dev": -6, "alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3,
                  "rc": -2, "cr": -2, "c": -2, "pre": -2, "preview": -2, "snapshot": -1}
SAME_AS_RELEASE = {"final", "ga", "release"}


def _semver(text: str):
    core, _, pre = text.lstrip("vV=").split("+")[0].partition("-")
    numbers = [int(n) for n in core.split(".")]
    while numbers and not numbers[-1]:
        numbers.pop()
    parts = [(0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in pre.split(".")] if pre else []
    return numbers, not pre, parts


def _generic(text: str, ruby: bool):
    tokens = [t for t in re.findall(r"\d+|[a-z]+", text.lower().removeprefix("v").split("+")[0]) if t not in SAME_AS_RELEASE]
    out, only_zeros, zeros = [], [], True
    for token in reversed(tokens):  # per ogni numero: da qui alla fine del gruppo ci sono solo zeri?
        zeros = not token.isdigit() or (zeros and not int(token))
        only_zeros.append(zeros)
    only_zeros.reverse()
    for i, token in enumerate(tokens):
        if token.isdigit():
            if only_zeros[i] and i:
                continue  # 1.0 e 1.0.0 sono la stessa versione
            out.append((2, int(token), ""))
        elif token in BEFORE_RELEASE or ruby:
            out.append((BEFORE_RELEASE.get(token, -1), 0, token if ruby else ""))
        else:
            out.append((1, 0, token))
    return [*out, (0, 0, "")]


@lru_cache(maxsize=20_000)
def sort_key(ecosystem: str, text: str):
    """Chiave ordinabile, oppure None se la versione non è leggibile."""
    try:
        if ecosystem == "PyPI":
            return Version(text)
        if ecosystem in SEMVER:
            return _semver(text)
        return _generic(text, ecosystem == "RubyGems") if re.search(r"\d", text) else None
    except (InvalidVersion, ValueError):
        return None


def affected_by(ecosystem: str, version: str, ranges: list[dict], versions: list[str]) -> dict | None:
    """L'intervallo vulnerabile che contiene la versione, oppure None."""
    if version in versions:
        return {"introduced": None, "fixed": None, "last": None}
    mine = sort_key(ecosystem, version)
    if mine is None:
        return None
    for r in ranges:
        low = None if r["introduced"] in (None, "0") else sort_key(ecosystem, r["introduced"])
        high = sort_key(ecosystem, r["fixed"] or r["last"]) if r["fixed"] or r["last"] else None
        if (r["introduced"] not in (None, "0") and low is None) or ((r["fixed"] or r["last"]) and high is None):
            continue  # limite non leggibile: non si può affermare che sia vulnerabile
        if (low is None or mine >= low) and (high is None or (mine < high if r["fixed"] else mine <= high)):
            return r
    return None
