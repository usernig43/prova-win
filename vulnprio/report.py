"""Rendering dei report. Il template vede solo il contratto dati e i file della propria cartella."""

import base64
import math
import os
import re
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

import jinja2
import yaml
from markupsafe import Markup
from jinja2.sandbox import SandboxedEnvironment

from . import settings

LEVEL3 = {"H": ("High", 1), "L": ("Low", .5), "N": ("None", .1)}
METRICS3 = [
    ("AV", "Attack vector", {"N": ("Network", 1), "A": ("Adjacent", .66), "L": ("Local", .4), "P": ("Physical", .2)}),
    ("AC", "Attack complexity", {"L": ("Low", 1), "H": ("High", .45)}),
    ("PR", "Privileges required", {"N": ("None", 1), "L": ("Low", .6), "H": ("High", .3)}),
    ("UI", "User interaction", {"N": ("None", 1), "R": ("Required", .5)}),
    ("S", "Scope", {"C": ("Changed", 1), "U": ("Unchanged", .5)}),
    ("C", "Confidentiality", LEVEL3), ("I", "Integrity", LEVEL3), ("A", "Availability", LEVEL3),
]
METRICS4 = [
    *METRICS3[:2],
    ("AT", "Attack requirements", {"N": ("None", 1), "P": ("Present", .45)}),
    METRICS3[2],
    ("UI", "User interaction", {"N": ("None", 1), "P": ("Passive", .6), "A": ("Active", .3)}),
    ("VC", "Confidentiality", LEVEL3), ("VI", "Integrity", LEVEL3), ("VA", "Availability", LEVEL3),
]
RADIUS = 95
WINDOWS = sys.platform == "win32"
ITALIAN = {
    "Attack vector": "Vettore di attacco", "Attack complexity": "Complessità di attacco", "Attack requirements": "Requisiti di attacco",
    "Privileges required": "Privilegi richiesti", "User interaction": "Interazione utente", "Scope": "Ambito",
    "Confidentiality": "Riservatezza", "Integrity": "Integrità", "Availability": "Disponibilità",
    "High": "Alta", "Low": "Bassa", "None": "Nessuna", "Network": "Rete", "Adjacent": "Rete adiacente", "Local": "Locale",
    "Physical": "Fisico", "Required": "Richiesta", "Changed": "Cambiato", "Unchanged": "Invariato", "Present": "Presenti",
    "Passive": "Passiva", "Active": "Attiva"}


def radar(cvss: dict | None, language: str = "en") -> dict | None:
    if not cvss or cvss["version"] not in ("3.0", "3.1", "4.0"):
        return None
    from .score import cvss_parts
    parts, table = cvss_parts(cvss["vector"]), METRICS4 if cvss["version"] == "4.0" else METRICS3

    def point(i, r):
        angle = 2 * math.pi * i / len(table)
        return round(r * math.sin(angle), 1), round(-r * math.cos(angle), 1)

    words = ITALIAN if language == "it" else {}
    metrics, shape = [], []
    for i, (key, label, values) in enumerate(table):
        text, weight = values.get(parts.get(key), ("n/a", 0))
        (ax, ay), (lx, ly) = point(i, RADIUS), point(i, RADIUS + 16)
        metrics.append({"key": key, "label": words.get(label, label), "text": words.get(text, text), "ax": ax, "ay": ay, "lx": lx, "ly": ly})
        shape.append("%s,%s" % point(i, RADIUS * weight))
    return {"metrics": metrics, "shape": " ".join(shape),
            "ring": lambda f: " ".join("%s,%s" % point(i, RADIUS * f) for i in range(len(table)))}


def available_templates() -> list[str]:
    return sorted(p.parent.name for p in settings.TEMPLATES_DIR.glob("*/template.yaml") if re.fullmatch(r"[\w-]+", p.parent.name))


@lru_cache(maxsize=16)
def _load(name: str, modified: float):
    folder = settings.TEMPLATES_DIR / name
    config = yaml.safe_load((folder / "template.yaml").read_text(encoding="utf-8"))
    if config.get("context_schema") != "1.0":
        raise ValueError(f"il template {name} richiede il contratto dati {config.get('context_schema')}, qui è 1.0")
    env = SandboxedEnvironment(loader=jinja2.FileSystemLoader(folder), autoescape=True)
    return config, env.get_template("report.html.j2"), (folder / "style.css").read_text(encoding="utf-8")


def load_template(name: str):
    if name not in available_templates():
        raise ValueError(f"template sconosciuto: {name}")
    folder = settings.TEMPLATES_DIR / name
    try:
        return _load(name, max(p.stat().st_mtime for p in folder.iterdir()))
    except (jinja2.TemplateError, yaml.YAMLError, AttributeError, OSError) as error:
        raise ValueError(f"Il template {name} contiene un errore: {error}") from error


def _logo(template: str, config: dict) -> str:
    """Il logo entra nel documento come dato: il file HTML resta autonomo."""
    name = (config.get("branding") or {}).get("logo")
    if not name:
        return ""
    folder = (settings.TEMPLATES_DIR / template).resolve()
    path = (folder / name).resolve()
    kind = {".svg": "svg+xml", ".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg"}.get(path.suffix.lower())
    if not kind or not path.is_relative_to(folder) or not path.is_file():
        raise ValueError(f"logo del template non valido: {name}")
    return f"data:image/{kind};base64," + base64.b64encode(path.read_bytes()).decode()


def _html(ctx: dict, score: dict, template: str, language: str) -> str:
    config, page, css = load_template(template)

    def num(pattern, value):
        text = pattern % value
        return text.replace(".", ",") if language == "it" else text

    # style.css è un file del template, non un dato: con l'escaping le virgolette dei font romperebbero le regole.
    css = Markup(css.replace("</", "<\\/"))
    return page.render(logo=_logo(template, config), ctx=ctx, score=score, radar=radar(ctx["cvss"], language), num=num, cfg={**config, "language": language},
                       t=config["labels"][language], css=css)


def render_html(ctx: dict, score: dict, template: str, language: str) -> str:
    try:
        return _html(ctx, score, template, language)
    except (jinja2.TemplateError, yaml.YAMLError, KeyError, TypeError, AttributeError, OSError) as error:
        raise ValueError(f"Il template {template} contiene un errore: {type(error).__name__}: {error}") from error


def windows_browser() -> Path | None:
    """Edge è già presente in Windows 10 e 11; Chrome è la riserva."""
    for app in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
        for variable in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            root = os.environ.get(variable)
            if root and (path := Path(root) / app).is_file():
                return path
    return None


def browser_pdf(html: str, folder: Path, browser: Path) -> bytes:
    """PDF con la stampa di Edge o Chrome, in un profilo temporaneo, senza rete e senza script."""
    head = ('<head><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; img-src data: file:; '
            f'font-src data: file:; style-src \'unsafe-inline\' file:"><base href="{folder.as_uri()}/">')
    with tempfile.TemporaryDirectory(prefix="vulnprio-pdf-", ignore_cleanup_errors=True) as name:
        page, target = Path(name) / "report.html", Path(name) / "report.pdf"
        page.write_text(html.replace("<head>", head, 1), encoding="utf-8")
        try:
            subprocess.run([str(browser), "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions",
                            "--host-resolver-rules=MAP * ~NOTFOUND", f"--user-data-dir={Path(name) / 'profile'}",
                            "--no-pdf-header-footer", f"--print-to-pdf={target}", page.as_uri()],
                           timeout=90, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return target.read_bytes()
        except subprocess.SubprocessError as error:
            raise OSError(f"{browser.name} non ha creato il PDF: {error}") from error


def render_pdf(html: str, template: str) -> bytes:
    folder = (settings.TEMPLATES_DIR / template).resolve()
    # Import qui: WeasyPrint richiede librerie di sistema (Pango) che fuori da Docker possono mancare.
    try:
        import weasyprint
        from weasyprint.urls import URLFetcher, URLFetchingError
    except (OSError, ImportError):
        browser = windows_browser() if WINDOWS else None
        if not browser:
            raise
        return browser_pdf(html, folder, browser)

    class LocalOnly(URLFetcher):
        """Nessuna richiesta di rete: si leggono solo file dentro la cartella del template."""

        def fetch(self, url, headers=None):
            from urllib.parse import urlsplit
            from urllib.request import url2pathname
            parts = urlsplit(url)
            if parts.scheme == "file" and Path(url2pathname(parts.path)).resolve().is_relative_to(folder):
                return super().fetch(url, headers)
            if parts.scheme == "data":
                return super().fetch(url, headers)
            raise URLFetchingError(f"risorsa esterna bloccata: {parts.scheme}")

    return weasyprint.HTML(string=html, base_url=folder.as_uri() + "/", url_fetcher=LocalOnly()).write_pdf()
