"""Configurazione da variabili d'ambiente, con valori adatti all'uso locale."""

import os
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(os.getenv("VULNPRIO_HOME", Path(__file__).resolve().parent.parent))
DATA_DIR = Path(os.getenv("DATA_DIR", ROOT / "data"))
DB_PATH = Path(os.getenv("DB_PATH", DATA_DIR / "vulnprio.db"))
TEMPLATES_DIR = Path(os.getenv("TEMPLATES_DIR", ROOT / "templates"))
SCORING_FILE = Path(os.getenv("SCORING_FILE", ROOT / "config" / "scoring.yaml"))
COMPANY_CA = Path(os.getenv("COMPANY_CA", ROOT / "config" / "ca-aziendale.pem"))

HOST = os.getenv("HOST", "127.0.0.1")
PORT = int(os.getenv("PORT", "8080"))
ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(",") if h.strip()]
if "*" not in ALLOWED_HOSTS and "127.0.0.1" not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append("127.0.0.1")  # usato dal controllo di salute
SYNC_INTERVAL_MINUTES = max(15, int(os.getenv("SYNC_INTERVAL_MINUTES", "60")))
REPORT_TEMPLATE = os.getenv("REPORT_TEMPLATE", "default")


def check() -> None:
    """Ferma l'avvio con un messaggio chiaro invece di rispondere 500 a ogni pagina."""
    for path in (SCORING_FILE, TEMPLATES_DIR / REPORT_TEMPLATE / "template.yaml"):
        try:
            yaml.safe_load(path.read_text(encoding="utf-8"))
        except PermissionError:
            raise SystemExit(f"{path} non è leggibile. Su Linux e macOS: chmod -R a+rX config templates") from None
        except (OSError, yaml.YAMLError) as error:
            raise SystemExit(f"{path} manca o non è valido: {error}") from None


@lru_cache
def scoring() -> dict:
    return yaml.safe_load(SCORING_FILE.read_text(encoding="utf-8"))
