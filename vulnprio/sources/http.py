"""Download condizionale con nuovi tentativi e limite di dimensione."""

import random
import ssl
import time
from pathlib import Path

import httpx

from .. import settings

MAX_BYTES = 100_000_000
RETRY_STATUS = {404, 429, 500, 502, 503, 504}  # 404: gli asset GitHub appena pubblicati a volte non sono ancora pronti


class NotModified(Exception):
    pass


def client() -> httpx.Client:
    """Il proxy arriva da HTTPS_PROXY. Il certificato aziendale si aggiunge a quelli pubblici: la verifica resta attiva."""
    context = httpx.create_ssl_context()
    context.load_default_certs()  # su Windows comprende i certificati installati dall'azienda
    if settings.COMPANY_CA.is_file():
        try:
            context.load_verify_locations(settings.COMPANY_CA)
        except (ssl.SSLError, OSError) as error:
            raise ValueError(f"{settings.COMPANY_CA} non è un certificato PEM leggibile: {error}") from error
    return httpx.Client(verify=context, timeout=httpx.Timeout(60, connect=15), follow_redirects=True,
                        headers={"User-Agent": "vulnprio/0.1"})


def _wait(attempt: int, response: httpx.Response | None) -> None:
    header = response.headers.get("Retry-After", "") if response is not None else ""
    time.sleep(min(int(header), 120) if header.isdigit() else 2 ** attempt + random.random())


def fetch(http: httpx.Client, url: str, target: Path, etag: str | None = None, attempts: int = 4,
          max_bytes: int = MAX_BYTES) -> str | None:
    """Scarica url in target e restituisce l'ETag. Solleva NotModified se il contenuto non è cambiato."""
    headers = {"If-None-Match": etag} if etag else {}
    for attempt in range(attempts):
        last = attempt == attempts - 1
        try:
            with http.stream("GET", url, headers=headers) as response:
                if response.status_code == 304:
                    raise NotModified
                if response.status_code in RETRY_STATUS and not last:
                    _wait(attempt, response)
                    continue
                response.raise_for_status()
                size = 0
                with target.open("wb") as out:
                    for chunk in response.iter_bytes(1 << 16):
                        size += len(chunk)
                        if size > max_bytes:
                            raise ValueError(f"risposta oltre {max_bytes} byte: {url}")
                        out.write(chunk)
                if not size:
                    raise ValueError(f"risposta vuota: {url}")
                return response.headers.get("ETag")
        except httpx.TransportError:
            if last:
                raise
            _wait(attempt, None)
    raise RuntimeError("irraggiungibile")
