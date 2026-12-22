"""Processo di raccolta: sincronizza a intervalli e, nel mezzo, serve le richieste arrivate dall'interfaccia."""

import logging
import time

from . import db, settings
from .pipeline import clean_leftovers, fetch_missing, pending_rescore, rescore_all, rescore_done, sync
from .sources.http import client

log = logging.getLogger("vulnprio")
POLL_SECONDS = 3


RETRY_SECONDS = 60


def _has_requests() -> bool:
    with db.session() as conn:
        return bool(conn.execute("SELECT 1 FROM request_queue WHERE error IS NULL LIMIT 1").fetchone())


def _serve_requests(not_before: float = 0) -> float:
    """Restituisce il momento prima del quale non ritentare: se CVE.org non risponde non va interrogato ogni 3 secondi."""
    if time.monotonic() >= not_before and _has_requests():
        with client() as http:
            fetch_missing(http, only_requested=True)
        if _has_requests():
            not_before = time.monotonic() + RETRY_SECONDS
    if token := pending_rescore():
        rescore_all()
        rescore_done(token)
    return not_before


def _sync_requested() -> bool:
    with db.session() as conn:
        return db.get_meta(conn, "sync_request") is not None


def run() -> None:
    db.init()
    clean_leftovers()
    forced = False
    while True:
        try:
            sync(forced)
        except Exception:
            log.exception("ciclo di raccolta interrotto")
        deadline = time.monotonic() + settings.SYNC_INTERVAL_MINUTES * 60
        not_before = 0.0
        forced = False
        while time.monotonic() < deadline and not forced:
            try:
                forced = _sync_requested()
                if not forced:
                    not_before = _serve_requests(not_before)
            except Exception:
                log.exception("richiesta non completata")
            if not forced:
                time.sleep(POLL_SECONDS)
