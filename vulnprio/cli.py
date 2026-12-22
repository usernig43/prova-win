"""vulnprio [run|serve|worker|sync|healthcheck]. Senza argomenti avvia interfaccia e raccolta insieme."""

import argparse
import logging
import multiprocessing
import os
import socket
import sys
import threading
import urllib.request

from . import db, settings


def _stop_with_parent() -> None:
    """Su Windows chiudere di forza l'interfaccia non ferma la raccolta: senza questo controllo ne resterebbero due."""
    parent = multiprocessing.parent_process()
    if parent:
        def wait():
            parent.join()
            os._exit(0)
        threading.Thread(target=wait, daemon=True).start()


def _port_busy() -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1)
        return probe.connect_ex(("127.0.0.1", settings.PORT)) == 0


def _worker() -> None:
    _logging()
    _stop_with_parent()
    from .worker import run
    try:
        run()
    except KeyboardInterrupt:
        pass


def _serve() -> None:
    import uvicorn
    db.init()
    uvicorn.run("vulnprio.app:app", host=settings.HOST, port=settings.PORT, log_level="info", server_header=False)


def _logging() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("fontTools").setLevel(logging.ERROR)
    logging.getLogger("weasyprint").setLevel(logging.ERROR)


def main() -> None:
    parser = argparse.ArgumentParser(prog="vulnprio", description=__doc__)
    parser.add_argument("command", nargs="?", default="run", choices=["run", "serve", "worker", "sync", "healthcheck"])
    command = parser.parse_args().command
    _logging()
    if command == "healthcheck":
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{settings.PORT}/health", timeout=5) as response:
                sys.exit(0 if response.status == 200 else 1)
        except OSError:
            sys.exit(1)
    settings.check()
    if command == "worker":
        _worker()
    elif command == "sync":
        from .pipeline import sync
        sync()
    elif command == "serve":
        _serve()
    else:
        if _port_busy():
            raise SystemExit(f"La porta {settings.PORT} è già in uso: il sistema è già avviato, oppure serve un'altra PORT in .env.")
        db.init()
        process = multiprocessing.get_context("spawn").Process(target=_worker, daemon=True)
        process.start()
        print(f"Interfaccia: http://localhost:{settings.PORT}", flush=True)
        _serve()


if __name__ == "__main__":
    main()
