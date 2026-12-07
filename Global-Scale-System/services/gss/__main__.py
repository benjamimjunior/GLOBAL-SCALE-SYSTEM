"""Arranque do coordenador ou de um nó participante."""

from __future__ import annotations

import logging
import threading

import uvicorn

from gss.settings import Settings


def _run_http(app, host: str, port: int) -> None:
    config = uvicorn.Config(app, host=host, port=port, log_level="info", access_log=True)
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None
    server.run()


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = Settings.from_env()
    if settings.role == "node":
        from gss.node_app import create_node_app

        app = create_node_app(settings)
        uvicorn.run(
            app,
            host="0.0.0.0",
            port=settings.https_port,
            ssl_certfile=settings.cert_file,
            ssl_keyfile=settings.key_file,
            log_level="info",
        )
        return

    from gss.coord_app import create_coord_app

    app = create_coord_app(settings)
    thread = threading.Thread(
        target=_run_http,
        args=(app, "0.0.0.0", settings.http_port),
        name="gss-http",
        daemon=True,
    )
    thread.start()
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=settings.https_port,
        ssl_certfile=settings.cert_file,
        ssl_keyfile=settings.key_file,
        log_level="info",
    )


if __name__ == "__main__":
    main()
