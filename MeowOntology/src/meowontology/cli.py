"""CLI entrypoint for standalone MeowOntology (`meowontology serve` | `version`)."""

from __future__ import annotations

import argparse

from meowontology import __version__


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="meowontology", description="MeowOntology Enterprise CLI")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("version", help="Print MeowOntology version")

    p_serve = sub.add_parser("serve", help="Run standalone MeowOntology HTTP REST service")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8050)
    p_serve.add_argument("--sqlite-path", default=".meowontology_state.db")

    ns = parser.parse_args(argv)
    if not ns.command or ns.command == "version":
        print(f"meowontology {__version__}")
        return
    if ns.command == "serve":
        import os

        import uvicorn

        from meowontology.engine import OntologyEngine
        from meowontology.server import DEFAULT_DEV_ONTOLOGY_SECRET, create_app

        engine = OntologyEngine(sqlite_path=ns.sqlite_path)
        secret = os.environ.get("MEOWONTOLOGY_JWT_SECRET") or DEFAULT_DEV_ONTOLOGY_SECRET
        app = create_app(engine, jwt_secret=secret)
        uvicorn.run(app, host=ns.host, port=ns.port, log_level="info")


if __name__ == "__main__":
    main()
