"""Command line for the Audifact MCP proxy."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import PendingFlusher
from audifact_runtime.http_proxy import parse_listen, serve_http
from audifact_runtime.ledger import config_from_env, open_ledger
from audifact_runtime.pending import PendingStore, default_pending_path
from audifact_runtime.stdio_proxy import serve_stdio


def _command_from_args(command: list[str]) -> list[str]:
    if command and command[0] == "--":
        return command[1:]
    return command


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="audifact-runtime",
        description="Require an Audifact receipt before an MCP tool call runs.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    stdio = sub.add_parser("stdio", help="Proxy a local MCP server on stdin and stdout.")
    stdio.add_argument("command", nargs=argparse.REMAINDER, help="Tool server command, after --.")

    http = sub.add_parser("http", help="Proxy a remote streamable HTTP MCP server.")
    http.add_argument("--listen", default="127.0.0.1:8765", help="Address to listen on.")
    http.add_argument("--upstream", required=True, help="URL of the real MCP server.")

    args = parser.parse_args(argv)
    mcp_stdout = None
    if args.cmd == "stdio":
        mcp_stdout = sys.stdout.buffer
        sys.stdout = sys.stderr

    flusher = None
    try:
        config = config_from_env()
        ledger = open_ledger(config)
        pending = PendingStore(Path(config.pending_path or default_pending_path()))
        flusher = PendingFlusher(pending, ledger, timeout=config.timeout)
        if args.cmd == "stdio":
            command = _command_from_args(list(args.command))
            if not command:
                print("usage: audifact-runtime stdio -- <command> [args]", file=sys.stderr)
                return 2
            flusher.start()
            serve_stdio(
                command,
                ledger,
                config.timeout,
                stdout=mcp_stdout,
                pending=pending,
                flusher=flusher,
            )
            return 0
        flusher.start()
        host, port = parse_listen(args.listen)
        httpd = serve_http(
            host,
            port,
            args.upstream,
            ledger,
            config.timeout,
            pending=pending,
            flusher=flusher,
        )
        bound_host, bound_port = httpd.server_address[:2]
        print(
            f"audifact-runtime listening on http://{bound_host}:{bound_port}/",
            file=sys.stderr,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            return 0
        finally:
            httpd.server_close()
    except ReceiptError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    finally:
        if flusher is not None:
            flusher.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
