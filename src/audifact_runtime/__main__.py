"""Command line for the Audifact MCP proxy."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from audifact_runtime.check import AudifactHashCheck, AudifactOutcomeDecisionCheck
from audifact_runtime.compare import compare_records
from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import PendingFlusher
from audifact_runtime.http_proxy import parse_listen, serve_http
from audifact_runtime.ledger import config_from_env, open_ledger
from audifact_runtime.local import (
    LocalFileError,
    LocalStore,
    default_local_path,
    missing_record_log,
)
from audifact_runtime.pending import PendingStore, default_pending_path
from audifact_runtime.stdio_proxy import serve_stdio


def _compare() -> int:
    """Check local rows. Do not upload their contents."""
    try:
        config = config_from_env()
        path = Path(config.local_path or default_local_path())
        if not path.is_file():
            print(missing_record_log(), file=sys.stderr)
            return 1
        local = LocalStore(path)
        try:
            records = local.records()
        except LocalFileError:
            print(missing_record_log(), file=sys.stderr)
            return 1
        checker = AudifactHashCheck(
            api_key=config.api_key,
            base_url=config.base_url,
            timeout=config.timeout,
        )
        outcome_decision_checker = AudifactOutcomeDecisionCheck(
            api_key=config.api_key,
            base_url=config.base_url,
            timeout=config.timeout,
        )
        problems = compare_records(records, checker, outcome_decision_checker)
    except ReceiptError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for line in problems:
        print(line)
    return 1 if problems else 0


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

    sub.add_parser(
        "compare",
        help="Check the local record against itself and the ledger.",
    )

    args = parser.parse_args(argv)
    if args.cmd == "compare":
        return _compare()
    mcp_stdout = None
    if args.cmd == "stdio":
        mcp_stdout = sys.stdout.buffer
        sys.stdout = sys.stderr

    flusher = None
    try:
        config = config_from_env()
        ledger = open_ledger(config)
        pending = PendingStore(Path(config.pending_path or default_pending_path()))
        local = LocalStore(Path(config.local_path or default_local_path()))
        flusher = PendingFlusher(pending, ledger, timeout=config.timeout, local=local)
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
                local=local,
                agent_name=config.agent_name,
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
            local=local,
            agent_name=config.agent_name,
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
