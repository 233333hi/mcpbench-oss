"""CLI for MCPBench OSS v1.0.0 (MIT Core — Pure Python Stdlib)."""

from __future__ import annotations

import argparse
import json
from typing import List, Optional

from . import __version__
from .core import (
    MCPBenchConfig,
    benchmark_mcp_server,
    fixture_server_command,
    format_pr_markdown,
)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="mcpbench-oss",
        description="MCPBench OSS v1.0.0 — Offline Stdio MCP Server Compliance & Fuzz CLI (MIT)",
    )
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_b = sub.add_parser("bench", help="Benchmark a stdio JSON-RPC 2.0 MCP server command or built-in fixture")
    p_b.add_argument("--cmd", default="", help="Shell command string to spawn stdio MCP server")
    p_b.add_argument("--fixture", choices=["healthy", "buggy"], default="")
    p_b.add_argument("--min-score", type=int, default=80)
    p_b.add_argument("--warm-runs", type=int, default=15)
    p_b.add_argument("--timeout", type=float, default=3.0)
    p_b.add_argument("--format", choices=["json", "markdown"], default="json")

    sub.add_parser("self-test", help="Verify built-in healthy A+ and buggy F crash fixtures with zero orphans")

    args = ap.parse_args(argv)
    if args.subcmd == "bench":
        cmd = fixture_server_command(args.fixture) if args.fixture else args.cmd
        if not cmd:
            print(json.dumps({"ok": False, "error": "Pass --cmd '<command>' or --fixture healthy|buggy"}))
            return 2
        rep = benchmark_mcp_server(
            cmd,
            MCPBenchConfig(min_score=args.min_score, warm_runs=args.warm_runs, timeout_s=args.timeout),
        )
        if args.format == "markdown":
            print(format_pr_markdown(rep))
        else:
            print(json.dumps(rep.to_dict(), indent=2))
        return rep.exit_code

    cfg = MCPBenchConfig(min_score=80, warm_runs=10, timeout_s=3.0)
    healthy = benchmark_mcp_server(fixture_server_command("healthy"), cfg)
    buggy = benchmark_mcp_server(fixture_server_command("buggy"), cfg)
    ok = (
        healthy.compliance_score >= 95
        and healthy.grade == "A+"
        and healthy.ci_passed
        and healthy.process_reaped
        and buggy.compliance_score <= 55
        and buggy.grade == "F"
        and buggy.server_crashed
        and not buggy.ci_passed
        and buggy.process_reaped
    )
    print(
        json.dumps(
            {
                "ok": ok,
                "version": __version__,
                "healthy_score": healthy.compliance_score,
                "healthy_grade": healthy.grade,
                "buggy_score": buggy.compliance_score,
                "buggy_grade": buggy.grade,
                "buggy_crashed": buggy.server_crashed,
                "processes_reaped": healthy.process_reaped and buggy.process_reaped,
            },
            indent=2,
        )
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
