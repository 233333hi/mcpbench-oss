"""Standalone tests for MCPBench OSS v1.0.0 (MIT Core)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

from mcpbench_oss import (
    MCPBenchConfig,
    __version__,
    audit_tool_schemas,
    benchmark_mcp_server,
    fixture_server_command,
    format_pr_markdown,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_core_is_pure_stdlib_ast() -> None:
    assert __version__ == "1.0.0"
    tree = ast.parse((REPO_ROOT / "mcpbench_oss" / "core.py").read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    non_stdlib = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in stdlib:
                    non_stdlib.append(top)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            top = node.module.split(".")[0]
            if top not in stdlib:
                non_stdlib.append(top)
    assert non_stdlib == []


def test_schema_hygiene_auditor_catches_all_major_defects() -> None:
    bad_tools = [
        {
            "name": "broken_tool",
            "description": "",
            "inputSchema": {
                "properties": {
                    "x": {},
                    "mode": {"type": "string", "enum": []},
                },
                "required": ["x", "ghost_field"],
            },
        }
    ]
    findings = audit_tool_schemas(bad_tools)
    rule_ids = {f.rule_id for f in findings}
    assert "SCHEMA_MISSING_TOOL_DESC" in rule_ids
    assert "SCHEMA_MISSING_OBJECT_TYPE" in rule_ids
    assert "SCHEMA_PROP_MISSING_TYPE" in rule_ids
    assert "SCHEMA_UNDECLARED_REQUIRED" in rule_ids
    assert "SCHEMA_INVALID_ENUM" in rule_ids


def test_healthy_vs_buggy_stdio_fixtures_and_zero_orphans() -> None:
    cfg = MCPBenchConfig(min_score=80, warm_runs=10, timeout_s=3.0)
    rep_ok = benchmark_mcp_server(fixture_server_command("healthy"), cfg)
    assert rep_ok.compliance_score >= 95 and rep_ok.grade == "A+"
    assert rep_ok.ci_passed is True and rep_ok.exit_code == 0
    assert rep_ok.server_crashed is False and rep_ok.process_reaped is True
    assert len(rep_ok.stderr_lines) == 0 and len(rep_ok.schema_findings) == 0
    assert len(rep_ok.fuzz_results) == 15 and all(r.passed for r in rep_ok.fuzz_results)

    rep_bad = benchmark_mcp_server(fixture_server_command("buggy"), cfg)
    assert rep_bad.compliance_score <= 55 and rep_bad.grade == "F"
    assert rep_bad.ci_passed is False and rep_bad.exit_code == 1
    assert rep_bad.server_crashed is True and rep_bad.process_reaped is True
    assert len(rep_bad.schema_findings) >= 5
    md = format_pr_markdown(rep_ok)
    assert "MCPBench CI Scorecard" in md and "PASS (exit 0)" in md


def test_cli_self_test_and_bench_exit_codes() -> None:
    cp_st = subprocess.run([sys.executable, "-m", "mcpbench_oss.cli", "self-test"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30)
    assert cp_st.returncode == 0, cp_st.stderr
    assert json.loads(cp_st.stdout)["ok"] is True

    cp_fail = subprocess.run([sys.executable, "-m", "mcpbench_oss.cli", "bench", "--fixture", "buggy", "--min-score", "80"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30)
    assert cp_fail.returncode == 1
    out = json.loads(cp_fail.stdout)
    assert out["server_crashed"] is True and out["process_reaped"] is True
