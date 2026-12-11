"""MCPBench OSS Core v1.0.0 (MIT) — Zero-dependency offline stdio MCP compliance & fuzz CLI."""

from __future__ import annotations

from .core import (
    SANDBOX_PRESETS,
    ComplianceReport,
    FuzzProbeResult,
    LatencyStats,
    MCPBenchConfig,
    SchemaFinding,
    audit_tool_schemas,
    benchmark_mcp_server,
    compute_compliance_score,
    fixture_server_command,
    format_pr_markdown,
    grade_from_score,
    run_buggy_fuzz_server,
    run_healthy_echo_server,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "SANDBOX_PRESETS",
    "MCPBenchConfig",
    "ComplianceReport",
    "SchemaFinding",
    "FuzzProbeResult",
    "LatencyStats",
    "audit_tool_schemas",
    "benchmark_mcp_server",
    "compute_compliance_score",
    "fixture_server_command",
    "format_pr_markdown",
    "grade_from_score",
    "run_healthy_echo_server",
    "run_buggy_fuzz_server",
]
