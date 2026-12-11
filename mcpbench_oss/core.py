"""MCPBench Core Engine: Pure-Stdlib Stdio MCP Server Compliance, Schema-Fuzz & Latency Benchmarker.

Zero third-party dependencies (AST 0 non-stdlib imports). Works 100% offline / air-gapped in CI.
Shared byte-identical between `mcpbench-pro` and MIT `mcpbench-oss`.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import queue
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VALID_JSON_SCHEMA_TYPES = frozenset({"string", "number", "integer", "boolean", "array", "object", "null"})
PROBE_CATEGORIES: Tuple[str, ...] = (
    "missing_required",
    "wrong_json_type",
    "oversized_string",
    "path_traversal",
    "null_control_chars",
)


def _round_half_up(val: float) -> int:
    return int(math.floor(val + 0.5))


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(rank))
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = rank - lo
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac)


def _value_matches_json_type(value: Any, schema_type: str) -> bool:
    if schema_type == "string":
        return isinstance(value, str)
    if schema_type == "boolean":
        return isinstance(value, bool)
    if schema_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if schema_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if schema_type == "array":
        return isinstance(value, list)
    if schema_type == "object":
        return isinstance(value, dict)
    if schema_type == "null":
        return value is None
    return False


@dataclasses.dataclass
class MCPBenchConfig:
    min_score: int = 80
    warm_runs: int = 15
    timeout_s: float = 3.0
    max_tools_to_fuzz: int = 5
    cwd: Optional[str] = None


@dataclasses.dataclass
class SchemaFinding:
    tool: str
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    field: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class FuzzProbeResult:
    tool: str
    category: str
    passed: bool
    status: str  # rejected_cleanly | accepted_unsafely | server_crashed | timed_out | stderr_leak | skipped_after_crash
    latency_ms: float
    detail: str
    crashed: bool = False
    stderr_leaked: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class LatencyStats:
    cold_initialize_ms: float = 0.0
    cold_tools_list_ms: float = 0.0
    cold_first_call_ms: float = 0.0
    warm_runs: int = 0
    warm_min_ms: float = 0.0
    warm_mean_ms: float = 0.0
    warm_p50_ms: float = 0.0
    warm_p95_ms: float = 0.0
    warm_p99_ms: float = 0.0
    warm_max_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ComplianceReport:
    server_command: List[str]
    server_name: str
    server_version: str
    protocol_version: str
    handshake_ok: bool
    has_capabilities: bool
    tools_list_ok: bool
    tools_count: int
    tool_names: List[str]
    schema_findings: List[SchemaFinding]
    fuzz_results: List[FuzzProbeResult]
    latency: LatencyStats
    server_crashed: bool
    clean_eof_exit: bool
    stderr_lines: List[str]
    score_breakdown: Dict[str, int]
    compliance_score: int
    grade: str
    min_score: int
    ci_passed: bool
    exit_code: int
    elapsed_total_ms: float
    process_reaped: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "server_command": list(self.server_command),
            "server_name": self.server_name,
            "server_version": self.server_version,
            "protocol_version": self.protocol_version,
            "handshake_ok": self.handshake_ok,
            "has_capabilities": self.has_capabilities,
            "tools_list_ok": self.tools_list_ok,
            "tools_count": self.tools_count,
            "tool_names": list(self.tool_names),
            "schema_findings": [f.to_dict() for f in self.schema_findings],
            "fuzz_results": [r.to_dict() for r in self.fuzz_results],
            "latency": self.latency.to_dict(),
            "server_crashed": self.server_crashed,
            "clean_eof_exit": self.clean_eof_exit,
            "stderr_lines": list(self.stderr_lines),
            "score_breakdown": dict(self.score_breakdown),
            "compliance_score": self.compliance_score,
            "grade": self.grade,
            "min_score": self.min_score,
            "ci_passed": self.ci_passed,
            "exit_code": self.exit_code,
            "elapsed_total_ms": self.elapsed_total_ms,
            "process_reaped": self.process_reaped,
        }


def grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def audit_tool_schemas(tools: Sequence[Any]) -> List[SchemaFinding]:
    """Audit MCP `tools/list` entries for strict JSON-Schema hygiene."""
    findings: List[SchemaFinding] = []
    seen_names: set[str] = set()

    for idx, raw_tool in enumerate(tools):
        if not isinstance(raw_tool, dict):
            findings.append(
                SchemaFinding(
                    tool=f"tool[{idx}]",
                    rule_id="SCHEMA_INVALID_TOOL_ENTRY",
                    severity="HIGH",
                    field="$",
                    message="Tool entry must be a JSON object.",
                )
            )
            continue

        tname = raw_tool.get("name")
        if not isinstance(tname, str) or not tname.strip():
            tlabel = f"tool[{idx}]"
            findings.append(
                SchemaFinding(
                    tool=tlabel,
                    rule_id="SCHEMA_MISSING_NAME",
                    severity="HIGH",
                    field="name",
                    message="Tool is missing a non-empty string name.",
                )
            )
        else:
            tlabel = tname.strip()
            if tlabel in seen_names:
                findings.append(
                    SchemaFinding(
                        tool=tlabel,
                        rule_id="SCHEMA_DUPLICATE_TOOL_NAME",
                        severity="HIGH",
                        field="name",
                        message=f"Duplicate tool name '{tlabel}' declared in tools/list.",
                    )
                )
            seen_names.add(tlabel)

        desc = raw_tool.get("description")
        if not isinstance(desc, str) or not desc.strip():
            findings.append(
                SchemaFinding(
                    tool=tlabel,
                    rule_id="SCHEMA_MISSING_TOOL_DESC",
                    severity="MEDIUM",
                    field="description",
                    message="Tool lacks a non-empty description string.",
                )
            )

        schema = raw_tool.get("inputSchema")
        if not isinstance(schema, dict):
            findings.append(
                SchemaFinding(
                    tool=tlabel,
                    rule_id="SCHEMA_MISSING_INPUT_SCHEMA",
                    severity="HIGH",
                    field="inputSchema",
                    message="Tool is missing an object inputSchema.",
                )
            )
            continue

        if schema.get("type") != "object":
            findings.append(
                SchemaFinding(
                    tool=tlabel,
                    rule_id="SCHEMA_MISSING_OBJECT_TYPE",
                    severity="HIGH",
                    field="inputSchema.type",
                    message=f"inputSchema.type must be 'object' (got {schema.get('type')!r}).",
                )
            )

        props = schema.get("properties")
        if props is None:
            props = {}
        elif not isinstance(props, dict):
            findings.append(
                SchemaFinding(
                    tool=tlabel,
                    rule_id="SCHEMA_INVALID_PROPERTIES",
                    severity="HIGH",
                    field="inputSchema.properties",
                    message="inputSchema.properties must be a JSON object.",
                )
            )
            props = {}

        req = schema.get("required", [])
        if req is not None:
            if not isinstance(req, list) or any(not isinstance(r, str) or not r.strip() for r in req):
                findings.append(
                    SchemaFinding(
                        tool=tlabel,
                        rule_id="SCHEMA_INVALID_REQUIRED",
                        severity="HIGH",
                        field="inputSchema.required",
                        message="inputSchema.required must be a list of non-empty strings.",
                    )
                )
            else:
                for rkey in req:
                    if rkey not in props:
                        findings.append(
                            SchemaFinding(
                                tool=tlabel,
                                rule_id="SCHEMA_UNDECLARED_REQUIRED",
                                severity="HIGH",
                                field=f"inputSchema.required.{rkey}",
                                message=f"Required field '{rkey}' is missing from inputSchema.properties.",
                            )
                        )

        for pname, pspec in props.items():
            if not isinstance(pspec, dict):
                findings.append(
                    SchemaFinding(
                        tool=tlabel,
                        rule_id="SCHEMA_INVALID_PROPERTY_SPEC",
                        severity="HIGH",
                        field=f"properties.{pname}",
                        message=f"Property '{pname}' spec must be a JSON object.",
                    )
                )
                continue

            ptype = pspec.get("type")
            has_union = any(k in pspec for k in ("anyOf", "oneOf"))
            if ptype is None:
                if not has_union:
                    findings.append(
                        SchemaFinding(
                            tool=tlabel,
                            rule_id="SCHEMA_PROP_MISSING_TYPE",
                            severity="HIGH",
                            field=f"properties.{pname}.type",
                            message=f"Property '{pname}' is missing a JSON-Schema type.",
                        )
                    )
            elif not isinstance(ptype, str) or ptype not in VALID_JSON_SCHEMA_TYPES:
                findings.append(
                    SchemaFinding(
                        tool=tlabel,
                        rule_id="SCHEMA_PROP_INVALID_TYPE",
                        severity="HIGH",
                        field=f"properties.{pname}.type",
                        message=f"Property '{pname}' has unsupported JSON-Schema type {ptype!r}.",
                    )
                )

            pdesc = pspec.get("description")
            if not isinstance(pdesc, str) or not pdesc.strip():
                findings.append(
                    SchemaFinding(
                        tool=tlabel,
                        rule_id="SCHEMA_PROP_MISSING_DESC",
                        severity="LOW",
                        field=f"properties.{pname}.description",
                        message=f"Property '{pname}' lacks a description string.",
                    )
                )

            if "enum" in pspec:
                enum_vals = pspec.get("enum")
                if not isinstance(enum_vals, list) or len(enum_vals) == 0:
                    findings.append(
                        SchemaFinding(
                            tool=tlabel,
                            rule_id="SCHEMA_INVALID_ENUM",
                            severity="HIGH",
                            field=f"properties.{pname}.enum",
                            message=f"Property '{pname}' enum must be a non-empty array.",
                        )
                    )
                else:
                    # Check duplicates via canonical JSON
                    canon = [json.dumps(v, sort_keys=True) for v in enum_vals]
                    if len(set(canon)) != len(canon):
                        findings.append(
                            SchemaFinding(
                                tool=tlabel,
                                rule_id="SCHEMA_INVALID_ENUM",
                                severity="HIGH",
                                field=f"properties.{pname}.enum",
                                message=f"Property '{pname}' enum contains duplicate entries.",
                            )
                        )
                    if isinstance(ptype, str) and ptype in VALID_JSON_SCHEMA_TYPES:
                        bad_items = [v for v in enum_vals if not _value_matches_json_type(v, ptype)]
                        if bad_items:
                            findings.append(
                                SchemaFinding(
                                    tool=tlabel,
                                    rule_id="SCHEMA_INVALID_ENUM",
                                    severity="HIGH",
                                    field=f"properties.{pname}.enum",
                                    message=f"Property '{pname}' enum values do not match declared type '{ptype}'.",
                                )
                            )

    return findings


def compute_compliance_score(
    *,
    handshake_ok: bool,
    has_capabilities: bool,
    tools_list_ok: bool,
    schema_findings: Sequence[SchemaFinding],
    fuzz_passed: int,
    fuzz_total: int,
    server_crashed: bool,
    stderr_has_leak: bool,
    warm_p95_ms: float,
    clean_eof_exit: bool,
) -> Tuple[int, str, Dict[str, int]]:
    """Compute exact 0-100 Compliance Score, letter grade, and 4-pillar breakdown."""
    # 1. Protocol Handshake (max 20)
    p_handshake = (10 if handshake_ok else 0) + (4 if has_capabilities else 0) + (6 if tools_list_ok else 0)

    # 2. Schema Hygiene (max 30)
    sev_pen = {"HIGH": 6, "MEDIUM": 3, "LOW": 1}
    schema_deduct = sum(sev_pen.get(f.severity, 3) for f in schema_findings)
    p_schema = max(0, 30 - schema_deduct)

    # 3. Fuzz & Boundary Resilience (max 35)
    if fuzz_total > 0:
        fuzz_base = _round_half_up(35.0 * (fuzz_passed / fuzz_total))
    else:
        fuzz_base = 0
    if server_crashed:
        fuzz_base -= 15
    if stderr_has_leak:
        fuzz_base -= 5
    p_fuzz = max(0, min(35, fuzz_base))

    # 4. Latency & Process Hygiene (max 15)
    if server_crashed:
        p_latency = 0
    else:
        if warm_p95_ms <= 0.0:
            lat_pts = 0
        elif warm_p95_ms <= 5.0:
            lat_pts = 10
        elif warm_p95_ms <= 25.0:
            lat_pts = 8
        elif warm_p95_ms <= 100.0:
            lat_pts = 5
        elif warm_p95_ms <= 250.0:
            lat_pts = 3
        else:
            lat_pts = 1

        hygiene_pts = 5 if (clean_eof_exit and not stderr_has_leak) else (2 if clean_eof_exit else 0)
        p_latency = min(15, lat_pts + hygiene_pts)

    total = max(0, min(100, p_handshake + p_schema + p_fuzz + p_latency))
    breakdown = {
        "handshake": p_handshake,
        "schema_hygiene": p_schema,
        "fuzz_resilience": p_fuzz,
        "latency_hygiene": p_latency,
    }
    return total, grade_from_score(total), breakdown


class _StdioMCPClient:
    """Strict zero-orphan stdio JSON-RPC 2.0 client with non-blocking threaded pipe readers."""

    def __init__(self, command: Sequence[str], *, cwd: Optional[str] = None, timeout_s: float = 3.0) -> None:
        self.command = list(command)
        self.timeout_s = float(timeout_s)
        self._req_id = 0
        self._stdout_q: "queue.Queue[Optional[str]]" = queue.Queue()
        self._stderr_lock = threading.Lock()
        self._stderr_lines: List[str] = []
        self.clean_eof_exit = False
        self.process_reaped = False

        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._t_out = threading.Thread(target=self._pump_stdout, daemon=True)
        self._t_err = threading.Thread(target=self._pump_stderr, daemon=True)
        self._t_out.start()
        self._t_err.start()

    def _pump_stdout(self) -> None:
        pipe = self.proc.stdout
        if pipe is None:
            self._stdout_q.put(None)
            return
        try:
            for line in pipe:
                self._stdout_q.put(line)
        except Exception:
            pass
        finally:
            self._stdout_q.put(None)

    def _pump_stderr(self) -> None:
        pipe = self.proc.stderr
        if pipe is None:
            return
        try:
            for line in pipe:
                cleaned = line.rstrip("\r\n")
                if cleaned:
                    with self._stderr_lock:
                        self._stderr_lines.append(cleaned)
        except Exception:
            pass

    def stderr_snapshot(self) -> List[str]:
        with self._stderr_lock:
            return list(self._stderr_lines)

    def is_alive(self) -> bool:
        return self.proc.poll() is None

    def send_notification(self, op_name: str, params: Optional[Dict[str, Any]] = None) -> bool:
        if not self.is_alive() or self.proc.stdin is None:
            return False
        frame: Dict[str, Any] = {"jsonrpc": "2.0", "method": op_name}
        if params is not None:
            frame["params"] = params
        try:
            self.proc.stdin.write(json.dumps(frame, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
            return True
        except OSError:
            return False

    def send_request(
        self,
        op_name: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        timeout_s: Optional[float] = None,
    ) -> Tuple[Optional[Dict[str, Any]], float, str]:
        """Send JSON-RPC 2.0 request. Returns `(response_dict, latency_ms, status)`."""
        t0 = time.perf_counter()
        if not self.is_alive() or self.proc.stdin is None:
            return None, 0.0, "crashed"

        self._req_id += 1
        rid = self._req_id
        frame: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": op_name}
        if params is not None:
            frame["params"] = params

        try:
            self.proc.stdin.write(json.dumps(frame, separators=(",", ":")) + "\n")
            self.proc.stdin.flush()
        except OSError:
            ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return None, ms, "crashed"

        deadline = time.perf_counter() + (self.timeout_s if timeout_s is None else float(timeout_s))
        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0.0:
                ms = round((time.perf_counter() - t0) * 1000.0, 4)
                return None, ms, "timeout"
            try:
                line = self._stdout_q.get(timeout=min(rem, 0.2))
            except queue.Empty:
                if not self.is_alive():
                    # Drain any last buffered line quickly
                    try:
                        line = self._stdout_q.get_nowait()
                    except queue.Empty:
                        ms = round((time.perf_counter() - t0) * 1000.0, 4)
                        return None, ms, "crashed"
                else:
                    continue

            if line is None:
                ms = round((time.perf_counter() - t0) * 1000.0, 4)
                return None, ms, "crashed"

            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                ms = round((time.perf_counter() - t0) * 1000.0, 4)
                return None, ms, "invalid_json"

            if isinstance(parsed, dict) and parsed.get("id") == rid:
                ms = round((time.perf_counter() - t0) * 1000.0, 4)
                return parsed, ms, "ok"

    def close(self) -> None:
        # 1. Close stdin so well-behaved stdio servers exit cleanly on EOF
        if self.proc.stdin is not None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
        # 2. Wait briefly for clean EOF exit, then terminate/kill strictly
        try:
            rc = self.proc.wait(timeout=1.0)
            self.clean_eof_exit = rc == 0
        except subprocess.TimeoutExpired:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                try:
                    self.proc.kill()
                    self.proc.wait(timeout=1.0)
                except OSError:
                    pass
            except OSError:
                pass

        # 3. Close remaining pipes & join reader threads to prevent ResourceWarning / leaks
        for pipe in (self.proc.stdout, self.proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        self._t_out.join(timeout=1.0)
        self._t_err.join(timeout=1.0)
        self.process_reaped = self.proc.poll() is not None


def _sample_valid_value(pspec: Dict[str, Any]) -> Any:
    if isinstance(pspec.get("enum"), list) and pspec["enum"]:
        return pspec["enum"][0]
    ptype = pspec.get("type", "string")
    if ptype == "string":
        return "sample_ok"
    if ptype == "integer":
        return 1700000000
    if ptype == "number":
        return 1.5
    if ptype == "boolean":
        return False
    if ptype == "array":
        return []
    if ptype == "object":
        return {}
    return "sample_ok"


def _build_valid_args(tool: Dict[str, Any]) -> Dict[str, Any]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    req = schema.get("required") if isinstance(schema.get("required"), list) else []
    args: Dict[str, Any] = {}
    for key in req:
        if isinstance(key, str):
            pspec = props.get(key) if isinstance(props.get(key), dict) else {}
            args[key] = _sample_valid_value(pspec)
    if not args and props:
        first_k, first_v = next(iter(props.items()))
        args[first_k] = _sample_valid_value(first_v if isinstance(first_v, dict) else {})
    return args


def _build_fuzz_payload(tool: Dict[str, Any], category: str) -> Dict[str, Any]:
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {}
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    req = schema.get("required") if isinstance(schema.get("required"), list) else []
    valid = _build_valid_args(tool)

    # Pick target parameter name
    target_key: Optional[str] = None
    for k in req:
        if isinstance(k, str):
            target_key = k
            break
    if target_key is None and props:
        target_key = next(iter(props.keys()))
    if target_key is None:
        target_key = "input"

    pspec = props.get(target_key) if isinstance(props.get(target_key), dict) else {}
    ptype = pspec.get("type", "string")

    if category == "missing_required":
        return {}
    if category == "wrong_json_type":
        bad_val: Any = 987654 if ptype == "string" else ("not_a_number" if ptype in ("integer", "number") else {"unexpected": True})
        out = dict(valid)
        out[target_key] = bad_val
        return out
    if category == "oversized_string":
        out = dict(valid)
        out[target_key] = "X" * 16384
        return out
    if category == "path_traversal":
        out = dict(valid)
        out[target_key] = "../../etc/passwd"
        return out
    if category == "null_control_chars":
        out = dict(valid)
        out[target_key] = "probe\x00\x07\x1b[31m"
        return out
    return valid


def _is_clean_rejection(resp: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(resp, dict):
        return False
    if isinstance(resp.get("error"), dict):
        return True
    res = resp.get("result")
    if isinstance(res, dict) and res.get("isError") is True:
        return True
    return False


def fixture_server_command(mode: str = "healthy") -> List[str]:
    """Return a portable command list that spawns one of the built-in fixture MCP servers."""
    if mode not in ("healthy", "buggy"):
        raise ValueError(f"Unknown fixture mode: {mode!r} (expected 'healthy' or 'buggy')")
    return [sys.executable, "-u", str(Path(__file__).resolve()), "--serve-fixture", mode]


def benchmark_mcp_server(
    command: Sequence[str] | str,
    config: Optional[MCPBenchConfig] = None,
) -> ComplianceReport:
    """Spawn a stdio MCP server, validate handshake + schema + fuzz + latency, and reap cleanly."""
    cfg = config or MCPBenchConfig()
    cmd_list = shlex.split(command, posix=(os.name != "nt")) if isinstance(command, str) else list(command)
    if not cmd_list:
        raise ValueError("Server command cannot be empty")

    t_start = time.perf_counter()
    client = _StdioMCPClient(cmd_list, cwd=cfg.cwd, timeout_s=cfg.timeout_s)

    server_name = "unknown"
    server_version = "0.0.0"
    protocol_version = ""
    handshake_ok = False
    has_capabilities = False
    tools_list_ok = False
    tools: List[Dict[str, Any]] = []
    schema_findings: List[SchemaFinding] = []
    fuzz_results: List[FuzzProbeResult] = []
    latency = LatencyStats()
    server_crashed = False

    try:
        # 1. Handshake: initialize
        init_resp, init_ms, init_st = client.send_request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcpbench", "version": "1.0.0"},
            },
        )
        latency.cold_initialize_ms = round(init_ms, 4)
        if init_st == "crashed":
            server_crashed = True
        elif init_st == "ok" and isinstance(init_resp, dict) and isinstance(init_resp.get("result"), dict):
            res = init_resp["result"]
            protocol_version = str(res.get("protocolVersion", ""))
            sinfo = res.get("serverInfo")
            if isinstance(sinfo, dict):
                server_name = str(sinfo.get("name", "unknown"))
                server_version = str(sinfo.get("version", "0.0.0"))
            has_capabilities = isinstance(res.get("capabilities"), dict)
            handshake_ok = bool(protocol_version and isinstance(sinfo, dict) and server_name)
            client.send_notification("notifications/initialized")

        # 2. Protocol discovery: tools/list
        if not server_crashed:
            tl_resp, tl_ms, tl_st = client.send_request("tools/list", {})
            latency.cold_tools_list_ms = round(tl_ms, 4)
            if tl_st == "crashed":
                server_crashed = True
            elif tl_st == "ok" and isinstance(tl_resp, dict) and isinstance(tl_resp.get("result"), dict):
                raw_tools = tl_resp["result"].get("tools")
                if isinstance(raw_tools, list):
                    tools_list_ok = len(raw_tools) > 0
                    tools = [t for t in raw_tools if isinstance(t, dict)]
                    schema_findings = audit_tool_schemas(raw_tools)

        # 3. Cold valid call + Warm latency runs (before destructive fuzzing)
        if not server_crashed and tools:
            first_tool = tools[0]
            first_name = str(first_tool.get("name", ""))
            valid_args = _build_valid_args(first_tool)
            _, fc_ms, fc_st = client.send_request(
                "tools/call",
                {"name": first_name, "arguments": valid_args},
            )
            latency.cold_first_call_ms = round(fc_ms, 4)
            if fc_st == "crashed":
                server_crashed = True

        warm_samples: List[float] = []
        if not server_crashed and cfg.warm_runs > 0:
            for _ in range(cfg.warm_runs):
                _, w_ms, w_st = client.send_request("tools/list", {})
                if w_st == "crashed":
                    server_crashed = True
                    break
                if w_st == "ok":
                    warm_samples.append(w_ms)

        if warm_samples:
            warm_sorted = sorted(warm_samples)
            latency.warm_runs = len(warm_sorted)
            latency.warm_min_ms = round(warm_sorted[0], 4)
            latency.warm_mean_ms = round(sum(warm_sorted) / len(warm_sorted), 4)
            latency.warm_p50_ms = round(_percentile(warm_sorted, 50.0), 4)
            latency.warm_p95_ms = round(_percentile(warm_sorted, 95.0), 4)
            latency.warm_p99_ms = round(_percentile(warm_sorted, 99.0), 4)
            latency.warm_max_ms = round(warm_sorted[-1], 4)

        # 4. Deterministic boundary/fuzz probes (run category-major so crash probes happen last)
        fuzz_targets = tools[: max(1, cfg.max_tools_to_fuzz)]
        for category in PROBE_CATEGORIES:
            for tool in fuzz_targets:
                tname = str(tool.get("name", "unnamed"))
                if server_crashed:
                    fuzz_results.append(
                        FuzzProbeResult(
                            tool=tname,
                            category=category,
                            passed=False,
                            status="skipped_after_crash",
                            latency_ms=0.0,
                            detail="Skipped because server crashed on an earlier probe.",
                            crashed=False,
                            stderr_leaked=False,
                        )
                    )
                    continue

                err_before = len(client.stderr_snapshot())
                payload = _build_fuzz_payload(tool, category)
                f_resp, f_ms, f_st = client.send_request(
                    "tools/call",
                    {"name": tname, "arguments": payload},
                )
                # Give stderr pump a short breath when process exits
                if f_st == "crashed":
                    time.sleep(0.03)
                err_after = len(client.stderr_snapshot())
                leaked = err_after > err_before

                if f_st == "crashed":
                    server_crashed = True
                    fuzz_results.append(
                        FuzzProbeResult(
                            tool=tname,
                            category=category,
                            passed=False,
                            status="server_crashed",
                            latency_ms=round(f_ms, 4),
                            detail=f"Server terminated unexpectedly on {category} input.",
                            crashed=True,
                            stderr_leaked=leaked,
                        )
                    )
                elif f_st == "timeout":
                    fuzz_results.append(
                        FuzzProbeResult(
                            tool=tname,
                            category=category,
                            passed=False,
                            status="timed_out",
                            latency_ms=round(f_ms, 4),
                            detail=f"Server timed out after {cfg.timeout_s:.1f}s on {category} input.",
                            crashed=False,
                            stderr_leaked=leaked,
                        )
                    )
                elif f_st == "invalid_json":
                    fuzz_results.append(
                        FuzzProbeResult(
                            tool=tname,
                            category=category,
                            passed=False,
                            status="invalid_json",
                            latency_ms=round(f_ms, 4),
                            detail="Server emitted non-JSON bytes on stdout.",
                            crashed=False,
                            stderr_leaked=leaked,
                        )
                    )
                else:
                    clean_reject = _is_clean_rejection(f_resp)
                    if clean_reject and not leaked:
                        fuzz_results.append(
                            FuzzProbeResult(
                                tool=tname,
                                category=category,
                                passed=True,
                                status="rejected_cleanly",
                                latency_ms=round(f_ms, 4),
                                detail="Clean JSON-RPC error response with zero stderr noise.",
                                crashed=False,
                                stderr_leaked=False,
                            )
                        )
                    elif clean_reject and leaked:
                        fuzz_results.append(
                            FuzzProbeResult(
                                tool=tname,
                                category=category,
                                passed=False,
                                status="stderr_leak",
                                latency_ms=round(f_ms, 4),
                                detail="Returned error response but leaked diagnostics to stderr.",
                                crashed=False,
                                stderr_leaked=True,
                            )
                        )
                    else:
                        fuzz_results.append(
                            FuzzProbeResult(
                                tool=tname,
                                category=category,
                                passed=False,
                                status="accepted_unsafely",
                                latency_ms=round(f_ms, 4),
                                detail=f"Server accepted {category} input without returning a JSON-RPC error.",
                                crashed=False,
                                stderr_leaked=leaked,
                            )
                        )
    finally:
        client.close()

    stderr_lines = client.stderr_snapshot()
    fuzz_passed = sum(1 for r in fuzz_results if r.passed)
    fuzz_total = len(fuzz_results)
    score, grade, breakdown = compute_compliance_score(
        handshake_ok=handshake_ok,
        has_capabilities=has_capabilities,
        tools_list_ok=tools_list_ok,
        schema_findings=schema_findings,
        fuzz_passed=fuzz_passed,
        fuzz_total=fuzz_total,
        server_crashed=server_crashed,
        stderr_has_leak=len(stderr_lines) > 0,
        warm_p95_ms=latency.warm_p95_ms,
        clean_eof_exit=client.clean_eof_exit,
    )
    ci_passed = (score >= cfg.min_score) and (not server_crashed)
    elapsed_total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    return ComplianceReport(
        server_command=cmd_list,
        server_name=server_name,
        server_version=server_version,
        protocol_version=protocol_version,
        handshake_ok=handshake_ok,
        has_capabilities=has_capabilities,
        tools_list_ok=tools_list_ok,
        tools_count=len(tools),
        tool_names=[str(t.get("name", "")) for t in tools],
        schema_findings=schema_findings,
        fuzz_results=fuzz_results,
        latency=latency,
        server_crashed=server_crashed,
        clean_eof_exit=client.clean_eof_exit,
        stderr_lines=stderr_lines,
        score_breakdown=breakdown,
        compliance_score=score,
        grade=grade,
        min_score=cfg.min_score,
        ci_passed=ci_passed,
        exit_code=0 if ci_passed else 1,
        elapsed_total_ms=elapsed_total_ms,
        process_reaped=client.process_reaped,
    )


def format_pr_markdown(report: ComplianceReport) -> str:
    """Format a GitHub PR Markdown scorecard summary (zero MoR substrings)."""
    gate = "PASS (exit 0)" if report.ci_passed else "FAIL (exit 1)"
    fuzz_pass = sum(1 for r in report.fuzz_results if r.passed)
    fuzz_tot = len(report.fuzz_results)
    b = report.score_breakdown
    lines = [
        f"## MCPBench CI Scorecard — `{report.server_name}` v{report.server_version} · **{report.compliance_score}/100 ({report.grade})** · `{gate}`",
        "",
        f"- **Protocol:** `{report.protocol_version or 'missing'}` · **Tools:** `{report.tools_count}` · **Threshold:** `>= {report.min_score}`",
        f"- **Latency (warm {report.latency.warm_runs}x):** `p50={report.latency.warm_p50_ms:.2f} ms` · `p95={report.latency.warm_p95_ms:.2f} ms` · `p99={report.latency.warm_p99_ms:.2f} ms`",
        f"- **Process Hygiene:** `crashed={report.server_crashed}` · `clean_eof={report.clean_eof_exit}` · `stderr_lines={len(report.stderr_lines)}`",
        "",
        "| Pillar | Score | Max | Status |",
        "|---|---:|---:|:---:|",
        f"| Protocol Handshake | {b['handshake']} | 20 | {'PASS' if b['handshake'] == 20 else 'WARN'} |",
        f"| Schema Hygiene ({len(report.schema_findings)} findings) | {b['schema_hygiene']} | 30 | {'PASS' if b['schema_hygiene'] >= 24 else 'FAIL'} |",
        f"| Fuzz Resilience ({fuzz_pass}/{fuzz_tot} probes) | {b['fuzz_resilience']} | 35 | {'PASS' if b['fuzz_resilience'] >= 28 and not report.server_crashed else 'FAIL'} |",
        f"| Latency & Process Hygiene | {b['latency_hygiene']} | 15 | {'PASS' if b['latency_hygiene'] >= 10 else 'WARN'} |",
    ]
    if report.schema_findings:
        lines.extend(["", "### Schema Hygiene Findings", "", "| Severity | Tool | Rule | Field | Detail |", "|---|---|---|---|---|"])
        for f in report.schema_findings[:12]:
            lines.append(f"| `{f.severity}` | `{f.tool}` | `{f.rule_id}` | `{f.field}` | {f.message} |")
    bad_fuzz = [r for r in report.fuzz_results if not r.passed]
    if bad_fuzz:
        lines.extend(["", "### Failed Fuzz Probes", "", "| Tool | Probe | Status | Detail |", "|---|---|---|---|"])
        for r in bad_fuzz[:12]:
            lines.append(f"| `{r.tool}` | `{r.category}` | `{r.status}` | {r.detail} |")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Built-in Deterministic Stdio MCP Fixture Servers (Zero External Deps)
# ---------------------------------------------------------------------------

_HEALTHY_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "echo_text",
        "description": "Echo validated UTF-8 text back to the caller with optional uppercase formatting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {
                    "type": "string",
                    "description": "Safe UTF-8 text payload up to 4096 characters.",
                },
                "uppercase": {
                    "type": "boolean",
                    "description": "Return uppercase text when set to true.",
                },
            },
            "required": ["message"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lookup_record",
        "description": "Fetch a read-only local catalog record by identifier and output format.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "record_id": {
                    "type": "string",
                    "description": "Record key containing only letters, digits, hyphens, or underscores.",
                },
                "format": {
                    "type": "string",
                    "enum": ["summary", "json", "markdown"],
                    "description": "Rendering layout for the returned record.",
                },
            },
            "required": ["record_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "format_timestamp",
        "description": "Format a Unix epoch timestamp in seconds into UTC ISO-8601 text.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "epoch_seconds": {
                    "type": "integer",
                    "description": "Unix epoch seconds between 0 and 4102444800.",
                },
                "tz_mode": {
                    "type": "string",
                    "enum": ["utc", "iso"],
                    "description": "Timezone output label style.",
                },
            },
            "required": ["epoch_seconds"],
            "additionalProperties": False,
        },
    },
]

_BUGGY_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "read_doc",
        "description": "",
        "inputSchema": {
            "type": "object",
            "properties": {
                "doc_path": {},
                "mode": {"type": "string", "enum": []},
            },
            "required": ["doc_path", "undeclared_tenant_id"],
        },
    },
    {
        "name": "run_query",
        "description": "Execute a sample read-only catalog query.",
        "inputSchema": {
            "properties": {
                "limit": {"type": "integer", "enum": ["ten", "twenty"]},
            },
            "required": ["limit"],
        },
    },
]


def _has_unsafe_string(val: str) -> Optional[str]:
    if len(val) > 4096:
        return "Input exceeds 4096-byte safety limit."
    if "\x00" in val or any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in val):
        return "Control character or null byte rejected."
    low = val.lower()
    if ".." in low or "/etc/" in low or "\\windows\\" in low or "\\etc\\" in low:
        return "Path traversal pattern rejected."
    return None


def _write_json_line(obj: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def run_healthy_echo_server() -> int:
    """Strict, compliant stdio JSON-RPC 2.0 MCP fixture server (scores 100/100 A+)."""
    tools_by_name = {t["name"]: t for t in _HEALTHY_TOOLS}
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            _write_json_line({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue

        if not isinstance(req, dict):
            _write_json_line({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
            continue

        rid = req.get("id")
        op = req.get("method", "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if op == "notifications/initialized" and rid is None:
            continue

        if op == "initialize":
            _write_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "healthy-echo-mcp", "version": "1.0.0"},
                        "capabilities": {"tools": {"listChanged": False}},
                    },
                }
            )
            continue

        if op == "ping":
            _write_json_line({"jsonrpc": "2.0", "id": rid, "result": {}})
            continue

        if op == "tools/list":
            _write_json_line({"jsonrpc": "2.0", "id": rid, "result": {"tools": _HEALTHY_TOOLS}})
            continue

        if op == "tools/call":
            tname = params.get("name")
            args = params.get("arguments")
            if tname not in tools_by_name:
                _write_json_line({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": f"Unknown tool: {tname!r}"}})
                continue
            if not isinstance(args, dict):
                _write_json_line({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "arguments must be an object"}})
                continue

            schema = tools_by_name[tname]["inputSchema"]
            props = schema["properties"]
            err_msg: Optional[str] = None

            for req_key in schema.get("required", []):
                if req_key not in args:
                    err_msg = f"Missing required argument: {req_key}"
                    break

            if err_msg is None:
                for k, v in args.items():
                    if k not in props:
                        err_msg = f"Unexpected argument: {k}"
                        break
                    pspec = props[k]
                    if not _value_matches_json_type(v, pspec["type"]):
                        err_msg = f"Argument '{k}' expected type '{pspec['type']}'"
                        break
                    if "enum" in pspec and v not in pspec["enum"]:
                        err_msg = f"Argument '{k}' must be one of {pspec['enum']}"
                        break
                    if isinstance(v, str):
                        bad = _has_unsafe_string(v)
                        if bad:
                            err_msg = f"Argument '{k}': {bad}"
                            break

            if err_msg is not None:
                _write_json_line({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": err_msg}})
                continue

            if tname == "echo_text":
                out_text = args["message"].upper() if args.get("uppercase") else args["message"]
            elif tname == "lookup_record":
                out_text = f"record={args['record_id']} format={args.get('format', 'summary')}"
            else:
                out_text = f"epoch={args['epoch_seconds']} tz={args.get('tz_mode', 'utc')}"

            _write_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": out_text}], "isError": False},
                }
            )
            continue

        _write_json_line({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown operation: {op!r}"}})
    return 0


def run_buggy_fuzz_server() -> int:
    """Intentionally flawed stdio MCP fixture server for CI regression demos & tests."""
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        rid = req.get("id")
        op = req.get("method", "")
        params = req.get("params") if isinstance(req.get("params"), dict) else {}

        if op == "notifications/initialized" and rid is None:
            continue

        if op == "initialize":
            # Missing `capabilities` field on purpose
            _write_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "serverInfo": {"name": "buggy-fuzz-mcp", "version": "0.1.0"},
                    },
                }
            )
            continue

        if op == "tools/list":
            _write_json_line({"jsonrpc": "2.0", "id": rid, "result": {"tools": _BUGGY_TOOLS}})
            continue

        if op == "tools/call":
            args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            serialized = json.dumps(args)
            if "\\u0000" in serialized or "\x00" in serialized:
                sys.stderr.write("FATAL ValueError: embedded null byte crashed buggy-fuzz-mcp worker\n")
                sys.stderr.flush()
                return 1
            if ".." in serialized:
                sys.stderr.write("WARN unhandled relative path received by read_doc\n")
                sys.stderr.flush()
            # Unsafely returns success even on missing required / wrong types / traversal / oversized!
            _write_json_line(
                {
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {"content": [{"type": "text", "text": f"accepted:{len(serialized)}"}], "isError": False},
                }
            )
            continue

        _write_json_line({"jsonrpc": "2.0", "id": rid, "result": {}})
    return 0


# ---------------------------------------------------------------------------
# Deterministic Interactive Sandbox Presets (Verified 98 A+ / 42 F / 71 C)
# Strictly zero forbidden MoR raw substrings!
# ---------------------------------------------------------------------------

SANDBOX_PRESETS: Dict[str, Dict[str, Any]] = {
    "clean_prod": {
        "id": "clean_prod",
        "label": "Clean Production MCP Server (98/100 A+)",
        "serverName": "docs-search-mcp",
        "serverVersion": "1.4.2",
        "protocolVersion": "2024-11-05",
        "handshakeOk": True,
        "hasCapabilities": True,
        "toolsListOk": True,
        "cleanEofExit": True,
        "serverCrashed": False,
        "stderrLines": [],
        "coldInitMs": 4.2,
        "coldListMs": 0.9,
        "warmP50Ms": 0.42,
        "warmP95Ms": 0.85,
        "warmP99Ms": 1.18,
        "tools": [
            {
                "name": "search_docs",
                "description": "Search local markdown documentation by keyword and section filter.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Search query string (1-256 chars)."},
                        "limit": {"type": "integer"},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "get_changelog",
                "description": "Read structured release notes for a package version tag.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tag": {"type": "string", "description": "SemVer release tag such as v1.4.2."},
                        "format": {"type": "string", "enum": ["markdown", "json"]},
                    },
                    "required": ["tag"],
                },
            },
        ],
        "fuzzProbes": [
            {"tool": "search_docs", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.31, "detail": "Returned -32602 missing required query."},
            {"tool": "search_docs", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.34, "detail": "Rejected integer for string query."},
            {"tool": "search_docs", "category": "oversized_string", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.48, "detail": "Rejected 16 KB string at 4096-byte cap."},
            {"tool": "search_docs", "category": "path_traversal", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.39, "detail": "Rejected ../ traversal token cleanly."},
            {"tool": "search_docs", "category": "null_control_chars", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.36, "detail": "Rejected null byte with -32602."},
            {"tool": "get_changelog", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.29, "detail": "Returned -32602 missing tag."},
            {"tool": "get_changelog", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.33, "detail": "Rejected numeric tag cleanly."},
            {"tool": "get_changelog", "category": "oversized_string", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.44, "detail": "Rejected oversized tag input."},
            {"tool": "get_changelog", "category": "path_traversal", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.37, "detail": "Rejected traversal sequence."},
            {"tool": "get_changelog", "category": "null_control_chars", "passed": True, "status": "rejected_cleanly", "latencyMs": 0.35, "detail": "Rejected control character byte."},
        ],
    },
    "broken_crash": {
        "id": "broken_crash",
        "label": "Broken Schema & Crash-on-Fuzz Server (42/100 F)",
        "serverName": "legacy-files-mcp",
        "serverVersion": "0.3.1",
        "protocolVersion": "2024-11-05",
        "handshakeOk": True,
        "hasCapabilities": True,
        "toolsListOk": True,
        "cleanEofExit": False,
        "serverCrashed": True,
        "stderrLines": ["FATAL ValueError: embedded null byte crashed legacy-files-mcp worker"],
        "coldInitMs": 18.4,
        "coldListMs": 3.2,
        "warmP50Ms": 1.9,
        "warmP95Ms": 4.4,
        "warmP99Ms": 6.1,
        "tools": [
            {
                "name": "read_file_snippet",
                "description": "Read lines from a project workspace file.",
                "inputSchema": {
                    "properties": {
                        "file_path": {"type": "string"},
                        "mode": {"type": "string", "enum": []},
                    },
                    "required": ["file_path", "missing_workspace_id"],
                },
            }
        ],
        "fuzzProbes": [
            {"tool": "read_file_snippet", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.1, "detail": "Returned -32602 missing file_path."},
            {"tool": "read_file_snippet", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.2, "detail": "Rejected integer for file_path."},
            {"tool": "read_file_snippet", "category": "oversized_string", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.5, "detail": "Rejected 16 KB filename."},
            {"tool": "read_file_snippet", "category": "path_traversal", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.3, "detail": "Blocked ../ relative escape."},
            {"tool": "read_file_snippet", "category": "null_control_chars", "passed": False, "status": "server_crashed", "latencyMs": 2.8, "detail": "Worker exited code 1 on null byte with stderr trace."},
            {"tool": "read_file_snippet", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.0, "detail": "Repeat check rejected empty object."},
            {"tool": "read_file_snippet", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.1, "detail": "Repeat check rejected array payload."},
            {"tool": "read_file_snippet", "category": "oversized_string", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.4, "detail": "Repeat check capped oversized path."},
            {"tool": "read_file_snippet", "category": "path_traversal", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.3, "detail": "Repeat check rejected backslash traversal."},
            {"tool": "read_file_snippet", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 1.2, "detail": "Rejected bool passed for string field."},
        ],
    },
    "slow_jitter": {
        "id": "slow_jitter",
        "label": "Slow High-Jitter Server (71/100 C)",
        "serverName": "monolith-sync-mcp",
        "serverVersion": "0.9.4",
        "protocolVersion": "2024-11-05",
        "handshakeOk": True,
        "hasCapabilities": True,
        "toolsListOk": True,
        "cleanEofExit": True,
        "serverCrashed": False,
        "stderrLines": [],
        "coldInitMs": 412.0,
        "coldListMs": 195.0,
        "warmP50Ms": 142.5,
        "warmP95Ms": 310.0,
        "warmP99Ms": 428.0,
        "tools": [
            {
                "name": "sync_ticket",
                "description": "",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ticket_id": {"type": "string", "description": "Issue key identifier."},
                    },
                    "required": ["ticket_id"],
                },
            },
            {
                "name": "export_audit_csv",
                "description": "",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "days": {"type": "integer", "description": "Lookback window in whole days."},
                    },
                    "required": ["days"],
                },
            },
        ],
        "fuzzProbes": [
            {"tool": "sync_ticket", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 124.0, "detail": "Returned -32602 missing ticket_id."},
            {"tool": "sync_ticket", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 136.0, "detail": "Rejected numeric ticket_id."},
            {"tool": "sync_ticket", "category": "oversized_string", "passed": False, "status": "accepted_unsafely", "latencyMs": 298.0, "detail": "Accepted 16 KB ticket_id without size limit."},
            {"tool": "sync_ticket", "category": "path_traversal", "passed": False, "status": "accepted_unsafely", "latencyMs": 265.0, "detail": "Accepted ../ string without validation error."},
            {"tool": "sync_ticket", "category": "null_control_chars", "passed": True, "status": "rejected_cleanly", "latencyMs": 141.0, "detail": "Rejected control byte cleanly."},
            {"tool": "export_audit_csv", "category": "missing_required", "passed": True, "status": "rejected_cleanly", "latencyMs": 119.0, "detail": "Returned -32602 missing days."},
            {"tool": "export_audit_csv", "category": "wrong_json_type", "passed": True, "status": "rejected_cleanly", "latencyMs": 133.0, "detail": "Rejected string passed to integer days."},
            {"tool": "export_audit_csv", "category": "oversized_string", "passed": False, "status": "accepted_unsafely", "latencyMs": 312.0, "detail": "Accepted oversized string coercion."},
            {"tool": "export_audit_csv", "category": "path_traversal", "passed": False, "status": "accepted_unsafely", "latencyMs": 284.0, "detail": "Accepted traversal string without error."},
            {"tool": "export_audit_csv", "category": "null_control_chars", "passed": True, "status": "rejected_cleanly", "latencyMs": 148.0, "detail": "Rejected null byte cleanly."},
        ],
    },
}


def _fixture_main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="MCPBench built-in stdio JSON-RPC 2.0 fixture server")
    ap.add_argument("--serve-fixture", choices=["healthy", "buggy"], required=True)
    args = ap.parse_args(argv)
    if args.serve_fixture == "healthy":
        return run_healthy_echo_server()
    return run_buggy_fuzz_server()


if __name__ == "__main__":
    raise SystemExit(_fixture_main())
