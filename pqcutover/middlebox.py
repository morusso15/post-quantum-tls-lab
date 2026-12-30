"""Middlebox and packet-size tests with measured byte and time costs.

Each case runs one fixed HTTP probe over TLS 1.3 through a synthetic TCP
middlebox relay between a pinned client stack and a pinned server stack in a
fresh isolated container. The relay parses only the first TLS record and
ClientHello header, applies one deterministic condition (pass, ClientHello
size limit, fragmentation pacing, silent drop, or truncated flight), and
emits one sanitized JSONL event with byte counts and monotonic timings.
"""

import json
import math
import shutil
import statistics
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .events import is_uuid
from .interop import (
    INTEROP_IMAGE,
    MODES,
    STACKS,
    build_interop_report,
    ensure_interop_image,
    interop_runtime_metadata,
    parse_interop_event_line,
    sanitize_interop_event,
    validate_interop_runtime,
)
from .report import GROUP_CLASS
from .runner import (
    ROOT,
    RunnerError,
    ensure_image,
    run_cmd,
    utc_now,
)

MIDDLEBOX_FIXTURE = ROOT / "fixtures" / "middlebox.json"
MIDDLEBOX_SCHEMA = "pqcutover.middlebox.event.v1"
MIDDLEBOX_EVENT_TYPE = "middlebox_result"
MIDDLEBOX_PIN = "pqcutover-middlebox 1"
REPORT_VERSION = 1
MATRIX_KIND = "pqcutover.middlebox.matrix.v1"
MIDDLEBOX_MODES = ("pass", "limit-reject", "limit-drop", "fragment", "drop-after")
MIDDLEBOX_ACTIONS = (
    "forwarded",
    "reject_oversize",
    "drop_oversize",
    "drop_after_bytes",
    "relay_timeout",
    "relay_error",
    "invalid_handshake",
    "error",
)
BLOCK_ACTIONS = ("reject_oversize", "drop_oversize", "drop_after_bytes")
EXPECTED_RESULTS = ("VERIFIED_HYBRID", "NOT_READY", "ERROR")

_MB_NUM_FIELDS = (
    "limit_bytes",
    "chunk_bytes",
    "chunk_delay_ms",
    "drop_after_client_bytes",
    "drop_wait_ms",
    "client_hello_bytes",
    "client_hello_record_bytes",
    "client_bytes_forwarded",
    "server_bytes_forwarded",
    "total_bytes_forwarded",
    "client_chunks",
    "server_chunks",
    "duration_ms",
    "client_hello_ms",
    "first_server_byte_ms",
)
_MB_FIELDS = (
    "schema",
    "event_type",
    "request_id",
    "mode",
    "action",
    "reason",
    "observed_at",
) + _MB_NUM_FIELDS

_CONDITION_FIELDS = (
    "middlebox_mode",
    "limit_bytes",
    "chunk_bytes",
    "chunk_delay_ms",
    "drop_after_client_bytes",
    "drop_wait_ms",
    "client_timeout_ms",
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def load_middlebox_fixture() -> Dict[str, Any]:
    try:
        data = json.loads(MIDDLEBOX_FIXTURE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunnerError(f"cannot load middlebox fixture: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise RunnerError("fixtures/middlebox.json has invalid schema_version")
    if data.get("stacks") != list(STACKS):
        raise RunnerError(
            "fixtures/middlebox.json stacks must be " + ", ".join(STACKS)
        )
    modes = data.get("modes")
    if not isinstance(modes, dict) or set(modes) != set(MODES):
        raise RunnerError(
            "fixtures/middlebox.json modes must be " + ", ".join(MODES)
        )
    for mode, spec in modes.items():
        if not isinstance(spec, dict):
            raise RunnerError(f"fixtures/middlebox.json mode '{mode}' is malformed")
        group = spec.get("group")
        result = spec.get("result")
        if group not in GROUP_CLASS:
            raise RunnerError(f"fixtures/middlebox.json mode '{mode}' has unknown group")
        expected_result = "VERIFIED_HYBRID" if mode == "hybrid" else "NOT_READY"
        if (mode == "hybrid") != (group == "X25519MLKEM768"):
            raise RunnerError(
                f"fixtures/middlebox.json mode '{mode}' group does not match mode"
            )
        if result != expected_result:
            raise RunnerError(
                f"fixtures/middlebox.json mode '{mode}' result must be {expected_result}"
            )

    tun = data.get("tunables")
    if not isinstance(tun, dict):
        raise RunnerError("fixtures/middlebox.json tunables is malformed")
    limits = {
        "limit_bytes": (100, 16384),
        "high_limit_bytes": (101, 16384),
        "low_limit_bytes": (1, 16383),
        "chunk_bytes": (1, 8192),
        "chunk_delay_ms": (0, 1000),
        "drop_after_bytes": (1, 16384),
        "drop_wait_ms": (0, 10000),
        "drop_client_timeout_ms": (100, 60000),
        "cost_repeats": (1, 20),
    }
    if set(tun) != set(limits):
        raise RunnerError("fixtures/middlebox.json tunables keys are malformed")
    for key, (lo, hi) in limits.items():
        value = tun.get(key)
        if not _is_int(value) or not lo <= value <= hi:
            raise RunnerError(f"fixtures/middlebox.json tunable '{key}' is invalid")
    if not (
        tun["low_limit_bytes"] < tun["limit_bytes"] < tun["high_limit_bytes"]
    ):
        raise RunnerError("fixtures/middlebox.json limits are not ordered")

    def stack_list(value: Any, field: str) -> List[str]:
        if (
            not isinstance(value, list)
            or not value
            or any(s not in STACKS for s in value)
            or len(set(value)) != len(value)
        ):
            raise RunnerError(f"fixtures/middlebox.json {field} is invalid")
        return value

    def expected_spec(value: Any, mode: str, field: str) -> Dict[str, Any]:
        if not isinstance(value, dict):
            raise RunnerError(f"fixtures/middlebox.json {field} is malformed")
        result = value.get("result")
        group = value.get("group")
        action = value.get("action")
        if result not in EXPECTED_RESULTS:
            raise RunnerError(f"fixtures/middlebox.json {field} has invalid result")
        if action not in ("forwarded",) + BLOCK_ACTIONS:
            raise RunnerError(f"fixtures/middlebox.json {field} has invalid action")
        if result == "ERROR":
            if group is not None or action not in BLOCK_ACTIONS:
                raise RunnerError(
                    f"fixtures/middlebox.json {field} failed case needs null group and block action"
                )
        else:
            if group != modes[mode]["group"] or result != modes[mode]["result"]:
                raise RunnerError(
                    f"fixtures/middlebox.json {field} does not match mode '{mode}'"
                )
            if action != "forwarded":
                raise RunnerError(
                    f"fixtures/middlebox.json {field} success case needs forwarded action"
                )
        return {"result": result, "group": group, "action": action}

    size = data.get("size_survey")
    if not isinstance(size, dict) or size.get("server") not in STACKS:
        raise RunnerError("fixtures/middlebox.json size_survey is malformed")
    stack_list(size.get("clients"), "size_survey.clients")
    if size.get("repeat_client") not in STACKS:
        raise RunnerError("fixtures/middlebox.json size_survey.repeat_client is invalid")

    limit_survey = data.get("limit_survey")
    if (
        not isinstance(limit_survey, dict)
        or limit_survey.get("server") not in STACKS
        or limit_survey.get("limit_bytes") != tun["limit_bytes"]
    ):
        raise RunnerError("fixtures/middlebox.json limit_survey is malformed")
    stack_list(limit_survey.get("clients"), "limit_survey.clients")
    lim_exp = limit_survey.get("expected")
    if not isinstance(lim_exp, dict) or set(lim_exp) != set(MODES):
        raise RunnerError("fixtures/middlebox.json limit_survey.expected is malformed")
    for mode in MODES:
        expected_spec(lim_exp[mode], mode, f"limit_survey.expected.{mode}")

    high = data.get("high_limit_survey")
    if (
        not isinstance(high, dict)
        or high.get("server") not in STACKS
        or high.get("limit_bytes") != tun["high_limit_bytes"]
    ):
        raise RunnerError("fixtures/middlebox.json high_limit_survey is malformed")
    stack_list(high.get("clients"), "high_limit_survey.clients")
    high_modes = high.get("modes")
    if (
        not isinstance(high_modes, list)
        or not high_modes
        or any(m not in MODES for m in high_modes)
        or len(set(high_modes)) != len(high_modes)
    ):
        raise RunnerError("fixtures/middlebox.json high_limit_survey.modes is invalid")

    frag = data.get("fragment_cases")
    frag_modes = frag.get("modes") if isinstance(frag, dict) else None
    if (
        not isinstance(frag, dict)
        or frag.get("client") not in STACKS
        or frag.get("server") not in STACKS
        or not isinstance(frag_modes, list)
        or not frag_modes
        or any(m not in MODES for m in frag_modes)
        or len(set(frag_modes)) != len(frag_modes)
    ):
        raise RunnerError("fixtures/middlebox.json fragment_cases is malformed")

    failures = data.get("failure_cases")
    if not isinstance(failures, list) or not failures:
        raise RunnerError("fixtures/middlebox.json failure_cases is malformed")
    seen_names = set()
    for idx, fc in enumerate(failures):
        if not isinstance(fc, dict):
            raise RunnerError(f"fixtures/middlebox.json failure_cases[{idx}] is malformed")
        name = fc.get("scenario")
        if not isinstance(name, str) or not name or name in seen_names:
            raise RunnerError(
                f"fixtures/middlebox.json failure_cases[{idx}] has invalid or duplicate scenario"
            )
        seen_names.add(name)
        if (
            fc.get("client") not in STACKS
            or fc.get("server") not in STACKS
            or fc.get("mode") not in MODES
        ):
            raise RunnerError(
                f"fixtures/middlebox.json failure_cases[{idx}] has invalid stacks or mode"
            )
        mb = fc.get("middlebox")
        if not isinstance(mb, dict) or mb.get("mode") not in MIDDLEBOX_MODES:
            raise RunnerError(
                f"fixtures/middlebox.json failure_cases[{idx}] middlebox is invalid"
            )
        expected_spec(fc.get("expected"), fc["mode"], f"failure_cases[{idx}].expected")
    return data


def _base_conditions(
    middlebox_mode: str = "pass",
    limit_bytes: int = 0,
    chunk_bytes: int = 0,
    chunk_delay_ms: int = 0,
    drop_after_client_bytes: int = 0,
    drop_wait_ms: int = 0,
    client_timeout_ms: int = 5000,
) -> Dict[str, Any]:
    return {
        "middlebox_mode": middlebox_mode,
        "limit_bytes": limit_bytes,
        "chunk_bytes": chunk_bytes,
        "chunk_delay_ms": chunk_delay_ms,
        "drop_after_client_bytes": drop_after_client_bytes,
        "drop_wait_ms": drop_wait_ms,
        "client_timeout_ms": client_timeout_ms,
    }


def expand_middlebox_cases(fixture: Dict[str, Any]) -> List[Dict[str, Any]]:
    tun = fixture["tunables"]
    modes = fixture["modes"]
    cases: List[Dict[str, Any]] = []

    def forwarded_expected(mode: str) -> Dict[str, Any]:
        return {
            "result": modes[mode]["result"],
            "group": modes[mode]["group"],
            "action": "forwarded",
        }

    size = fixture["size_survey"]
    for client in size["clients"]:
        for mode in MODES:
            repeats = tun["cost_repeats"] if client == size["repeat_client"] else 1
            cases.append(
                {
                    "scenario": f"size-{mode}-{client}-to-{size['server']}",
                    "category": "size",
                    "client_stack": client,
                    "server_stack": size["server"],
                    "mode": mode,
                    "conditions": _base_conditions(),
                    "expected": forwarded_expected(mode),
                    "repeats": repeats,
                }
            )

    limit_survey = fixture["limit_survey"]
    for client in limit_survey["clients"]:
        for mode in MODES:
            cases.append(
                {
                    "scenario": f"limit{tun['limit_bytes']}-{mode}-{client}-to-{limit_survey['server']}",
                    "category": "limit",
                    "client_stack": client,
                    "server_stack": limit_survey["server"],
                    "mode": mode,
                    "conditions": _base_conditions(
                        "limit-reject", limit_bytes=tun["limit_bytes"]
                    ),
                    "expected": dict(limit_survey["expected"][mode]),
                    "repeats": 1,
                }
            )

    high = fixture["high_limit_survey"]
    for client in high["clients"]:
        for mode in high["modes"]:
            cases.append(
                {
                    "scenario": f"limit{tun['high_limit_bytes']}-{mode}-{client}-to-{high['server']}",
                    "category": "high-limit",
                    "client_stack": client,
                    "server_stack": high["server"],
                    "mode": mode,
                    "conditions": _base_conditions(
                        "limit-reject", limit_bytes=tun["high_limit_bytes"]
                    ),
                    "expected": forwarded_expected(mode),
                    "repeats": 1,
                }
            )

    frag = fixture["fragment_cases"]
    for mode in frag["modes"]:
        cases.append(
            {
                "scenario": f"fragment-{mode}-{frag['client']}-to-{frag['server']}",
                "category": "fragment",
                "client_stack": frag["client"],
                "server_stack": frag["server"],
                "mode": mode,
                "conditions": _base_conditions(
                    "fragment",
                    chunk_bytes=tun["chunk_bytes"],
                    chunk_delay_ms=tun["chunk_delay_ms"],
                ),
                "expected": forwarded_expected(mode),
                "repeats": tun["cost_repeats"],
            }
        )

    for fc in fixture["failure_cases"]:
        mb = fc["middlebox"]
        cases.append(
            {
                "scenario": fc["scenario"],
                "category": "failure",
                "client_stack": fc["client"],
                "server_stack": fc["server"],
                "mode": fc["mode"],
                "conditions": _base_conditions(
                    mb["mode"],
                    limit_bytes=mb.get("limit_bytes", 0),
                    chunk_bytes=mb.get("chunk_bytes", 0),
                    chunk_delay_ms=mb.get("chunk_delay_ms", 0),
                    drop_after_client_bytes=mb.get("drop_after_client_bytes", 0),
                    drop_wait_ms=mb.get("drop_wait_ms", 0),
                    client_timeout_ms=mb.get(
                        "client_timeout_ms", tun["drop_client_timeout_ms"]
                    ),
                ),
                "expected": dict(fc["expected"]),
                "repeats": fc.get("repeats", 1),
            }
        )

    names = [c["scenario"] for c in cases]
    if len(set(names)) != len(names):
        raise RunnerError("fixtures/middlebox.json expands to duplicate scenarios")
    return cases


def parse_middlebox_event_line(line: str) -> Optional[Dict[str, Any]]:
    """Return a validated middlebox event dict, or None for noise/invalid lines."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("schema") != MIDDLEBOX_SCHEMA:
        return None
    if obj.get("event_type") != MIDDLEBOX_EVENT_TYPE:
        return None
    if obj.get("mode") not in MIDDLEBOX_MODES:
        return None
    if obj.get("action") not in MIDDLEBOX_ACTIONS:
        return None
    if not is_uuid(obj.get("request_id")):
        return None
    if not isinstance(obj.get("observed_at"), str) or not obj["observed_at"]:
        return None
    if "reason" in obj and not isinstance(obj["reason"], str):
        return None
    for key in _MB_NUM_FIELDS:
        if not _is_int(obj.get(key)):
            return None
    for key in (
        "limit_bytes",
        "chunk_bytes",
        "chunk_delay_ms",
        "drop_after_client_bytes",
        "drop_wait_ms",
        "client_bytes_forwarded",
        "server_bytes_forwarded",
        "total_bytes_forwarded",
        "client_chunks",
        "server_chunks",
    ):
        if obj[key] < 0:
            return None
    for key in (
        "client_hello_bytes",
        "client_hello_record_bytes",
        "duration_ms",
        "client_hello_ms",
        "first_server_byte_ms",
    ):
        if obj[key] < -1:
            return None
    return obj


def parse_middlebox_event_lines(lines: List[str]) -> List[Dict[str, Any]]:
    events = []
    for line in lines:
        ev = parse_middlebox_event_line(line)
        if ev is not None:
            events.append(ev)
    return events


def sanitize_middlebox_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only schema fields; never keep arbitrary payload or key material."""
    return {k: ev[k] for k in _MB_FIELDS if k in ev}


def validate_middlebox_measurement(
    ev: Dict[str, Any], conditions: Dict[str, Any]
) -> List[str]:
    issues: List[str] = []
    mode = conditions["middlebox_mode"]
    if ev.get("mode") != mode:
        issues.append("middlebox_mode_mismatch")
    for key in (
        "limit_bytes",
        "chunk_bytes",
        "chunk_delay_ms",
        "drop_after_client_bytes",
        "drop_wait_ms",
    ):
        if ev.get(key) != conditions[key]:
            issues.append(f"middlebox_{key}_mismatch")
    action = ev.get("action")
    hello = ev.get("client_hello_bytes", -1)
    record = ev.get("client_hello_record_bytes", -1)
    client_bytes = ev.get("client_bytes_forwarded", 0)
    server_bytes = ev.get("server_bytes_forwarded", 0)
    total = ev.get("total_bytes_forwarded", 0)
    client_chunks = ev.get("client_chunks", 0)
    server_chunks = ev.get("server_chunks", 0)
    duration = ev.get("duration_ms", -1)
    hello_ms = ev.get("client_hello_ms", -1)
    first_server = ev.get("first_server_byte_ms", -1)

    if total != client_bytes + server_bytes:
        issues.append("middlebox_byte_total_mismatch")
    if hello < 4 or record < 9:
        issues.append("middlebox_client_hello_size_invalid")
    if action in ("reject_oversize", "drop_oversize"):
        if mode == "limit-reject" and action != "reject_oversize":
            issues.append("middlebox_action_mode_mismatch")
        if mode == "limit-drop" and action != "drop_oversize":
            issues.append("middlebox_action_mode_mismatch")
        if mode not in ("limit-reject", "limit-drop"):
            issues.append("middlebox_action_mode_mismatch")
        if ev.get("reason") != "oversize_client_hello":
            issues.append("middlebox_reason_mismatch")
        if record <= conditions["limit_bytes"]:
            issues.append("middlebox_oversize_not_oversize")
        if total != 0 or client_chunks != 0 or server_chunks != 0:
            issues.append("middlebox_blocked_bytes_forwarded")
        if first_server != -1:
            issues.append("middlebox_blocked_server_byte_seen")
        if hello_ms < 0 or duration < hello_ms:
            issues.append("middlebox_timing_inconsistent")
        if action == "drop_oversize" and duration + 5 < conditions["drop_wait_ms"]:
            issues.append("middlebox_drop_wait_not_observed")
    elif action == "drop_after_bytes":
        if mode != "drop-after":
            issues.append("middlebox_action_mode_mismatch")
        if ev.get("reason") != "client_byte_limit":
            issues.append("middlebox_reason_mismatch")
        expected_forwarded = min(conditions["drop_after_client_bytes"], record)
        if client_bytes != expected_forwarded or total != expected_forwarded:
            issues.append("middlebox_drop_after_bytes_mismatch")
        if server_bytes != 0 or server_chunks != 0:
            issues.append("middlebox_blocked_server_bytes")
        if first_server != -1:
            issues.append("middlebox_blocked_server_byte_seen")
        if client_chunks < 1 and expected_forwarded > 0:
            issues.append("middlebox_chunks_missing")
        if hello_ms < 0 or duration < hello_ms:
            issues.append("middlebox_timing_inconsistent")
    elif action == "forwarded":
        if mode in ("limit-reject", "limit-drop"):
            if conditions["limit_bytes"] <= 0 or record > conditions["limit_bytes"]:
                issues.append("middlebox_limit_not_enforced")
        if client_bytes < record or total < record:
            issues.append("middlebox_forwarded_bytes_too_small")
        if client_chunks < 1 or server_chunks < 1:
            issues.append("middlebox_chunks_missing")
        if duration < 0 or hello_ms < 0 or first_server < 0:
            issues.append("middlebox_timing_missing")
        if duration < hello_ms or first_server > duration + 1:
            issues.append("middlebox_timing_inconsistent")
        if conditions["chunk_bytes"] > 0:
            need_client = math.ceil(client_bytes / conditions["chunk_bytes"])
            need_server = math.ceil(server_bytes / conditions["chunk_bytes"])
            if client_chunks < need_client or server_chunks < need_server:
                issues.append("middlebox_fragment_chunks_too_few")
    else:
        issues.append(f"middlebox_action_{action}")
    return issues


def build_middlebox_sample(
    case: Dict[str, Any],
    request_id: str,
    peer_events: List[Dict[str, Any]],
    mb_events: List[Dict[str, Any]],
    exit_code: int,
    runtime: Dict[str, Any],
    extra_reasons: Optional[List[str]] = None,
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify one fresh middlebox run from its peer and relay events. Pure."""
    expected = case["expected"]
    conditions = case["conditions"]
    issues: List[str] = []
    if not is_uuid(request_id):
        issues.append("invalid_request_id")
    if len(mb_events) == 0:
        issues.append("middlebox_event_missing")
    elif len(mb_events) > 1:
        issues.append("duplicate_middlebox_event")
    mb_event = mb_events[0] if mb_events else None
    if mb_event is not None:
        if mb_event.get("request_id") != request_id:
            issues.append("middlebox_request_id_mismatch")
        issues.extend(validate_middlebox_measurement(mb_event, conditions))
    issues.extend(extra_reasons or [])

    peer_expected = {
        "group": expected.get("group"),
        "result": expected["result"],
    }
    peer = build_interop_report(
        scenario=case["scenario"],
        client_stack=case["client_stack"],
        server_stack=case["server_stack"],
        fixture_expected=peer_expected,
        events=peer_events,
        request_id=request_id,
        run_id=str(uuid.uuid4()),
        exit_code=exit_code,
        runtime=runtime,
        extra_reasons=extra_reasons,
        observed_at=observed_at,
    )
    if mb_event is not None and mb_event.get("action") != expected["action"]:
        issues.append("middlebox_action_mismatch")

    if expected["result"] == "ERROR":
        if peer.get("policy_result") != "ERROR":
            issues.append("expected_failure_not_error")
        if peer.get("negotiated_group") is not None:
            issues.append("expected_failure_negotiated_group")
        if peer.get("transport_status") != "failed":
            issues.append("expected_failure_transport_not_failed")
        for side in ("client", "server"):
            obs = peer.get("observations", {}).get(side, {})
            if obs.get("evidence_status") != "missing":
                issues.append(f"expected_failure_{side}_observed")
    else:
        if peer.get("policy_result") != expected["result"]:
            issues.append("policy_result_mismatch")
        if peer.get("negotiated_group") != expected.get("group"):
            issues.append("negotiated_group_mismatch")
        if peer.get("transport_status") != "ok":
            issues.append("transport_not_ok")
        if exit_code != 0:
            issues.append(f"exit_{exit_code}")

    deduped_issues: List[str] = []
    for issue in issues:
        if issue not in deduped_issues:
            deduped_issues.append(issue)
    deduped_reasons: List[str] = []
    for r in list(peer.get("reasons", [])) + deduped_issues:
        if r not in deduped_reasons:
            deduped_reasons.append(r)
    measurement = sanitize_middlebox_event(mb_event) if mb_event is not None else None
    policy_result = (
        peer.get("policy_result", "ERROR")
        if mb_event is not None and mb_event.get("request_id") == request_id
        else "ERROR"
    )
    return {
        "request_id": request_id,
        "observed_at": observed_at or peer.get("observed_at") or utc_now(),
        "exit_code": exit_code,
        "transport_status": peer.get("transport_status"),
        "policy_result": policy_result,
        "negotiated_group": peer.get("negotiated_group"),
        "observations": peer.get("observations", {}),
        "middlebox_action": mb_event.get("action") if mb_event is not None else None,
        "measurement": measurement,
        "issues": deduped_issues,
        "reasons": deduped_reasons,
        "match": not deduped_issues,
    }


def _stats(values: List[int]) -> Dict[str, Any]:
    ordered = sorted(values)
    med = statistics.median(ordered)
    if isinstance(med, float) and med.is_integer():
        med = int(med)
    elif isinstance(med, float):
        med = round(med, 1)
    return {"min": ordered[0], "median": med, "max": ordered[-1]}


def _numeric_summary(
    samples: List[Dict[str, Any]], key: str
) -> Optional[Dict[str, Any]]:
    values = []
    for sample in samples:
        m = sample.get("measurement")
        if not isinstance(m, dict) or not _is_int(m.get(key)):
            return None
        values.append(m[key])
    return _stats(values) if values else None


def build_middlebox_case_report(
    case: Dict[str, Any],
    samples: List[Dict[str, Any]],
    runtime: Dict[str, Any],
    run_id: str,
    extra_reasons: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Aggregate repeated samples for one middlebox case. Pure."""
    issues: List[str] = []
    for sample in samples:
        issues.extend(sample.get("issues", []))
    issues.extend(extra_reasons or [])
    if not samples:
        issues.append("no_samples")
    if len(samples) != case.get("repeats"):
        issues.append("sample_count_mismatch")

    summary: Dict[str, Any] = {}
    hello_values = []
    record_values = []
    all_hello = True
    all_record = True
    for sample in samples:
        m = sample.get("measurement")
        if not isinstance(m, dict):
            all_hello = False
            all_record = False
            continue
        hello_values.append(m.get("client_hello_bytes"))
        record_values.append(m.get("client_hello_record_bytes"))
    if all_hello and hello_values and len(set(hello_values)) == 1:
        summary["client_hello_bytes"] = hello_values[0]
    else:
        summary["client_hello_bytes"] = None
        issues.append(
            "inconsistent_client_hello_size"
            if all_hello and hello_values
            else "client_hello_size_missing"
        )
    if all_record and record_values and len(set(record_values)) == 1:
        summary["client_hello_record_bytes"] = record_values[0]
    else:
        summary["client_hello_record_bytes"] = None
        issues.append(
            "inconsistent_client_hello_record_size"
            if all_record and record_values
            else "client_hello_record_size_missing"
        )
    for key in (
        "client_bytes_forwarded",
        "server_bytes_forwarded",
        "total_bytes_forwarded",
        "client_chunks",
        "server_chunks",
        "duration_ms",
        "client_hello_ms",
        "first_server_byte_ms",
    ):
        summary[key] = _numeric_summary(samples, key)

    actions = {s.get("middlebox_action") for s in samples}
    middlebox_action = next(iter(actions)) if len(actions) == 1 else None
    if middlebox_action is None:
        issues.append("mixed_middlebox_actions")
    results = {s.get("policy_result") for s in samples}
    policy_result = next(iter(results)) if len(results) == 1 else "ERROR"
    if len(results) != 1:
        issues.append("mixed_policy_results")
    groups = {s.get("negotiated_group") for s in samples}
    negotiated_group = next(iter(groups)) if len(groups) == 1 else None

    deduped_issues: List[str] = []
    for issue in issues:
        if issue not in deduped_issues:
            deduped_issues.append(issue)
    reasons: List[str] = []
    for sample in samples:
        reasons.extend(sample.get("reasons", []))
    for r in deduped_issues:
        if r not in reasons:
            reasons.append(r)
    fixture_match = bool(samples) and not deduped_issues and all(
        s.get("match") for s in samples
    )
    observed_at = samples[0].get("observed_at") if samples else utc_now()
    return {
        "version": REPORT_VERSION,
        "run_id": run_id,
        "scenario": case["scenario"],
        "category": case.get("category"),
        "observed_at": observed_at,
        "client_stack": case["client_stack"],
        "server_stack": case["server_stack"],
        "mode": case["mode"],
        "conditions": dict(case["conditions"]),
        "repeats": case["repeats"],
        "middlebox_action": middlebox_action,
        "policy_result": policy_result,
        "negotiated_group": negotiated_group,
        "summary": summary,
        "samples": samples,
        "fixture_expected": dict(case["expected"]),
        "fixture_match": fixture_match,
        "issues": deduped_issues,
        "reasons": reasons,
        "runtime": runtime,
    }


def validate_middlebox_runtime(runtime: Dict[str, Any]) -> List[str]:
    problems = list(validate_interop_runtime(runtime))
    if runtime.get("middlebox") != MIDDLEBOX_PIN:
        problems.append(
            f"middlebox is not pinned {MIDDLEBOX_PIN}: {runtime.get('middlebox')!r}"
        )
    return problems


def _image_has_base_middlebox() -> bool:
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--entrypoint",
                "/usr/local/bin/middlebox",
                "pqcutover:local",
                "--version",
            ],
            timeout=30,
        )
    except RunnerError:
        return False
    return r.returncode == 0 and (r.stdout or "").strip() == MIDDLEBOX_PIN


def _interop_has_middlebox_assets() -> bool:
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--entrypoint",
                "/bin/sh",
                INTEROP_IMAGE,
                "-c",
                "test -x /usr/local/bin/middlebox && "
                "test -x /usr/local/bin/middlebox-pair.sh",
            ],
            timeout=30,
        )
    except RunnerError:
        return False
    return r.returncode == 0


def ensure_middlebox_image(rebuild: bool = False) -> Tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found on PATH"
    ok, detail = ensure_image(rebuild=False)
    if not ok:
        return False, f"base image unavailable: {detail}"
    base_rebuilt = False
    if not _image_has_base_middlebox():
        ok, detail = ensure_image(rebuild=True)
        if not ok:
            return False, f"base image rebuild failed: {detail}"
        base_rebuilt = True
        if not _image_has_base_middlebox():
            return (
                False,
                "base image pqcutover:local lacks the middlebox relay; "
                "rebuild it with docker build -t pqcutover:local .",
            )
    ok, detail = ensure_interop_image(rebuild=rebuild or base_rebuilt)
    if not ok:
        return False, detail
    if not rebuild and not _interop_has_middlebox_assets():
        ok, detail = ensure_interop_image(rebuild=True)
        if not ok:
            return False, f"interop image rebuild failed: {detail}"
    if not _interop_has_middlebox_assets():
        return (
            False,
            "interop image lacks middlebox assets; rebuild with docker build "
            "-t pqcutover-interop:local -f Dockerfile.interop .",
        )
    return True, f"image {INTEROP_IMAGE} has middlebox assets"


def middlebox_runtime_metadata(image: str = INTEROP_IMAGE) -> Dict[str, Any]:
    meta = interop_runtime_metadata(image=image)
    meta["middlebox"] = None
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--entrypoint",
                "/usr/local/bin/middlebox",
                image,
                "--version",
            ],
            timeout=30,
        )
        if r.returncode == 0:
            meta["middlebox"] = (r.stdout or "").strip()
    except RunnerError:
        pass
    return meta


def _cleanup_container(name: str) -> None:
    try:
        run_cmd(["docker", "rm", "-f", name], timeout=20)
    except RunnerError:
        pass


def run_middlebox_case(
    case: Dict[str, Any],
    runtime: Optional[Dict[str, Any]] = None,
    evidence: Optional[List[Dict[str, Any]]] = None,
    request_id: Optional[str] = None,
    timeout_seconds: int = 30,
    image: str = INTEROP_IMAGE,
    rebuild: bool = False,
) -> Dict[str, Any]:
    """Run one fresh-container middlebox probe and return its sample."""
    fixture = load_middlebox_fixture()
    conditions = case["conditions"]
    mode = fixture["modes"][case["mode"]]
    if runtime is None:
        ok, detail = ensure_middlebox_image(rebuild=rebuild)
        if not ok:
            raise RunnerError(detail)
        runtime = middlebox_runtime_metadata(image=image)
        problems = validate_middlebox_runtime(runtime)
        if problems:
            raise RunnerError(
                "pinned middlebox runtime check failed: " + "; ".join(problems)
            )

    req_id = request_id or str(uuid.uuid4())
    env_vars: Dict[str, str] = {
        "PQ_REQUEST_ID": req_id,
        "PQ_MB_REQUEST_ID": req_id,
        "PQ_CLIENT_GROUPS": mode["group"],
        "PQ_SERVER_GROUPS": mode["group"],
        "PQ_SERVER_NAME": "localhost",
        "PQ_CLIENT_CA": "/fixtures/certs/ca.crt",
        "PQ_SERVER_CERT": "/fixtures/certs/server.crt",
        "PQ_SERVER_KEY": "/fixtures/certs/server.key",
        "PQ_TIMEOUT_MS": str(conditions["client_timeout_ms"]),
        "PQ_PORT": "19443",
        "PQ_BACKEND_PORT": "19543",
        "PQ_MB_PORT": "19443",
        "PQ_MB_TARGET_PORT": "19543",
        "PQ_MB_MODE": conditions["middlebox_mode"],
        "PQ_MB_LIMIT_BYTES": str(conditions["limit_bytes"]),
        "PQ_MB_CHUNK_BYTES": str(conditions["chunk_bytes"]),
        "PQ_MB_CHUNK_DELAY_MS": str(conditions["chunk_delay_ms"]),
        "PQ_MB_DROP_AFTER_CLIENT_BYTES": str(
            conditions["drop_after_client_bytes"]
        ),
        "PQ_MB_DROP_WAIT_MS": str(conditions["drop_wait_ms"]),
        "PQ_MB_ACCEPT_TIMEOUT_MS": "3000",
        "PQ_MB_HELLO_TIMEOUT_MS": "5000",
        "PQ_MB_RELAY_TIMEOUT_MS": "5000",
    }
    container_name = f"pqcutover-middlebox-{uuid.uuid4().hex[:12]}"
    cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "none",
        "--read-only",
        "--user",
        "10001:10001",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
    ]
    for key, value in sorted(env_vars.items()):
        cmd.extend(["-e", f"{key}={value}"])
    cmd.extend(
        [
            "--entrypoint",
            "/usr/local/bin/middlebox-pair.sh",
            image,
            case["client_stack"],
            case["server_stack"],
        ]
    )

    extra_reasons: List[str] = []
    exit_code = 124
    stdout = ""
    stderr = ""
    try:
        r = run_cmd(cmd, timeout=timeout_seconds)
        exit_code = r.returncode
        stdout = r.stdout or ""
        stderr = r.stderr or ""
    except RunnerError as exc:
        extra_reasons.append(f"middlebox_run_failed: {exc}")
        _cleanup_container(container_name)

    peer_events: List[Dict[str, Any]] = []
    mb_events: List[Dict[str, Any]] = []
    ordered_events: List[Dict[str, Any]] = []
    for line in stdout.splitlines():
        ev = parse_interop_event_line(line)
        if ev is not None:
            clean = sanitize_interop_event(ev)
            peer_events.append(clean)
            ordered_events.append(clean)
            continue
        mev = parse_middlebox_event_line(line)
        if mev is not None:
            clean = sanitize_middlebox_event(mev)
            mb_events.append(clean)
            ordered_events.append(clean)
    if evidence is not None:
        evidence.extend(ordered_events)

    sample = build_middlebox_sample(
        case=case,
        request_id=req_id,
        peer_events=peer_events,
        mb_events=mb_events,
        exit_code=exit_code,
        runtime=runtime,
        extra_reasons=extra_reasons,
    )
    return {
        "sample": sample,
        "events": ordered_events,
        "exit_code": exit_code,
        "stderr": stderr,
        "request_id": req_id,
        "scenario": case["scenario"],
    }


def run_middlebox_matrix(
    output: Path,
    evidence_dir: Optional[Path] = None,
    rebuild: bool = False,
) -> Tuple[Dict[str, Any], int, List[str]]:
    fixture = load_middlebox_fixture()
    cases = expand_middlebox_cases(fixture)
    ok, detail = ensure_middlebox_image(rebuild=rebuild)
    if not ok:
        raise RunnerError(detail)
    runtime = middlebox_runtime_metadata()
    problems = validate_middlebox_runtime(runtime)
    if problems:
        raise RunnerError(
            "pinned middlebox runtime check failed: " + "; ".join(problems)
        )

    ev_dir = (
        evidence_dir
        if evidence_dir is not None
        else output.parent / "middlebox-evidence"
    )
    ev_dir.mkdir(parents=True, exist_ok=True)
    for old in ev_dir.glob("*.jsonl"):
        old.unlink()

    matrix_run_id = str(uuid.uuid4())
    reports: List[Dict[str, Any]] = []
    all_match = True
    for case in cases:
        samples: List[Dict[str, Any]] = []
        all_events: List[Dict[str, Any]] = []
        case_extra: List[str] = []
        for _ in range(case["repeats"]):
            try:
                result = run_middlebox_case(case, runtime=runtime)
            except RunnerError as exc:
                case_extra.append(f"middlebox_case_failed: {exc}")
                break
            samples.append(result["sample"])
            all_events.extend(result["events"])
        report = build_middlebox_case_report(
            case,
            samples,
            runtime,
            run_id=matrix_run_id,
            extra_reasons=case_extra,
        )
        reports.append(report)
        if not report["fixture_match"]:
            all_match = False
        ev_path = ev_dir / f"{case['scenario']}.jsonl"
        with ev_path.open("w", encoding="utf-8") as fh:
            for ev in all_events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    matrix = {
        "schema_version": 1,
        "kind": MATRIX_KIND,
        "run_id": matrix_run_id,
        "generated_at": utc_now(),
        "runtime": runtime,
        "tunables": fixture["tunables"],
        "cases": reports,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    md_path = output.with_suffix(".md")
    md_path.write_text(render_middlebox_markdown(matrix), encoding="utf-8")
    exit_code = 0 if all_match else 1
    return matrix, exit_code, [str(output), str(md_path), str(ev_dir)]


def _fmt_num(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, dict):
        return _fmt_num(value.get("median"))
    return str(value)


def format_middlebox_table(matrix: Dict[str, Any]) -> str:
    rows = [
        (
            "Scenario",
            "Hello",
            "Record",
            "TotalB",
            "MedMs",
            "MB action",
            "Result",
            "Expected",
            "Match",
        )
    ]
    for case in matrix.get("cases", []):
        summary = case.get("summary", {})
        rows.append(
            (
                str(case.get("scenario")),
                _fmt_num(summary.get("client_hello_bytes")),
                _fmt_num(summary.get("client_hello_record_bytes")),
                _fmt_num(summary.get("total_bytes_forwarded")),
                _fmt_num(summary.get("duration_ms")),
                str(case.get("middlebox_action")),
                str(case.get("policy_result")),
                str(case.get("fixture_expected", {}).get("result")),
                str(case.get("fixture_match")),
            )
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for idx, row in enumerate(rows):
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(row))))
        if idx == 0:
            lines.append("  ".join("-" * widths[i] for i in range(len(widths))))
    return "\n".join(lines)


def _case_by_scenario(matrix: Dict[str, Any], name: str) -> Optional[Dict[str, Any]]:
    for case in matrix.get("cases", []):
        if case.get("scenario") == name:
            return case
    return None


def _median_value(case: Optional[Dict[str, Any]], key: str) -> Optional[Any]:
    if not case:
        return None
    stat = case.get("summary", {}).get(key)
    if isinstance(stat, dict):
        return stat.get("median")
    return None


def render_middlebox_markdown(matrix: Dict[str, Any]) -> str:
    runtime = matrix.get("runtime", {})
    lines = [
        "# Post-Quantum TLS Lab middlebox and packet-size tests",
        "",
        f"Generated: {matrix.get('generated_at', '')}",
        f"Matrix run ID: {matrix.get('run_id', '')}",
        "",
        f"- OpenSSL: {runtime.get('openssl', 'unknown')}",
        f"- Go: {runtime.get('go', 'unknown')}",
        f"- rustls: {runtime.get('rustls', 'unknown')}",
        f"- BoringSSL: {runtime.get('boringssl', 'unknown')}",
        f"- Middlebox: {runtime.get('middlebox', 'unknown')}",
        f"- Platform: {runtime.get('platform', 'unknown')}",
        "",
        "Each case sends the fixed TLS 1.3 probe through a synthetic TCP",
        "middlebox on loopback in a fresh container. `Hello` is the ClientHello",
        "handshake message size; `Record` is the first TLS record that carries",
        "it; `TotalB` is the median forwarded bytes in both directions; `MedMs`",
        "is the median relay duration from first client read to close, including",
        "the tiny HTTP probe. These are point-in-time lab measurements, not",
        "network benchmarks or IP-level packet captures.",
        "",
        "## All cases",
        "",
        "| Scenario | Hello | Record | TotalB | MedMs | Middlebox action | Policy result | Expected | Match |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for case in matrix.get("cases", []):
        summary = case.get("summary", {})
        lines.append(
            f"| {case.get('scenario')} | {_fmt_num(summary.get('client_hello_bytes'))} "
            f"| {_fmt_num(summary.get('client_hello_record_bytes'))} "
            f"| {_fmt_num(summary.get('total_bytes_forwarded'))} "
            f"| {_fmt_num(summary.get('duration_ms'))} "
            f"| {case.get('middlebox_action')} | {case.get('policy_result')} "
            f"| {case.get('fixture_expected', {}).get('result')} "
            f"| {case.get('fixture_match')} |"
        )

    lines.extend(
        [
            "",
            "## Packet-size survey",
            "",
            "| Scenario | Client | Mode | ClientHello bytes | TLS record bytes | Median total bytes | Median ms | Result |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for case in matrix.get("cases", []):
        if case.get("category") != "size":
            continue
        summary = case.get("summary", {})
        lines.append(
            f"| {case.get('scenario')} | {case.get('client_stack')} | {case.get('mode')} "
            f"| {_fmt_num(summary.get('client_hello_bytes'))} "
            f"| {_fmt_num(summary.get('client_hello_record_bytes'))} "
            f"| {_fmt_num(summary.get('total_bytes_forwarded'))} "
            f"| {_fmt_num(summary.get('duration_ms'))} | {case.get('policy_result')} |"
        )

    lines.extend(
        [
            "",
            "## Cost measurements",
            "",
            "Repeated pass and 64-byte/1 ms fragment cases:",
            "",
            "| Scenario | Repeats | Median duration ms | Median first server byte ms | Median ClientHello ms | Median total bytes | Median chunks (client/server) |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for case in matrix.get("cases", []):
        if case.get("category") not in ("size", "fragment"):
            continue
        if case.get("repeats", 1) <= 1:
            continue
        summary = case.get("summary", {})
        chunks = "-"
        if summary.get("client_chunks") and summary.get("server_chunks"):
            chunks = (
                f"{_fmt_num(summary['client_chunks'])}/"
                f"{_fmt_num(summary['server_chunks'])}"
            )
        lines.append(
            f"| {case.get('scenario')} | {case.get('repeats')} "
            f"| {_fmt_num(summary.get('duration_ms'))} "
            f"| {_fmt_num(summary.get('first_server_byte_ms'))} "
            f"| {_fmt_num(summary.get('client_hello_ms'))} "
            f"| {_fmt_num(summary.get('total_bytes_forwarded'))} | {chunks} |"
        )

    lines.extend(["", "Measured deltas from pass to fragment (median values):", ""])
    for mode in MODES:
        pass_case = _case_by_scenario(
            matrix, f"size-{mode}-openssl-to-openssl"
        )
        frag_case = _case_by_scenario(
            matrix, f"fragment-{mode}-openssl-to-openssl"
        )
        pass_ms = _median_value(pass_case, "duration_ms")
        frag_ms = _median_value(frag_case, "duration_ms")
        pass_total = _median_value(pass_case, "total_bytes_forwarded")
        frag_total = _median_value(frag_case, "total_bytes_forwarded")
        if isinstance(pass_ms, (int, float)) and isinstance(frag_ms, (int, float)):
            delta_ms = frag_ms - pass_ms
            lines.append(
                f"- `{mode}`: median relay duration {pass_ms} ms -> {frag_ms} ms "
                f"(+{delta_ms} ms); median total bytes {pass_total} -> {frag_total}."
            )
        else:
            lines.append(f"- `{mode}`: measured deltas unavailable.")

    lines.extend(
        [
            "",
            "## Blocked and failure cases",
            "",
            "| Scenario | Middlebox action | Limit / drop setting | ClientHello record bytes | Forwarded total bytes | Median ms | Exit code | Policy result | Match |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for case in matrix.get("cases", []):
        if case.get("fixture_expected", {}).get("result") != "ERROR":
            continue
        summary = case.get("summary", {})
        cond = case.get("conditions", {})
        if cond.get("middlebox_mode") == "drop-after":
            setting = f"drop after {cond.get('drop_after_client_bytes')} bytes"
        elif cond.get("middlebox_mode") == "limit-drop":
            setting = (
                f"limit {cond.get('limit_bytes')} bytes, drop wait "
                f"{cond.get('drop_wait_ms')} ms"
            )
        else:
            setting = f"limit {cond.get('limit_bytes')} bytes"
        exit_code = "-"
        samples = case.get("samples") or []
        if samples and isinstance(samples[0], dict):
            exit_code = str(samples[0].get("exit_code"))
        lines.append(
            f"| {case.get('scenario')} | {case.get('middlebox_action')} | {setting} "
            f"| {_fmt_num(summary.get('client_hello_record_bytes'))} "
            f"| {_fmt_num(summary.get('total_bytes_forwarded'))} "
            f"| {_fmt_num(summary.get('duration_ms'))} | {exit_code} "
            f"| {case.get('policy_result')} | {case.get('fixture_match')} |"
        )

    lines.append("")
    lines.append("## Reasons and evidence")
    lines.append("")
    for case in matrix.get("cases", []):
        reasons = ", ".join(case.get("reasons", [])) or "none"
        lines.append(
            f"- **{case.get('scenario')}**: request metadata in "
            f"`reports/middlebox-evidence/{case.get('scenario')}.jsonl`, "
            f"repeats `{case.get('repeats')}`, exit samples "
            f"`{[s.get('exit_code') for s in case.get('samples', [])]}`, "
            f"reasons: {reasons}"
        )
    lines.append("")
    lines.append("Raw sanitized JSONL evidence is under `reports/middlebox-evidence/`.")
    lines.append("")
    return "\n".join(lines)
