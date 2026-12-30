"""Evidence validation and policy classification.

This module is pure: it never invents observations. Values come from
actual event records or are null.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .events import is_uuid, sanitize_event

REPORT_VERSION = 1
TLS_VERSION_EXPECTED = "TLSv1.3"
GROUP_CLASS = {
    "X25519": "classical",
    "X25519MLKEM768": "hybrid",
}
# Pinned OpenSSL 3.5 reports the classical TLS 1.3 group name as "x25519".
# Normalize recognized group names for classification; JSONL keeps raw names.
GROUP_CANONICAL = {name.upper(): name for name in GROUP_CLASS}


def canonical_group(name: Any) -> Any:
    if not isinstance(name, str):
        return name
    return GROUP_CANONICAL.get(name.upper(), name)
HOP_SPECS = (
    {"id": "A", "from": "client", "to": "edge", "sides": ("client", "edge")},
    {"id": "B", "from": "edge", "to": "backend", "sides": ("edge", "backend")},
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_observations(
    events: List[Dict[str, Any]], expected_request_id: str
) -> Tuple[Dict[Tuple[str, str], List[Dict[str, Any]]], List[str]]:
    reasons: List[str] = []
    obs: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    seen_obs_ids = set()
    for ev in events:
        if ev.get("event_type") != "hop_observation":
            continue
        hop = ev.get("hop")
        side = ev.get("side")
        if hop not in ("A", "B") or side not in ("client", "edge", "backend"):
            reasons.append("malformed_event")
            continue
        allowed_sides = next(s["sides"] for s in HOP_SPECS if s["id"] == hop)
        if side not in allowed_sides:
            reasons.append(f"malformed_observation_side_{hop}_{side}")
            continue
        rid = ev.get("request_id")
        oid = ev.get("observation_id")
        version = ev.get("tls_version")
        group = ev.get("group")
        if not is_uuid(rid) or not is_uuid(oid) or not isinstance(version, str) or not version:
            reasons.append("malformed_event")
            continue
        if not isinstance(group, str) or not group:
            reasons.append("malformed_event")
            continue
        if rid != expected_request_id:
            reasons.append("mismatched_request_id")
            continue
        if oid in seen_obs_ids:
            reasons.append("duplicate_observation_id")
            continue
        seen_obs_ids.add(oid)
        key = (hop, side)
        obs.setdefault(key, []).append(ev)
    for key, items in obs.items():
        if len(items) > 1:
            reasons.append(f"duplicate_observation_hop_{key[0]}_{key[1]}")
    return obs, reasons


def build_report(
    scenario: str,
    fixture_expected: Dict[str, Any],
    events: List[Dict[str, Any]],
    request_id: str,
    run_id: str,
    client_exit_code: int,
    runtime: Dict[str, Any],
    extra_reasons: Optional[List[str]] = None,
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    reasons: List[str] = list(extra_reasons or [])
    obs_map, vreasons = _validate_observations(events, request_id)
    reasons.extend(vreasons)

    transport_reasons: List[str] = []
    client_side_reject = False
    for ev in events:
        etype = ev.get("event_type")
        if etype == "transport_error":
            stage = ev.get("stage") or "unknown"
            why = ev.get("reason") or "unknown"
            transport_reasons.append(f"transport_{ev.get('side')}_{stage}_{why}")
        elif etype == "edge_reject":
            client_side_reject = True
            transport_reasons.append(f"edge_reject_{ev.get('reason') or 'unknown'}")

    if client_exit_code != 0:
        transport_reasons.append(f"client_exit_{client_exit_code}")

    transport_failed = bool(transport_reasons)
    if transport_failed:
        reasons.extend(transport_reasons)

    hops: List[Dict[str, Any]] = []
    for spec in HOP_SPECS:
        hop_id = spec["id"]
        hop_obs: List[Tuple[str, Dict[str, Any]]] = []
        for side in spec["sides"]:
            for ev in obs_map.get((hop_id, side), []):
                hop_obs.append((side, ev))
        entry: Dict[str, Any] = {
            "id": hop_id,
            "from": spec["from"],
            "to": spec["to"],
            "tls_version": None,
            "group": None,
            "evidence_status": "missing",
            "evidence_source": None,
            "observation_id": None,
        }
        if hop_obs:
            groups = {canonical_group(ev.get("group")) for _, ev in hop_obs}
            versions = {ev.get("tls_version") for _, ev in hop_obs}
            if len(groups) > 1 or len(versions) > 1:
                reasons.append(f"contradictory_observation_hop_{hop_id}")
            primary_side, primary = hop_obs[0]
            entry["tls_version"] = primary.get("tls_version")
            entry["group"] = canonical_group(primary.get("group"))
            entry["evidence_status"] = "observed"
            entry["evidence_source"] = "+".join(side for side, _ in hop_obs)
            entry["observation_id"] = primary.get("observation_id")
            entry["evidence_sources"] = [side for side, _ in hop_obs]
            entry["observation_ids"] = [ev.get("observation_id") for _, ev in hop_obs]
            for _, ev in hop_obs:
                g = canonical_group(ev.get("group"))
                if g not in GROUP_CLASS:
                    reasons.append(f"unknown_group_hop_{hop_id}")
                if ev.get("tls_version") != TLS_VERSION_EXPECTED:
                    reasons.append(f"unexpected_tls_version_hop_{hop_id}")
            reused_flags = [
                ev.get("session_reused")
                for _, ev in hop_obs
                if isinstance(ev.get("session_reused"), bool)
            ]
            if reused_flags:
                if len(set(reused_flags)) > 1:
                    reasons.append(f"contradictory_session_reused_hop_{hop_id}")
                entry["session_reused"] = reused_flags[0]
        else:
            reasons.append(f"hop_{hop_id.lower()}_observation_missing")
        hops.append(entry)

    # De-duplicate while preserving order.
    deduped: List[str] = []
    for r in reasons:
        if r not in deduped:
            deduped.append(r)
    reasons = deduped

    error_reasons = {
        r
        for r in reasons
        if not r.endswith("_observation_missing")
    }
    if transport_failed or error_reasons:
        policy_result = "ERROR"
    elif any(h["evidence_status"] != "observed" for h in hops):
        policy_result = "UNKNOWN"
    else:
        classes = [GROUP_CLASS[h["group"]] for h in hops]
        if all(c == "hybrid" for c in classes):
            policy_result = "VERIFIED_HYBRID"
        else:
            policy_result = "NOT_READY"

    # Compare observed values against fixture expectations without substituting.
    fixture_match = True
    if fixture_expected.get("result") != policy_result:
        fixture_match = False
    if transport_failed:
        fixture_match = False
    if client_exit_code != 0:
        fixture_match = False
    by_id = {h["id"]: h for h in hops}
    exp_a = fixture_expected.get("hop_a")
    if exp_a is not None:
        if by_id["A"]["evidence_status"] != "observed" or by_id["A"]["group"] != exp_a:
            fixture_match = False
    exp_b = fixture_expected.get("hop_b")
    if exp_b == "omitted":
        if by_id["B"]["evidence_status"] != "missing" or by_id["B"]["group"] is not None:
            fixture_match = False
    elif exp_b is not None:
        if by_id["B"]["evidence_status"] != "observed" or by_id["B"]["group"] != exp_b:
            fixture_match = False

    report = {
        "version": REPORT_VERSION,
        "run_id": run_id,
        "scenario": scenario,
        "observed_at": observed_at or _utc_now(),
        "request_id": request_id,
        "transport_status": "failed" if transport_failed else "ok",
        "hops": hops,
        "policy_result": policy_result,
        "reasons": reasons,
        "fixture_expected": fixture_expected,
        "fixture_match": fixture_match,
        "runtime": runtime,
    }
    return report


def check_policy(report: Dict[str, Any], require_hybrid: bool) -> Tuple[bool, str]:
    """Explicit policy check for one case report."""
    if "cases" in report:
        return False, "report is a matrix; select one case with --scenario"
    if report.get("policy_result") == "ERROR":
        return False, f"policy ERROR: {', '.join(report.get('reasons', []))}"
    if not require_hybrid:
        ok = report.get("policy_result") in ("VERIFIED_HYBRID", "NOT_READY", "UNKNOWN")
        return ok, f"policy result {report.get('policy_result')}"
    if report.get("transport_status") != "ok":
        return False, "transport did not complete"
    if not report.get("fixture_match"):
        return False, "observed fixture behavior does not match fixture expectation"
    hops = report.get("hops", [])
    if len(hops) < 2:
        return False, "missing required hop observations"
    for hop in hops:
        group = hop.get("group")
        if hop.get("evidence_status") != "observed" or GROUP_CLASS.get(group) != "hybrid":
            return (
                False,
                f"hop {hop.get('id')} is {group or 'unobserved'}, hybrid not verified",
            )
    if report.get("policy_result") != "VERIFIED_HYBRID":
        return False, f"policy result is {report.get('policy_result')}"
    return True, "all required hops verified hybrid"


def render_markdown(matrix: Dict[str, Any]) -> str:
    lines = [
        "# Post-Quantum TLS Lab matrix report",
        "",
        f"Generated: {matrix.get('generated_at', '')}",
        f"Matrix run ID: {matrix.get('run_id', '')}",
        "",
    ]
    runtime = matrix.get("runtime", {})
    lines.append(f"OpenSSL: {runtime.get('openssl_version', 'unknown')}")
    lines.append(f"Platform: {runtime.get('platform', 'unknown')}")
    lines.append("")
    lines.append("| Scenario | Hop A (client-edge) | Hop B (edge-backend) | Policy result | Expected | Fixture match |")
    lines.append("|---|---|---|---|---|---|")
    for case in matrix.get("cases", []):
        hops = {h["id"]: h for h in case.get("hops", [])}
        a = hops.get("A", {})
        b = hops.get("B", {})
        a_txt = f"{a.get('group')} ({a.get('tls_version')})" if a.get("evidence_status") == "observed" else "UNKNOWN (missing)"
        b_txt = f"{b.get('group')} ({b.get('tls_version')})" if b.get("evidence_status") == "observed" else "UNKNOWN (missing)"
        exp = case.get("fixture_expected", {})
        lines.append(
            f"| {case.get('scenario')} | {a_txt} | {b_txt} | {case.get('policy_result')} "
            f"| {exp.get('result')} | {case.get('fixture_match')} |"
        )
    lines.append("")
    lines.append("## Reasons and evidence")
    lines.append("")
    for case in matrix.get("cases", []):
        reasons = ", ".join(case.get("reasons", [])) or "none"
        lines.append(
            f"- **{case.get('scenario')}**: request_id `{case.get('request_id')}`, "
            f"transport `{case.get('transport_status')}`, reasons: {reasons}"
        )
    lines.append("")
    lines.append("Raw JSONL event evidence is stored under `reports/evidence/`.")
    lines.append("")
    return "\n".join(lines)
