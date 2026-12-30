"""Synthetic multi-hop TLS chain fixture, runner and policy classifier.

The chain fixture uses pinned OpenSSL 3.5.6 nodes in fresh Compose projects on
an internal network. Every hop is a separate fresh TLS 1.3 connection and every
endpoint emits a sanitized event on the actual request socket. Missing or
partial evidence stays UNKNOWN; contradictions and transport failures are
ERROR. No reported value is inferred from configuration.
"""

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .events import is_uuid
from .report import GROUP_CLASS, TLS_VERSION_EXPECTED, canonical_group
from .runner import (
    IMAGE,
    OPENSSL_VERSION_PIN,
    ROOT,
    RunnerError,
    ensure_image,
    run_cmd,
    runtime_metadata,
)

CHAIN_SCHEMA = "pqcutover.chain.event.v1"
CHAIN_PIN = "pqcutover-chain-node 1"
CHAIN_FIXTURE = ROOT / "fixtures" / "chains.json"
CHAIN_COMPOSE = ROOT / "compose.chain.yaml"
CHAIN_NODES = ("client", "edge", "gateway1", "gateway2", "backend")
CHAIN_HOP_IDS = ("A", "B", "C", "D")
CHAIN_EVENT_TYPES = {"chain_hop_observation", "chain_transport_error"}
REPORT_VERSION = 1

# The Compose topology is fixed to these node names. Both chain lengths are
# selectable from the fixture; unsupported node names or hop shapes fail closed.
EXPECTED_TOPOLOGIES: Dict[str, Dict[str, Any]] = {
    "three-hop": {
        "nodes": ["client", "edge", "gateway1", "backend"],
        "hops": [
            {"id": "A", "from": "client", "to": "edge"},
            {"id": "B", "from": "edge", "to": "gateway1"},
            {"id": "C", "from": "gateway1", "to": "backend"},
        ],
    },
    "four-hop": {
        "nodes": ["client", "edge", "gateway1", "gateway2", "backend"],
        "hops": [
            {"id": "A", "from": "client", "to": "edge"},
            {"id": "B", "from": "edge", "to": "gateway1"},
            {"id": "C", "from": "gateway1", "to": "gateway2"},
            {"id": "D", "from": "gateway2", "to": "backend"},
        ],
    },
}

_CHAIN_FIELDS = {
    "schema",
    "event_type",
    "hop",
    "side",
    "from",
    "to",
    "request_id",
    "observation_id",
    "tls_version",
    "group",
    "stage",
    "reason",
    "observed_at",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_chain_event_line(line: str) -> Optional[Dict[str, Any]]:
    """Return a chain event dict, or None for noise or another schema."""
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("schema") != CHAIN_SCHEMA:
        return None
    if obj.get("event_type") not in CHAIN_EVENT_TYPES:
        return None
    if obj.get("side") not in CHAIN_NODES:
        return None
    if obj.get("hop") is not None and obj.get("hop") not in CHAIN_HOP_IDS:
        return None
    return obj


def sanitize_chain_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only schema fields; never keep arbitrary payload or key material."""
    return {k: ev[k] for k in _CHAIN_FIELDS if k in ev}


def _validate_fixture_data(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise RunnerError("fixtures/chains.json has invalid schema_version")
    topologies_in = data.get("topologies")
    if not isinstance(topologies_in, dict) or set(topologies_in) != set(EXPECTED_TOPOLOGIES):
        raise RunnerError(
            "fixtures/chains.json topologies must be " + ", ".join(EXPECTED_TOPOLOGIES)
        )
    topologies: Dict[str, Dict[str, Any]] = {}
    for name, expected in EXPECTED_TOPOLOGIES.items():
        raw = topologies_in.get(name)
        if not isinstance(raw, dict):
            raise RunnerError(f"fixtures/chains.json topology '{name}' is malformed")
        nodes = raw.get("nodes")
        if nodes != expected["nodes"]:
            raise RunnerError(
                f"fixtures/chains.json topology '{name}' nodes must match {expected['nodes']}"
            )
        hops = raw.get("hops")
        if not isinstance(hops, list) or len(hops) != len(expected["hops"]):
            raise RunnerError(f"fixtures/chains.json topology '{name}' hops are malformed")
        normalized_hops: List[Dict[str, str]] = []
        for spec, exp in zip(hops, expected["hops"]):
            if not isinstance(spec, dict):
                raise RunnerError(f"fixtures/chains.json topology '{name}' hop is malformed")
            if (
                spec.get("id") != exp["id"]
                or spec.get("from") != exp["from"]
                or spec.get("to") != exp["to"]
            ):
                raise RunnerError(
                    f"fixtures/chains.json topology '{name}' hop must be {exp}"
                )
            normalized_hops.append(dict(exp))
        topologies[name] = {
            "name": name,
            "nodes": list(expected["nodes"]),
            "hops": normalized_hops,
        }

    cases_in = data.get("cases")
    if not isinstance(cases_in, list) or not cases_in:
        raise RunnerError("fixtures/chains.json has no cases")
    seen = set()
    cases: List[Dict[str, Any]] = []
    for raw in cases_in:
        if not isinstance(raw, dict):
            raise RunnerError("fixtures/chains.json case is malformed")
        name = raw.get("name")
        if (
            not isinstance(name, str)
            or not name
            or name in seen
            or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in name)
            or not name[0].isalnum()
        ):
            raise RunnerError(f"fixtures/chains.json invalid or duplicate case name: {name!r}")
        seen.add(name)
        chain = raw.get("chain")
        if chain not in topologies:
            raise RunnerError(f"fixtures/chains.json case '{name}' has unknown chain {chain!r}")
        topology = topologies[chain]
        hop_ids = [h["id"] for h in topology["hops"]]
        groups = raw.get("groups")
        if not isinstance(groups, dict) or set(groups) != set(hop_ids):
            raise RunnerError(f"fixtures/chains.json case '{name}' groups are malformed")
        for hid in hop_ids:
            if groups.get(hid) not in GROUP_CLASS:
                raise RunnerError(
                    f"fixtures/chains.json case '{name}' hop {hid} has unknown group"
                )
        unobserved = raw.get("unobserved_hops", [])
        if (
            not isinstance(unobserved, list)
            or any(h not in hop_ids for h in unobserved)
            or len(set(unobserved)) != len(unobserved)
        ):
            raise RunnerError(f"fixtures/chains.json case '{name}' unobserved_hops is invalid")
        expected = raw.get("expected")
        if not isinstance(expected, dict):
            raise RunnerError(f"fixtures/chains.json case '{name}' expected is malformed")
        exp_result = expected.get("result")
        exp_hops = expected.get("hops")
        if exp_result not in ("VERIFIED_HYBRID", "NOT_READY", "UNKNOWN"):
            raise RunnerError(f"fixtures/chains.json case '{name}' has invalid expected result")
        if not isinstance(exp_hops, dict) or set(exp_hops) != set(hop_ids):
            raise RunnerError(f"fixtures/chains.json case '{name}' expected hops are malformed")
        for hid in hop_ids:
            if hid in unobserved:
                if exp_hops[hid] != "omitted":
                    raise RunnerError(
                        f"fixtures/chains.json case '{name}' unobserved hop {hid} must be omitted"
                    )
            elif exp_hops[hid] != groups[hid]:
                raise RunnerError(
                    f"fixtures/chains.json case '{name}' expected hop {hid} must match groups"
                )
        if unobserved:
            implied = "UNKNOWN"
        elif all(GROUP_CLASS[groups[h]] == "hybrid" for h in hop_ids):
            implied = "VERIFIED_HYBRID"
        else:
            implied = "NOT_READY"
        if exp_result != implied:
            raise RunnerError(
                f"fixtures/chains.json case '{name}' expected result must be {implied}"
            )
        cases.append(
            {
                "name": name,
                "description": str(raw.get("description", "")),
                "chain": chain,
                "groups": {h: groups[h] for h in hop_ids},
                "unobserved_hops": list(unobserved),
                "expected": {
                    "result": exp_result,
                    "hops": {h: exp_hops[h] for h in hop_ids},
                },
            }
        )
    return {"schema_version": 1, "topologies": topologies, "cases": cases}


def load_chain_fixture(path: Optional[Path] = None) -> Dict[str, Any]:
    fixture_path = Path(path) if path is not None else CHAIN_FIXTURE
    try:
        data = json.loads(fixture_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunnerError(f"cannot load chain fixture: {exc}") from exc
    return _validate_fixture_data(data)


def build_chain_report(
    case: Dict[str, Any],
    topology: Dict[str, Any],
    events: List[Dict[str, Any]],
    request_id: str,
    run_id: str,
    client_exit_code: int,
    runtime: Dict[str, Any],
    extra_reasons: Optional[List[str]] = None,
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify one chain run from measured socket events only."""
    reasons: List[str] = list(extra_reasons or [])
    hops_by_id = {h["id"]: h for h in topology["hops"]}
    obs_map: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    seen_obs_ids = set()
    transport_reasons: List[str] = []

    for ev in events:
        if not isinstance(ev, dict) or ev.get("schema") != CHAIN_SCHEMA:
            continue
        etype = ev.get("event_type")
        if etype == "chain_hop_observation":
            hop = ev.get("hop")
            side = ev.get("side")
            spec = hops_by_id.get(hop) if isinstance(hop, str) else None
            if spec is None:
                reasons.append(f"malformed_observation_hop_{hop}")
                continue
            if side not in (spec["from"], spec["to"]):
                reasons.append(f"malformed_observation_side_{hop}_{side}")
                continue
            rid = ev.get("request_id")
            oid = ev.get("observation_id")
            version = ev.get("tls_version")
            group = ev.get("group")
            if (
                not is_uuid(rid)
                or not is_uuid(oid)
                or not isinstance(version, str)
                or not version
                or not isinstance(group, str)
                or not group
            ):
                reasons.append("malformed_event")
                continue
            if ev.get("from") != spec["from"] or ev.get("to") != spec["to"]:
                reasons.append(f"mismatched_hop_endpoints_{hop}")
                continue
            if rid != request_id:
                reasons.append("mismatched_request_id")
                continue
            if oid in seen_obs_ids:
                reasons.append("duplicate_observation_id")
                continue
            seen_obs_ids.add(oid)
            obs_map.setdefault((hop, side), []).append(ev)
        elif etype == "chain_transport_error":
            side = ev.get("side")
            hop = ev.get("hop")
            rid = ev.get("request_id")
            stage = ev.get("stage")
            why = ev.get("reason")
            if side not in CHAIN_NODES:
                reasons.append("malformed_event")
                continue
            if hop is None or hop not in hops_by_id:
                reasons.append(f"malformed_transport_error_hop_{hop}")
                continue
            if not isinstance(stage, str) or not stage or not isinstance(why, str) or not why:
                reasons.append("malformed_event")
                continue
            if not is_uuid(rid):
                reasons.append("malformed_transport_error_request_id")
            elif rid != request_id:
                reasons.append("mismatched_request_id")
                continue
            transport_reasons.append(f"transport_{side}_{stage}_{why}")
        else:
            reasons.append("malformed_event")

    for (hop, side), items in obs_map.items():
        if len(items) > 1:
            reasons.append(f"duplicate_observation_hop_{hop}_{side}")

    hops: List[Dict[str, Any]] = []
    for spec in topology["hops"]:
        hid = spec["id"]
        sides = [spec["from"], spec["to"]]
        present_sides = [side for side in sides if obs_map.get((hid, side))]
        found: List[Tuple[str, Dict[str, Any]]] = []
        for side in sides:
            for ev in obs_map.get((hid, side), []):
                found.append((side, ev))
        entry: Dict[str, Any] = {
            "id": hid,
            "from": spec["from"],
            "to": spec["to"],
            "tls_version": None,
            "group": None,
            "evidence_status": "missing",
            "evidence_source": None,
            "observation_id": None,
            "observation_ids": [],
            "evidence_sources": [],
        }
        if found:
            groups = {canonical_group(ev.get("group")) for _, ev in found}
            versions = {ev.get("tls_version") for _, ev in found}
            if len(groups) > 1 or len(versions) > 1:
                reasons.append(f"contradictory_observation_hop_{hid}")
            primary_side = present_sides[0]
            primary = obs_map[(hid, primary_side)][0]
            entry["tls_version"] = primary.get("tls_version")
            entry["group"] = canonical_group(primary.get("group"))
            entry["evidence_status"] = "observed" if len(present_sides) == 2 else "partial"
            entry["evidence_source"] = "+".join(present_sides)
            entry["evidence_sources"] = list(present_sides)
            entry["observation_id"] = primary.get("observation_id")
            entry["observation_ids"] = [
                ev.get("observation_id")
                for _, ev in found
                if isinstance(ev.get("observation_id"), str)
            ]
            for _, ev in found:
                g = canonical_group(ev.get("group"))
                if g not in GROUP_CLASS:
                    reasons.append(f"unknown_group_hop_{hid}")
                if ev.get("tls_version") != TLS_VERSION_EXPECTED:
                    reasons.append(f"unexpected_tls_version_hop_{hid}")
            if entry["evidence_status"] == "partial":
                reasons.append(f"hop_{hid.lower()}_partial_observation")
        else:
            reasons.append(f"hop_{hid.lower()}_observation_missing")
        hops.append(entry)

    if client_exit_code != 0:
        transport_reasons.append(f"client_exit_{client_exit_code}")
    transport_failed = bool(transport_reasons)
    if transport_failed:
        reasons.extend(transport_reasons)

    deduped: List[str] = []
    for r in reasons:
        if r not in deduped:
            deduped.append(r)
    reasons = deduped

    error_reasons = [
        r
        for r in reasons
        if not r.endswith("_observation_missing") and not r.endswith("_partial_observation")
    ]
    if transport_failed or error_reasons:
        policy_result = "ERROR"
    elif any(h["evidence_status"] != "observed" for h in hops):
        policy_result = "UNKNOWN"
    else:
        classes = [GROUP_CLASS.get(h["group"]) for h in hops]
        if all(c == "hybrid" for c in classes):
            policy_result = "VERIFIED_HYBRID"
        else:
            policy_result = "NOT_READY"

    expected = case["expected"]
    fixture_match = True
    if expected.get("result") != policy_result:
        fixture_match = False
    if transport_failed or client_exit_code != 0:
        fixture_match = False
    if extra_reasons:
        fixture_match = False
    by_id = {h["id"]: h for h in hops}
    exp_hops = expected.get("hops", {})
    for spec in topology["hops"]:
        hid = spec["id"]
        exp = exp_hops.get(hid)
        hop = by_id[hid]
        if exp == "omitted":
            if (
                hop["evidence_status"] != "missing"
                or hop["group"] is not None
                or hop["observation_ids"]
            ):
                fixture_match = False
        elif exp is not None:
            if hop["evidence_status"] != "observed" or hop["group"] != exp:
                fixture_match = False
        else:
            fixture_match = False

    return {
        "version": REPORT_VERSION,
        "run_id": run_id,
        "scenario": case["name"],
        "description": case.get("description", ""),
        "chain": topology["name"],
        "hop_count": len(hops),
        "nodes": list(topology["nodes"]),
        "observed_at": observed_at or utc_now(),
        "request_id": request_id,
        "transport_status": "failed" if transport_failed else "ok",
        "hops": hops,
        "policy_result": policy_result,
        "reasons": reasons,
        "fixture_expected": {
            "result": expected.get("result"),
            "hops": dict(expected.get("hops", {})),
        },
        "fixture_match": fixture_match,
        "runtime": runtime,
    }


def validate_chain_runtime(runtime: Dict[str, Any]) -> List[str]:
    """Return pin violations for chain runtime metadata."""
    problems: List[str] = []
    openssl = runtime.get("openssl_version")
    if not isinstance(openssl, str) or not openssl:
        problems.append("openssl version is missing")
    elif OPENSSL_VERSION_PIN not in openssl:
        problems.append(
            f"openssl is not pinned {OPENSSL_VERSION_PIN}: {openssl!r}"
        )
    platform = runtime.get("platform")
    if not isinstance(platform, str) or not platform.startswith("linux/"):
        problems.append(f"platform is not linux/*: {platform!r}")
    if runtime.get("chain_node") != CHAIN_PIN:
        problems.append(
            f"chain-node is not pinned {CHAIN_PIN}: {runtime.get('chain_node')!r}"
        )
    return problems


def _image_has_chain_node() -> bool:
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
                "/usr/local/bin/chain-node",
                IMAGE,
                "version",
            ],
            timeout=30,
        )
    except RunnerError:
        return False
    return r.returncode == 0 and (r.stdout or "").strip() == CHAIN_PIN


def ensure_chain_image(rebuild: bool = False) -> Tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found on PATH"
    ok, detail = ensure_image(rebuild=False)
    if not ok:
        return False, f"base image unavailable: {detail}"
    if rebuild or not _image_has_chain_node():
        ok, detail = ensure_image(rebuild=True)
        if not ok:
            return False, f"base image rebuild failed: {detail}"
        if not _image_has_chain_node():
            return (
                False,
                "base image pqcutover:local lacks chain-node; "
                "rebuild it with docker build -t pqcutover:local .",
            )
    return True, f"image {IMAGE} has chain-node"


def chain_runtime_metadata() -> Dict[str, Any]:
    meta = runtime_metadata()
    meta["chain_node"] = None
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
                "/usr/local/bin/chain-node",
                IMAGE,
                "version",
            ],
            timeout=30,
        )
        if r.returncode == 0:
            meta["chain_node"] = (r.stdout or "").strip()
    except RunnerError:
        pass
    return meta


def _chain_env(
    case: Dict[str, Any],
    topology: Dict[str, Any],
    request_id: str,
    env_overrides: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    env = os.environ.copy()
    env["PQ_CLIENT_REQUEST_ID"] = request_id
    env.setdefault("PQ_TIMEOUT_MS", "5000")
    hop_ids = [h["id"] for h in topology["hops"]]
    for hid in hop_ids:
        env[f"CHAIN_HOP_{hid}_GROUPS"] = case["groups"][hid]
    for node in ("EDGE", "GATEWAY1", "GATEWAY2", "BACKEND"):
        env[f"CHAIN_{node}_SUPPRESS_IN"] = "0"
    for node in ("EDGE", "GATEWAY1", "GATEWAY2"):
        env[f"CHAIN_{node}_SUPPRESS_OUT"] = "0"
    env["CHAIN_CLIENT_SUPPRESS_OUT"] = "0"
    if topology["name"] == "three-hop":
        env["CHAIN_GATEWAY1_NEXT"] = "backend"
        env["CHAIN_GATEWAY1_SERVER_NAME"] = "backend"
        env["CHAIN_BACKEND_PREV"] = "gateway1"
        env["CHAIN_BACKEND_HOP"] = "C"
        env["CHAIN_BACKEND_GROUPS"] = case["groups"]["C"]
    else:
        env["CHAIN_GATEWAY1_NEXT"] = "gateway2"
        env["CHAIN_GATEWAY1_SERVER_NAME"] = "gateway2"
        env["CHAIN_BACKEND_PREV"] = "gateway2"
        env["CHAIN_BACKEND_HOP"] = "D"
        env["CHAIN_BACKEND_GROUPS"] = case["groups"]["D"]
    hops_by_id = {h["id"]: h for h in topology["hops"]}
    for hid in case.get("unobserved_hops", []):
        spec = hops_by_id[hid]
        if spec["from"] == "client":
            env["CHAIN_CLIENT_SUPPRESS_OUT"] = "1"
        else:
            env[f"CHAIN_{spec['from'].upper()}_SUPPRESS_OUT"] = "1"
        if spec["to"] == "backend":
            env["CHAIN_BACKEND_SUPPRESS_IN"] = "1"
        else:
            env[f"CHAIN_{spec['to'].upper()}_SUPPRESS_IN"] = "1"
    env.update(env_overrides or {})
    return env


def run_chain_case(
    case: Dict[str, Any],
    topology: Dict[str, Any],
    runtime: Optional[Dict[str, Any]] = None,
    evidence_dir: Optional[Path] = None,
    request_id: Optional[str] = None,
    timeout_seconds: int = 60,
    rebuild: bool = False,
    env_overrides: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run one chain case in a fresh Compose project and classify its events."""
    if runtime is None:
        ok, detail = ensure_chain_image(rebuild=rebuild)
        if not ok:
            raise RunnerError(detail)
        runtime = chain_runtime_metadata()
        problems = validate_chain_runtime(runtime)
        if problems:
            raise RunnerError("pinned chain runtime check failed: " + "; ".join(problems))

    req_id = request_id or str(uuid.uuid4())
    run_id = str(uuid.uuid4())
    env = _chain_env(case, topology, req_id, env_overrides)
    project = f"pqcutover-chain-{uuid.uuid4().hex[:12]}"
    base = ["docker", "compose", "-p", project, "-f", str(CHAIN_COMPOSE)]
    active = ["backend", "gateway1"]
    if topology["name"] == "four-hop":
        active.append("gateway2")
    active.append("edge")

    extra_reasons: List[str] = []
    client_rc = 124
    client_out = ""
    client_err = ""
    logs_out = ""
    teardown_ok = False
    teardown_detail = ""

    try:
        try:
            up = run_cmd(
                base
                + ["up", "-d", "--wait", "--wait-timeout", "25"]
                + active,
                env=env,
                timeout=max(timeout_seconds, 45),
            )
        except RunnerError as exc:
            up = None
            extra_reasons.append(f"compose_up_failed: {exc}")
        if up is not None and up.returncode != 0:
            extra_reasons.append("compose_up_failed")
        if up is not None and up.returncode == 0:
            try:
                client = run_cmd(
                    base + ["run", "--rm", "-T", "--no-deps", "client"],
                    env=env,
                    timeout=25,
                )
                client_rc = client.returncode
                client_out = client.stdout or ""
                client_err = client.stderr or ""
            except RunnerError as exc:
                extra_reasons.append(f"client_run_failed: {exc}")
                client_rc = 124
            try:
                logs = run_cmd(
                    base + ["logs", "--no-color", "--no-log-prefix"] + active,
                    env=env,
                    timeout=15,
                )
                logs_out = (logs.stdout or "") + "\n" + (logs.stderr or "")
            except RunnerError as exc:
                extra_reasons.append(f"log_capture_failed: {exc}")
        else:
            try:
                logs = run_cmd(
                    base + ["logs", "--no-color", "--no-log-prefix"] + active,
                    env=env,
                    timeout=10,
                )
                logs_out = (logs.stdout or "") + "\n" + (logs.stderr or "")
            except RunnerError:
                pass
    finally:
        try:
            down = run_cmd(
                base + ["down", "--remove-orphans", "--volumes", "--timeout", "5"],
                env=env,
                timeout=30,
            )
            teardown_ok = down.returncode == 0
            if not teardown_ok:
                teardown_detail = (down.stderr or down.stdout or "").strip()[-400:]
                extra_reasons.append("teardown_failed")
        except RunnerError as exc:
            teardown_ok = False
            teardown_detail = str(exc)
            extra_reasons.append("teardown_failed")

    events: List[Dict[str, Any]] = []
    for line in (client_out + "\n" + logs_out).splitlines():
        ev = parse_chain_event_line(line)
        if ev is not None:
            events.append(sanitize_chain_event(ev))
    events.sort(
        key=lambda e: (
            str(e.get("hop") or ""),
            str(e.get("side") or ""),
            str(e.get("event_type") or ""),
            str(e.get("observation_id") or ""),
        )
    )
    if evidence_dir is not None:
        ev_dir = Path(evidence_dir)
        ev_dir.mkdir(parents=True, exist_ok=True)
        evidence_path = ev_dir / f"{case['name']}.jsonl"
        with evidence_path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    report = build_chain_report(
        case=case,
        topology=topology,
        events=events,
        request_id=req_id,
        run_id=run_id,
        client_exit_code=client_rc,
        runtime=runtime,
        extra_reasons=extra_reasons,
    )
    return {
        "report": report,
        "events": events,
        "client_exit_code": client_rc,
        "client_stderr": client_err,
        "teardown_ok": teardown_ok,
        "teardown_detail": teardown_detail,
        "project": project,
    }


def _hop_cell(case: Dict[str, Any], hop_id: str) -> str:
    hop = next((h for h in case.get("hops", []) if h.get("id") == hop_id), None)
    if hop is None:
        return "-"
    status = hop.get("evidence_status")
    group = hop.get("group") or "UNKNOWN"
    if status == "observed":
        return str(group)
    if status == "partial":
        return f"{group} (partial)"
    return "UNKNOWN (missing)"


def format_chain_table(matrix: Dict[str, Any]) -> str:
    rows = [
        (
            "Scenario",
            "Chain",
            "Hop A",
            "Hop B",
            "Hop C",
            "Hop D",
            "Result",
            "Expected",
            "Match",
        )
    ]
    for case in matrix.get("cases", []):
        rows.append(
            (
                str(case.get("scenario")),
                str(case.get("chain")),
                _hop_cell(case, "A"),
                _hop_cell(case, "B"),
                _hop_cell(case, "C"),
                _hop_cell(case, "D"),
                str(case.get("policy_result")),
                str(case.get("fixture_expected", {}).get("result")),
                str(case.get("fixture_match")),
            )
        )
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    lines = []
    for idx, row in enumerate(rows):
        line = "  ".join(row[i].ljust(widths[i]) for i in range(len(row)))
        lines.append(line)
        if idx == 0:
            lines.append("  ".join("-" * widths[i] for i in range(len(widths))))
    return "\n".join(lines)


def _hop_detail(hop: Dict[str, Any]) -> str:
    ids = ", ".join(f"`{oid}`" for oid in hop.get("observation_ids", [])) or "none"
    return (
        f"- **Hop {hop.get('id')}** ({hop.get('from')} -> {hop.get('to')}): "
        f"{hop.get('evidence_status')}, group `{hop.get('group') or 'UNKNOWN'}`, "
        f"TLS `{hop.get('tls_version') or 'unknown'}`, "
        f"evidence `{hop.get('evidence_source') or 'none'}`, observations {ids}"
    )


def render_chain_markdown(matrix: Dict[str, Any]) -> str:
    runtime = matrix.get("runtime", {})
    lines = [
        "# Post-Quantum TLS Lab multi-hop chain report",
        "",
        f"Generated: {matrix.get('generated_at', '')}",
        f"Matrix run ID: {matrix.get('run_id', '')}",
        f"OpenSSL: {runtime.get('openssl_version', 'unknown')}",
        f"Chain node: {runtime.get('chain_node', 'unknown')}",
        f"Platform: {runtime.get('platform', 'unknown')}",
        "",
        "## Topologies",
        "",
    ]
    for name, topo in matrix.get("fixture", {}).get("topologies", {}).items():
        path = " -> ".join(topo.get("nodes", []))
        hops = ", ".join(
            f"{h.get('id')}: {h.get('from')}->{h.get('to')}"
            for h in topo.get("hops", [])
        )
        lines.append(f"- **{name}** ({len(topo.get('hops', []))} hops): {path} ({hops})")
    lines += [
        "",
        "## Results",
        "",
        "| Scenario | Chain | Hop A | Hop B | Hop C | Hop D | Policy result | Expected | Fixture match |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for case in matrix.get("cases", []):
        exp = case.get("fixture_expected", {})
        lines.append(
            f"| {case.get('scenario')} | {case.get('chain')} | "
            f"{_hop_cell(case, 'A')} | {_hop_cell(case, 'B')} | "
            f"{_hop_cell(case, 'C')} | {_hop_cell(case, 'D')} | "
            f"{case.get('policy_result')} | {exp.get('result')} | "
            f"{case.get('fixture_match')} |"
        )
    lines += ["", "## Hop details", ""]
    for case in matrix.get("cases", []):
        lines.append(
            f"### {case.get('scenario')} ({case.get('chain')}, "
            f"{case.get('hop_count')} hops)"
        )
        lines.append("")
        for hop in case.get("hops", []):
            lines.append(_hop_detail(hop))
        lines.append("")
    lines += ["## Reasons and evidence", ""]
    for case in matrix.get("cases", []):
        reasons = ", ".join(case.get("reasons", [])) or "none"
        lines.append(
            f"- **{case.get('scenario')}**: request_id `{case.get('request_id')}`, "
            f"transport `{case.get('transport_status')}`, reasons: {reasons}"
        )
    lines += [
        "",
        "Raw sanitized JSONL event evidence is stored under `reports/chain-evidence/`.",
        "",
    ]
    return "\n".join(lines)


def run_chain_matrix(
    output: Path, rebuild: bool = False
) -> Tuple[Dict[str, Any], int, List[str]]:
    fixture = load_chain_fixture()
    ok, detail = ensure_chain_image(rebuild=rebuild)
    if not ok:
        raise RunnerError(detail)
    runtime = chain_runtime_metadata()
    problems = validate_chain_runtime(runtime)
    if problems:
        raise RunnerError(
            "pinned chain runtime check failed: " + "; ".join(problems)
        )

    output = Path(output)
    evidence_dir = output.parent / "chain-evidence"
    cases: List[Dict[str, Any]] = []
    all_match = True
    teardown_all = True
    for case in fixture["cases"]:
        topology = fixture["topologies"][case["chain"]]
        result = run_chain_case(
            case,
            topology,
            runtime=runtime,
            evidence_dir=evidence_dir,
        )
        report = result["report"]
        cases.append(report)
        if not report.get("fixture_match"):
            all_match = False
        if not result.get("teardown_ok"):
            teardown_all = False

    matrix = {
        "schema_version": 1,
        "kind": "pqcutover.chain.matrix.v1",
        "run_id": str(uuid.uuid4()),
        "generated_at": utc_now(),
        "runtime": runtime,
        "fixture": {"topologies": fixture["topologies"]},
        "cases": cases,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    md_path = output.with_suffix(".md")
    md_path.write_text(render_chain_markdown(matrix), encoding="utf-8")
    exit_code = 0 if (all_match and teardown_all) else 1
    return matrix, exit_code, [str(output), str(md_path), str(evidence_dir)]
