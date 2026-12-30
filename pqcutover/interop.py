"""Cross-library TLS interop probes: pure validation/classification plus the
pinned multi-stack matrix runner.

Each probe is a direct one-hop TLS 1.3 request between a pinned client stack
and a pinned server stack on container loopback. Both sides emit structured
JSONL observations with the actual negotiated group read from the request
socket. No host mounts, published ports, external network, or simulated data.
"""

import json
import os
import shutil
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .events import is_uuid
from .report import GROUP_CLASS, TLS_VERSION_EXPECTED, canonical_group
from .runner import (
    ROOT,
    RunnerError,
    ensure_image,
    run_cmd,
    utc_now,
)

INTEROP_IMAGE = "pqcutover-interop:local"
INTEROP_FIXTURE = ROOT / "fixtures" / "interop.json"
EVENT_SCHEMA = "pqcutover.interop.event.v1"
EVENT_TYPES = {"handshake_observation", "transport_error"}
SIDES = ("client", "server")
STACKS = ("openssl", "go", "rustls", "boringssl")
MODES = ("hybrid", "classical")
REPORT_VERSION = 1
MATRIX_KIND = "pqcutover.interop.matrix.v1"

# Pinned toolchains and TLS stack versions. These are checked at runtime
# against each peer's own --version output and against committed build files.
PINNED_VERSIONS = {
    "openssl": "OpenSSL 3.5.6",
    "go": "go1.27.5",
    "rustls": "rustls 0.23.49",
    "aws-lc-rs": "aws-lc-rs 1.20.0",
    "boringssl": "f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3",
}

_EVENT_FIELDS = (
    "schema",
    "event_type",
    "side",
    "stack",
    "request_id",
    "observation_id",
    "tls_version",
    "group",
    "stage",
    "reason",
    "observed_at",
)


def _utc_now() -> str:
    return utc_now()


def load_interop_fixture() -> Dict[str, Any]:
    try:
        data = json.loads(INTEROP_FIXTURE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunnerError(f"cannot load interop fixture: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise RunnerError("fixtures/interop.json has invalid schema_version")
    if data.get("stacks") != list(STACKS):
        raise RunnerError(
            "fixtures/interop.json stacks must be " + ", ".join(STACKS)
        )
    modes = data.get("modes")
    if not isinstance(modes, dict) or set(modes) != set(MODES):
        raise RunnerError(
            "fixtures/interop.json modes must be " + ", ".join(MODES)
        )
    for mode, spec in modes.items():
        if not isinstance(spec, dict):
            raise RunnerError(f"fixtures/interop.json mode '{mode}' is malformed")
        group = spec.get("group")
        result = spec.get("result")
        if group not in GROUP_CLASS:
            raise RunnerError(
                f"fixtures/interop.json mode '{mode}' has unknown group"
            )
        expected_result = "VERIFIED_HYBRID" if mode == "hybrid" else "NOT_READY"
        if (mode == "hybrid") != (group == "X25519MLKEM768"):
            raise RunnerError(
                f"fixtures/interop.json mode '{mode}' group does not match mode"
            )
        if result != expected_result:
            raise RunnerError(
                f"fixtures/interop.json mode '{mode}' result must be {expected_result}"
            )
    return data


def parse_interop_event_line(line: str) -> Optional[Dict[str, Any]]:
    """Return a validated interop event dict, or None for noise/invalid lines."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("schema") != EVENT_SCHEMA:
        return None
    if obj.get("event_type") not in EVENT_TYPES:
        return None
    if obj.get("side") not in SIDES:
        return None
    if obj.get("stack") not in STACKS:
        return None
    return obj


def parse_interop_event_lines(lines: List[str]) -> List[Dict[str, Any]]:
    events = []
    for line in lines:
        ev = parse_interop_event_line(line)
        if ev is not None:
            events.append(ev)
    return events


def sanitize_interop_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only schema fields; never keep arbitrary payload or key material."""
    return {k: ev[k] for k in _EVENT_FIELDS if k in ev}


def build_interop_report(
    scenario: str,
    client_stack: str,
    server_stack: str,
    fixture_expected: Dict[str, Any],
    events: List[Dict[str, Any]],
    request_id: str,
    run_id: str,
    exit_code: int,
    runtime: Dict[str, Any],
    extra_reasons: Optional[List[str]] = None,
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify one direct interop probe from sanitized events. Pure."""
    reasons: List[str] = []
    if client_stack not in STACKS:
        reasons.append("unknown_client_stack")
    if server_stack not in STACKS:
        reasons.append("unknown_server_stack")

    obs_by_side: Dict[str, List[Dict[str, Any]]] = {}
    seen_obs_ids = set()
    transport_reasons: List[str] = []
    for ev in events:
        etype = ev.get("event_type")
        side = ev.get("side")
        if etype == "transport_error":
            stage = ev.get("stage") or "unknown"
            why = ev.get("reason") or "unknown"
            transport_reasons.append(f"transport_{side}_{stage}_{why}")
            continue
        if etype != "handshake_observation":
            reasons.append("unknown_event_type")
            continue
        if side not in SIDES:
            reasons.append("malformed_observation_side")
            continue
        expected_stack = client_stack if side == "client" else server_stack
        if ev.get("stack") != expected_stack:
            reasons.append(f"stack_mismatch_{side}")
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
            reasons.append(f"malformed_observation_{side}")
            continue
        if rid != request_id:
            reasons.append("mismatched_request_id")
            continue
        if oid in seen_obs_ids:
            reasons.append("duplicate_observation_id")
            continue
        seen_obs_ids.add(oid)
        obs_by_side.setdefault(side, []).append(ev)

    for side, items in obs_by_side.items():
        if len(items) > 1:
            reasons.append(f"duplicate_observation_{side}")

    observations: Dict[str, Dict[str, Any]] = {}
    for side in SIDES:
        expected_stack = client_stack if side == "client" else server_stack
        entry: Dict[str, Any] = {
            "stack": expected_stack,
            "evidence_status": "missing",
            "group": None,
            "tls_version": None,
            "observation_id": None,
        }
        items = obs_by_side.get(side, [])
        if items:
            ev = items[0]
            group = canonical_group(ev.get("group"))
            version = ev.get("tls_version")
            entry.update(
                {
                    "stack": ev.get("stack")
                    if ev.get("stack") in STACKS
                    else expected_stack,
                    "evidence_status": "observed",
                    "group": group,
                    "tls_version": version,
                    "observation_id": ev.get("observation_id"),
                }
            )
            if group not in GROUP_CLASS:
                reasons.append(f"unknown_group_{side}")
            if version != TLS_VERSION_EXPECTED:
                reasons.append(f"unexpected_tls_version_{side}")
        else:
            reasons.append(f"{side}_observation_missing")
        observations[side] = entry

    negotiated_group = None
    client_obs = observations["client"]
    server_obs = observations["server"]
    if (
        client_obs["evidence_status"] == "observed"
        and server_obs["evidence_status"] == "observed"
    ):
        if client_obs["group"] != server_obs["group"]:
            reasons.append("contradictory_group")
        elif client_obs["tls_version"] != server_obs["tls_version"]:
            reasons.append("contradictory_tls_version")
        elif client_obs["group"] in GROUP_CLASS:
            negotiated_group = client_obs["group"]

    reasons.extend(transport_reasons)
    extra = list(extra_reasons or [])
    reasons.extend(extra)
    if exit_code != 0:
        reasons.append(f"exit_{exit_code}")

    deduped: List[str] = []
    for r in reasons:
        if r not in deduped:
            deduped.append(r)
    reasons = deduped

    transport_failed = bool(transport_reasons) or bool(extra) or exit_code != 0
    missing_reasons = {"client_observation_missing", "server_observation_missing"}
    error_reasons = {r for r in reasons if r not in missing_reasons}
    if transport_failed or error_reasons:
        policy_result = "ERROR"
    elif (
        client_obs["evidence_status"] != "observed"
        or server_obs["evidence_status"] != "observed"
    ):
        policy_result = "UNKNOWN"
    else:
        classes = [
            GROUP_CLASS[client_obs["group"]],
            GROUP_CLASS[server_obs["group"]],
        ]
        policy_result = (
            "VERIFIED_HYBRID" if all(c == "hybrid" for c in classes) else "NOT_READY"
        )

    fixture_match = True
    if fixture_expected.get("result") != policy_result:
        fixture_match = False
    if transport_failed or exit_code != 0:
        fixture_match = False
    expected_group = fixture_expected.get("group")
    if expected_group is not None:
        if negotiated_group != expected_group:
            fixture_match = False
        if (
            client_obs["evidence_status"] != "observed"
            or server_obs["evidence_status"] != "observed"
        ):
            fixture_match = False

    return {
        "version": REPORT_VERSION,
        "run_id": run_id,
        "scenario": scenario,
        "observed_at": observed_at or _utc_now(),
        "request_id": request_id,
        "client_stack": client_stack,
        "server_stack": server_stack,
        "transport_status": "failed" if transport_failed else "ok",
        "exit_code": exit_code,
        "observations": observations,
        "negotiated_group": negotiated_group,
        "policy_result": policy_result,
        "reasons": reasons,
        "fixture_expected": fixture_expected,
        "fixture_match": fixture_match,
        "runtime": runtime,
    }


def validate_interop_runtime(runtime: Dict[str, Any]) -> List[str]:
    """Return a list of pin violations for an interop runtime metadata dict."""
    problems: List[str] = []
    for key in ("openssl", "go", "rustls", "boringssl"):
        value = runtime.get(key)
        if not isinstance(value, str) or not value:
            problems.append(f"{key} version is missing")
    if isinstance(runtime.get("openssl"), str) and PINNED_VERSIONS[
        "openssl"
    ] not in runtime["openssl"]:
        problems.append(
            f"openssl is not pinned {PINNED_VERSIONS['openssl']}: {runtime['openssl']!r}"
        )
    if isinstance(runtime.get("go"), str) and PINNED_VERSIONS["go"] not in runtime[
        "go"
    ]:
        problems.append(f"go is not pinned {PINNED_VERSIONS['go']}: {runtime['go']!r}")
    if isinstance(runtime.get("rustls"), str):
        for token in (PINNED_VERSIONS["rustls"], PINNED_VERSIONS["aws-lc-rs"]):
            if token not in runtime["rustls"]:
                problems.append(
                    f"rustls runtime does not contain pinned {token}: {runtime['rustls']!r}"
                )
    if isinstance(runtime.get("boringssl"), str) and PINNED_VERSIONS[
        "boringssl"
    ] not in runtime["boringssl"]:
        problems.append(
            "boringssl is not pinned "
            f"{PINNED_VERSIONS['boringssl']}: {runtime['boringssl']!r}"
        )
    return problems


def _interop_image_exists() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        r = run_cmd(["docker", "image", "inspect", INTEROP_IMAGE], timeout=20)
    except RunnerError:
        return False
    return r.returncode == 0


def _base_supports_interop() -> bool:
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "/usr/local/bin/interop-openssl",
                "pqcutover:local",
                "--version",
            ],
            timeout=30,
        )
    except RunnerError:
        return False
    return r.returncode == 0


def ensure_interop_image(rebuild: bool = False) -> Tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found on PATH"
    ok, detail = ensure_image(rebuild=False)
    if not ok:
        return False, f"base image unavailable: {detail}"
    if not _base_supports_interop():
        ok, detail = ensure_image(rebuild=True)
        if not ok:
            return False, f"base image rebuild failed: {detail}"
        if not _base_supports_interop():
            return (
                False,
                "base image pqcutover:local lacks the interop OpenSSL peer; "
                "rebuild it with docker build -t pqcutover:local .",
            )
    if _interop_image_exists() and not rebuild:
        return True, f"image {INTEROP_IMAGE} already present"
    try:
        r = run_cmd(
            [
                "docker",
                "build",
                "-t",
                INTEROP_IMAGE,
                "-f",
                "Dockerfile.interop",
                ".",
            ],
            timeout=3600,
        )
    except RunnerError as exc:
        return False, str(exc)
    if r.returncode != 0:
        tail = "\n".join((r.stderr or r.stdout or "").strip().splitlines()[-15:])
        return False, f"docker build failed (exit {r.returncode}):\n{tail}"
    if not _interop_image_exists():
        return False, "interop image build produced no image"
    return True, f"built image {INTEROP_IMAGE}"


def interop_runtime_metadata(image: str = INTEROP_IMAGE) -> Dict[str, Any]:
    meta: Dict[str, Any] = {
        "openssl": None,
        "go": None,
        "rustls": None,
        "boringssl": None,
        "platform": None,
        "image_architecture": None,
        "build_identity": None,
        "git_commit": None,
    }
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
                "/usr/local/bin/interop-versions.sh",
                image,
            ],
            timeout=45,
        )
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                key, sep, value = line.partition("=")
                if sep and key in ("openssl", "go", "rustls", "boringssl"):
                    meta[key] = value.strip()
    except RunnerError:
        pass
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--entrypoint",
                "/bin/uname",
                image,
                "-m",
            ],
            timeout=30,
        )
        if r.returncode == 0:
            meta["platform"] = f"linux/{r.stdout.strip()}"
    except RunnerError:
        pass
    try:
        r = run_cmd(["docker", "image", "inspect", image], timeout=20)
        if r.returncode == 0:
            info = json.loads(r.stdout)[0]
            meta["image_architecture"] = info.get("Architecture")
            meta["build_identity"] = info.get("Id")
    except Exception:
        pass
    try:
        r = run_cmd(["git", "rev-parse", "HEAD"], timeout=10)
        if r.returncode == 0:
            meta["git_commit"] = r.stdout.strip()
    except RunnerError:
        pass
    return meta


def _cleanup_container(name: str) -> None:
    try:
        run_cmd(["docker", "rm", "-f", name], timeout=20)
    except RunnerError:
        pass


def run_interop_case(
    client_stack: str,
    server_stack: str,
    mode: str = "hybrid",
    env_overrides: Optional[Dict[str, str]] = None,
    request_id: Optional[str] = None,
    runtime: Optional[Dict[str, Any]] = None,
    evidence_dir: Optional[Path] = None,
    fixture_expected_override: Optional[Dict[str, Any]] = None,
    timeout_seconds: int = 40,
    image: str = INTEROP_IMAGE,
    rebuild: bool = False,
) -> Dict[str, Any]:
    """Run one fresh-container direct probe and return its report."""
    fixture = load_interop_fixture()
    if client_stack not in STACKS:
        raise RunnerError(f"unknown client stack: {client_stack}")
    if server_stack not in STACKS:
        raise RunnerError(f"unknown server stack: {server_stack}")
    if mode not in fixture["modes"] and fixture_expected_override is None:
        raise RunnerError(f"unknown interop mode: {mode}")
    mode_spec = fixture["modes"].get(mode, {})
    expected = fixture_expected_override or {
        "group": mode_spec.get("group"),
        "result": mode_spec.get("result"),
    }
    scenario = f"{mode}-{client_stack}-to-{server_stack}"

    if runtime is None:
        ok, detail = ensure_interop_image(rebuild=rebuild)
        if not ok:
            raise RunnerError(detail)
        runtime = interop_runtime_metadata(image=image)
        problems = validate_interop_runtime(runtime)
        if problems:
            raise RunnerError(
                "pinned interop runtime check failed: " + "; ".join(problems)
            )

    req_id = request_id or str(uuid.uuid4())
    case_run_id = str(uuid.uuid4())
    default_group = mode_spec.get("group") or expected.get("group") or "X25519MLKEM768"
    env_vars: Dict[str, str] = {
        "PQ_REQUEST_ID": req_id,
        "PQ_CLIENT_GROUPS": default_group,
        "PQ_SERVER_GROUPS": default_group,
        "PQ_SERVER_NAME": "localhost",
        "PQ_CLIENT_CA": "/fixtures/certs/ca.crt",
        "PQ_SERVER_CERT": "/fixtures/certs/server.crt",
        "PQ_SERVER_KEY": "/fixtures/certs/server.key",
        "PQ_TIMEOUT_MS": "5000",
    }
    env_vars.update(env_overrides or {})

    container_name = f"pqcutover-interop-{uuid.uuid4().hex[:12]}"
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
            "/usr/local/bin/interop-pair.sh",
            image,
            client_stack,
            server_stack,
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
        extra_reasons.append(f"interop_run_failed: {exc}")
        _cleanup_container(container_name)

    raw = parse_interop_event_lines(stdout.splitlines())
    events = [sanitize_interop_event(ev) for ev in raw]
    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        evidence_path = evidence_dir / f"{scenario}.jsonl"
        with evidence_path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    report = build_interop_report(
        scenario=scenario,
        client_stack=client_stack,
        server_stack=server_stack,
        fixture_expected=expected,
        events=events,
        request_id=req_id,
        run_id=case_run_id,
        exit_code=exit_code,
        runtime=runtime,
        extra_reasons=extra_reasons,
    )
    return {
        "report": report,
        "events": events,
        "exit_code": exit_code,
        "stderr": stderr,
        "scenario": scenario,
    }


def run_interop_matrix(
    output: Path,
    evidence_dir: Optional[Path] = None,
    rebuild: bool = False,
) -> Tuple[Dict[str, Any], int, List[str]]:
    fixture = load_interop_fixture()
    ok, detail = ensure_interop_image(rebuild=rebuild)
    if not ok:
        raise RunnerError(detail)
    runtime = interop_runtime_metadata()
    problems = validate_interop_runtime(runtime)
    if problems:
        raise RunnerError(
            "pinned interop runtime check failed: " + "; ".join(problems)
        )

    ev_dir = evidence_dir if evidence_dir is not None else output.parent / "interop-evidence"
    cases: List[Dict[str, Any]] = []
    all_match = True
    for mode in MODES:
        mode_spec = fixture["modes"][mode]
        expected = {
            "group": mode_spec["group"],
            "result": mode_spec["result"],
        }
        for client_stack in fixture["stacks"]:
            for server_stack in fixture["stacks"]:
                result = run_interop_case(
                    client_stack,
                    server_stack,
                    mode=mode,
                    runtime=runtime,
                    evidence_dir=ev_dir,
                    fixture_expected_override=expected,
                )
                report = result["report"]
                cases.append(report)
                if not report.get("fixture_match"):
                    all_match = False

    matrix = {
        "schema_version": 1,
        "kind": MATRIX_KIND,
        "run_id": str(uuid.uuid4()),
        "generated_at": _utc_now(),
        "runtime": runtime,
        "cases": cases,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    md_path = output.with_suffix(".md")
    md_path.write_text(render_interop_markdown(matrix), encoding="utf-8")
    exit_code = 0 if all_match else 1
    return matrix, exit_code, [str(output), str(md_path), str(ev_dir)]


def format_interop_table(matrix: Dict[str, Any]) -> str:
    rows = [
        (
            "Scenario",
            "Client",
            "Server",
            "Client observed",
            "Server observed",
            "Result",
            "Expected",
            "Match",
        ),
    ]
    for case in matrix.get("cases", []):
        obs = case.get("observations", {})
        c = obs.get("client", {})
        s = obs.get("server", {})
        c_txt = (
            f"{c.get('group')} ({c.get('tls_version')})"
            if c.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        s_txt = (
            f"{s.get('group')} ({s.get('tls_version')})"
            if s.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        rows.append(
            (
                str(case.get("scenario")),
                str(case.get("client_stack")),
                str(case.get("server_stack")),
                c_txt,
                s_txt,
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


def render_interop_markdown(matrix: Dict[str, Any]) -> str:
    runtime = matrix.get("runtime", {})
    lines = [
        "# Post-Quantum TLS Lab cross-library interop matrix",
        "",
        f"Generated: {matrix.get('generated_at', '')}",
        f"Matrix run ID: {matrix.get('run_id', '')}",
        "",
        f"- OpenSSL: {runtime.get('openssl', 'unknown')}",
        f"- Go: {runtime.get('go', 'unknown')}",
        f"- rustls: {runtime.get('rustls', 'unknown')}",
        f"- BoringSSL: {runtime.get('boringssl', 'unknown')}",
        f"- Platform: {runtime.get('platform', 'unknown')}",
        "",
        "Each case is a direct one-hop TLS 1.3 request between a client stack and a",
        "server stack on loopback in a fresh container. Both sides read the actual",
        "negotiated group from the request socket. Hybrid mode allows only",
        "`X25519MLKEM768`; classical mode allows only `X25519`.",
        "",
        "| Scenario | Client | Server | Client observed | Server observed | Policy result | Expected | Fixture match |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for case in matrix.get("cases", []):
        obs = case.get("observations", {})
        c = obs.get("client", {})
        s = obs.get("server", {})
        c_txt = (
            f"{c.get('group')} ({c.get('tls_version')})"
            if c.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        s_txt = (
            f"{s.get('group')} ({s.get('tls_version')})"
            if s.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        exp = case.get("fixture_expected", {})
        lines.append(
            f"| {case.get('scenario')} | {case.get('client_stack')} | {case.get('server_stack')} "
            f"| {c_txt} | {s_txt} | {case.get('policy_result')} | {exp.get('result')} "
            f"| {case.get('fixture_match')} |"
        )
    lines.append("")
    lines.append("## Reasons and evidence")
    lines.append("")
    for case in matrix.get("cases", []):
        reasons = ", ".join(case.get("reasons", [])) or "none"
        lines.append(
            f"- **{case.get('scenario')}**: request_id `{case.get('request_id')}`, "
            f"exit `{case.get('exit_code')}`, transport `{case.get('transport_status')}`, "
            f"reasons: {reasons}"
        )
    lines.append("")
    lines.append("Raw JSONL event evidence is stored under `reports/interop-evidence/`.")
    lines.append("")
    return "\n".join(lines)
