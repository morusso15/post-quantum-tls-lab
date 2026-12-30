"""Real nginx TLS proxy fixture, runner and policy classification.

The proxy layer uses pinned nginx 1.30.9 built against pinned OpenSSL 3.5.6
for both the TLS edge and the TLS backend. The existing C client connects to
the nginx edge. nginx logs the negotiated TLS group for each request with the
``$ssl_curve`` variable. Hop A evidence comes from the client and the nginx
edge log; hop B evidence comes from the nginx backend log. Missing or
mismatched evidence stays UNKNOWN or ERROR, never VERIFIED_HYBRID.
"""

import json
import os
import re
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .events import is_uuid, parse_event_lines, sanitize_event
from .report import build_report
from .runner import (
    OPENSSL_VERSION_PIN,
    ROOT,
    RunnerError,
    ensure_image,
    format_table,
    run_cmd,
    runtime_metadata,
)

PROXY_IMAGE = "pqcutover-proxy:local"
PROXY_DOCKERFILE = ROOT / "Dockerfile.proxy"
PROXY_COMPOSE = ROOT / "compose.proxy.yaml"
PROXY_FIXTURE = ROOT / "fixtures" / "proxy.json"
PROXY_SCHEMA = "pqcutover.proxy.matrix.v1"
NGINX_VERSION_PIN = "1.30.9"
NGINX_EXPECTED_VERSION = f"nginx/{NGINX_VERSION_PIN}"
PROXY_LOG_PREFIX = "PQPROXY "
PROXY_CASE_NAMES = (
    "proxy-hybrid-hybrid",
    "proxy-hybrid-classical",
    "proxy-classical-hybrid",
    "proxy-classical-classical",
    "proxy-hybrid-unobserved",
)
PROXY_GROUPS = {"X25519", "X25519MLKEM768"}
PROXY_RESULTS = {"VERIFIED_HYBRID", "NOT_READY", "UNKNOWN"}
_ALLOWED_SIDES = {"edge": ("A", "client", "edge"), "backend": ("B", "edge", "backend")}
_IMAGE_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_GIT_COMMIT_RE = re.compile(r"[0-9a-f]{7,64}")
_NGINX_VERSION_RE = re.compile(r"nginx version: (nginx/[0-9.]+)")
_NGINX_BUILD_RE = re.compile(r"built with OpenSSL ([0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.-]*)")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_proxy_fixture() -> Dict[str, Dict[str, Any]]:
    """Load and strictly validate fixtures/proxy.json."""
    try:
        data = json.loads(PROXY_FIXTURE.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunnerError(f"cannot read fixtures/proxy.json: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise RunnerError("fixtures/proxy.json has invalid schema_version")
    cases = data.get("cases")
    if not isinstance(cases, dict) or set(cases) != set(PROXY_CASE_NAMES):
        raise RunnerError(
            "fixtures/proxy.json cases must be " + ", ".join(PROXY_CASE_NAMES)
        )
    out: Dict[str, Dict[str, Any]] = {}
    for name in PROXY_CASE_NAMES:
        case = cases[name]
        if not isinstance(case, dict):
            raise RunnerError(f"fixtures/proxy.json case '{name}' is malformed")
        expected = case.get("expected")
        env = case.get("env")
        if not isinstance(expected, dict) or not isinstance(env, dict):
            raise RunnerError(f"fixtures/proxy.json case '{name}' needs expected and env")
        if expected.get("result") not in PROXY_RESULTS:
            raise RunnerError(f"fixtures/proxy.json case '{name}' has invalid result")
        for key in ("hop_a", "hop_b"):
            value = expected.get(key)
            if value != "omitted" and value not in PROXY_GROUPS:
                raise RunnerError(f"fixtures/proxy.json case '{name}' has invalid {key}")
        if set(env) != {
            "PQ_CLIENT_GROUPS",
            "PQ_EDGE_HOP_A_GROUPS",
            "PQ_EDGE_HOP_B_GROUPS",
            "PQ_BACKEND_GROUPS",
            "PQ_BACKEND_SUPPRESS",
        } or not all(isinstance(v, str) for v in env.values()):
            raise RunnerError(f"fixtures/proxy.json case '{name}' has invalid env")
        out[name] = {**case, "name": name}
    return out


def parse_proxy_log_line(line: str) -> Optional[Dict[str, str]]:
    """Parse one nginx PQPROXY access log line; reject noise or bad fields."""
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith(PROXY_LOG_PREFIX):
        return None
    try:
        obj = json.loads(line[len(PROXY_LOG_PREFIX) :])
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    role = obj.get("role")
    rid = obj.get("request_id")
    version = obj.get("tls_version")
    group = obj.get("group")
    status = obj.get("status")
    if role not in _ALLOWED_SIDES:
        return None
    if not is_uuid(rid):
        return None
    if not isinstance(version, str) or not version:
        return None
    if not isinstance(group, str) or not group:
        return None
    if not isinstance(status, str) or not status.isdigit():
        return None
    return {
        "role": role,
        "request_id": rid,
        "tls_version": version,
        "group": group,
        "status": status,
    }


def proxy_event_from_log(entry: Dict[str, str]) -> Dict[str, Any]:
    """Convert one parsed nginx log entry to the common observation schema."""
    hop, from_node, to_node = _ALLOWED_SIDES[entry["role"]]
    return {
        "schema": "pqcutover.event.v1",
        "event_type": "hop_observation",
        "hop": hop,
        "side": entry["role"],
        "from": from_node,
        "to": to_node,
        "request_id": entry["request_id"],
        "observation_id": str(uuid.uuid4()),
        "tls_version": entry["tls_version"],
        "group": entry["group"],
        "observed_at": utc_now(),
    }


def parse_proxy_events(log_text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in log_text.splitlines():
        entry = parse_proxy_log_line(line)
        if entry is not None:
            events.append(proxy_event_from_log(entry))
    return events


def _run_proxy_command(args: List[str], timeout: int = 30) -> Tuple[int, str, str]:
    try:
        r = run_cmd(args, timeout=timeout)
    except RunnerError:
        return 124, "", ""
    return r.returncode, r.stdout or "", r.stderr or ""


def _image_has_nginx() -> bool:
    rc, out, err = _run_proxy_command(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--entrypoint",
            "/opt/nginx/sbin/nginx",
            PROXY_IMAGE,
            "-V",
        ]
    )
    text = out + "\n" + err
    return (
        rc == 0
        and f"nginx version: {NGINX_EXPECTED_VERSION}" in text
        and f"built with OpenSSL {OPENSSL_VERSION_PIN}" in text
    )


def ensure_proxy_image(rebuild: bool = False) -> Tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found on PATH"
    ok, detail = ensure_image(rebuild=False)
    if not ok:
        return False, f"base image unavailable: {detail}"
    if rebuild or not _image_has_nginx():
        try:
            r = run_cmd(
                [
                    "docker",
                    "build",
                    "-t",
                    PROXY_IMAGE,
                    "-f",
                    str(PROXY_DOCKERFILE),
                    str(ROOT),
                ],
                timeout=1800,
            )
        except RunnerError as exc:
            return False, str(exc)
        if r.returncode != 0:
            tail = "\n".join((r.stderr or r.stdout or "").strip().splitlines()[-12:])
            return False, f"proxy image build failed (exit {r.returncode}):\n{tail}"
        if not _image_has_nginx():
            return (
                False,
                f"built {PROXY_IMAGE} but nginx {NGINX_VERSION_PIN} with OpenSSL "
                f"{OPENSSL_VERSION_PIN} was not found",
            )
    return True, f"image {PROXY_IMAGE} has {NGINX_EXPECTED_VERSION} with OpenSSL {OPENSSL_VERSION_PIN}"


def proxy_runtime_metadata() -> Dict[str, Any]:
    meta = runtime_metadata()
    meta.update({"nginx_version": None, "nginx_openssl": None, "proxy_image_digest": None})
    rc, out, err = _run_proxy_command(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--read-only",
            "--entrypoint",
            "/opt/nginx/sbin/nginx",
            PROXY_IMAGE,
            "-V",
        ]
    )
    text = out + "\n" + err
    if rc == 0:
        version = _NGINX_VERSION_RE.search(text)
        openssl = _NGINX_BUILD_RE.search(text)
        if version:
            meta["nginx_version"] = version.group(1)
        if openssl:
            meta["nginx_openssl"] = openssl.group(1)
    try:
        r = run_cmd(["docker", "image", "inspect", PROXY_IMAGE], timeout=20)
        if r.returncode == 0:
            info = json.loads(r.stdout)[0]
            meta["proxy_image_digest"] = info.get("Id")
    except Exception:
        pass
    return meta


def validate_proxy_runtime(runtime: Dict[str, Any]) -> List[str]:
    """Return pin violations for the nginx proxy runtime metadata."""
    problems: List[str] = []
    openssl = runtime.get("openssl_version")
    if not isinstance(openssl, str) or not openssl:
        problems.append("openssl version is missing")
    elif OPENSSL_VERSION_PIN not in openssl:
        problems.append(f"openssl is not pinned {OPENSSL_VERSION_PIN}: {openssl!r}")
    platform = runtime.get("platform")
    if not isinstance(platform, str) or not platform.startswith("linux/"):
        problems.append(f"platform is not linux/*: {platform!r}")
    arch = runtime.get("image_architecture")
    if not isinstance(arch, str) or not arch:
        problems.append(f"image_architecture is missing: {arch!r}")
    build_identity = runtime.get("build_identity")
    if not isinstance(build_identity, str) or not _IMAGE_DIGEST_RE.fullmatch(build_identity):
        problems.append(f"build_identity is not a sha256 image digest: {build_identity!r}")
    if runtime.get("nginx_version") != NGINX_EXPECTED_VERSION:
        problems.append(
            f"nginx is not pinned {NGINX_EXPECTED_VERSION}: {runtime.get('nginx_version')!r}"
        )
    if runtime.get("nginx_openssl") != OPENSSL_VERSION_PIN:
        problems.append(
            f"nginx is not built with OpenSSL {OPENSSL_VERSION_PIN}: "
            f"{runtime.get('nginx_openssl')!r}"
        )
    proxy_digest = runtime.get("proxy_image_digest")
    if not isinstance(proxy_digest, str) or not _IMAGE_DIGEST_RE.fullmatch(proxy_digest):
        problems.append(
            f"proxy_image_digest is not a sha256 image digest: {proxy_digest!r}"
        )
    git_commit = runtime.get("git_commit")
    if not isinstance(git_commit, str) or not _GIT_COMMIT_RE.fullmatch(git_commit):
        problems.append(f"git_commit is not a git hash: {git_commit!r}")
    return problems


def _proxy_env(
    case: Dict[str, Any], request_id: str, env_overrides: Optional[Dict[str, str]]
) -> Dict[str, str]:
    env = os.environ.copy()
    env.update(case.get("env", {}))
    env["PQ_CLIENT_REQUEST_ID"] = request_id
    env.setdefault("PQ_TIMEOUT_MS", "5000")
    env.update(env_overrides or {})
    return env


def run_proxy_case(
    case: Dict[str, Any],
    runtime: Optional[Dict[str, Any]] = None,
    evidence_dir: Optional[Path] = None,
    request_id: Optional[str] = None,
    timeout_seconds: int = 60,
    env_overrides: Optional[Dict[str, str]] = None,
    rebuild: bool = False,
) -> Dict[str, Any]:
    """Run one nginx proxy case in a fresh Compose project and classify it."""
    if runtime is None:
        ok, detail = ensure_proxy_image(rebuild=rebuild)
        if not ok:
            raise RunnerError(detail)
        runtime = proxy_runtime_metadata()
        problems = validate_proxy_runtime(runtime)
        if problems:
            raise RunnerError(
                "pinned proxy runtime check failed: " + "; ".join(problems)
            )

    req_id = request_id or str(uuid.uuid4())
    run_id = str(uuid.uuid4())
    env = _proxy_env(case, req_id, env_overrides)
    project = f"pqcutover-proxy-{uuid.uuid4().hex[:12]}"
    base = ["docker", "compose", "-p", project, "-f", str(PROXY_COMPOSE)]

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
                base + ["up", "-d", "--wait", "--wait-timeout", "20", "backend", "edge"],
                env=env,
                timeout=timeout_seconds,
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
                    base + ["logs", "--no-color", "--no-log-prefix", "backend", "edge"],
                    env=env,
                    timeout=15,
                )
                logs_out = (logs.stdout or "") + "\n" + (logs.stderr or "")
            except RunnerError as exc:
                extra_reasons.append(f"log_capture_failed: {exc}")
        else:
            try:
                logs = run_cmd(
                    base + ["logs", "--no-color", "--no-log-prefix", "backend", "edge"],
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

    client_events = [
        sanitize_event(ev) for ev in parse_event_lines(client_out.splitlines())
    ]
    proxy_events = parse_proxy_events(logs_out)
    events = client_events + proxy_events
    if evidence_dir is not None:
        ev_dir = Path(evidence_dir)
        ev_dir.mkdir(parents=True, exist_ok=True)
        evidence_path = ev_dir / f"{case['name']}.jsonl"
        with evidence_path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    report = build_report(
        scenario=case["name"],
        fixture_expected=case["expected"],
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


def format_proxy_table(matrix: Dict[str, Any]) -> str:
    return format_table(matrix)


def _hop_cell(case: Dict[str, Any], hop_id: str) -> str:
    hop = next((h for h in case.get("hops", []) if h.get("id") == hop_id), None)
    if hop is None:
        return "-"
    if hop.get("evidence_status") == "observed":
        return f"{hop.get('group')} ({hop.get('tls_version')})"
    return "UNKNOWN (missing)"


def render_proxy_markdown(matrix: Dict[str, Any]) -> str:
    runtime = matrix.get("runtime", {})
    lines = [
        "# Post-Quantum TLS Lab nginx proxy report",
        "",
        f"Generated: {matrix.get('generated_at', '')}",
        f"Matrix run ID: {matrix.get('run_id', '')}",
        f"OpenSSL: {runtime.get('openssl_version', 'unknown')}",
        f"nginx: {runtime.get('nginx_version', 'unknown')} "
        f"(built with OpenSSL {runtime.get('nginx_openssl', 'unknown')})",
        f"Platform: {runtime.get('platform', 'unknown')}",
        "",
        "Topology: C client fixture -> nginx edge -> nginx backend.",
        "",
        "| Scenario | Hop A (client-nginx edge) | Hop B (nginx edge-nginx backend) | "
        "Policy result | Expected | Fixture match |",
        "|---|---|---|---|---|---|",
    ]
    for case in matrix.get("cases", []):
        exp = case.get("fixture_expected", {})
        lines.append(
            f"| {case.get('scenario')} | {_hop_cell(case, 'A')} | {_hop_cell(case, 'B')} "
            f"| {case.get('policy_result')} | {exp.get('result')} "
            f"| {case.get('fixture_match')} |"
        )
    lines += ["", "## Reasons and evidence", ""]
    for case in matrix.get("cases", []):
        reasons = ", ".join(case.get("reasons", [])) or "none"
        lines.append(
            f"- **{case.get('scenario')}**: request_id `{case.get('request_id')}`, "
            f"transport `{case.get('transport_status')}`, reasons: {reasons}"
        )
    lines += [
        "",
        "Raw sanitized JSONL event evidence is stored under `reports/proxy-evidence/`.",
        "",
    ]
    return "\n".join(lines)


def run_proxy_matrix(
    output: Path, evidence_dir: Optional[Path] = None, rebuild: bool = False
) -> Tuple[Dict[str, Any], int, List[str]]:
    fixture = load_proxy_fixture()
    ok, detail = ensure_proxy_image(rebuild=rebuild)
    if not ok:
        raise RunnerError(detail)
    runtime = proxy_runtime_metadata()
    problems = validate_proxy_runtime(runtime)
    if problems:
        raise RunnerError("pinned proxy runtime check failed: " + "; ".join(problems))
    ev_dir = evidence_dir if evidence_dir is not None else output.parent / "proxy-evidence"
    cases: List[Dict[str, Any]] = []
    all_match = True
    teardown_all = True
    for name in PROXY_CASE_NAMES:
        result = run_proxy_case(
            fixture[name],
            runtime=runtime,
            evidence_dir=ev_dir,
            rebuild=rebuild,
        )
        report = result["report"]
        cases.append(report)
        if not report.get("fixture_match"):
            all_match = False
        if not result.get("teardown_ok"):
            teardown_all = False
    matrix = {
        "schema_version": 1,
        "kind": PROXY_SCHEMA,
        "run_id": str(uuid.uuid4()),
        "generated_at": utc_now(),
        "runtime": runtime,
        "cases": cases,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    md_path = output.with_suffix(".md")
    md_path.write_text(render_proxy_markdown(matrix), encoding="utf-8")
    exit_code = 0 if (all_match and teardown_all) else 1
    return matrix, exit_code, [str(output), str(md_path), str(ev_dir)]
