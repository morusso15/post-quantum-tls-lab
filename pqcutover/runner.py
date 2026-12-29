"""Compose scenario runner, doctor checks and matrix orchestration."""

import json
import os
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .events import parse_event_lines, sanitize_event
from .report import build_report, canonical_group, render_markdown

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "pqcutover:local"
OPENSSL_VERSION_PIN = "3.5.6"
SCENARIOS_FILE = ROOT / "fixtures" / "scenarios.json"
DEFAULT_TIMEOUT_MS = 5000


class RunnerError(RuntimeError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_scenarios() -> Dict[str, Dict[str, Any]]:
    with SCENARIOS_FILE.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, dict) or not scenarios:
        raise RunnerError("fixtures/scenarios.json has no scenarios")
    return scenarios


def run_cmd(
    cmd: List[str],
    env: Optional[Dict[str, str]] = None,
    timeout: int = 60,
    cwd: Optional[Path] = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd or ROOT),
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RunnerError(f"command not found: {cmd[0]} ({exc})") from exc
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        raise RunnerError(f"command timed out after {timeout}s: {' '.join(cmd)}") from exc


def image_exists() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        r = run_cmd(
            ["docker", "image", "inspect", IMAGE],
            timeout=20,
        )
    except RunnerError:
        return False
    return r.returncode == 0


def ensure_image(rebuild: bool = False) -> Tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found on PATH"
    if image_exists() and not rebuild:
        return True, f"image {IMAGE} already present"
    try:
        r = run_cmd(
            ["docker", "build", "-t", IMAGE, "."],
            timeout=1800,
        )
    except RunnerError as exc:
        return False, str(exc)
    if r.returncode != 0:
        tail = "\n".join((r.stderr or r.stdout or "").strip().splitlines()[-12:])
        return False, f"docker build failed (exit {r.returncode}):\n{tail}"
    return True, f"built image {IMAGE}"


def runtime_metadata() -> Dict[str, Any]:
    meta: Dict[str, Any] = {
        "openssl_version": None,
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
                "--entrypoint",
                "/opt/openssl/bin/openssl",
                IMAGE,
                "version",
            ],
            timeout=30,
        )
        if r.returncode == 0:
            meta["openssl_version"] = r.stdout.strip()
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
                IMAGE,
                "-m",
            ],
            timeout=30,
        )
        if r.returncode == 0:
            meta["platform"] = f"linux/{r.stdout.strip()}"
    except RunnerError:
        pass
    try:
        r = run_cmd(["docker", "image", "inspect", IMAGE], timeout=20)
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


def _compose_base(project: str) -> List[str]:
    return ["docker", "compose", "-p", project, "-f", str(ROOT / "compose.yaml")]


def _parse_events(client_out: str, edge_logs: str) -> List[Dict[str, Any]]:
    raw = parse_event_lines(client_out.splitlines())
    raw.extend(parse_event_lines(edge_logs.splitlines()))
    return [sanitize_event(ev) for ev in raw]


def run_scenario(
    name: str,
    env_overrides: Optional[Dict[str, str]] = None,
    request_id: Optional[str] = None,
    runtime: Optional[Dict[str, Any]] = None,
    evidence_dir: Optional[Path] = None,
    fixture_expected_override: Optional[Dict[str, Any]] = None,
    timeout_seconds: int = 40,
) -> Dict[str, Any]:
    """Run one scenario in a fresh Compose project and return its report."""
    scenarios = load_scenarios()
    if name not in scenarios and fixture_expected_override is None:
        raise RunnerError(f"unknown scenario: {name}")
    fixture = scenarios.get(name, {})
    expected = fixture_expected_override or fixture.get("expected", {})
    env = os.environ.copy()
    env.update(fixture.get("env", {}))
    env.update(env_overrides or {})
    env.setdefault("PQ_TIMEOUT_MS", str(DEFAULT_TIMEOUT_MS))

    run_id = str(uuid.uuid4())
    req_id = request_id or str(uuid.uuid4())
    env["PQ_CLIENT_REQUEST_ID"] = req_id
    project = f"pqcutover-{uuid.uuid4().hex[:12]}"
    base = _compose_base(project)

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

    events = _parse_events(client_out, logs_out)
    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        evidence_path = evidence_dir / f"{name}.jsonl"
        with evidence_path.open("w", encoding="utf-8") as fh:
            for ev in events:
                fh.write(json.dumps(ev, sort_keys=True) + "\n")

    if runtime is None:
        runtime = runtime_metadata()

    report = build_report(
        scenario=name,
        fixture_expected=expected,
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


def run_matrix(
    output: Path,
    evidence_dir: Optional[Path] = None,
) -> Tuple[Dict[str, Any], int, List[str]]:
    scenarios = load_scenarios()
    runtime = runtime_metadata()
    ev_dir = evidence_dir if evidence_dir is not None else output.parent / "evidence"
    cases: List[Dict[str, Any]] = []
    all_match = True
    teardown_all = True
    for name in scenarios:
        result = run_scenario(
            name,
            runtime=runtime,
            evidence_dir=ev_dir,
        )
        report = result["report"]
        cases.append(report)
        if not report.get("fixture_match"):
            all_match = False
        if not result.get("teardown_ok"):
            teardown_all = False
    matrix = {
        "schema_version": 1,
        "kind": "pqcutover.matrix.v1",
        "run_id": str(uuid.uuid4()),
        "generated_at": utc_now(),
        "runtime": runtime,
        "cases": cases,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(matrix, indent=2) + "\n", encoding="utf-8")
    md_path = output.with_suffix(".md")
    md_path.write_text(render_markdown(matrix), encoding="utf-8")
    exit_code = 0 if (all_match and teardown_all) else 1
    return matrix, exit_code, [str(output), str(md_path)]


def format_table(matrix: Dict[str, Any]) -> str:
    rows = [
        ("Scenario", "Hop A (client-edge)", "Hop B (edge-backend)", "Result", "Expected", "Match"),
    ]
    for case in matrix.get("cases", []):
        hops = {h["id"]: h for h in case.get("hops", [])}
        a = hops.get("A", {})
        b = hops.get("B", {})
        a_txt = (
            f"{a.get('group')} ({a.get('tls_version')})"
            if a.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        b_txt = (
            f"{b.get('group')} ({b.get('tls_version')})"
            if b.get("evidence_status") == "observed"
            else "UNKNOWN (missing)"
        )
        rows.append(
            (
                str(case.get("scenario")),
                a_txt,
                b_txt,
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


def _loopback_proof(mode: str, expected_group: str) -> Tuple[bool, str]:
    try:
        r = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                IMAGE,
                "/usr/local/bin/loopback-smoke.sh",
                mode,
            ],
            timeout=40,
        )
    except RunnerError as exc:
        return False, str(exc)
    if r.returncode != 0:
        return False, f"loopback {mode} failed (exit {r.returncode}): {r.stderr.strip()[-300:]}"
    events = parse_event_lines(r.stdout.splitlines())
    client_obs = [
        e
        for e in events
        if e.get("event_type") == "hop_observation" and e.get("side") == "client"
    ]
    backend_obs = [
        e
        for e in events
        if e.get("event_type") == "hop_observation" and e.get("side") == "backend"
    ]
    if len(client_obs) != 1:
        return False, f"loopback {mode} expected 1 client observation, got {len(client_obs)}"
    if canonical_group(client_obs[0].get("group")) != expected_group:
        return (
            False,
            f"loopback {mode} negotiated {client_obs[0].get('group')}, expected {expected_group}",
        )
    if client_obs[0].get("tls_version") != "TLSv1.3":
        return (
            False,
            f"loopback {mode} negotiated {client_obs[0].get('tls_version')}, expected TLSv1.3",
        )
    if backend_obs and canonical_group(backend_obs[0].get("group")) != expected_group:
        return (
            False,
            f"loopback {mode} backend saw {backend_obs[0].get('group')}, expected {expected_group}",
        )
    return True, f"live loopback negotiated {expected_group} with TLSv1.3"


def doctor(rebuild: bool = False) -> Tuple[bool, List[Tuple[str, bool, str]]]:
    checks: List[Tuple[str, bool, str]] = []

    py_ok = os.sys.version_info >= (3, 11)
    checks.append(
        (
            "python>=3.11",
            py_ok,
            f"python {os.sys.version.split()[0]}" if py_ok else "Python 3.11+ is required",
        )
    )

    if shutil.which("docker") is None:
        checks.append(("docker CLI", False, "Install Docker and ensure 'docker' is on PATH"))
        checks.append(("docker daemon", False, "Cannot check: docker CLI missing"))
        checks.append(("docker compose", False, "Cannot check: docker CLI missing"))
        checks.append(("image build", False, "Cannot check: docker CLI missing"))
        checks.append(("pinned OpenSSL version", False, "Cannot check: docker CLI missing"))
        checks.append(("live X25519 group proof", False, "Cannot check: docker CLI missing"))
        checks.append(("live X25519MLKEM768 group proof", False, "Cannot check: docker CLI missing"))
        return False, checks

    checks.append(("docker CLI", True, shutil.which("docker") or "docker"))

    try:
        r = run_cmd(["docker", "info"], timeout=20)
        if r.returncode == 0:
            checks.append(("docker daemon", True, "Docker daemon reachable"))
        else:
            checks.append(
                ("docker daemon", False, "Docker daemon not reachable; start Docker Desktop/daemon")
            )
            for name in (
                "docker compose",
                "image build",
                "pinned OpenSSL version",
                "live X25519 group proof",
                "live X25519MLKEM768 group proof",
            ):
                checks.append((name, False, "Cannot check: Docker daemon not running"))
            return False, checks
    except RunnerError as exc:
        checks.append(("docker daemon", False, str(exc)))
        return False, checks

    try:
        r = run_cmd(["docker", "compose", "version"], timeout=15)
        if r.returncode == 0:
            checks.append(("docker compose", True, r.stdout.strip()))
        else:
            checks.append(("docker compose", False, "Docker Compose plugin not available"))
    except RunnerError as exc:
        checks.append(("docker compose", False, str(exc)))

    try:
        usage = shutil.disk_usage(str(ROOT))
        gib = usage.free / (1024**3)
        checks.append(
            (
                "disk headroom",
                gib >= 1.0,
                f"{gib:.2f} GiB free" if gib >= 1.0 else f"only {gib:.2f} GiB free; need >= 1 GiB",
            )
        )
    except OSError as exc:
        checks.append(("disk headroom", False, str(exc)))

    ok, detail = ensure_image(rebuild=rebuild)
    checks.append(("image build", ok, detail))

    if ok:
        try:
            r = run_cmd(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    "--entrypoint",
                    "/opt/openssl/bin/openssl",
                    IMAGE,
                    "version",
                ],
                timeout=30,
            )
            ver = (r.stdout or "").strip()
            if r.returncode == 0 and ver.startswith(f"OpenSSL {OPENSSL_VERSION_PIN}"):
                checks.append(("pinned OpenSSL version", True, ver))
            else:
                checks.append(
                    (
                        "pinned OpenSSL version",
                        False,
                        f"expected OpenSSL {OPENSSL_VERSION_PIN}, got: {ver or r.stderr.strip()}",
                    )
                )
        except RunnerError as exc:
            checks.append(("pinned OpenSSL version", False, str(exc)))

        for mode, group in (
            ("classical", "X25519"),
            ("hybrid", "X25519MLKEM768"),
        ):
            ok2, detail2 = _loopback_proof(mode, group)
            checks.append((f"live {group} group proof", ok2, detail2))
    else:
        for name in ("pinned OpenSSL version", "live X25519 group proof", "live X25519MLKEM768 group proof"):
            checks.append((name, False, "Cannot check: image unavailable"))

    return all(c[1] for c in checks), checks
