"""Cutover gate: hash-chained evidence, freshness checks and offline verify.

The gate records SHA-256 digests of the four measured evidence reports and
their raw JSONL evidence directories in an append-only hash chain, then
verifies the chain, report/evidence hashes, freshness, runtime pins and
policy expectations without Docker or network access.

An unkeyed hash chain is tamper-evident, not tamper-proof: someone who can
rewrite the whole ledger can recompute it. The trust anchor is the committed
chain history, and an optional ``--expect-head`` digest can pin a known head
out of band. No signing keys or secrets are used.
"""

import hashlib
import json
import math
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .chain import load_chain_fixture, validate_chain_runtime
from .interop import load_interop_fixture, validate_interop_runtime
from .middlebox import (
    expand_middlebox_cases,
    load_middlebox_fixture,
    validate_middlebox_runtime,
)
from .report import TLS_VERSION_EXPECTED, canonical_group, check_policy
from .runner import OPENSSL_VERSION_PIN, ROOT, RunnerError, load_scenarios

GATE_KIND = "pqcutover.evidence.chain.v1"
GATE_SCHEMA_VERSION = 1
HASH_ALGORITHM = "sha256"
GENESIS_HASH = "0" * 64
DEFAULT_CHAIN_PATH = "reports/evidence-chain.json"
DEFAULT_MAX_AGE_HOURS = 24.0
MAX_FUTURE_SKEW_SECONDS = 300
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# Fixed evidence set. Every report and evidence directory is a lab artifact
# pinned by path, kind and expected case count.
REPORT_SPECS: Tuple[Dict[str, Any], ...] = (
    {
        "name": "two-hop",
        "report": "reports/run.json",
        "evidence_dir": "reports/evidence",
        "kind": "pqcutover.matrix.v1",
        "expected_cases": 5,
    },
    {
        "name": "interop",
        "report": "reports/interop.json",
        "evidence_dir": "reports/interop-evidence",
        "kind": "pqcutover.interop.matrix.v1",
        "expected_cases": 32,
    },
    {
        "name": "middlebox",
        "report": "reports/middlebox.json",
        "evidence_dir": "reports/middlebox-evidence",
        "kind": "pqcutover.middlebox.matrix.v1",
        "expected_cases": 25,
    },
    {
        "name": "chains",
        "report": "reports/chains.json",
        "evidence_dir": "reports/chain-evidence",
        "kind": "pqcutover.chain.matrix.v1",
        "expected_cases": 6,
    },
    {
        "name": "proxy",
        "report": "reports/proxy.json",
        "evidence_dir": "reports/proxy-evidence",
        "kind": "pqcutover.proxy.matrix.v1",
        "expected_cases": 5,
    },
)
SPEC_BY_NAME = {spec["name"]: spec for spec in REPORT_SPECS}

CHAIN_FIELDS = ("schema_version", "kind", "hash_algorithm", "genesis_hash", "entries")
ENTRY_FIELDS = (
    "seq",
    "recorded_at",
    "report_set",
    "report_path",
    "report_kind",
    "report_sha256",
    "report_run_id",
    "report_generated_at",
    "evidence_dir",
    "evidence_file_count",
    "evidence_sha256",
    "previous_hash",
    "entry_hash",
)
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_GIT_COMMIT_RE = re.compile(r"[0-9a-f]{7,64}")
_IMAGE_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")


class GateError(ValueError):
    """Raised when evidence or gate input cannot be recorded or is malformed."""


def parse_timestamp(value: Any, label: str = "timestamp") -> datetime:
    """Parse strict UTC ``YYYY-MM-DDTHH:MM:SSZ``; reject anything else."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.fullmatch(value):
        raise GateError(f"{label} must be UTC YYYY-MM-DDTHH:MM:SSZ: {value!r}")
    try:
        dt = datetime.strptime(value, TIMESTAMP_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise GateError(f"{label} is not a valid UTC timestamp: {value!r}") from exc
    if format_timestamp(dt) != value:
        raise GateError(f"{label} is not a canonical UTC timestamp: {value!r}")
    return dt


def format_timestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(TIMESTAMP_FORMAT)


def _normalize_now(now: Any) -> datetime:
    if now is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(now, str):
        return parse_timestamp(now, "now")
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise GateError("now must be a timezone-aware datetime or UTC timestamp")
    return now.astimezone(timezone.utc).replace(microsecond=0)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    payload = {key: entry[key] for key in ENTRY_FIELDS if key != "entry_hash"}
    return _sha256_hex(canonical_json_bytes(payload))


def chain_head(chain: Dict[str, Any]) -> str:
    entries = chain.get("entries") or []
    return entries[-1]["entry_hash"] if entries else GENESIS_HASH


def _intersect_parents(root: Path, rel: str, label: str) -> Path:
    path = Path(rel)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise GateError(f"unsafe {label} path: {rel!r}")
    current = root
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise GateError(f"refusing symlink in {label} path: {rel}")
    return root / path


def _resolve_chain_path(root: Path, chain_path: Any) -> Path:
    if chain_path is None:
        return root / DEFAULT_CHAIN_PATH
    path = Path(chain_path)
    if path.is_absolute():
        return path
    return root / path


def _read_evidence_digest(root: Path, spec: Dict[str, Any]) -> Tuple[int, str]:
    evidence_dir = _intersect_parents(root, spec["evidence_dir"], "evidence directory")
    if not evidence_dir.exists() or not evidence_dir.is_dir():
        raise GateError(f"evidence directory missing: {spec['evidence_dir']}")
    records: List[Tuple[str, str]] = []
    for entry in sorted(evidence_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink():
            raise GateError(
                f"refusing symlink evidence entry in {spec['evidence_dir']}: {entry.name}"
            )
        if not entry.is_file():
            raise GateError(
                f"unexpected evidence entry in {spec['evidence_dir']}: {entry.name}"
            )
        if not entry.name.endswith(".jsonl"):
            raise GateError(
                f"unexpected non-JSONL file in {spec['evidence_dir']}: {entry.name}"
            )
        try:
            data = entry.read_bytes()
        except OSError as exc:
            raise GateError(f"cannot read evidence file {entry.name}: {exc}") from exc
        if not data.strip():
            raise GateError(f"evidence file is empty: {entry.name}")
        records.append((entry.name, _sha256_hex(data)))
    if not records:
        raise GateError(f"evidence directory is empty: {spec['evidence_dir']}")
    digest = hashlib.sha256()
    for name, file_hash in records:
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(file_hash.encode("ascii"))
        digest.update(b"\n")
    return len(records), digest.hexdigest()


def _inspect_report(root: Path, spec: Dict[str, Any]) -> Dict[str, Any]:
    report_path = _intersect_parents(root, spec["report"], "report")
    if not report_path.exists() or not report_path.is_file():
        raise GateError(f"report missing: {spec['report']}")
    try:
        raw = report_path.read_bytes()
    except OSError as exc:
        raise GateError(f"cannot read report {spec['report']}: {exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GateError(f"invalid JSON in report {spec['report']}: {exc}") from exc
    if not isinstance(doc, dict):
        raise GateError(f"report {spec['report']} must be a JSON object")
    if doc.get("kind") != spec["kind"]:
        raise GateError(
            f"report {spec['report']} kind must be {spec['kind']!r}, "
            f"got {doc.get('kind')!r}"
        )
    run_id = doc.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise GateError(f"report {spec['report']} has no run_id")
    parse_timestamp(doc.get("generated_at"), f"{spec['report']} generated_at")
    runtime = doc.get("runtime")
    if not isinstance(runtime, dict) or not runtime:
        raise GateError(f"report {spec['report']} has no runtime metadata")
    cases = doc.get("cases")
    if not isinstance(cases, list) or len(cases) != spec["expected_cases"]:
        raise GateError(
            f"report {spec['report']} must have {spec['expected_cases']} cases"
        )
    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise GateError(f"report {spec['report']} has a malformed case")
        name = case.get("scenario")
        if not isinstance(name, str) or not name or name in seen:
            raise GateError(f"report {spec['report']} has an invalid scenario name")
        seen.add(name)
        parse_timestamp(
            case.get("observed_at"),
            f"{spec['report']} case {name!r} observed_at",
        )
        if case.get("runtime") != runtime:
            raise GateError(
                f"report {spec['report']} case {name!r} runtime differs from matrix"
            )
    file_count, evidence_sha = _read_evidence_digest(root, spec)
    return {
        "spec": spec,
        "raw": raw,
        "doc": doc,
        "report_sha256": _sha256_hex(raw),
        "evidence_file_count": file_count,
        "evidence_sha256": evidence_sha,
    }


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_chain(chain: Any) -> Dict[str, Any]:
    """Validate the full chain structure, links and entry hashes."""
    if not isinstance(chain, dict):
        raise GateError("evidence chain must be a JSON object")
    if set(chain) != set(CHAIN_FIELDS):
        missing = sorted(set(CHAIN_FIELDS) - set(chain))
        extra = sorted(set(chain) - set(CHAIN_FIELDS))
        raise GateError(
            f"evidence chain keys are invalid (missing={missing}, extra={extra})"
        )
    if chain.get("schema_version") != GATE_SCHEMA_VERSION:
        raise GateError(
            f"evidence chain schema_version must be {GATE_SCHEMA_VERSION}"
        )
    if chain.get("kind") != GATE_KIND:
        raise GateError(f"evidence chain kind must be {GATE_KIND}")
    if chain.get("hash_algorithm") != HASH_ALGORITHM:
        raise GateError(f"evidence chain hash_algorithm must be {HASH_ALGORITHM}")
    if chain.get("genesis_hash") != GENESIS_HASH:
        raise GateError("evidence chain genesis_hash must be 64 zero hex digits")
    entries = chain.get("entries")
    if not isinstance(entries, list) or not entries:
        raise GateError("evidence chain has no entries")
    previous = GENESIS_HASH
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise GateError(f"chain entry {index} must be an object")
        if set(entry) != set(ENTRY_FIELDS):
            missing = sorted(set(ENTRY_FIELDS) - set(entry))
            extra = sorted(set(entry) - set(ENTRY_FIELDS))
            raise GateError(
                f"chain entry {index} keys are invalid "
                f"(missing={missing}, extra={extra})"
            )
        if not _is_int(entry["seq"]) or entry["seq"] != index:
            raise GateError(f"chain entry {index} has invalid seq")
        parse_timestamp(entry["recorded_at"], f"chain entry {index} recorded_at")
        report_set = entry["report_set"]
        spec = SPEC_BY_NAME.get(report_set) if isinstance(report_set, str) else None
        if spec is None:
            raise GateError(f"chain entry {index} has unknown report_set")
        if entry["report_path"] != spec["report"]:
            raise GateError(f"chain entry {index} report_path does not match report_set")
        if entry["report_kind"] != spec["kind"]:
            raise GateError(f"chain entry {index} report_kind does not match report_set")
        if entry["evidence_dir"] != spec["evidence_dir"]:
            raise GateError(f"chain entry {index} evidence_dir does not match report_set")
        if not isinstance(entry["report_run_id"], str) or not entry["report_run_id"]:
            raise GateError(f"chain entry {index} has invalid report_run_id")
        parse_timestamp(
            entry["report_generated_at"],
            f"chain entry {index} report_generated_at",
        )
        for field in ("report_sha256", "evidence_sha256", "previous_hash", "entry_hash"):
            value = entry[field]
            if not isinstance(value, str) or not _HEX64.fullmatch(value):
                raise GateError(f"chain entry {index} has invalid {field}")
        if not _is_int(entry["evidence_file_count"]) or entry["evidence_file_count"] < 1:
            raise GateError(f"chain entry {index} has invalid evidence_file_count")
        if entry["previous_hash"] != previous:
            raise GateError(
                f"chain entry {index} previous_hash does not match the prior entry"
            )
        if entry["entry_hash"] != compute_entry_hash(entry):
            raise GateError(f"chain entry {index} entry_hash does not match its content")
        previous = entry["entry_hash"]
    return chain


def load_chain(chain_path: Path) -> Dict[str, Any]:
    if chain_path.is_symlink():
        raise GateError(f"refusing symlink chain path: {chain_path}")
    try:
        raw = chain_path.read_bytes()
    except OSError as exc:
        raise GateError(f"cannot read evidence chain {chain_path}: {exc}") from exc
    try:
        chain = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GateError(f"invalid JSON in evidence chain: {exc}") from exc
    return validate_chain(chain)


def _write_chain(chain_path: Path, chain: Dict[str, Any]) -> None:
    try:
        chain_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path = chain_path.with_name(chain_path.name + ".tmp")
        temp_path.write_text(json.dumps(chain, indent=2) + "\n", encoding="utf-8")
        os.replace(temp_path, chain_path)
    except OSError as exc:
        raise GateError(f"cannot write evidence chain {chain_path}: {exc}") from exc


def record_evidence(
    root: Optional[Path] = None,
    chain_path: Any = None,
    now: Any = None,
) -> Dict[str, Any]:
    """Append report/evidence digests for all fixed reports to the chain."""
    root = Path(root) if root is not None else ROOT
    resolved_chain = _resolve_chain_path(root, chain_path)
    if resolved_chain.is_symlink():
        raise GateError(f"refusing symlink chain path: {resolved_chain}")
    recorded_at = format_timestamp(_normalize_now(now))

    if resolved_chain.exists():
        if not resolved_chain.is_file():
            raise GateError(f"evidence chain path is not a file: {resolved_chain}")
        chain = load_chain(resolved_chain)
        entries = list(chain["entries"])
        previous = entries[-1]["entry_hash"]
    else:
        chain = {
            "schema_version": GATE_SCHEMA_VERSION,
            "kind": GATE_KIND,
            "hash_algorithm": HASH_ALGORITHM,
            "genesis_hash": GENESIS_HASH,
            "entries": [],
        }
        entries = []
        previous = GENESIS_HASH

    added: List[Dict[str, Any]] = []
    seq = len(entries) + 1
    for spec in REPORT_SPECS:
        inspected = _inspect_report(root, spec)
        doc = inspected["doc"]
        entry = {
            "seq": seq,
            "recorded_at": recorded_at,
            "report_set": spec["name"],
            "report_path": spec["report"],
            "report_kind": spec["kind"],
            "report_sha256": inspected["report_sha256"],
            "report_run_id": doc["run_id"],
            "report_generated_at": doc["generated_at"],
            "evidence_dir": spec["evidence_dir"],
            "evidence_file_count": inspected["evidence_file_count"],
            "evidence_sha256": inspected["evidence_sha256"],
            "previous_hash": previous,
        }
        entry["entry_hash"] = compute_entry_hash(entry)
        entries.append(entry)
        added.append(entry)
        previous = entry["entry_hash"]
        seq += 1

    chain["entries"] = entries
    validate_chain(chain)
    _write_chain(resolved_chain, chain)
    return {
        "chain": chain,
        "chain_path": str(resolved_chain),
        "head": previous,
        "added": added,
        "entry_count": len(entries),
    }


def _common_runtime_problems(runtime: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    platform = runtime.get("platform")
    if not isinstance(platform, str) or not platform.startswith("linux/"):
        problems.append(f"platform is not linux/*: {platform!r}")
    arch = runtime.get("image_architecture")
    if not isinstance(arch, str) or not arch:
        problems.append(f"image_architecture is missing: {arch!r}")
    build_identity = runtime.get("build_identity")
    if not isinstance(build_identity, str) or not _IMAGE_DIGEST_RE.fullmatch(
        build_identity
    ):
        problems.append(f"build_identity is not a sha256 image digest: {build_identity!r}")
    git_commit = runtime.get("git_commit")
    if not isinstance(git_commit, str) or not _GIT_COMMIT_RE.fullmatch(git_commit):
        problems.append(f"git_commit is not a git hash: {git_commit!r}")
    return problems


def validate_main_runtime(runtime: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    openssl = runtime.get("openssl_version")
    if not isinstance(openssl, str) or not openssl:
        problems.append("openssl version is missing")
    elif OPENSSL_VERSION_PIN not in openssl:
        problems.append(
            f"openssl is not pinned {OPENSSL_VERSION_PIN}: {openssl!r}"
        )
    return problems + _common_runtime_problems(runtime)


def _expect(problems: List[str], condition: bool, message: str) -> None:
    if not condition:
        problems.append(message)


def _policy_two_hop(doc: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    fixtures = load_scenarios()
    cases = {case["scenario"]: case for case in doc["cases"]}
    expected_names = set(fixtures)
    _expect(
        problems,
        set(cases) == expected_names,
        f"two-hop scenario set differs from fixtures (missing={sorted(expected_names - set(cases))}, extra={sorted(set(cases) - expected_names)})",
    )
    for name in sorted(expected_names & set(cases)):
        case = cases[name]
        expected = fixtures[name]["expected"]
        _expect(
            problems,
            case.get("fixture_expected") == expected,
            f"two-hop case {name!r} fixture_expected does not match fixtures",
        )
        _expect(
            problems,
            case.get("fixture_match") is True,
            f"two-hop case {name!r} fixture_match is not true",
        )
        _expect(
            problems,
            case.get("policy_result") == expected["result"],
            f"two-hop case {name!r} policy_result is {case.get('policy_result')!r}, expected {expected['result']!r}",
        )
        _expect(
            problems,
            case.get("transport_status") == "ok",
            f"two-hop case {name!r} transport_status is not ok",
        )
        hops_in = case.get("hops")
        hops = (
            {hop.get("id"): hop for hop in hops_in if isinstance(hop, dict)}
            if isinstance(hops_in, list)
            else {}
        )
        for hop_id, expected_key in (("A", "hop_a"), ("B", "hop_b")):
            expected_group = expected.get(expected_key)
            hop = hops.get(hop_id)
            if hop is None:
                problems.append(f"two-hop case {name!r} is missing hop {hop_id}")
            elif expected_group == "omitted":
                _expect(
                    problems,
                    hop.get("evidence_status") == "missing"
                    and hop.get("group") is None,
                    f"two-hop case {name!r} hop {hop_id} should be missing",
                )
            else:
                _expect(
                    problems,
                    hop.get("evidence_status") == "observed"
                    and canonical_group(hop.get("group")) == expected_group
                    and hop.get("tls_version") == TLS_VERSION_EXPECTED,
                    f"two-hop case {name!r} hop {hop_id} observation does not match {expected_group}",
                )
        if name == "hybrid-hybrid":
            ok, message = check_policy(case, require_hybrid=True)
            _expect(problems, ok, f"two-hop hybrid policy check failed: {message}")
    return problems


def _policy_interop(doc: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    fixture = load_interop_fixture()
    stacks = fixture["stacks"]
    modes = fixture["modes"]
    expected: Dict[str, Dict[str, Any]] = {}
    for mode in ("hybrid", "classical"):
        for client in stacks:
            for server in stacks:
                scenario = f"{mode}-{client}-to-{server}"
                expected[scenario] = {
                    "mode": mode,
                    "client_stack": client,
                    "server_stack": server,
                    "fixture_expected": {
                        "group": modes[mode]["group"],
                        "result": modes[mode]["result"],
                    },
                }
    cases = {case["scenario"]: case for case in doc["cases"]}
    names = set(expected)
    _expect(
        problems,
        set(cases) == names,
        f"interop scenario set differs from fixtures (missing={sorted(names - set(cases))}, extra={sorted(set(cases) - names)})",
    )
    for scenario in sorted(names & set(cases)):
        case = cases[scenario]
        meta = expected[scenario]
        exp = meta["fixture_expected"]
        _expect(
            problems,
            case.get("fixture_expected") == exp,
            f"interop case {scenario!r} fixture_expected does not match fixtures",
        )
        _expect(
            problems,
            case.get("fixture_match") is True,
            f"interop case {scenario!r} fixture_match is not true",
        )
        _expect(
            problems,
            case.get("policy_result") == exp["result"],
            f"interop case {scenario!r} policy_result is {case.get('policy_result')!r}, expected {exp['result']!r}",
        )
        _expect(
            problems,
            case.get("client_stack") == meta["client_stack"]
            and case.get("server_stack") == meta["server_stack"],
            f"interop case {scenario!r} stacks do not match fixture",
        )
        _expect(
            problems,
            case.get("transport_status") == "ok" and case.get("exit_code") == 0,
            f"interop case {scenario!r} did not complete cleanly",
        )
        _expect(
            problems,
            case.get("negotiated_group") == exp["group"],
            f"interop case {scenario!r} negotiated_group is {case.get('negotiated_group')!r}, expected {exp['group']!r}",
        )
        observations = case.get("observations")
        if not isinstance(observations, dict):
            problems.append(f"interop case {scenario!r} has no observations")
            continue
        for side, expected_stack in (
            ("client", meta["client_stack"]),
            ("server", meta["server_stack"]),
        ):
            observation = observations.get(side)
            if not isinstance(observation, dict):
                problems.append(f"interop case {scenario!r} is missing {side} observation")
                continue
            _expect(
                problems,
                observation.get("evidence_status") == "observed"
                and observation.get("stack") == expected_stack
                and canonical_group(observation.get("group")) == exp["group"]
                and observation.get("tls_version") == TLS_VERSION_EXPECTED,
                f"interop case {scenario!r} {side} observation does not match {exp['group']}",
            )
    return problems


def _policy_middlebox(doc: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    fixture = load_middlebox_fixture()
    meta_cases = {case["scenario"]: case for case in expand_middlebox_cases(fixture)}
    cases = {case["scenario"]: case for case in doc["cases"]}
    names = set(meta_cases)
    _expect(
        problems,
        set(cases) == names,
        f"middlebox scenario set differs from fixtures (missing={sorted(names - set(cases))}, extra={sorted(set(cases) - names)})",
    )
    for scenario in sorted(names & set(cases)):
        case = cases[scenario]
        meta = meta_cases[scenario]
        expected = meta["expected"]
        _expect(
            problems,
            case.get("fixture_expected") == expected,
            f"middlebox case {scenario!r} fixture_expected does not match fixtures",
        )
        _expect(
            problems,
            case.get("fixture_match") is True,
            f"middlebox case {scenario!r} fixture_match is not true",
        )
        _expect(
            problems,
            case.get("policy_result") == expected["result"],
            f"middlebox case {scenario!r} policy_result is {case.get('policy_result')!r}, expected {expected['result']!r}",
        )
        _expect(
            problems,
            case.get("middlebox_action") == expected["action"],
            f"middlebox case {scenario!r} middlebox_action is {case.get('middlebox_action')!r}, expected {expected['action']!r}",
        )
        _expect(
            problems,
            case.get("negotiated_group") == expected["group"],
            f"middlebox case {scenario!r} negotiated_group is {case.get('negotiated_group')!r}, expected {expected['group']!r}",
        )
        _expect(
            problems,
            case.get("category") == meta["category"]
            and case.get("client_stack") == meta["client_stack"]
            and case.get("server_stack") == meta["server_stack"]
            and case.get("mode") == meta["mode"],
            f"middlebox case {scenario!r} metadata does not match fixture",
        )
        samples = case.get("samples")
        _expect(
            problems,
            isinstance(samples, list) and len(samples) == meta["repeats"],
            f"middlebox case {scenario!r} sample count does not match repeats",
        )
    return problems


def _policy_proxy(doc: Dict[str, Any]) -> List[str]:
    from .proxy import load_proxy_fixture

    problems: List[str] = []
    fixtures = load_proxy_fixture()
    cases = {case["scenario"]: case for case in doc["cases"]}
    expected_names = set(fixtures)
    _expect(
        problems,
        set(cases) == expected_names,
        f"proxy scenario set differs from fixtures (missing={sorted(expected_names - set(cases))}, extra={sorted(set(cases) - expected_names)})",
    )
    for name in sorted(expected_names & set(cases)):
        case = cases[name]
        expected = fixtures[name]["expected"]
        _expect(
            problems,
            case.get("fixture_expected") == expected,
            f"proxy case {name!r} fixture_expected does not match fixtures",
        )
        _expect(
            problems,
            case.get("fixture_match") is True,
            f"proxy case {name!r} fixture_match is not true",
        )
        _expect(
            problems,
            case.get("policy_result") == expected["result"],
            f"proxy case {name!r} policy_result is {case.get('policy_result')!r}, expected {expected['result']!r}",
        )
        _expect(
            problems,
            case.get("transport_status") == "ok",
            f"proxy case {name!r} transport_status is not ok",
        )
        hops_in = case.get("hops")
        hops = (
            {hop.get("id"): hop for hop in hops_in if isinstance(hop, dict)}
            if isinstance(hops_in, list)
            else {}
        )
        for hop_id, expected_key, proxy_side in (
            ("A", "hop_a", "edge"),
            ("B", "hop_b", "backend"),
        ):
            expected_group = expected.get(expected_key)
            hop = hops.get(hop_id)
            if hop is None:
                problems.append(f"proxy case {name!r} is missing hop {hop_id}")
            elif expected_group == "omitted":
                _expect(
                    problems,
                    hop.get("evidence_status") == "missing"
                    and hop.get("group") is None,
                    f"proxy case {name!r} hop {hop_id} should be missing",
                )
            else:
                sources = hop.get("evidence_sources")
                _expect(
                    problems,
                    hop.get("evidence_status") == "observed"
                    and canonical_group(hop.get("group")) == expected_group
                    and hop.get("tls_version") == TLS_VERSION_EXPECTED,
                    f"proxy case {name!r} hop {hop_id} observation does not match {expected_group}",
                )
                _expect(
                    problems,
                    isinstance(sources, list) and proxy_side in sources,
                    f"proxy case {name!r} hop {hop_id} has no {proxy_side} log observation",
                )
        if name == "proxy-hybrid-hybrid":
            ok, message = check_policy(case, require_hybrid=True)
            _expect(problems, ok, f"proxy hybrid policy check failed: {message}")
    return problems


def _policy_chains(doc: Dict[str, Any]) -> List[str]:
    problems: List[str] = []
    fixture = load_chain_fixture()
    topologies = fixture["topologies"]
    meta_cases = {case["name"]: case for case in fixture["cases"]}
    cases = {case["scenario"]: case for case in doc["cases"]}
    names = set(meta_cases)
    _expect(
        problems,
        set(cases) == names,
        f"chain scenario set differs from fixtures (missing={sorted(names - set(cases))}, extra={sorted(set(cases) - names)})",
    )
    for scenario in sorted(names & set(cases)):
        case = cases[scenario]
        meta = meta_cases[scenario]
        topology = topologies[meta["chain"]]
        expected = meta["expected"]
        _expect(
            problems,
            case.get("chain") == meta["chain"]
            and case.get("hop_count") == len(topology["hops"])
            and case.get("nodes") == topology["nodes"],
            f"chain case {scenario!r} topology does not match fixture",
        )
        _expect(
            problems,
            case.get("fixture_expected") == expected,
            f"chain case {scenario!r} fixture_expected does not match fixtures",
        )
        _expect(
            problems,
            case.get("fixture_match") is True,
            f"chain case {scenario!r} fixture_match is not true",
        )
        _expect(
            problems,
            case.get("policy_result") == expected["result"],
            f"chain case {scenario!r} policy_result is {case.get('policy_result')!r}, expected {expected['result']!r}",
        )
        _expect(
            problems,
            case.get("transport_status") == "ok",
            f"chain case {scenario!r} transport_status is not ok",
        )
        hops_in = case.get("hops")
        hops = (
            {hop.get("id"): hop for hop in hops_in if isinstance(hop, dict)}
            if isinstance(hops_in, list)
            else {}
        )
        expected_hops = expected["hops"]
        _expect(
            problems,
            set(hops) == set(expected_hops),
            f"chain case {scenario!r} hop set does not match topology",
        )
        for hop_id, expected_group in expected_hops.items():
            hop = hops.get(hop_id)
            if hop is None:
                problems.append(f"chain case {scenario!r} is missing hop {hop_id}")
            elif expected_group == "omitted":
                _expect(
                    problems,
                    hop.get("evidence_status") == "missing"
                    and hop.get("group") is None,
                    f"chain case {scenario!r} hop {hop_id} should be missing",
                )
            else:
                _expect(
                    problems,
                    hop.get("evidence_status") == "observed"
                    and canonical_group(hop.get("group")) == expected_group
                    and hop.get("tls_version") == TLS_VERSION_EXPECTED,
                    f"chain case {scenario!r} hop {hop_id} observation does not match {expected_group}",
                )
        if expected["result"] == "VERIFIED_HYBRID":
            ok, message = check_policy(case, require_hybrid=True)
            _expect(problems, ok, f"chain case {scenario!r} hybrid policy check failed: {message}")
    return problems


def policy_problems(spec: Dict[str, Any], doc: Dict[str, Any]) -> List[str]:
    """Return runtime-pin and fixture/policy problems for one report."""
    runtime = doc["runtime"]
    problems: List[str] = []
    if spec["name"] == "two-hop":
        problems.extend(validate_main_runtime(runtime))
        problems.extend(_policy_two_hop(doc))
    elif spec["name"] == "interop":
        problems.extend(validate_interop_runtime(runtime))
        problems.extend(_common_runtime_problems(runtime))
        problems.extend(_policy_interop(doc))
    elif spec["name"] == "middlebox":
        problems.extend(validate_middlebox_runtime(runtime))
        problems.extend(_common_runtime_problems(runtime))
        problems.extend(_policy_middlebox(doc))
    elif spec["name"] == "chains":
        problems.extend(validate_chain_runtime(runtime))
        problems.extend(_common_runtime_problems(runtime))
        problems.extend(_policy_chains(doc))
    elif spec["name"] == "proxy":
        from .proxy import validate_proxy_runtime

        problems.extend(validate_proxy_runtime(runtime))
        problems.extend(_policy_proxy(doc))
    else:
        problems.append(f"unknown report set: {spec['name']}")
    return problems


def _freshness_issues(
    entries: List[Tuple[str, str]],
    now: datetime,
    max_age_seconds: float,
) -> Tuple[List[Tuple[str, str, float]], List[Tuple[str, str]]]:
    stale: List[Tuple[str, str, float]] = []
    future: List[Tuple[str, str]] = []
    for label, timestamp in entries:
        ts = parse_timestamp(timestamp, label)
        if (ts - now).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
            future.append((label, timestamp))
        age = (now - ts).total_seconds()
        if age > max_age_seconds:
            stale.append((label, timestamp, age))
    return stale, future


def verify_gate(
    root: Optional[Path] = None,
    chain_path: Any = None,
    now: Any = None,
    max_age_hours: Any = DEFAULT_MAX_AGE_HOURS,
    expect_head: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify chain, hashes, freshness, runtime pins and policy offline."""
    root = Path(root) if root is not None else ROOT
    resolved_chain = _resolve_chain_path(root, chain_path)
    if (
        isinstance(max_age_hours, bool)
        or not isinstance(max_age_hours, (int, float))
        or not math.isfinite(max_age_hours)
        or max_age_hours <= 0
    ):
        raise GateError("max_age_hours must be a positive finite number")
    now_dt = _normalize_now(now)
    if expect_head is not None:
        if not isinstance(expect_head, str) or not _HEX64.fullmatch(expect_head.lower()):
            raise GateError("expect_head must be a 64-character SHA-256 hex digest")
        expect_head = expect_head.lower()

    max_age_seconds = float(max_age_hours) * 3600.0
    result: Dict[str, Any] = {
        "ok": False,
        "reasons": [],
        "chain_path": str(resolved_chain),
        "entries": 0,
        "head": None,
        "expect_head": expect_head,
        "max_age_hours": float(max_age_hours),
        "now": format_timestamp(now_dt),
        "reports": [],
    }
    reasons: List[str] = result["reasons"]

    try:
        chain = load_chain(resolved_chain)
    except GateError as exc:
        reasons.append(f"chain: {exc}")
        return result

    result["entries"] = len(chain["entries"])
    result["head"] = chain_head(chain)
    if expect_head is not None and result["head"] != expect_head:
        reasons.append(
            f"chain_head_mismatch: expected {expect_head}, got {result['head']}"
        )

    for entry in chain["entries"]:
        recorded = parse_timestamp(entry["recorded_at"], "recorded_at")
        if (recorded - now_dt).total_seconds() > MAX_FUTURE_SKEW_SECONDS:
            reasons.append(
                f"future_timestamp: chain entry {entry['seq']} recorded_at "
                f"{entry['recorded_at']} is after {result['now']}"
            )

    by_spec: Dict[str, List[Dict[str, Any]]] = {
        spec["name"]: [] for spec in REPORT_SPECS
    }
    for entry in chain["entries"]:
        by_spec[entry["report_set"]].append(entry)

    for spec in REPORT_SPECS:
        report_result: Dict[str, Any] = {
            "report_set": spec["name"],
            "report": spec["report"],
            "ok": False,
            "reasons": [],
            "chain_entry_seq": None,
            "report_sha256": None,
            "evidence_sha256": None,
            "evidence_file_count": None,
            "generated_at": None,
            "recorded_at": None,
            "head": None,
        }
        result["reports"].append(report_result)
        local_reasons: List[str] = report_result["reasons"]

        def fail(message: str, _local: List[str] = local_reasons, _spec: Dict[str, Any] = spec) -> None:
            _local.append(message)
            reasons.append(f"{_spec['name']}: {message}")

        try:
            inspected = _inspect_report(root, spec)
        except GateError as exc:
            fail(str(exc))
            continue

        doc = inspected["doc"]
        report_result.update(
            {
                "report_sha256": inspected["report_sha256"],
                "evidence_sha256": inspected["evidence_sha256"],
                "evidence_file_count": inspected["evidence_file_count"],
                "generated_at": doc["generated_at"],
            }
        )

        entries = by_spec[spec["name"]]
        if not entries:
            fail("no chain entry recorded for this report")
        else:
            latest = entries[-1]
            report_result.update(
                {
                    "chain_entry_seq": latest["seq"],
                    "recorded_at": latest["recorded_at"],
                    "chain_entry_hash": latest["entry_hash"],
                }
            )
            if latest["report_sha256"] != inspected["report_sha256"]:
                fail(
                    "report SHA-256 does not match the latest chain entry "
                    "(tampered or not recorded)"
                )
            if (
                latest["evidence_sha256"] != inspected["evidence_sha256"]
                or latest["evidence_file_count"] != inspected["evidence_file_count"]
            ):
                fail(
                    "evidence digest does not match the latest chain entry "
                    "(tampered or not recorded)"
                )
            if (
                latest["report_generated_at"] != doc["generated_at"]
                or latest["report_run_id"] != doc["run_id"]
            ):
                fail("report metadata does not match the latest chain entry")

            stale, future = _freshness_issues(
                [
                    ("generated_at", doc["generated_at"]),
                    ("chain recorded_at", latest["recorded_at"]),
                ],
                now_dt,
                max_age_seconds,
            )
            if stale:
                oldest = max(stale, key=lambda item: item[2])
                fail(
                    f"stale evidence: {len(stale)} report/chain timestamp(s) older than "
                    f"{float(max_age_hours):g}h (oldest {oldest[0]} {oldest[1]}, "
                    f"age {oldest[2] / 3600.0:.2f}h)"
                )
            if future:
                label, timestamp = future[0]
                fail(
                    f"future timestamp: {label} {timestamp} is more than "
                    f"{MAX_FUTURE_SKEW_SECONDS}s after {result['now']}"
                )

        case_timestamps = [
            (f"case {case['scenario']!r} observed_at", case["observed_at"])
            for case in doc["cases"]
        ]
        stale, future = _freshness_issues(case_timestamps, now_dt, max_age_seconds)
        if stale:
            oldest = max(stale, key=lambda item: item[2])
            fail(
                f"stale evidence: {len(stale)} case timestamp(s) older than "
                f"{float(max_age_hours):g}h (oldest {oldest[0]} {oldest[1]}, "
                f"age {oldest[2] / 3600.0:.2f}h)"
            )
        if future:
            fail(
                f"future timestamp: {future[0][0]} {future[0][1]} is more than "
                f"{MAX_FUTURE_SKEW_SECONDS}s after {result['now']}"
                + (f" (+{len(future) - 1} more)" if len(future) > 1 else "")
            )

        try:
            for problem in policy_problems(spec, doc):
                fail(problem)
        except (GateError, RunnerError) as exc:
            fail(f"policy/fixture check failed: {exc}")

        report_result["ok"] = not local_reasons

    result["ok"] = not reasons and all(item["ok"] for item in result["reports"])
    return result


def format_gate_verification(result: Dict[str, Any]) -> str:
    lines = [
        f"gate verify: {'PASS' if result['ok'] else 'FAIL'}",
        f"chain: {result['chain_path']} ({result['entries']} entries)",
        f"head: {result['head'] or 'unknown'}",
        f"now: {result['now']} (max age {result['max_age_hours']:g}h)",
    ]
    for report in result.get("reports", []):
        status = "OK" if report.get("ok") else "FAIL"
        seq = report.get("chain_entry_seq")
        sha = report.get("report_sha256")
        sha_text = sha[:12] + "..." if isinstance(sha, str) else "unknown"
        lines.append(
            f"  [{status}] {report.get('report_set')}: {report.get('report')} "
            f"(chain entry #{seq if seq is not None else '-'}, report sha256 {sha_text})"
        )
    return "\n".join(lines)
