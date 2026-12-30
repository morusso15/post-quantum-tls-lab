"""Portfolio summary page generated from committed reports and the gate ledger.

The page is pure HTML with inline CSS: no scripts, external assets or
network requests. Generation fails closed when the offline gate replay at the
latest ledger time does not pass.
"""

import html
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import gate
from .runner import ROOT

REPO_URL = "https://github.com/morusso15/post-quantum-tls-lab"
_MONTHS = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)
_STATUS_CLASS = {
    "VERIFIED_HYBRID": "verified",
    "NOT_READY": "not-ready",
    "UNKNOWN": "unknown",
    "ERROR": "error",
}
_LAYER_COPY: Dict[str, Dict[str, str]] = {
    "two-hop": {
        "title": "Two-hop matrix",
        "subtitle": "C client, edge and backend on OpenSSL 3.5.6",
        "description": (
            "One request through a C client, edge and backend. Five scenarios "
            "cover classical, hybrid, mixed and missing-evidence paths."
        ),
    },
    "interop": {
        "title": "Cross-library interop",
        "subtitle": "OpenSSL, Go, rustls and BoringSSL",
        "description": (
            "Direct one-hop handshakes across four TLS implementations, in "
            "both hybrid and classical modes."
        ),
    },
    "middlebox": {
        "title": "Middlebox and record size",
        "subtitle": "Synthetic relay and four client stacks",
        "description": (
            "A userspace TCP relay limits, drops, fragments or truncates TLS "
            "records. It measures ClientHello record size and timing cost."
        ),
    },
    "chains": {
        "title": "Multi-hop chains",
        "subtitle": "Three-hop and four-hop OpenSSL paths",
        "description": (
            "Three- and four-hop request paths with evidence from both ends "
            "of every hop."
        ),
    },
    "proxy": {
        "title": "nginx proxy path",
        "subtitle": "nginx 1.30.9 as TLS edge and TLS backend",
        "description": (
            "The C client connects to nginx as edge; nginx connects to nginx "
            "as backend. Both roles verify certificates and hostnames."
        ),
    },
}


class PortfolioError(ValueError):
    """Raised when the committed evidence cannot produce a valid page."""


def _e(value: Any) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _status_class(result: Any) -> str:
    return _STATUS_CLASS.get(result, "other") if isinstance(result, str) else "other"


def _count_phrase(counts: Counter) -> str:
    parts: List[str] = []
    for key, label in (
        ("VERIFIED_HYBRID", "verified hybrid"),
        ("NOT_READY", "not ready"),
        ("UNKNOWN", "unknown"),
        ("ERROR", "error"),
    ):
        if counts.get(key):
            parts.append(f"{counts[key]} {label}")
    return ", ".join(parts) if parts else "no cases"


def _middlebox_note(cases: List[Dict[str, Any]], counts: Counter) -> str:
    size_cases = [
        case
        for case in cases
        if isinstance(case.get("scenario"), str)
        and case["scenario"].startswith("size-")
    ]
    hybrid: List[int] = []
    classical: List[int] = []
    for case in size_cases:
        summary = case.get("summary")
        if not isinstance(summary, dict):
            continue
        record = summary.get("client_hello_record_bytes")
        if not isinstance(record, int) or isinstance(record, bool):
            continue
        group = case.get("negotiated_group")
        if group == "X25519MLKEM768":
            hybrid.append(record)
        elif group == "X25519":
            classical.append(record)
    limit_cases = [
        case
        for case in cases
        if isinstance(case.get("scenario"), str)
        and case["scenario"].startswith("limit1200-")
        and case.get("category") == "limit"
    ]
    hybrid_limit = [case for case in limit_cases if case.get("mode") == "hybrid"]
    classical_limit = [case for case in limit_cases if case.get("mode") == "classical"]
    blocked = sum(
        1
        for case in hybrid_limit
        if case.get("middlebox_action") == "reject_oversize"
        and case.get("policy_result") == "ERROR"
        and case.get("fixture_match") is True
    )
    passed = sum(
        1
        for case in classical_limit
        if case.get("middlebox_action") == "forwarded"
        and case.get("policy_result") == "NOT_READY"
        and case.get("fixture_match") is True
    )
    if not hybrid or not classical:
        return _count_phrase(counts)
    note = (
        f"Hybrid records are {min(hybrid):,} to {max(hybrid):,} bytes; "
        f"classical records are {min(classical):,} to {max(classical):,} bytes."
    )
    if hybrid_limit and classical_limit:
        note += (
            f" A 1,200-byte limit blocks hybrid on {blocked} of "
            f"{len(hybrid_limit)} stacks; classical passes on {passed} of "
            f"{len(classical_limit)}."
        )
    return note


def _interop_note(cases: List[Dict[str, Any]], counts: Counter) -> str:
    hybrid = [
        case
        for case in cases
        if isinstance(case.get("fixture_expected"), dict)
        and case["fixture_expected"].get("group") == "X25519MLKEM768"
    ]
    classical = [
        case
        for case in cases
        if isinstance(case.get("fixture_expected"), dict)
        and case["fixture_expected"].get("group") == "X25519"
    ]
    hybrid_ok = sum(
        1
        for case in hybrid
        if case.get("policy_result") == "VERIFIED_HYBRID"
        and case.get("fixture_match") is True
    )
    classical_ok = sum(
        1
        for case in classical
        if case.get("policy_result") == "NOT_READY"
        and case.get("fixture_match") is True
    )
    if not hybrid or not classical:
        return _count_phrase(counts)
    return (
        f"{hybrid_ok} of {len(hybrid)} hybrid pairs verified "
        f"(X25519MLKEM768); {classical_ok} of {len(classical)} classical "
        "pairs observed X25519 (NOT_READY)."
    )


def _layer_note(key: str, cases: List[Dict[str, Any]], counts: Counter) -> str:
    if key == "middlebox":
        return _middlebox_note(cases, counts)
    if key == "interop":
        return _interop_note(cases, counts)
    return _count_phrase(counts)


def _proxy_rows(cases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for case in cases:
        hops = {
            hop.get("id"): hop
            for hop in (case.get("hops") or [])
            if isinstance(hop, dict)
        }

        def view(hop_id: str) -> Dict[str, Any]:
            hop = hops.get(hop_id)
            if not isinstance(hop, dict):
                return {"observed": False, "group": "", "source": ""}
            observed = (
                hop.get("evidence_status") == "observed"
                and isinstance(hop.get("group"), str)
                and bool(hop.get("group"))
            )
            source = hop.get("evidence_source")
            return {
                "observed": observed,
                "group": hop.get("group") if observed else "",
                "source": str(source).replace("+", " and ") if observed and source else "",
            }

        rows.append(
            {
                "scenario": str(case.get("scenario") or ""),
                "hop_a": view("A"),
                "hop_b": view("B"),
                "result": str(case.get("policy_result") or "UNKNOWN"),
            }
        )
    return rows


def _toolchain(runtimes: Dict[str, Any]) -> str:
    parts: List[str] = []
    openssl = runtimes.get("openssl_version") or runtimes.get("openssl") or ""
    match = re.search(r"OpenSSL \d+\.\d+\.\d+", str(openssl))
    if match:
        parts.append(match.group(0))
    nginx = runtimes.get("nginx_version") or ""
    match = re.match(r"nginx/(\d+\.\d+\.\d+)", str(nginx))
    if match:
        parts.append("nginx " + match.group(1))
    go = runtimes.get("go") or ""
    match = re.search(r"go(\d+\.\d+\.\d+)", str(go))
    if match:
        parts.append("Go " + match.group(1))
    rustls = str(runtimes.get("rustls") or "")
    rustls_match = re.search(r"rustls (\d+\.\d+\.\d+)", rustls)
    aws_match = re.search(r"aws-lc-rs \d+\.\d+\.\d+", rustls)
    if rustls_match:
        label = "rustls " + rustls_match.group(1)
        if aws_match:
            label += " (" + aws_match.group(0) + ")"
        parts.append(label)
    boringssl = str(runtimes.get("boringssl") or "")
    match = re.search(r"BoringSSL ([0-9a-f]{7,})", boringssl)
    if match:
        parts.append("BoringSSL " + match.group(1)[:7])
    return ", ".join(parts) if parts else "pinned lab toolchain"


def _platform(runtime: Dict[str, Any]) -> str:
    platform = runtime.get("platform")
    arch = runtime.get("image_architecture")
    if platform == "linux/aarch64":
        return "linux/aarch64 containers (arm64 image)"
    if isinstance(platform, str) and platform and isinstance(arch, str) and arch:
        return f"{platform} containers ({arch} image)"
    return str(platform or "unknown platform")


def _platform_short(runtime: Dict[str, Any]) -> str:
    platform = runtime.get("platform")
    if platform == "linux/aarch64":
        return "Linux arm64"
    if platform == "linux/x86_64":
        return "Linux amd64"
    return str(platform or "Linux")


def load_portfolio_bundle(
    root: Optional[Path] = None, chain_path: Any = None
) -> Dict[str, Any]:
    """Load the five reports and ledger, then verify them offline at ledger time."""
    root = Path(root) if root is not None else ROOT
    try:
        chain_file = gate._resolve_chain_path(root, chain_path)
        chain = gate.load_chain(chain_file)
        entries = chain["entries"]
        ledger_time = entries[-1]["recorded_at"]
        verification = gate.verify_gate(
            root=root,
            chain_path=chain_path,
            now=ledger_time,
            max_age_hours=gate.DEFAULT_MAX_AGE_HOURS,
        )
        if not verification.get("ok"):
            reasons = verification.get("reasons") or ["unknown failure"]
            raise PortfolioError(
                "cutover gate check failed: " + "; ".join(str(item) for item in reasons)
            )
        latest_by_set: Dict[str, Dict[str, Any]] = {}
        for entry in entries:
            latest_by_set[entry["report_set"]] = entry
        layers: List[Dict[str, Any]] = []
        proxy_rows: List[Dict[str, Any]] = []
        merged_runtime: Dict[str, Any] = {}
        for spec in gate.REPORT_SPECS:
            inspected = gate._inspect_report(root, spec)
            doc = inspected["doc"]
            cases = doc["cases"]
            counts = Counter(case.get("policy_result") for case in cases)
            copy = _LAYER_COPY[spec["name"]]
            matches = sum(1 for case in cases if case.get("fixture_match") is True)
            runtime = doc.get("runtime") if isinstance(doc.get("runtime"), dict) else {}
            for key, value in runtime.items():
                merged_runtime.setdefault(key, value)
            layer = {
                "key": spec["name"],
                "title": copy["title"],
                "subtitle": copy["subtitle"],
                "description": copy["description"],
                "note": _layer_note(spec["name"], cases, counts),
                "cases": len(cases),
                "matches": matches,
                "report": spec["report"],
                "evidence_files": inspected["evidence_file_count"],
                "generated_at": doc["generated_at"],
                "runtime": runtime,
            }
            layers.append(layer)
            if spec["name"] == "proxy":
                proxy_rows = _proxy_rows(cases)
        latest_entries = [latest_by_set[spec["name"]] for spec in gate.REPORT_SPECS]
        by_key = {layer["key"]: layer for layer in layers}
        interop = by_key["interop"]
        middlebox = by_key["middlebox"]
        findings = [
            {
                "title": "One classical hop stops the path.",
                "body": (
                    "A hybrid hop A with a classical hop B is NOT_READY in the "
                    "two-hop, nginx proxy and chain reports. This is the gap a "
                    "check of the public edge cannot see."
                ),
            },
            {
                "title": "Four TLS stacks agree on both groups.",
                "body": (
                    f"All {interop['matches']} interop cases matched. "
                    f"{interop['note']} Both sides of each pair agreed."
                ),
            },
            {
                "title": "Hybrid ClientHello records are larger.",
                "body": (
                    f"{middlebox['note']} Expected blocked handshakes stay "
                    "ERROR; the lab does not invent peer evidence for a "
                    "connection that did not finish."
                ),
            },
            {
                "title": "Missing evidence never becomes a pass.",
                "body": (
                    "With the backend access log off in the proxy case, the "
                    "request still completes but hop B is unobserved. The "
                    "verdict stays UNKNOWN."
                ),
            },
        ]
        total_cases = sum(layer["cases"] for layer in layers)
        total_matches = sum(layer["matches"] for layer in layers)
        evidence_files = sum(int(entry["evidence_file_count"]) for entry in latest_entries)
        gate_info = {
            "ok": True,
            "entries": len(entries),
            "head": gate.chain_head(chain),
            "recorded_at": ledger_time,
            "verified_at": verification["now"],
            "first_seq": min(int(entry["seq"]) for entry in latest_entries),
            "last_seq": max(int(entry["seq"]) for entry in latest_entries),
            "sets": len(latest_entries),
            "evidence_files": evidence_files,
            "max_age_hours": float(gate.DEFAULT_MAX_AGE_HOURS),
            "measured_at": max(layer["generated_at"] for layer in layers),
            "platform": _platform(layers[0]["runtime"]),
            "platform_short": _platform_short(layers[0]["runtime"]),
            "toolchain": _toolchain(merged_runtime),
        }
        return {
            "summary": {
                "sets": len(layers),
                "cases": total_cases,
                "matches": total_matches,
                "evidence_files": evidence_files,
                "gate_ok": True,
            },
            "layers": layers,
            "proxy_rows": proxy_rows,
            "findings": findings,
            "gate": gate_info,
        }
    except gate.GateError as exc:
        raise PortfolioError(str(exc)) from exc


def _format_utc(value: Any) -> str:
    if not isinstance(value, str):
        return str(value or "unknown")
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return value
    return f"{dt.day} {_MONTHS[dt.month - 1]} {dt.year} at {dt:%H:%M} UTC"


def _date_only(value: Any) -> str:
    text = _format_utc(value)
    return text.split(" at ")[0]


_CSS = """
:root {
  --paper: #f5f3ee;
  --surface: #fffefa;
  --surface-alt: #efede6;
  --ink: #1c221f;
  --muted: #5c655f;
  --rule: #d7d3c8;
  --rule-strong: #b8b4a7;
  --green: #1f6a4d;
  --green-soft: #e9f2ec;
  --amber: #8a5a16;
  --amber-soft: #f8f0e0;
  --red: #9a3b34;
  --red-soft: #f8e9e7;
  --slate: #4e5b66;
  --slate-soft: #edf0f2;
  --link: #1d5880;
  --code-bg: #efede6;
  --serif: "Iowan Old Style", "Palatino Linotype", Palatino, Georgia, serif;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace;
}
@media (prefers-color-scheme: dark) {
  :root {
    --paper: #161815;
    --surface: #1d201c;
    --surface-alt: #20241f;
    --ink: #e8e7df;
    --muted: #a9ada4;
    --rule: #363b33;
    --rule-strong: #51584c;
    --green: #82c6a7;
    --green-soft: #1d3026;
    --amber: #ddb06e;
    --amber-soft: #32281a;
    --red: #df928b;
    --red-soft: #35211f;
    --slate: #aab4bc;
    --slate-soft: #242a2e;
    --link: #8fbfd8;
    --code-bg: #282c25;
  }
}
* { box-sizing: border-box; }
html { color-scheme: light dark; background: var(--paper); }
body {
  margin: 0;
  background: var(--paper);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 16px;
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
}
main { max-width: 980px; margin: 0 auto; padding: 0 28px 56px; }
a { color: var(--link); text-underline-offset: 2px; }
a:hover { text-decoration-thickness: 2px; }
p { margin: 0.7em 0; }
code {
  font-family: var(--mono);
  font-size: 0.88em;
  background: var(--code-bg);
  padding: 1px 4px;
  border-radius: 3px;
  overflow-wrap: anywhere;
}
.masthead {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: 12px 24px;
  flex-wrap: wrap;
  padding: 20px 0 14px;
  border-bottom: 1px solid var(--rule);
  font-size: 0.86rem;
  color: var(--muted);
}
.masthead .name { color: var(--ink); font-weight: 650; letter-spacing: 0.01em; }
.masthead nav { display: flex; gap: 18px; flex-wrap: wrap; }
.masthead nav a { color: var(--muted); text-decoration: none; }
.masthead nav a:hover { color: var(--ink); text-decoration: underline; }
.hero { padding: 44px 0 26px; }
.dateline {
  margin: 0 0 14px;
  color: var(--muted);
  font-size: 0.84rem;
  letter-spacing: 0.01em;
}
h1 {
  font-family: var(--serif);
  font-weight: 600;
  font-size: clamp(2rem, 4.8vw, 3rem);
  line-height: 1.12;
  letter-spacing: -0.015em;
  margin: 0;
  max-width: 840px;
}
.dek {
  margin: 18px 0 0;
  font-size: 1.1rem;
  line-height: 1.55;
  color: var(--muted);
  max-width: 750px;
}
h2 {
  font-family: var(--serif);
  font-weight: 600;
  font-size: 1.55rem;
  line-height: 1.2;
  letter-spacing: -0.01em;
  margin: 2.2em 0 0.4em;
}
h3 { font-size: 1rem; line-height: 1.35; margin: 0; }
.lead {
  font-size: 1.04rem;
  max-width: 760px;
  margin: 0 0 1.1em;
}
.section-intro { color: var(--muted); max-width: 760px; margin: 0 0 1.1em; }
.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--rule);
  border-radius: 6px;
  background: var(--surface);
}
table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
th, td { text-align: left; vertical-align: top; padding: 13px 14px; }
tbody tr { border-top: 1px solid var(--rule); }
thead th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 0.76rem;
  font-weight: 650;
  letter-spacing: 0.02em;
  padding-top: 9px;
  padding-bottom: 9px;
}
thead th small { display: block; font-weight: 400; font-size: 0.72rem; letter-spacing: 0; }
tbody th { font-weight: 650; }
.layer small, .hop-source { display: block; font-weight: 400; color: var(--muted); font-size: 0.8rem; margin-top: 2px; }
.num {
  font-family: var(--mono);
  white-space: nowrap;
  font-weight: 600;
  font-size: 0.9rem;
}
.num small { display: block; font-family: var(--sans); font-weight: 500; color: var(--green); font-size: 0.74rem; padding-top: 2px; }
.num.num-mismatch small { color: var(--red); }
.detail { display: block; color: var(--muted); font-size: 0.86rem; margin-top: 4px; }
.note { color: var(--muted); font-size: 0.88rem; max-width: 780px; }
.path {
  display: grid;
  grid-template-columns: 1fr auto 1fr auto 1fr;
  align-items: center;
  gap: 10px;
  margin: 22px 0 20px;
}
.node {
  border: 1px solid var(--rule);
  background: var(--surface);
  border-radius: 6px;
  padding: 13px 10px;
  text-align: center;
}
.node strong { display: block; font-size: 0.94rem; }
.node span { display: block; color: var(--muted); font-size: 0.78rem; margin-top: 2px; }
.hop { min-width: 124px; text-align: center; }
.hop .label { display: block; font-size: 0.75rem; font-weight: 650; color: var(--muted); }
.hop .line {
  display: block;
  height: 7px;
  margin: 5px 2px 3px;
  border-top: 1px solid var(--rule-strong);
  position: relative;
}
.hop .line::after {
  content: "";
  position: absolute;
  right: 0;
  top: -3px;
  width: 5px;
  height: 5px;
  border-top: 1px solid var(--rule-strong);
  border-right: 1px solid var(--rule-strong);
  transform: rotate(45deg);
}
.hop small { display: block; font-family: var(--mono); font-size: 0.68rem; color: var(--muted); }
.status {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  font-family: var(--mono);
  font-size: 0.78rem;
  font-weight: 600;
}
.status::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.status-verified { color: var(--green); }
.status-not-ready { color: var(--amber); }
.status-unknown { color: var(--slate); }
.status-error { color: var(--red); }
.status-other { color: var(--muted); }
.proxy-table td code { white-space: nowrap; }
.missing { color: var(--amber); font-family: var(--mono); font-size: 0.82rem; }
.verdicts {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 32px;
  margin: 12px 0 0;
}
.verdicts > div { padding: 11px 0; border-top: 1px solid var(--rule); }
.verdicts dt {
  font-family: var(--mono);
  font-size: 0.82rem;
  font-weight: 650;
  color: var(--ink);
}
.verdicts dd { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
.findings { list-style: none; padding: 0; margin: 12px 0 0; max-width: 800px; }
.findings li { padding: 11px 0; border-top: 1px solid var(--rule); color: var(--muted); }
.findings li strong { color: var(--ink); }
.meta { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
.meta tr { border-top: 1px solid var(--rule); }
.meta tr:first-child { border-top: 0; }
.meta th {
  width: 168px;
  color: var(--muted);
  font-weight: 600;
  padding: 10px 18px 10px 0;
}
.meta td { padding: 10px 0; }
.hash {
  display: inline-block;
  word-break: break-all;
  font-size: 0.82rem;
  line-height: 1.5;
  background: var(--code-bg);
  padding: 4px 6px;
  border-radius: 3px;
}
.report-links {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
  align-items: baseline;
  margin: 34px 0 0;
  padding-top: 18px;
  border-top: 1px solid var(--rule);
  font-size: 0.93rem;
}
.report-links a { font-weight: 600; }
.colophon {
  margin-top: 18px;
  color: var(--muted);
  font-size: 0.8rem;
  line-height: 1.55;
}
.colophon p { margin: 0.45em 0; }
@media (max-width: 760px) {
  main { padding: 0 18px 44px; }
  .hero { padding: 30px 0 20px; }
  .path { grid-template-columns: 1fr; gap: 6px; }
  .hop { min-width: 0; padding: 2px 0; }
  .hop .line { display: none; }
  .verdicts { grid-template-columns: 1fr; }
  .results thead { display: none; }
  .results, .results tbody, .results tr, .results th, .results td { display: block; width: 100%; }
  .results tr { padding: 11px 0; border-top: 1px solid var(--rule); }
  .results tr:first-child { border-top: 0; }
  .results th, .results td { border: 0; padding: 3px 14px; }
  .results .num { padding-top: 5px; }
  .results .num small { display: inline; margin-left: 4px; }
  .meta th { width: 126px; padding-right: 12px; }
  .proxy-table { min-width: 560px; }
}
@media print {
  html, body { background: #fff; color: #111; }
  .table-wrap, .node { background: #fff; border-color: #bbb; }
}
"""


def _hop_cell(hop: Dict[str, Any]) -> str:
    if hop.get("observed"):
        source = hop.get("source")
        source_html = f'<small class="hop-source">{_e(source)}</small>' if source else ""
        return f"<code>{_e(hop.get('group'))}</code>{source_html}"
    return '<span class="missing">not observed</span>'


def render_portfolio_html(bundle: Dict[str, Any]) -> str:
    """Render the portfolio overview as one self-contained HTML page."""
    try:
        summary = bundle["summary"]
        layers = bundle["layers"]
        proxy_rows = bundle["proxy_rows"]
        findings = bundle["findings"]
        gate_info = bundle["gate"]
    except (KeyError, TypeError) as exc:
        raise PortfolioError(f"portfolio bundle is missing data: {exc}") from exc

    measured_date = _date_only(gate_info.get("measured_at"))
    measured_text = _format_utc(gate_info.get("measured_at"))
    recorded_text = _format_utc(gate_info.get("recorded_at"))
    layer_rows = []
    for layer in layers:
        cases = int(layer.get("cases") or 0)
        matches = int(layer.get("matches") or 0)
        num_class = "num" if matches == cases else "num num-mismatch"
        match_label = "matched" if matches == cases else "matched, check data"
        layer_rows.append(
            f"""
        <tr>
          <th scope="row" class="layer">{_e(layer.get('title'))}<small>{_e(layer.get('subtitle'))}</small></th>
          <td class="{num_class}">{matches} / {cases}<small>{_e(match_label)}</small></td>
          <td>{_e(layer.get('description'))}<span class="detail">{_e(layer.get('note'))}</span></td>
        </tr>"""
        )
    proxy_table_rows = []
    for row in proxy_rows:
        result = row.get("result")
        cls = _status_class(result)
        proxy_table_rows.append(
            f"""
        <tr>
          <th scope="row"><code>{_e(row.get('scenario'))}</code></th>
          <td>{_hop_cell(row.get('hop_a') or {})}</td>
          <td>{_hop_cell(row.get('hop_b') or {})}</td>
          <td><span class="status status-{cls}">{_e(result)}</span></td>
        </tr>"""
        )
    finding_items = "".join(
        f'<li><strong>{_e(item.get("title"))}</strong> {_e(item.get("body"))}</li>'
        for item in findings
    )
    gate_ok = bool(gate_info.get("ok"))
    gate_label = "PASS" if gate_ok else "FAIL"
    gate_class = "verified" if gate_ok else "error"
    gate_verb = "passed" if gate_ok else "failed"
    summary_text = (
        f"Across {int(summary.get('sets') or 0)} report sets, "
        f"<strong>{int(summary.get('matches') or 0)} of "
        f"{int(summary.get('cases') or 0)} measured cases matched their fixtures</strong> "
        f"and the cutover gate <strong>{gate_verb}</strong> over "
        f"{int(summary.get('evidence_files') or 0)} raw JSONL evidence files."
    )
    head = gate_info.get("head") or "unknown"
    toolchain = gate_info.get("toolchain") or "pinned lab toolchain"
    platform = gate_info.get("platform") or "unknown platform"
    evidence_files = int(gate_info.get("evidence_files") or 0)
    gate_rows = (
        f'<tr><th scope="row">Gate check</th><td><span class="status status-{gate_class}">'
        f"{gate_label}</span> Chain links, report and evidence hashes, timestamps, "
        f"pinned runtimes and fixture policy were checked offline at the ledger time.</td></tr>\n"
        f'<tr><th scope="row">Ledger</th><td>{int(gate_info.get("entries") or 0)} entries. '
        f'The latest {int(gate_info.get("sets") or 0)} entries (seq '
        f'{int(gate_info.get("first_seq") or 0)} to {int(gate_info.get("last_seq") or 0)}) '
        f"cover all {int(gate_info.get('sets') or 0)} report sets and {evidence_files} JSONL evidence files.</td></tr>\n"
        f'<tr><th scope="row">Recorded</th><td><time datetime="{_e(gate_info.get("recorded_at"))}">'
        f"{_e(recorded_text)}</time></td></tr>\n"
        f'<tr><th scope="row">Measured</th><td><time datetime="{_e(gate_info.get("measured_at"))}">'
        f"{_e(measured_text)}</time> on {_e(platform)}.</td></tr>\n"
        f'<tr><th scope="row">Toolchain</th><td>{_e(toolchain)}</td></tr>\n'
        f'<tr><th scope="row">Chain head</th><td><code class="hash">{_e(head)}</code></td></tr>'
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Measured evidence from a local lab that checks hybrid post-quantum key exchange on every TLS 1.3 hop.">
<meta name="color-scheme" content="light dark">
<title>Post-Quantum TLS Lab — measured evidence</title>
<style>{_CSS}</style>
</head>
<body>
<main>
  <header class="masthead">
    <span class="name">Post-Quantum TLS Lab</span>
    <nav aria-label="Project links">
      <a href="run.html">Two-hop report</a>
      <a href="{REPO_URL}">GitHub</a>
    </nav>
  </header>

  <section class="hero">
    <p class="dateline">Lab report · {_e(measured_date)} · {_e(gate_info.get('platform_short') or 'Linux')} · synthetic fixtures only</p>
    <h1>A green TLS edge does not prove that every hop uses hybrid key exchange.</h1>
    <p class="dek">This lab sends real TLS 1.3 requests through a client, an edge and a backend. It reads the negotiated key exchange group from each socket on the request, then decides if the whole path is ready. All traffic, keys and certificates are local and synthetic.</p>
  </section>

  <p class="lead">{summary_text} Only a path with hybrid key exchange observed on every hop is marked <code>VERIFIED_HYBRID</code>. A classical hop is <code>NOT_READY</code>; missing evidence stays <code>UNKNOWN</code>.</p>

  <h2>Results by layer</h2>
  <p class="section-intro">A match means the measured outcome equals the fixture expectation. Some fixtures expect a negative outcome, such as <code>NOT_READY</code>, <code>UNKNOWN</code> or a blocked handshake. Those are matches too, not failures.</p>
  <div class="table-wrap">
    <table class="results">
      <thead>
        <tr><th scope="col">Check</th><th scope="col">Cases</th><th scope="col">What it measures</th></tr>
      </thead>
      <tbody>{''.join(layer_rows)}
      </tbody>
    </table>
  </div>

  <h2>Inside the real nginx proxy path</h2>
  <p class="section-intro">nginx is not a mock. The same pinned build acts as the TLS edge and as the TLS backend. The edge verifies the backend certificate and hostname; the C client verifies the edge. For each request, the edge access log records the hop A group and the backend access log records the hop B group through <code>$ssl_curve</code>.</p>
  <div class="path" role="img" aria-label="Client fixture to nginx edge over TLS 1.3 hop A, then nginx edge to nginx backend over TLS 1.3 hop B">
    <div class="node"><strong>Client fixture</strong><span>C17 · OpenSSL 3.5.6</span></div>
    <div class="hop"><span class="label">Hop A</span><span class="line"></span><small>X25519 / X25519MLKEM768</small></div>
    <div class="node"><strong>nginx edge</strong><span>nginx 1.30.9 · TLS 1.3</span></div>
    <div class="hop"><span class="label">Hop B</span><span class="line"></span><small>X25519 / X25519MLKEM768</small></div>
    <div class="node"><strong>nginx backend</strong><span>nginx 1.30.9 · TLS 1.3</span></div>
  </div>
  <p class="section-intro">Hop A is checked by the client and by the nginx edge log. Hop B has one source: the backend access log. nginx does not expose the upstream group as a variable on the edge. When the backend log is off, hop B is unobserved and the verdict stays <code>UNKNOWN</code>.</p>
  <div class="table-wrap">
    <table class="proxy-table">
      <thead>
        <tr><th scope="col">Case</th><th scope="col">Hop A <small>client to edge</small></th><th scope="col">Hop B <small>edge to backend</small></th><th scope="col">Result</th></tr>
      </thead>
      <tbody>{''.join(proxy_table_rows)}
      </tbody>
    </table>
  </div>

  <h2>How the verdict is decided</h2>
  <p class="section-intro">The policy uses only the group observed for the request. Scenario names and configured group lists never fill in a missing value.</p>
  <dl class="verdicts">
    <div><dt>VERIFIED_HYBRID</dt><dd>Every required hop is observed using X25519MLKEM768. Where two sides observe a hop, they must agree.</dd></div>
    <div><dt>NOT_READY</dt><dd>A hop is observed using classical X25519, or the path is fully observed and at least one hop is not hybrid.</dd></div>
    <div><dt>UNKNOWN</dt><dd>Evidence for a required hop is missing or partial. A gap never becomes a pass.</dd></div>
    <div><dt>ERROR</dt><dd>A handshake, transport step, request check or evidence rule failed.</dd></div>
  </dl>

  <h2>What the measurements show</h2>
  <ul class="findings">{finding_items}</ul>

  <h2>Evidence and the cutover gate</h2>
  <p class="section-intro">Each gate record appends SHA-256 hashes of the five reports and their raw JSONL evidence directories to an append-only ledger. Offline verification checks the chain links, digests, timestamps, pinned runtimes and fixture policy. Here the gate is replayed at the latest ledger time, the same check the pinned README command runs. Fresh evidence expires after {float(gate_info.get('max_age_hours') or 24):g} hours by design.</p>
  <table class="meta">
    <tbody>{gate_rows}
    </tbody>
  </table>
  <p class="note">The hash chain is unkeyed. It makes changes and stale evidence fail closed, but it is not a signature. Trust rests on the committed Git history. The same full verification also runs in GitHub Actions on Linux amd64. The lab measures key exchange only and makes no claims about post-quantum signatures, certificate authentication, compliance or production use.</p>

  <p class="report-links"><a href="run.html">Open the full two-hop report</a> <a href="{REPO_URL}">Source, reports and docs on GitHub</a></p>
  <footer class="colophon">
    <p>Post-Quantum TLS Lab · generated from the committed reports and evidence ledger on {_e(measured_date)}. This page has no scripts, external fonts or tracking.</p>
    <p>Certificates and keys are synthetic test fixtures. License: MIT.</p>
  </footer>
</main>
</body>
</html>
"""


def write_portfolio_file(
    output: Path, root: Optional[Path] = None, chain_path: Any = None
) -> str:
    bundle = load_portfolio_bundle(root=root, chain_path=chain_path)
    page = render_portfolio_html(bundle)
    out = Path(output)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(page, encoding="utf-8")
    except OSError as exc:
        raise PortfolioError(f"cannot write portfolio page {out}: {exc}") from exc
    return page
