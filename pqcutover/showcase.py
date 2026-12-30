"""Self-contained HTML report and baseline save/diff helpers.

Pure functions over report JSON documents. The HTML output contains inline
CSS only: no scripts, external assets, or network links.
"""

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

BASELINE_KIND = "pqcutover.baseline.v1"
BASELINE_VERSION = 1
HOP_IDS = ("A", "B")
STATUS_CLASS = {
    "VERIFIED_HYBRID": "verified",
    "NOT_READY": "not-ready",
    "UNKNOWN": "unknown",
    "ERROR": "error",
}


class ShowcaseError(ValueError):
    """Raised when a report or baseline document cannot be used safely."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_cases(document: Any) -> List[Dict[str, Any]]:
    """Return validated case dicts from a matrix or single-case report."""
    if not isinstance(document, dict):
        raise ShowcaseError("report must be a JSON object")
    if "cases" in document:
        cases = document.get("cases")
        if not isinstance(cases, list) or not cases:
            raise ShowcaseError("matrix report has no cases")
    else:
        if "scenario" not in document:
            raise ShowcaseError("single-case report has no scenario")
        cases = [document]
    seen = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ShowcaseError("report case must be a JSON object")
        name = case.get("scenario")
        if not isinstance(name, str) or not name:
            raise ShowcaseError("report case has no scenario name")
        if name in seen:
            raise ShowcaseError(f"duplicate scenario in report: {name}")
        seen.add(name)
    return cases


def _hop_snapshot(hop: Dict[str, Any]) -> Dict[str, Any]:
    snap = {
        "evidence_status": hop.get("evidence_status"),
        "group": hop.get("group"),
        "tls_version": hop.get("tls_version"),
        "evidence_source": hop.get("evidence_source"),
    }
    if "session_reused" in hop:
        snap["session_reused"] = hop.get("session_reused")
    return snap


def snapshot_case(case: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only behavior fields; drop run IDs, request IDs and timestamps."""
    hops_in = case.get("hops")
    hops_by_id: Dict[str, Dict[str, Any]] = {}
    if isinstance(hops_in, list):
        for hop in hops_in:
            if isinstance(hop, dict) and hop.get("id") in HOP_IDS:
                hops_by_id[hop["id"]] = hop
    hops: Dict[str, Any] = {}
    for hid in HOP_IDS:
        if hid in hops_by_id:
            hops[hid] = _hop_snapshot(hops_by_id[hid])
        else:
            hops[hid] = {
                "evidence_status": "missing",
                "group": None,
                "tls_version": None,
                "evidence_source": None,
            }
    reasons = case.get("reasons")
    return {
        "policy_result": case.get("policy_result"),
        "transport_status": case.get("transport_status"),
        "fixture_match": case.get("fixture_match"),
        "fixture_expected": case.get("fixture_expected"),
        "reasons": list(reasons) if isinstance(reasons, list) else [],
        "hops": hops,
    }


def build_baseline(document: Any, saved_at: Optional[str] = None) -> Dict[str, Any]:
    """Create a normalized, diff-friendly baseline from a report document."""
    cases = extract_cases(document)
    scenarios = {case["scenario"]: snapshot_case(case) for case in cases}
    runtime = document.get("runtime")
    if not isinstance(runtime, dict) or not runtime:
        case_runtime = cases[0].get("runtime")
        runtime = case_runtime if isinstance(case_runtime, dict) else {}
    source = {
        "kind": "matrix" if "cases" in document else "case",
        "run_id": document.get("run_id") or cases[0].get("run_id"),
        "generated_at": document.get("generated_at") or cases[0].get("observed_at"),
        "runtime": runtime,
    }
    return {
        "schema_version": BASELINE_VERSION,
        "kind": BASELINE_KIND,
        "saved_at": saved_at or _utc_now(),
        "source": source,
        "scenarios": scenarios,
    }


def validate_baseline_doc(document: Any) -> None:
    if not isinstance(document, dict):
        raise ShowcaseError("baseline must be a JSON object")
    if document.get("kind") != BASELINE_KIND:
        raise ShowcaseError(f"baseline kind must be {BASELINE_KIND}")
    if document.get("schema_version") != BASELINE_VERSION:
        raise ShowcaseError(
            f"baseline schema_version must be {BASELINE_VERSION}"
        )
    scenarios = document.get("scenarios")
    if not isinstance(scenarios, dict) or not scenarios:
        raise ShowcaseError("baseline has no scenarios")
    for name, entry in scenarios.items():
        if not isinstance(name, str) or not name or not isinstance(entry, dict):
            raise ShowcaseError("baseline scenario entry is malformed")
        if "policy_result" not in entry or not isinstance(entry.get("hops"), dict):
            raise ShowcaseError(f"baseline scenario '{name}' is malformed")


def _read_json(path: Any, label: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ShowcaseError(f"cannot read {label}: {exc}") from exc
    except ValueError as exc:
        raise ShowcaseError(f"invalid JSON in {label}: {exc}") from exc


def load_report_file(path: Any) -> Any:
    document = _read_json(path, f"report {path}")
    extract_cases(document)
    return document


def load_baseline_file(path: Any) -> Dict[str, Any]:
    document = _read_json(path, f"baseline {path}")
    validate_baseline_doc(document)
    return document


def write_json_file(path: Any, document: Any) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def save_baseline_file(
    report_document: Any, path: Any, saved_at: Optional[str] = None
) -> Dict[str, Any]:
    baseline = build_baseline(report_document, saved_at=saved_at)
    write_json_file(path, baseline)
    return baseline


def _fmt_value(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def diff_documents(
    baseline_doc: Any, current_doc: Any
) -> Tuple[List[str], int]:
    """Compare a baseline with a current report.

    Returns (change descriptions, number of unchanged scenarios).
    """
    validate_baseline_doc(baseline_doc)
    current_cases = extract_cases(current_doc)
    current_map = {
        case["scenario"]: snapshot_case(case) for case in current_cases
    }
    base_map = baseline_doc["scenarios"]
    changes: List[str] = []
    unchanged = 0
    for name in sorted(set(base_map) | set(current_map)):
        if name not in base_map:
            changes.append(f"scenario '{name}' added in current report")
            continue
        if name not in current_map:
            changes.append(f"scenario '{name}' removed from current report")
            continue
        old = base_map[name]
        new = current_map[name]
        case_changes: List[str] = []
        for field in (
            "policy_result",
            "transport_status",
            "fixture_match",
            "fixture_expected",
            "reasons",
        ):
            if old.get(field) != new.get(field):
                case_changes.append(
                    f"scenario '{name}' {field}: "
                    f"{_fmt_value(old.get(field))} -> {_fmt_value(new.get(field))}"
                )
        old_hops = old.get("hops") if isinstance(old.get("hops"), dict) else {}
        new_hops = new.get("hops") if isinstance(new.get("hops"), dict) else {}
        for hid in HOP_IDS:
            old_hop = (
                old_hops.get(hid) if isinstance(old_hops.get(hid), dict) else {}
            )
            new_hop = (
                new_hops.get(hid) if isinstance(new_hops.get(hid), dict) else {}
            )
            for field in (
                "evidence_status",
                "group",
                "tls_version",
                "evidence_source",
                "session_reused",
            ):
                if old_hop.get(field) != new_hop.get(field):
                    case_changes.append(
                        f"scenario '{name}' hop {hid} {field}: "
                        f"{_fmt_value(old_hop.get(field))} -> "
                        f"{_fmt_value(new_hop.get(field))}"
                    )
        if case_changes:
            changes.extend(case_changes)
        else:
            unchanged += 1
    return changes, unchanged


def _e(value: Any) -> str:
    if value is None:
        return "unknown"
    return html.escape(str(value), quote=True)


def _status_class(result: Any) -> str:
    return STATUS_CLASS.get(result, "other") if isinstance(result, str) else "other"


def _stat_tile(label: str, count: int) -> str:
    cls = _status_class(label)
    return f"""
      <div class="stat stat-{cls}">
        <div class="stat-count">{count}</div>
        <div class="stat-label">{_e(label)}</div>
      </div>"""


def _hop_panel(case: Dict[str, Any], hop_id: str, title: str) -> str:
    hop: Dict[str, Any] = {}
    hops = case.get("hops")
    if isinstance(hops, list):
        for item in hops:
            if isinstance(item, dict) and item.get("id") == hop_id:
                hop = item
                break
    group = hop.get("group")
    observed = (
        hop.get("evidence_status") == "observed"
        and isinstance(group, str)
        and bool(group)
    )
    if observed:
        state = "observed"
        shown_group = group
        source = hop.get("evidence_source") or "unknown"
        detail = (
            f"{hop.get('tls_version') or 'TLS'}"
            f" · observed via {str(source).replace('+', ' + ')}"
        )
        if isinstance(hop.get("session_reused"), bool):
            detail += " · resumed session" if hop["session_reused"] else " · full handshake"
    else:
        state = "missing"
        shown_group = "UNKNOWN"
        detail = "No observation recorded for this hop"
    return f"""
        <div class="hop hop-{state}">
          <div class="hop-label">{_e(title)}</div>
          <div class="hop-group">{_e(shown_group)}</div>
          <div class="hop-detail">{_e(detail)}</div>
        </div>"""


def _case_card(case: Dict[str, Any]) -> str:
    result = case.get("policy_result")
    cls = _status_class(result)
    reasons = case.get("reasons")
    reasons_html = ""
    if isinstance(reasons, list) and reasons:
        chips = "".join(f'<span class="reason">{_e(r)}</span>' for r in reasons)
        reasons_html = (
            '<div class="reasons"><span class="reasons-label">Reasons</span>'
            f"{chips}</div>"
        )
    expected = case.get("fixture_expected")
    if not isinstance(expected, dict):
        expected = {}
    match = case.get("fixture_match")
    match_txt = "match" if match is True else "no match" if match is False else "unknown"
    transport = case.get("transport_status")
    transport_cls = "ok" if transport == "ok" else "bad"
    request_id = case.get("request_id") or "unknown"
    observed_at = case.get("observed_at") or "unknown"
    return f"""
    <article class="case case-{cls}">
      <header class="case-head">
        <div>
          <p class="kicker">Scenario</p>
          <h2>{_e(case.get("scenario"))}</h2>
        </div>
        <span class="badge badge-{cls}">{_e(result)}</span>
      </header>
      <div class="hop-grid">
        {_hop_panel(case, "A", "Hop A · client → edge")}
        <div class="hop-arrow" aria-hidden="true">→</div>
        {_hop_panel(case, "B", "edge → backend · Hop B")}
      </div>
      <div class="verdict">
        <span>Expected <b>{_e(expected.get("result"))}</b></span>
        <span>Fixture <b>{_e(match_txt)}</b></span>
        <span>Transport <b class="t-{transport_cls}">{_e(transport)}</b></span>
        <span>Observed <b>{_e(observed_at)}</b></span>
      </div>
      {reasons_html}
      <footer class="case-foot">request <code>{_e(request_id)}</code></footer>
    </article>"""


def _runtime_table(document: Dict[str, Any], cases: List[Dict[str, Any]]) -> str:
    runtime = document.get("runtime")
    if not isinstance(runtime, dict) or not runtime:
        case_runtime = cases[0].get("runtime")
        runtime = case_runtime if isinstance(case_runtime, dict) else {}
    rows = [
        ("OpenSSL", runtime.get("openssl_version")),
        ("Platform", runtime.get("platform")),
        ("Image architecture", runtime.get("image_architecture")),
        ("Image digest", runtime.get("build_identity")),
        ("Git commit", runtime.get("git_commit")),
        (
            "Report generated",
            document.get("generated_at") or cases[0].get("observed_at"),
        ),
        ("Report run ID", document.get("run_id") or cases[0].get("run_id")),
    ]
    cells = "".join(
        f"<tr><th>{_e(key)}</th><td><code>{_e(value)}</code></td></tr>"
        for key, value in rows
        if value
    )
    if not cells:
        return '<p class="muted">No runtime metadata recorded.</p>'
    return f'<table class="meta"><tbody>{cells}</tbody></table>'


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
  --amber: #8a5a16;
  --amber-soft: #f8f0e0;
  --red: #9a3b34;
  --slate: #4e5b66;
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
    --amber: #ddb06e;
    --amber-soft: #32281a;
    --red: #df928b;
    --slate: #aab4bc;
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
  font-size: 15.5px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
main { max-width: 980px; margin: 0 auto; padding: 0 28px 56px; }
a { color: var(--link); }
h1, h2 { font-family: var(--serif); font-weight: 600; letter-spacing: -0.01em; }
h1 { margin: 6px 0 0; font-size: clamp(2rem, 4.6vw, 2.85rem); line-height: 1.12; }
.hero { padding: 32px 0 24px; border-bottom: 1px solid var(--rule); margin-bottom: 22px; }
.eyebrow { margin: 0 0 8px; color: var(--muted); font-size: 0.84rem; font-weight: 500; letter-spacing: 0; text-transform: none; }
.lede { margin: 14px 0 18px; max-width: 760px; color: var(--muted); font-size: 1.04rem; line-height: 1.55; }
.scope { margin: 12px 0 0; color: var(--muted); font-size: 0.82rem; }
code {
  font-family: var(--mono);
  font-size: 0.86em;
  color: var(--ink);
  background: var(--code-bg);
  padding: 1px 4px;
  border-radius: 3px;
  overflow-wrap: anywhere;
}
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border: 1px solid var(--rule); border-radius: 6px; background: var(--surface); overflow: hidden; margin: 20px 0 4px; }
.stat { padding: 12px 16px; border-left: 1px solid var(--rule); }
.stat:first-child { border-left: 0; }
.stat-count { font-family: var(--serif); font-size: 1.65rem; font-weight: 600; line-height: 1.15; color: var(--ink); }
.stat-label { font-size: 0.76rem; color: var(--muted); font-weight: 600; margin-top: 2px; }
.stat-verified .stat-count { color: var(--green); }
.stat-not-ready .stat-count { color: var(--amber); }
.stat-unknown .stat-count { color: var(--slate); }
.stat-error .stat-count { color: var(--red); }
.stat-other .stat-count { color: var(--muted); }
.panel { border: 1px solid var(--rule); background: var(--surface); border-radius: 6px; padding: 18px 20px; margin: 18px 0; }
.flow { display: grid; grid-template-columns: 1fr 132px 1fr 132px 1fr; align-items: center; gap: 10px; }
.flow-node { text-align: center; padding: 11px 8px; border-radius: 6px; background: var(--surface-alt); border: 1px solid var(--rule); }
.flow-node b { display: block; font-size: 0.95rem; }
.flow-node small { color: var(--muted); font-size: 0.76rem; }
.flow-hop { text-align: center; color: var(--muted); font-size: 0.75rem; font-weight: 600; }
.flow-hop b { display: block; color: var(--ink); font-family: var(--mono); font-size: 0.72rem; font-weight: 500; letter-spacing: 0; margin-top: 2px; }
.flow-line { height: 7px; border-top: 1px solid var(--rule-strong); margin: 2px 2px 5px; position: relative; }
.flow-line::after { content: ""; position: absolute; right: 0; top: -3px; width: 5px; height: 5px; border-top: 1px solid var(--rule-strong); border-right: 1px solid var(--rule-strong); transform: rotate(45deg); }
.section-title { margin: 32px 0 6px; font-size: 1.5rem; }
.section-sub { margin: 0 0 14px; color: var(--muted); font-size: 0.9rem; }
.case { border: 1px solid var(--rule); border-left: 3px solid var(--rule-strong); border-radius: 6px; padding: 16px 18px; margin: 12px 0; background: var(--surface); }
.case-verified { border-left-color: var(--green); }
.case-not-ready { border-left-color: var(--amber); }
.case-unknown { border-left-color: var(--slate); }
.case-error { border-left-color: var(--red); }
.case-other { border-left-color: var(--rule-strong); }
.case-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.kicker { margin: 0 0 2px; font-size: 0.74rem; text-transform: none; letter-spacing: 0; color: var(--muted); font-weight: 500; }
.case h2 { margin: 0; font-size: 1.22rem; }
.badge { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; font-family: var(--mono); font-size: 0.78rem; font-weight: 600; padding: 0; border: 0; border-radius: 0; background: transparent; letter-spacing: 0; }
.badge::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.badge-verified { color: var(--green); }
.badge-not-ready { color: var(--amber); }
.badge-unknown { color: var(--slate); }
.badge-error { color: var(--red); }
.badge-other { color: var(--muted); }
.hop-grid { display: grid; grid-template-columns: 1fr auto 1fr; align-items: stretch; gap: 10px; margin: 14px 0 10px; }
.hop { border: 1px solid var(--rule); border-radius: 6px; padding: 11px 13px; background: var(--surface-alt); min-width: 0; }
.hop-missing { border-style: dashed; background: transparent; }
.hop-label { font-size: 0.72rem; color: var(--muted); text-transform: none; letter-spacing: 0; font-weight: 600; }
.hop-group { font-family: var(--mono); font-size: clamp(1rem, 2.2vw, 1.22rem); font-weight: 600; margin: 4px 0 2px; color: var(--ink); overflow-wrap: anywhere; }
.hop-observed .hop-group { color: var(--green); }
.hop-missing .hop-group { color: var(--amber); }
.hop-detail { font-size: 0.78rem; color: var(--muted); }
.hop-arrow { display: flex; align-items: center; color: var(--muted); font-size: 1.25rem; }
.verdict { display: flex; flex-wrap: wrap; gap: 5px 18px; font-size: 0.8rem; color: var(--muted); padding-top: 2px; }
.verdict b { color: var(--ink); }
.t-ok { color: var(--green) !important; }
.t-bad { color: var(--red) !important; }
.reasons { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 9px; }
.reasons-label { font-size: 0.72rem; color: var(--muted); font-weight: 600; }
.reason { font-family: var(--mono); font-size: 0.72rem; padding: 2px 6px; border-radius: 3px; background: var(--amber-soft); border: 1px solid transparent; color: var(--amber); }
.case-foot { margin-top: 8px; font-size: 0.72rem; color: var(--muted); }
.lesson { border-left: 2px solid var(--rule-strong); padding: 2px 0 2px 12px; color: var(--muted); margin: 16px 0 0; font-size: 0.9rem; }
.lesson b { color: var(--ink); }
.meta { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
.meta th { text-align: left; color: var(--muted); font-weight: 600; padding: 7px 12px 7px 0; width: 190px; vertical-align: top; }
.meta td { padding: 7px 0; }
.muted { color: var(--muted); }
details summary { cursor: pointer; color: var(--link); font-weight: 600; font-size: 0.88rem; }
details { margin-top: 12px; }
details[open] summary { margin-bottom: 8px; }
footer.page-foot { margin-top: 30px; color: var(--muted); font-size: 0.8rem; border-top: 1px solid var(--rule); padding-top: 14px; }
@media (max-width: 720px) {
  main { padding: 0 18px 44px; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stat:nth-child(3) { border-left: 0; }
  .stat:nth-child(n+3) { border-top: 1px solid var(--rule); }
  .flow { grid-template-columns: 1fr; }
  .flow-line { display: none; }
  .hop-grid { grid-template-columns: 1fr; }
  .hop-arrow { justify-content: center; transform: rotate(90deg); }
  .meta th { width: 120px; }
}
@media print {
  html, body { background: #fff; color: #111; }
  .case, .panel, .stat { background: #fff; border-color: #bbb; }
  .hop-group, .case h2, .verdict b { color: #111 !important; }
}
"""


def render_html(document: Any, source_label: Optional[str] = None) -> str:
    """Render a matrix or single-case report as one self-contained HTML page."""
    cases = extract_cases(document)
    counts: Dict[str, int] = {}
    for case in cases:
        result = case.get("policy_result")
        key = result if isinstance(result, str) else str(result)
        counts[key] = counts.get(key, 0) + 1
    tiles = [
        _stat_tile(name, counts.get(name, 0))
        for name in ("VERIFIED_HYBRID", "NOT_READY", "UNKNOWN", "ERROR")
    ]
    for name in sorted(k for k in counts if k not in STATUS_CLASS):
        tiles.append(_stat_tile(name, counts[name]))
    cards = "".join(_case_card(case) for case in cases)
    case_label = f"{len(cases)} case" if len(cases) == 1 else f"{len(cases)} cases"
    runtime_html = _runtime_table(document, cases)
    generated = document.get("generated_at") or cases[0].get("observed_at") or "unknown"
    run_id = document.get("run_id") or cases[0].get("run_id") or "unknown"
    source_html = (
        f'<p class="scope">Source: <code>{_e(source_label)}</code> · '
        f"Generated: {_e(generated)} · Run ID: <code>{_e(run_id)}</code></p>"
        if source_label
        else f'<p class="scope">Generated: {_e(generated)} · '
        f"Run ID: <code>{_e(run_id)}</code></p>"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>Post-Quantum TLS Lab — two-hop report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
  <header class="hero">
    <p class="eyebrow">Measured report · two-hop TLS 1.3 path · synthetic fixtures</p>
    <h1>Post-Quantum TLS Lab</h1>
    <p class="lede">One request, two TLS 1.3 hops. Each group below comes from the socket that handled the request, not from a configuration file.</p>
    <div class="stats">{''.join(tiles)}
    </div>
    {source_html}
  </header>

  <section class="panel" aria-label="Request path">
    <div class="flow">
      <div class="flow-node"><b>client</b><small>sends one request</small></div>
      <div class="flow-hop"><div class="flow-line"></div>Hop A<b>X25519 / hybrid</b></div>
      <div class="flow-node"><b>edge</b><small>terminates and forwards</small></div>
      <div class="flow-hop"><div class="flow-line"></div>Hop B<b>X25519 / hybrid</b></div>
      <div class="flow-node"><b>backend</b><small>echoes the response</small></div>
    </div>
    <p class="lesson"><b>Cutover rule:</b> both hops must be observed hybrid for <b>VERIFIED_HYBRID</b>. Missing evidence stays <b>UNKNOWN</b>, never a pass.</p>
  </section>

  <h2 class="section-title">Measured scenarios</h2>
  <p class="section-sub">{case_label}, generated from the report JSON. Observed values come from the live sockets.</p>
  {cards}

  <details class="panel">
    <summary>Run metadata</summary>
    {runtime_html}
  </details>

  <footer class="page-foot">
    Scope: negotiated key exchange only (X25519 and hybrid X25519MLKEM768 on TLS 1.3). No claims about post-quantum signatures, certificates, compliance, or production systems. Raw JSONL events are stored in the <code>evidence/</code> directory next to the report. This page has no scripts, external fonts, or network requests.
  </footer>
</main>
</body>
</html>
"""
