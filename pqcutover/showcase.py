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
            f"TLS {hop.get('tls_version') or 'unknown'}"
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
  --bg: #06101c;
  --bg-soft: #0b1b2c;
  --card: #0d2033;
  --card-edge: #1b3a55;
  --text: #e8f1f8;
  --muted: #93aac0;
  --verified: #3ddc97;
  --not-ready: #ff8a5c;
  --unknown: #f4c95d;
  --error: #ff6b81;
  --accent: #63d2ff;
}
* { box-sizing: border-box; }
html { color-scheme: dark; }
body {
  margin: 0;
  min-height: 100vh;
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  line-height: 1.5;
  background:
    radial-gradient(circle at 12% 0%, rgba(24, 94, 112, 0.55), transparent 42%),
    radial-gradient(circle at 88% 8%, rgba(43, 58, 130, 0.45), transparent 40%),
    linear-gradient(180deg, #081625 0%, #050b13 100%);
}
main { max-width: 1080px; margin: 0 auto; padding: 44px 22px 60px; }
.hero { padding: 8px 0 26px; }
.eyebrow {
  margin: 0 0 12px;
  font-size: 0.72rem;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--accent);
  font-weight: 700;
}
h1 { margin: 0; font-size: clamp(2rem, 5vw, 3.1rem); letter-spacing: -0.02em; }
.lede { margin: 12px 0 20px; max-width: 760px; color: var(--muted); font-size: 1.05rem; }
.scope { margin: 8px 0 0; color: var(--muted); font-size: 0.86rem; }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.86em;
  color: #cfe7ff;
  overflow-wrap: anywhere;
}
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; margin: 22px 0 4px; }
.stat {
  border: 1px solid var(--card-edge);
  background: linear-gradient(180deg, rgba(16, 40, 62, 0.95), rgba(9, 24, 39, 0.95));
  border-radius: 14px;
  padding: 14px 16px;
  border-top: 3px solid var(--card-edge);
}
.stat-count { font-size: 1.9rem; font-weight: 800; line-height: 1.1; }
.stat-label { font-size: 0.72rem; letter-spacing: 0.08em; color: var(--muted); font-weight: 700; margin-top: 4px; }
.stat-verified { border-top-color: var(--verified); }
.stat-not-ready { border-top-color: var(--not-ready); }
.stat-unknown { border-top-color: var(--unknown); }
.stat-error { border-top-color: var(--error); }
.stat-other { border-top-color: var(--accent); }
.panel {
  border: 1px solid var(--card-edge);
  background: rgba(10, 26, 42, 0.72);
  border-radius: 16px;
  padding: 18px 20px;
  margin: 18px 0;
}
.flow {
  display: grid;
  grid-template-columns: 1fr auto 1fr auto 1fr;
  align-items: center;
  gap: 10px;
}
.flow-node { text-align: center; padding: 10px 8px; border-radius: 12px; background: rgba(16, 42, 65, 0.8); border: 1px solid var(--card-edge); }
.flow-node b { display: block; font-size: 0.98rem; }
.flow-node small { color: var(--muted); font-size: 0.74rem; }
.flow-hop { text-align: center; color: var(--accent); font-size: 0.72rem; font-weight: 700; letter-spacing: 0.06em; }
.flow-hop b { display: block; color: var(--text); font-size: 0.85rem; letter-spacing: 0; }
.flow-line { height: 2px; background: linear-gradient(90deg, transparent, var(--accent), transparent); margin: 4px 0; }
.section-title { margin: 34px 0 12px; font-size: 1.25rem; letter-spacing: -0.01em; }
.section-sub { margin: -6px 0 16px; color: var(--muted); font-size: 0.9rem; }
.case {
  border: 1px solid var(--card-edge);
  border-left: 4px solid var(--card-edge);
  border-radius: 16px;
  padding: 18px 20px;
  margin: 14px 0;
  background: linear-gradient(180deg, rgba(13, 32, 51, 0.96), rgba(8, 22, 36, 0.96));
  box-shadow: 0 12px 30px rgba(0, 0, 0, 0.18);
}
.case-verified { border-left-color: var(--verified); }
.case-not-ready { border-left-color: var(--not-ready); }
.case-unknown { border-left-color: var(--unknown); }
.case-error { border-left-color: var(--error); }
.case-other { border-left-color: var(--accent); }
.case-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; flex-wrap: wrap; }
.kicker { margin: 0 0 2px; font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.12em; color: var(--muted); font-weight: 700; }
.case h2 { margin: 0; font-size: 1.24rem; }
.badge {
  display: inline-block;
  white-space: nowrap;
  font-size: 0.78rem;
  font-weight: 800;
  letter-spacing: 0.05em;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid currentColor;
}
.badge-verified { color: var(--verified); background: rgba(61, 220, 151, 0.1); }
.badge-not-ready { color: var(--not-ready); background: rgba(255, 138, 92, 0.1); }
.badge-unknown { color: var(--unknown); background: rgba(244, 201, 93, 0.1); }
.badge-error { color: var(--error); background: rgba(255, 107, 129, 0.1); }
.badge-other { color: var(--accent); background: rgba(99, 210, 255, 0.1); }
.hop-grid { display: grid; grid-template-columns: 1fr auto 1fr; align-items: stretch; gap: 10px; margin: 16px 0 12px; }
.hop { border: 1px solid var(--card-edge); border-radius: 12px; padding: 12px 14px; background: rgba(7, 20, 33, 0.7); min-width: 0; }
.hop-missing { border-style: dashed; }
.hop-label { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.07em; font-weight: 700; }
.hop-group { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: clamp(1.05rem, 2.4vw, 1.32rem); font-weight: 700; margin: 5px 0 3px; color: var(--text); overflow-wrap: anywhere; }
.hop-observed .hop-group { color: var(--verified); }
.hop-missing .hop-group { color: var(--unknown); }
.hop-detail { font-size: 0.8rem; color: var(--muted); }
.hop-arrow { display: flex; align-items: center; color: var(--accent); font-size: 1.4rem; }
.verdict { display: flex; flex-wrap: wrap; gap: 6px 18px; font-size: 0.82rem; color: var(--muted); padding-top: 4px; }
.verdict b { color: var(--text); }
.t-ok { color: var(--verified) !important; }
.t-bad { color: var(--error) !important; }
.reasons { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 10px; }
.reasons-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 700; }
.reason { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.74rem; padding: 3px 8px; border-radius: 6px; background: rgba(244, 201, 93, 0.1); border: 1px solid rgba(244, 201, 93, 0.3); color: #ffe3a1; }
.case-foot { margin-top: 10px; font-size: 0.72rem; color: var(--muted); }
.lesson { border-left: 3px solid var(--accent); padding: 4px 0 4px 14px; color: var(--muted); margin: 18px 0 0; }
.lesson b { color: var(--text); }
.meta { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
.meta th { text-align: left; color: var(--muted); font-weight: 600; padding: 7px 12px 7px 0; width: 190px; vertical-align: top; }
.meta td { padding: 7px 0; }
.muted { color: var(--muted); }
details summary { cursor: pointer; color: var(--accent); font-weight: 700; font-size: 0.88rem; }
details { margin-top: 14px; }
footer.page-foot { margin-top: 34px; color: var(--muted); font-size: 0.8rem; border-top: 1px solid var(--card-edge); padding-top: 16px; }
@media (max-width: 720px) {
  main { padding: 28px 14px 44px; }
  .flow { grid-template-columns: 1fr; }
  .flow-line { display: none; }
  .hop-grid { grid-template-columns: 1fr; }
  .hop-arrow { justify-content: center; transform: rotate(90deg); }
  .meta th { width: 120px; }
}
@media print {
  body { background: #fff; color: #111; }
  .case, .panel, .stat { background: #fff; border-color: #bbb; box-shadow: none; }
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
<meta name="color-scheme" content="dark">
<title>Post-Quantum TLS Lab · measured report</title>
<style>{_CSS}</style>
</head>
<body>
<main>
  <header class="hero">
    <p class="eyebrow">Local lab · synthetic fixtures · measured on real TLS sockets</p>
    <h1>Post-Quantum TLS Lab</h1>
    <p class="lede">One request, two TLS 1.3 hops. The group below is the group each socket really negotiated — not a config value and not a simulation.</p>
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
  <p class="section-sub">{len(cases)} case(s), generated from the report JSON. Observed values come from the live sockets.</p>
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
