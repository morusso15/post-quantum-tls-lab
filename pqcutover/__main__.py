"""CLI entry point for python -m pqcutover."""

import argparse
import json
import sys
from pathlib import Path

from .chain import format_chain_table, run_chain_matrix
from .gate import (
    DEFAULT_CHAIN_PATH,
    DEFAULT_MAX_AGE_HOURS,
    GateError,
    format_gate_verification,
    record_evidence,
    verify_gate,
)
from .interop import format_interop_table, run_interop_matrix
from .middlebox import (
    format_middlebox_table,
    run_middlebox_matrix,
)
from .proxy import format_proxy_table, run_proxy_matrix
from .portfolio import PortfolioError, write_portfolio_file
from .report import check_policy
from .runner import (
    ROOT,
    RunnerError,
    doctor,
    format_table,
    load_scenarios,
    run_matrix,
    run_scenario,
)
from .showcase import (
    ShowcaseError,
    diff_documents,
    load_baseline_file,
    load_report_file,
    render_html,
    save_baseline_file,
)


def _resolve(path_str: str) -> Path:
    path = Path(path_str)
    return path if path.is_absolute() else ROOT / path


def cmd_doctor(args: argparse.Namespace) -> int:
    ok, checks = doctor(rebuild=args.rebuild)
    for name, passed, detail in checks:
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {name}: {detail}")
    if not ok:
        print("doctor: FAILED. Fix the failed check(s) above and rerun.", file=sys.stderr)
        return 1
    print("doctor: OK")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    scenarios = load_scenarios()
    if args.scenario not in scenarios:
        print(
            f"unknown scenario '{args.scenario}'. Valid: {', '.join(scenarios)}",
            file=sys.stderr,
        )
        return 2
    try:
        result = run_scenario(
            args.scenario,
            evidence_dir=ROOT / "reports" / "evidence",
        )
    except RunnerError as exc:
        print(f"run failed: {exc}", file=sys.stderr)
        return 1
    report = result["report"]
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(format_table({"cases": [report]}))
        print(f"reasons: {', '.join(report['reasons']) or 'none'}")
    return 0 if report.get("fixture_match") else 1


def cmd_matrix(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    try:
        matrix, rc, paths = run_matrix(output)
    except RunnerError as exc:
        print(f"matrix failed: {exc}", file=sys.stderr)
        return 1
    print(format_table(matrix))
    print("")
    print(f"wrote {paths[0]}")
    print(f"wrote {paths[1]}")
    print(f"raw events: {output.parent / 'evidence'}")
    print(f"matrix exit status: {rc}")
    return rc


def cmd_interop(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    try:
        matrix, rc, paths = run_interop_matrix(output, rebuild=args.rebuild)
    except RunnerError as exc:
        print(f"interop failed: {exc}", file=sys.stderr)
        return 1
    print(format_interop_table(matrix))
    print("")
    print(f"wrote {paths[0]}")
    print(f"wrote {paths[1]}")
    print(f"raw events: {paths[2]}")
    print(f"matrix exit status: {rc}")
    return rc


def cmd_middlebox(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    try:
        matrix, rc, paths = run_middlebox_matrix(output, rebuild=args.rebuild)
    except RunnerError as exc:
        print(f"middlebox failed: {exc}", file=sys.stderr)
        return 1
    print(format_middlebox_table(matrix))
    print("")
    print(f"wrote {paths[0]}")
    print(f"wrote {paths[1]}")
    print(f"raw events: {paths[2]}")
    print(f"matrix exit status: {rc}")
    return rc


def cmd_chain(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    try:
        matrix, rc, paths = run_chain_matrix(output, rebuild=args.rebuild)
    except RunnerError as exc:
        print(f"chain failed: {exc}", file=sys.stderr)
        return 1
    print(format_chain_table(matrix))
    print("")
    print(f"wrote {paths[0]}")
    print(f"wrote {paths[1]}")
    print(f"raw events: {paths[2]}")
    print(f"matrix exit status: {rc}")
    return rc


def cmd_proxy(args: argparse.Namespace) -> int:
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    try:
        matrix, rc, paths = run_proxy_matrix(output, rebuild=args.rebuild)
    except RunnerError as exc:
        print(f"proxy failed: {exc}", file=sys.stderr)
        return 1
    print(format_proxy_table(matrix))
    print("")
    print(f"wrote {paths[0]}")
    print(f"wrote {paths[1]}")
    print(f"raw events: {paths[2]}")
    print(f"matrix exit status: {rc}")
    return rc


def _gate_root(args: argparse.Namespace) -> Path:
    root = Path(args.root)
    return root if root.is_absolute() else ROOT / root


def cmd_gate_record(args: argparse.Namespace) -> int:
    try:
        result = record_evidence(
            root=_gate_root(args), chain_path=args.chain, now=args.now
        )
    except GateError as exc:
        print(f"gate record failed: {exc}", file=sys.stderr)
        return 2
    added = result["added"]
    first_seq = added[0]["seq"]
    last_seq = added[-1]["seq"]
    print(
        f"gate record: OK - appended {len(added)} entries "
        f"(seq {first_seq}-{last_seq})"
    )
    print(f"chain: {result['chain_path']}")
    print(f"head: {result['head']}")
    return 0


def cmd_gate_verify(args: argparse.Namespace) -> int:
    try:
        max_age_hours = float(args.max_age_hours)
    except (TypeError, ValueError):
        print(
            f"gate verify failed: invalid --max-age-hours: {args.max_age_hours!r}",
            file=sys.stderr,
        )
        return 2
    try:
        result = verify_gate(
            root=_gate_root(args),
            chain_path=args.chain,
            now=args.now,
            max_age_hours=max_age_hours,
            expect_head=args.expect_head,
        )
    except GateError as exc:
        print(f"gate verify failed: {exc}", file=sys.stderr)
        return 2
    print(format_gate_verification(result))
    if not result["ok"]:
        for reason in result["reasons"]:
            print(f"FAIL: {reason}", file=sys.stderr)
        return 1
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    if not report_path.is_absolute():
        report_path = ROOT / report_path
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"cannot read report: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"invalid JSON report: {exc}", file=sys.stderr)
        return 2

    if "cases" in data:
        cases = data.get("cases", [])
        selected = None
        if args.scenario:
            for case in cases:
                if case.get("scenario") == args.scenario:
                    selected = case
                    break
            if selected is None:
                print(f"scenario '{args.scenario}' not found in report", file=sys.stderr)
                return 2
        elif len(cases) == 1:
            selected = cases[0]
        else:
            print(
                f"report contains {len(cases)} cases; select one with --scenario",
                file=sys.stderr,
            )
            return 2
    else:
        selected = data
        if args.scenario and selected.get("scenario") != args.scenario:
            print(
                f"report scenario is '{selected.get('scenario')}', not '{args.scenario}'",
                file=sys.stderr,
            )
            return 2

    ok, message = check_policy(selected, require_hybrid=args.require_hybrid)
    name = selected.get("scenario", "unknown")
    if ok:
        print(f"check {name}: PASS - {message}")
        return 0
    print(f"check {name}: FAIL - {message}", file=sys.stderr)
    return 1


def cmd_html(args: argparse.Namespace) -> int:
    report_path = _resolve(args.report)
    try:
        report = load_report_file(report_path)
        page = render_html(report, source_label=args.report)
    except ShowcaseError as exc:
        print(f"html failed: {exc}", file=sys.stderr)
        return 2
    output = _resolve(args.output) if args.output else report_path.with_suffix(".html")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(page, encoding="utf-8")
    except OSError as exc:
        print(f"html failed: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {output} (self-contained, no external assets)")
    return 0


def cmd_portfolio(args: argparse.Namespace) -> int:
    root = _gate_root(args)
    output = _resolve(args.output)
    try:
        write_portfolio_file(output, root=root, chain_path=args.chain)
    except PortfolioError as exc:
        print(f"portfolio failed: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {output} (self-contained portfolio summary, gate PASS)")
    return 0


def cmd_baseline_save(args: argparse.Namespace) -> int:
    output = _resolve(args.output)
    try:
        report = load_report_file(_resolve(args.report))
        baseline = save_baseline_file(report, output)
    except (ShowcaseError, OSError) as exc:
        print(f"baseline save failed: {exc}", file=sys.stderr)
        return 2
    print(f"saved baseline: {output} ({len(baseline['scenarios'])} scenarios)")
    return 0


def cmd_baseline_diff(args: argparse.Namespace) -> int:
    try:
        baseline = load_baseline_file(_resolve(args.baseline))
        report = load_report_file(_resolve(args.report))
        changes, unchanged = diff_documents(baseline, report)
    except ShowcaseError as exc:
        print(f"baseline diff failed: {exc}", file=sys.stderr)
        return 2
    print(f"baseline: {args.baseline}")
    print(f"current:  {args.report}")
    if not changes:
        print(f"no changes ({unchanged} scenario(s) unchanged)")
        return 0
    for change in changes:
        print(f"CHANGE {change}")
    print(f"{len(changes)} change(s) detected; {unchanged} scenario(s) unchanged")
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pqcutover",
        description="Post-quantum TLS cutover verification lab",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_doc = sub.add_parser("doctor", help="validate prerequisites and pinned runtime")
    p_doc.add_argument("--rebuild", action="store_true", help="force image rebuild")
    p_doc.set_defaults(func=cmd_doctor)

    p_run = sub.add_parser("run", help="run one scenario")
    p_run.add_argument("--scenario", required=True)
    p_run.add_argument("--json", action="store_true", help="emit evidence JSON")
    p_run.set_defaults(func=cmd_run)

    p_matrix = sub.add_parser("matrix", help="run all five scenarios")
    p_matrix.add_argument("--output", default="reports/run.json")
    p_matrix.set_defaults(func=cmd_matrix)

    p_interop = sub.add_parser(
        "interop", help="run the cross-library TLS interop matrix"
    )
    p_interop.add_argument("--output", default="reports/interop.json")
    p_interop.add_argument(
        "--rebuild", action="store_true", help="force interop image rebuild"
    )
    p_interop.set_defaults(func=cmd_interop)

    p_middlebox = sub.add_parser(
        "middlebox", help="run middlebox and packet-size tests with cost measurements"
    )
    p_middlebox.add_argument("--output", default="reports/middlebox.json")
    p_middlebox.add_argument(
        "--rebuild", action="store_true", help="force image rebuild"
    )
    p_middlebox.set_defaults(func=cmd_middlebox)

    p_chain = sub.add_parser("chain", help="run the multi-hop TLS chain matrix")
    p_chain.add_argument("--output", default="reports/chains.json")
    p_chain.add_argument(
        "--rebuild", action="store_true", help="force base image rebuild"
    )
    p_chain.set_defaults(func=cmd_chain)

    p_proxy = sub.add_parser(
        "proxy", help="run the nginx TLS proxy matrix"
    )
    p_proxy.add_argument("--output", default="reports/proxy.json")
    p_proxy.add_argument(
        "--rebuild", action="store_true", help="force proxy image rebuild"
    )
    p_proxy.set_defaults(func=cmd_proxy)

    p_gate = sub.add_parser(
        "gate", help="record and verify hash-chained cutover evidence"
    )
    gate_sub = p_gate.add_subparsers(dest="gate_command", required=True)

    p_gate_record = gate_sub.add_parser(
        "record", help="append report and evidence digests to the hash chain"
    )
    p_gate_record.add_argument(
        "--root", default=".", help="evidence bundle root (default: repo root)"
    )
    p_gate_record.add_argument(
        "--chain", default=DEFAULT_CHAIN_PATH, help="hash chain path"
    )
    p_gate_record.add_argument(
        "--now", default=None, help="override current UTC time (YYYY-MM-DDTHH:MM:SSZ)"
    )
    p_gate_record.set_defaults(func=cmd_gate_record)

    p_gate_verify = gate_sub.add_parser(
        "verify",
        help="offline verify hash chain, evidence hashes, freshness and policy",
    )
    p_gate_verify.add_argument(
        "--root", default=".", help="evidence bundle root (default: repo root)"
    )
    p_gate_verify.add_argument(
        "--chain", default=DEFAULT_CHAIN_PATH, help="hash chain path"
    )
    p_gate_verify.add_argument(
        "--max-age-hours",
        default=str(DEFAULT_MAX_AGE_HOURS),
        help="maximum allowed age for report and latest chain timestamps",
    )
    p_gate_verify.add_argument(
        "--now", default=None, help="override current UTC time (YYYY-MM-DDTHH:MM:SSZ)"
    )
    p_gate_verify.add_argument(
        "--expect-head",
        default=None,
        help="expected 64-hex chain head (trust anchor)",
    )
    p_gate_verify.set_defaults(func=cmd_gate_verify)

    p_check = sub.add_parser("check", help="apply explicit hybrid policy to a report")
    p_check.add_argument("--report", required=True)
    p_check.add_argument("--require-hybrid", action="store_true")
    p_check.add_argument("--scenario", default=None)
    p_check.set_defaults(func=cmd_check)

    p_html = sub.add_parser("html", help="render a self-contained HTML report")
    p_html.add_argument("--report", required=True, help="matrix or single-case report JSON")
    p_html.add_argument("--output", default=None, help="output HTML path (default: report path with .html)")
    p_html.set_defaults(func=cmd_html)

    p_portfolio = sub.add_parser(
        "portfolio", help="render the self-contained portfolio summary page"
    )
    p_portfolio.add_argument(
        "--root", default=".", help="evidence bundle root (default: repo root)"
    )
    p_portfolio.add_argument(
        "--chain", default=DEFAULT_CHAIN_PATH, help="hash chain path"
    )
    p_portfolio.add_argument(
        "--output",
        default="reports/index.html",
        help="output HTML path (default: reports/index.html)",
    )
    p_portfolio.set_defaults(func=cmd_portfolio)

    p_base = sub.add_parser("baseline", help="save or diff a normalized evidence baseline")
    base_sub = p_base.add_subparsers(dest="baseline_command", required=True)

    p_bsave = base_sub.add_parser("save", help="save a baseline snapshot from a report")
    p_bsave.add_argument("--report", required=True)
    p_bsave.add_argument("--output", required=True)
    p_bsave.set_defaults(func=cmd_baseline_save)

    p_bdiff = base_sub.add_parser(
        "diff",
        help="compare a report with a baseline (0 same, 1 changed, 2 error)",
    )
    p_bdiff.add_argument("--baseline", required=True)
    p_bdiff.add_argument("--report", required=True)
    p_bdiff.set_defaults(func=cmd_baseline_diff)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
