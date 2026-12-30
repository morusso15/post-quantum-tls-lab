"""CLI entry point for python -m pqcutover."""

import argparse
import json
import sys
from pathlib import Path

from .chain import format_chain_table, run_chain_matrix
from .interop import format_interop_table, run_interop_matrix
from .middlebox import (
    format_middlebox_table,
    run_middlebox_matrix,
)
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

    p_check = sub.add_parser("check", help="apply explicit hybrid policy to a report")
    p_check.add_argument("--report", required=True)
    p_check.add_argument("--require-hybrid", action="store_true")
    p_check.add_argument("--scenario", default=None)
    p_check.set_defaults(func=cmd_check)

    p_html = sub.add_parser("html", help="render a self-contained HTML report")
    p_html.add_argument("--report", required=True, help="matrix or single-case report JSON")
    p_html.add_argument("--output", default=None, help="output HTML path (default: report path with .html)")
    p_html.set_defaults(func=cmd_html)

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
