"""CLI entry point for python -m pqcutover."""

import argparse
import json
import sys
from pathlib import Path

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

    p_check = sub.add_parser("check", help="apply explicit hybrid policy to a report")
    p_check.add_argument("--report", required=True)
    p_check.add_argument("--require-hybrid", action="store_true")
    p_check.add_argument("--scenario", default=None)
    p_check.set_defaults(func=cmd_check)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except RunnerError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
