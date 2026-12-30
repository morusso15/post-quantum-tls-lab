import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from pqcutover.__main__ import main
from pqcutover.showcase import (
    ShowcaseError,
    build_baseline,
    diff_documents,
    load_baseline_file,
    render_html,
)

ROOT = Path(__file__).resolve().parents[2]
RID = "11111111-1111-4111-8111-111111111111"
RUN = "22222222-2222-4222-8222-222222222222"
RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 test",
    "platform": "linux/arm64",
    "image_architecture": "arm64",
    "build_identity": "sha256:test",
    "git_commit": "abc123",
}


def hop(hop_id, group, status="observed", version="TLSv1.3", source=None):
    return {
        "id": hop_id,
        "from": "client" if hop_id == "A" else "edge",
        "to": "edge" if hop_id == "A" else "backend",
        "tls_version": version if status == "observed" else None,
        "group": group,
        "evidence_status": status,
        "evidence_source": source if source is not None else ("client+edge" if hop_id == "A" else "edge+backend"),
        "observation_id": "33333333-3333-4333-8333-333333333333",
    }


def case(name, a_group, b_group, result, reasons=None, match=True, status_b="observed"):
    return {
        "version": 1,
        "run_id": RUN,
        "scenario": name,
        "observed_at": "2026-12-29T00:00:00Z",
        "request_id": RID,
        "transport_status": "ok",
        "hops": [
            hop("A", a_group),
            hop("B", b_group if status_b == "observed" else None, status=status_b, source="edge" if status_b == "observed" else None),
        ],
        "policy_result": result,
        "reasons": reasons or [],
        "fixture_expected": {"hop_a": a_group, "hop_b": b_group, "result": result},
        "fixture_match": match,
        "runtime": RUNTIME,
    }


def matrix():
    return {
        "schema_version": 1,
        "kind": "pqcutover.matrix.v1",
        "run_id": RUN,
        "generated_at": "2026-12-29T00:00:00Z",
        "runtime": RUNTIME,
        "cases": [
            case("classical-classical", "X25519", "X25519", "NOT_READY"),
            case("hybrid-classical", "X25519MLKEM768", "X25519", "NOT_READY"),
            case("classical-hybrid", "X25519", "X25519MLKEM768", "NOT_READY"),
            case("hybrid-hybrid", "X25519MLKEM768", "X25519MLKEM768", "VERIFIED_HYBRID"),
            case(
                "hybrid-unobserved",
                "X25519MLKEM768",
                None,
                "UNKNOWN",
                reasons=["hop_b_observation_missing"],
                status_b="missing",
            ),
        ],
    }


class BaselineTests(unittest.TestCase):
    def test_snapshot_ignores_volatile_fields(self):
        first = build_baseline(matrix(), saved_at="2026-01-01T00:00:00Z")
        other = matrix()
        other["run_id"] = "99999999-9999-4999-8999-999999999999"
        other["generated_at"] = "2026-12-30T00:00:00Z"
        other["runtime"] = {**RUNTIME, "git_commit": "different"}
        for item in other["cases"]:
            item["run_id"] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
            item["request_id"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
            item["observed_at"] = "2026-12-30T00:00:00Z"
        second = build_baseline(other, saved_at="2026-01-02T00:00:00Z")
        self.assertEqual(first["scenarios"], second["scenarios"])
        changes, unchanged = diff_documents(first, other)
        self.assertEqual(changes, [])
        self.assertEqual(unchanged, 5)
        self.assertNotIn("request_id", json.dumps(first))
        self.assertNotIn("observed_at", json.dumps(first["scenarios"]))
        snap = first["scenarios"]["hybrid-hybrid"]
        self.assertEqual(snap["policy_result"], "VERIFIED_HYBRID")
        self.assertEqual(snap["hops"]["A"]["group"], "X25519MLKEM768")
        self.assertEqual(first["kind"], "pqcutover.baseline.v1")

    def test_diff_detects_hop_group_and_policy_change(self):
        base = build_baseline(matrix(), saved_at="2026-01-01T00:00:00Z")
        current = matrix()
        current["cases"][3] = case(
            "hybrid-hybrid", "X25519MLKEM768", "X25519", "NOT_READY"
        )
        changes, unchanged = diff_documents(base, current)
        joined = "\n".join(changes)
        self.assertIn("scenario 'hybrid-hybrid' policy_result", joined)
        self.assertIn('"VERIFIED_HYBRID" -> "NOT_READY"', joined)
        self.assertIn("scenario 'hybrid-hybrid' hop B group", joined)
        self.assertIn('"X25519MLKEM768" -> "X25519"', joined)
        self.assertEqual(unchanged, 4)

    def test_diff_detects_session_reused_change(self):
        doc = matrix()
        doc["cases"][3]["hops"][0]["session_reused"] = True
        doc["cases"][3]["hops"][1]["session_reused"] = True
        base = build_baseline(doc, saved_at="2026-01-01T00:00:00Z")
        current = matrix()
        changes, _ = diff_documents(base, current)
        joined = "\n".join(changes)
        self.assertIn("scenario 'hybrid-hybrid' hop A session_reused", joined)
        self.assertIn("scenario 'hybrid-hybrid' hop B session_reused", joined)
        self.assertIn('true -> null', joined)

    def test_html_shows_session_resumed_detail(self):
        doc = matrix()
        doc["cases"][3]["hops"][0]["session_reused"] = True
        doc["cases"][3]["hops"][1]["session_reused"] = False
        page = render_html(doc)
        self.assertIn("resumed session", page)
        self.assertIn("full handshake", page)

    def test_diff_detects_missing_evidence(self):
        base = build_baseline(matrix(), saved_at="2026-01-01T00:00:00Z")
        current = matrix()
        current["cases"][3] = case(
            "hybrid-hybrid",
            "X25519MLKEM768",
            None,
            "UNKNOWN",
            reasons=["hop_b_observation_missing"],
            status_b="missing",
        )
        changes, _ = diff_documents(base, current)
        joined = "\n".join(changes)
        self.assertIn("scenario 'hybrid-hybrid' hop B evidence_status", joined)
        self.assertIn('"observed" -> "missing"', joined)
        self.assertIn("scenario 'hybrid-hybrid' hop B group", joined)
        self.assertIn('"X25519MLKEM768" -> null', joined)
        self.assertIn("scenario 'hybrid-hybrid' reasons", joined)

    def test_diff_detects_added_and_removed_scenarios(self):
        base = build_baseline(matrix(), saved_at="2026-01-01T00:00:00Z")
        current = matrix()
        current["cases"] = [c for c in current["cases"] if c["scenario"] != "classical-hybrid"]
        current["cases"].append(case("new-scenario", "X25519", "X25519", "NOT_READY"))
        changes, unchanged = diff_documents(base, current)
        joined = "\n".join(changes)
        self.assertIn("scenario 'classical-hybrid' removed from current report", joined)
        self.assertIn("scenario 'new-scenario' added in current report", joined)
        self.assertEqual(unchanged, 4)

    def test_invalid_baseline_rejected(self):
        bad = build_baseline(matrix())
        bad["kind"] = "other.kind"
        with self.assertRaises(ShowcaseError):
            diff_documents(bad, matrix())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ShowcaseError):
                load_baseline_file(path)

    def test_duplicate_scenarios_rejected(self):
        doc = matrix()
        doc["cases"].append(case("hybrid-hybrid", "X25519", "X25519", "NOT_READY"))
        with self.assertRaises(ShowcaseError):
            build_baseline(doc)

    def test_cli_baseline_save_and_diff_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            baseline = Path(tmp) / "baseline.json"
            report.write_text(json.dumps(matrix()), encoding="utf-8")

            out = StringIO()
            with redirect_stdout(out):
                rc = main(["baseline", "save", "--report", str(report), "--output", str(baseline)])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertTrue(baseline.exists())
            self.assertIn("5 scenarios", out.getvalue())

            out = StringIO()
            with redirect_stdout(out):
                rc = main(["baseline", "diff", "--baseline", str(baseline), "--report", str(report)])
            self.assertEqual(rc, 0)
            self.assertIn("no changes", out.getvalue())

            changed = matrix()
            changed["cases"][3] = case("hybrid-hybrid", "X25519MLKEM768", "X25519", "NOT_READY")
            report.write_text(json.dumps(changed), encoding="utf-8")
            out = StringIO()
            err = StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(["baseline", "diff", "--baseline", str(baseline), "--report", str(report)])
            self.assertEqual(rc, 1)
            self.assertIn("CHANGE", out.getvalue())
            self.assertIn("hop B group", out.getvalue())

    def test_cli_diff_bad_input_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            baseline = Path(tmp) / "baseline.json"
            report.write_text("{not json", encoding="utf-8")
            baseline.write_text("{}", encoding="utf-8")
            err = StringIO()
            with redirect_stderr(err):
                rc = main(["baseline", "diff", "--baseline", str(baseline), "--report", str(report)])
            self.assertEqual(rc, 2)
            self.assertIn("baseline diff failed", err.getvalue())
            err = StringIO()
            with redirect_stderr(err):
                rc = main(["baseline", "diff", "--baseline", str(Path(tmp) / "missing.json"), "--report", str(report)])
            self.assertEqual(rc, 2)


class HtmlReportTests(unittest.TestCase):
    def test_html_contains_measured_values_and_no_external_assets(self):
        page = render_html(matrix(), source_label="reports/run.json")
        for text in (
            "Post-Quantum TLS Lab",
            "VERIFIED_HYBRID",
            "NOT_READY",
            "UNKNOWN",
            "X25519MLKEM768",
            "hybrid-hybrid",
            "OpenSSL 3.5.6 test",
            "hop_b_observation_missing",
            "reports/run.json",
        ):
            self.assertIn(text, page)
        for forbidden in ("<script", "<link", "@import", "url(", "http://", "https://"):
            self.assertNotIn(forbidden, page.lower())

    def test_html_escapes_untrusted_values(self):
        doc = matrix()
        doc["cases"][0]["scenario"] = '<script>alert("x")</script>'
        doc["cases"][0]["hops"][0]["group"] = '"><img src=x onerror=1>'
        doc["cases"][0]["reasons"] = ["<b>bad</b>"]
        doc["runtime"]["openssl_version"] = "<svg onload=1>"
        page = render_html(doc)
        self.assertNotIn('<script>alert("x")</script>', page)
        self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;", page)
        self.assertNotIn("<img", page)
        self.assertNotIn("<b>bad</b>", page)
        self.assertNotIn("<svg", page)

    def test_html_single_case_report(self):
        single = case("hybrid-hybrid", "X25519MLKEM768", "X25519MLKEM768", "VERIFIED_HYBRID")
        page = render_html(single)
        self.assertIn("hybrid-hybrid", page)
        self.assertIn("1 case(s)", page)
        self.assertIn("VERIFIED_HYBRID", page)

    def test_html_handles_missing_hop_and_bad_transport(self):
        doc = matrix()
        doc["cases"][4]["transport_status"] = "failed"
        doc["cases"][4]["fixture_match"] = False
        page = render_html(doc)
        self.assertIn("No observation recorded for this hop", page)
        self.assertIn("no match", page)
        self.assertIn("t-bad", page)

    def test_cli_html_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            output = Path(tmp) / "report.html"
            report.write_text(json.dumps(matrix()), encoding="utf-8")
            out = StringIO()
            with redirect_stdout(out):
                rc = main(["html", "--report", str(report), "--output", str(output)])
            self.assertEqual(rc, 0, out.getvalue())
            self.assertTrue(output.exists())
            self.assertIn("self-contained", out.getvalue())
            self.assertIn("Post-Quantum TLS Lab", output.read_text(encoding="utf-8"))

    def test_cli_html_bad_report_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report.json"
            report.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
            err = StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err):
                rc = main(["html", "--report", str(report), "--output", str(Path(tmp) / "x.html")])
            self.assertEqual(rc, 2)
            self.assertIn("html failed", err.getvalue())

    def test_committed_baseline_matches_committed_report(self):
        baseline_path = ROOT / "baselines" / "lab-baseline.json"
        report_path = ROOT / "reports" / "run.json"
        if not baseline_path.exists() or not report_path.exists():
            self.skipTest("committed baseline or report not present yet")
        baseline = load_baseline_file(baseline_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        changes, unchanged = diff_documents(baseline, report)
        self.assertEqual(changes, [])
        self.assertEqual(unchanged, 5)


if __name__ == "__main__":
    unittest.main()
