import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import timedelta
from io import StringIO
from pathlib import Path

from pqcutover.__main__ import main
from pqcutover.gate import (
    GATE_KIND,
    GENESIS_HASH,
    REPORT_SPECS,
    GateError,
    compute_entry_hash,
    format_timestamp,
    load_chain,
    parse_timestamp,
    record_evidence,
    verify_gate,
)

ROOT = Path(__file__).resolve().parents[2]


class GateTestBase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "reports").mkdir()
        times = []
        for spec in REPORT_SPECS:
            shutil.copy2(ROOT / spec["report"], self.root / spec["report"])
            # Small synthetic evidence keeps the fixture fast and reliable.
            # The committed-chain test verifies the real evidence bundle.
            evidence_dir = self.root / spec["evidence_dir"]
            evidence_dir.mkdir(parents=True, exist_ok=True)
            for index in (1, 2):
                (evidence_dir / f"{spec['name']}-case-{index}.jsonl").write_text(
                    json.dumps(
                        {"report_set": spec["name"], "case": f"synthetic-{index}"}
                    )
                    + "\n",
                    encoding="utf-8",
                )
            doc = json.loads(
                (self.root / spec["report"]).read_text(encoding="utf-8")
            )
            times.append(parse_timestamp(doc["generated_at"]))
            times.extend(
                parse_timestamp(case["observed_at"]) for case in doc["cases"]
            )
        self.now = max(times) + timedelta(seconds=60)
        self.chain_path = "reports/evidence-chain.json"

    def chain_file(self):
        return self.root / self.chain_path

    def record(self, now=None):
        return record_evidence(
            root=self.root,
            chain_path=self.chain_path,
            now=now or self.now,
        )

    def verify(self, **overrides):
        params = {
            "root": self.root,
            "chain_path": self.chain_path,
            "now": self.now,
            "max_age_hours": 24,
        }
        params.update(overrides)
        return verify_gate(**params)

    def load_report(self, report_path):
        return json.loads(
            (self.root / report_path).read_text(encoding="utf-8")
        )

    def write_report(self, report_path, doc):
        (self.root / report_path).write_text(
            json.dumps(doc, indent=2) + "\n", encoding="utf-8"
        )

    def load_chain_json(self):
        return json.loads(self.chain_file().read_text(encoding="utf-8"))

    def write_chain_json(self, chain):
        self.chain_file().write_text(
            json.dumps(chain, indent=2) + "\n", encoding="utf-8"
        )


class GateRecordVerifyTests(GateTestBase):
    def test_record_builds_linked_hash_chain(self):
        result = self.record()
        self.assertEqual(result["entry_count"], 5)
        self.assertEqual(len(result["added"]), 5)
        chain = self.load_chain_json()
        self.assertEqual(chain["kind"], GATE_KIND)
        self.assertEqual(chain["hash_algorithm"], "sha256")
        self.assertEqual(chain["genesis_hash"], GENESIS_HASH)
        entries = chain["entries"]
        self.assertEqual([entry["seq"] for entry in entries], [1, 2, 3, 4, 5])
        self.assertEqual(entries[0]["previous_hash"], GENESIS_HASH)
        self.assertEqual(
            [entry["report_set"] for entry in entries],
            ["two-hop", "interop", "middlebox", "chains", "proxy"],
        )
        for index, entry in enumerate(entries):
            self.assertEqual(entry["entry_hash"], compute_entry_hash(entry))
            if index:
                self.assertEqual(
                    entry["previous_hash"], entries[index - 1]["entry_hash"]
                )
            spec = REPORT_SPECS[index]
            report_path = self.root / spec["report"]
            evidence_files = list((self.root / spec["evidence_dir"]).glob("*.jsonl"))
            self.assertEqual(entry["evidence_file_count"], len(evidence_files))
            self.assertEqual(
                entry["report_path"], spec["report"]
            )
            self.assertGreaterEqual(len(entry["report_sha256"]), 64)
            self.assertRegex(entry["report_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(report_path.exists())
        self.assertEqual(result["head"], entries[-1]["entry_hash"])

    def test_verify_passes_for_fresh_linked_evidence(self):
        self.record()
        result = self.verify()
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual(result["reasons"], [])
        self.assertEqual(result["entries"], 5)
        self.assertEqual(result["head"], self.load_chain_json()["entries"][-1]["entry_hash"])
        self.assertEqual(len(result["reports"]), 5)
        for index, report in enumerate(result["reports"], start=1):
            self.assertTrue(report["ok"])
            self.assertEqual(report["chain_entry_seq"], index)
            self.assertEqual(report["reasons"], [])
        self.assertEqual(
            [report["report_set"] for report in result["reports"]],
            ["two-hop", "interop", "middlebox", "chains", "proxy"],
        )

    def test_record_appends_linked_entries_across_refreshes(self):
        first = self.record()
        second = self.record(now=self.now + timedelta(seconds=10))
        self.assertEqual(sum(1 for _ in first["added"]), 5)
        self.assertEqual(second["entry_count"], 10)
        chain = load_chain(self.chain_file())
        entries = chain["entries"]
        self.assertEqual([entry["seq"] for entry in entries], list(range(1, 11)))
        self.assertEqual(entries[5]["previous_hash"], entries[4]["entry_hash"])
        self.assertEqual(second["head"], entries[-1]["entry_hash"])
        self.assertNotEqual(first["head"], second["head"])
        result = self.verify(now=self.now + timedelta(seconds=10))
        self.assertTrue(result["ok"], result["reasons"])
        self.assertEqual(
            [report["chain_entry_seq"] for report in result["reports"]],
            [6, 7, 8, 9, 10],
        )


class GateTamperTests(GateTestBase):
    def test_tampered_report_detected(self):
        self.record()
        doc = self.load_report("reports/interop.json")
        doc["run_id"] = "99999999-9999-4999-8999-999999999999"
        self.write_report("reports/interop.json", doc)
        result = self.verify()
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("interop:", joined)
        self.assertIn("report SHA-256 does not match", joined)
        self.assertIn("report metadata does not match", joined)

    def test_tampered_evidence_detected(self):
        self.record()
        evidence_file = next((self.root / "reports" / "evidence").glob("*.jsonl"))
        evidence_file.write_text(
            evidence_file.read_text(encoding="utf-8") + "\n", encoding="utf-8"
        )
        result = self.verify()
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("two-hop:", joined)
        self.assertIn("evidence digest does not match", joined)

    def test_missing_report_detected(self):
        self.record()
        (self.root / "reports" / "chains.json").unlink()
        result = self.verify()
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("chains:", joined)
        self.assertIn("report missing", joined)

    def test_missing_evidence_file_detected(self):
        self.record()
        evidence_file = next(
            (self.root / "reports" / "chain-evidence").glob("*.jsonl")
        )
        evidence_file.unlink()
        result = self.verify()
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("chains:", joined)
        self.assertIn("evidence digest does not match", joined)

    def test_tampered_chain_entry_detected(self):
        self.record()
        chain = self.load_chain_json()
        chain["entries"][0]["recorded_at"] = format_timestamp(
            self.now + timedelta(seconds=1)
        )
        self.write_chain_json(chain)
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("entry_hash does not match", "\n".join(result["reasons"]))
        self.assertEqual(result["reports"], [])

    def test_broken_previous_hash_detected(self):
        self.record()
        chain = self.load_chain_json()
        chain["entries"][1]["previous_hash"] = GENESIS_HASH
        self.write_chain_json(chain)
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("previous_hash does not match", "\n".join(result["reasons"]))

    def test_invalid_or_missing_chain_rejected(self):
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("chain:", "\n".join(result["reasons"]))

        self.chain_file().write_text("{not json", encoding="utf-8")
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("invalid JSON in evidence chain", "\n".join(result["reasons"]))

        chain = self.load_chain_json_safe()
        chain["entries"] = []
        self.write_chain_json(chain)
        result = self.verify()
        self.assertFalse(result["ok"])
        self.assertIn("has no entries", "\n".join(result["reasons"]))

    def load_chain_json_safe(self):
        return {
            "schema_version": 1,
            "kind": GATE_KIND,
            "hash_algorithm": "sha256",
            "genesis_hash": GENESIS_HASH,
            "entries": [],
        }

    def test_expect_head_anchor_enforced(self):
        self.record()
        good = self.verify()
        self.assertTrue(good["ok"])
        self.assertTrue(self.verify(expect_head=good["head"].upper())["ok"])
        bad = self.verify(expect_head="f" * 64)
        self.assertFalse(bad["ok"])
        self.assertIn("chain_head_mismatch", "\n".join(bad["reasons"]))
        with self.assertRaises(GateError):
            self.verify(expect_head="not-a-head")


class GateFreshnessTests(GateTestBase):
    def test_stale_evidence_rejected(self):
        self.record()
        result = self.verify(now=self.now + timedelta(hours=25))
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        for report_set in ("two-hop", "interop", "middlebox", "chains", "proxy"):
            self.assertIn(f"{report_set}: stale evidence", joined)
        self.assertIn("older than 24h", joined)

        tight = self.verify(
            now=self.now + timedelta(hours=2), max_age_hours=1
        )
        self.assertFalse(tight["ok"])
        self.assertIn("older than 1h", "\n".join(tight["reasons"]))

    def test_future_chain_time_rejected(self):
        self.record()
        result = self.verify(now=self.now - timedelta(minutes=10))
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("future_timestamp", joined)
        self.assertIn("after", joined)

    def test_future_report_case_time_rejected(self):
        doc = self.load_report("reports/run.json")
        doc["cases"][0]["observed_at"] = format_timestamp(
            self.now + timedelta(hours=1)
        )
        self.write_report("reports/run.json", doc)
        self.record()
        result = self.verify()
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("two-hop:", joined)
        self.assertIn("future timestamp", joined)
        self.assertIn("observed_at", joined)

    def test_invalid_freshness_options_rejected(self):
        self.record()
        for bad_max_age in (0, -1, float("nan"), float("inf"), True, "24"):
            with self.assertRaises(GateError):
                self.verify(max_age_hours=bad_max_age)
        with self.assertRaises(GateError):
            self.verify(now="2026-12-30 12:00:00")
        with self.assertRaises(GateError):
            self.record(now="2026-12-30T12:00:00+00:00")
        for bad_time in (
            "2026-12-30T12:00:00",
            "2026-12-30T12:00:00+00:00",
            "2026-13-01T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-12-30T12:00:00.000Z",
        ):
            with self.assertRaises(GateError):
                parse_timestamp(bad_time)


class GatePolicyTests(GateTestBase):
    def test_policy_failure_rejected_after_rerecord(self):
        self.record()
        doc = self.load_report("reports/run.json")
        doc["cases"][3]["fixture_match"] = False
        self.write_report("reports/run.json", doc)
        self.record(now=self.now + timedelta(seconds=1))
        result = self.verify(now=self.now + timedelta(seconds=1))
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("two-hop:", joined)
        self.assertIn("fixture_match is not true", joined)
        self.assertNotIn("SHA-256 does not match", joined)

    def test_runtime_pin_failure_rejected_after_rerecord(self):
        self.record()
        doc = self.load_report("reports/interop.json")
        doc["runtime"]["openssl"] = "OpenSSL 3.0.0"
        for case in doc["cases"]:
            case["runtime"]["openssl"] = "OpenSSL 3.0.0"
        self.write_report("reports/interop.json", doc)
        self.record(now=self.now + timedelta(seconds=1))
        result = self.verify(now=self.now + timedelta(seconds=1))
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("interop:", joined)
        self.assertIn("openssl is not pinned", joined)

    def test_missing_case_and_changed_observation_rejected(self):
        self.record()
        doc = self.load_report("reports/chains.json")
        doc["cases"][0]["hops"][0]["group"] = "X25519"
        self.write_report("reports/chains.json", doc)
        self.record(now=self.now + timedelta(seconds=1))
        result = self.verify(now=self.now + timedelta(seconds=1))
        self.assertFalse(result["ok"])
        joined = "\n".join(result["reasons"])
        self.assertIn("chains:", joined)
        self.assertIn("observation does not match", joined)

    def test_record_rejects_malformed_inputs(self):
        doc = self.load_report("reports/run.json")
        doc["kind"] = "pqcutover.other.v1"
        self.write_report("reports/run.json", doc)
        with self.assertRaises(GateError):
            self.record()

    def test_record_rejects_bad_existing_chain(self):
        self.chain_file().write_text("{}\n", encoding="utf-8")
        with self.assertRaises(GateError):
            self.record()

    def test_record_rejects_symlink_evidence(self):
        evidence_dir = self.root / "reports" / "evidence"
        target = next(evidence_dir.glob("*.jsonl"))
        moved = self.root / "real.jsonl"
        target.rename(moved)
        target.symlink_to(moved)
        with self.assertRaises(GateError) as ctx:
            self.record()
        self.assertIn("symlink", str(ctx.exception))


class GateCliTests(GateTestBase):
    def run_cli(self, argv):
        out = StringIO()
        err = StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_record_and_verify_roundtrip(self):
        now_str = format_timestamp(self.now)
        rc, out, err = self.run_cli(
            [
                "gate",
                "record",
                "--root",
                str(self.root),
                "--chain",
                self.chain_path,
                "--now",
                now_str,
            ]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("gate record: OK - appended 5 entries", out)
        head = next(
            line.split("head: ", 1)[1]
            for line in out.splitlines()
            if line.startswith("head: ")
        )
        self.assertRegex(head, r"^[0-9a-f]{64}$")

        rc, out, err = self.run_cli(
            [
                "gate",
                "verify",
                "--root",
                str(self.root),
                "--chain",
                self.chain_path,
                "--now",
                now_str,
                "--max-age-hours",
                "24",
                "--expect-head",
                head,
            ]
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("gate verify: PASS", out)
        self.assertIn(f"head: {head}", out)
        self.assertIn("[OK] two-hop: reports/run.json", out)

        rc, out, err = self.run_cli(
            [
                "gate",
                "verify",
                "--root",
                str(self.root),
                "--chain",
                self.chain_path,
                "--now",
                now_str,
                "--expect-head",
                "f" * 64,
            ]
        )
        self.assertEqual(rc, 1)
        self.assertIn("gate verify: FAIL", out)
        self.assertIn("chain_head_mismatch", err)

    def test_cli_tampered_verify_returns_1(self):
        self.record()
        doc = self.load_report("reports/middlebox.json")
        doc["run_id"] = "11111111-1111-4111-8111-111111111111"
        self.write_report("reports/middlebox.json", doc)
        rc, out, err = self.run_cli(
            [
                "gate",
                "verify",
                "--root",
                str(self.root),
                "--chain",
                self.chain_path,
                "--now",
                format_timestamp(self.now),
            ]
        )
        self.assertEqual(rc, 1)
        self.assertIn("gate verify: FAIL", out)
        self.assertIn("FAIL: middlebox:", err)
        self.assertIn("SHA-256 does not match", err)

    def test_cli_bad_options_return_2(self):
        self.record()
        base = [
            "gate",
            "verify",
            "--root",
            str(self.root),
            "--chain",
            self.chain_path,
            "--now",
            format_timestamp(self.now),
        ]
        for extra in (
            ["--max-age-hours", "0"],
            ["--max-age-hours", "-1"],
            ["--max-age-hours", "nan"],
            ["--max-age-hours", "not-a-number"],
            ["--expect-head", "xyz"],
        ):
            rc, _, err = self.run_cli(base + extra)
            self.assertEqual(rc, 2, (extra, err))
            self.assertIn("gate verify failed", err)
        rc, _, err = self.run_cli(
            [
                "gate",
                "verify",
                "--root",
                str(self.root),
                "--chain",
                self.chain_path,
                "--now",
                "yesterday",
            ]
        )
        self.assertEqual(rc, 2)
        self.assertIn("gate verify failed", err)

    def test_cli_record_missing_report_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = self.run_cli(
                ["gate", "record", "--root", tmp, "--chain", "reports/evidence-chain.json"]
            )
        self.assertEqual(rc, 2)
        self.assertIn("gate record failed", err)
        self.assertIn("report missing", err)

    def test_committed_evidence_chain_verifies(self):
        chain_path = ROOT / "reports" / "evidence-chain.json"
        if not chain_path.exists():
            self.skipTest("committed evidence chain not present yet")
        chain = load_chain(chain_path)
        latest = chain["entries"][-1]
        now = parse_timestamp(latest["recorded_at"])
        result = verify_gate(
            root=ROOT,
            chain_path=chain_path,
            now=now,
            max_age_hours=24,
        )
        self.assertTrue(result["ok"], result["reasons"])
        self.assertTrue(all(report["ok"] for report in result["reports"]))


if __name__ == "__main__":
    unittest.main()
