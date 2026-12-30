import json
import math
import unittest

from pqcutover.middlebox import (
    MIDDLEBOX_PIN,
    MIDDLEBOX_SCHEMA,
    ensure_middlebox_image,
    expand_middlebox_cases,
    load_middlebox_fixture,
    middlebox_runtime_metadata,
    run_middlebox_case,
    validate_middlebox_runtime,
)
from pqcutover.runner import run_cmd

ALLOWED_MB_FIELDS = {
    "schema",
    "event_type",
    "request_id",
    "mode",
    "action",
    "reason",
    "observed_at",
    "limit_bytes",
    "chunk_bytes",
    "chunk_delay_ms",
    "drop_after_client_bytes",
    "drop_wait_ms",
    "client_hello_bytes",
    "client_hello_record_bytes",
    "client_bytes_forwarded",
    "server_bytes_forwarded",
    "total_bytes_forwarded",
    "client_chunks",
    "server_chunks",
    "duration_ms",
    "client_hello_ms",
    "first_server_byte_ms",
}


class MiddleboxLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_middlebox_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"middlebox image unavailable: {detail}")
        cls.runtime = middlebox_runtime_metadata()
        cls.cases = {c["scenario"]: c for c in expand_middlebox_cases(load_middlebox_fixture())}

    def run_case(self, name, evidence=None):
        self.assertIn(name, self.cases)
        return run_middlebox_case(self.cases[name], runtime=self.runtime, evidence=evidence)

    def assert_group_observed(self, sample, group):
        self.assertEqual(sample["negotiated_group"], group)
        for side in ("client", "server"):
            obs = sample["observations"][side]
            self.assertEqual(obs["evidence_status"], "observed", sample["issues"])
            self.assertEqual(obs["group"], group)
            self.assertEqual(obs["tls_version"], "TLSv1.3")

    def test_pinned_runtime_and_middlebox_version(self):
        problems = validate_middlebox_runtime(self.runtime)
        self.assertEqual(problems, [], self.runtime)
        self.assertIn("OpenSSL 3.5.6", self.runtime["openssl"])
        self.assertEqual(self.runtime["go"], "go1.27.5")
        self.assertIn("rustls 0.23.49", self.runtime["rustls"])
        self.assertIn("aws-lc-rs 1.20.0", self.runtime["rustls"])
        self.assertIn("f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3", self.runtime["boringssl"])
        self.assertEqual(self.runtime["middlebox"], MIDDLEBOX_PIN)
        self.assertTrue(self.runtime["platform"].startswith("linux/"), self.runtime)

    def test_pass_cross_stack_client_hello_sizes_and_groups(self):
        for client in ("openssl", "go", "rustls", "boringssl"):
            with self.subTest(client=client):
                hybrid = self.run_case(f"size-hybrid-{client}-to-openssl")
                classical = self.run_case(f"size-classical-{client}-to-openssl")
                hs = hybrid["sample"]
                cs = classical["sample"]
                for res, sample, group in (
                    (hybrid, hs, "X25519MLKEM768"),
                    (classical, cs, "X25519"),
                ):
                    self.assertEqual(res["exit_code"], 0, res["stderr"])
                    self.assertTrue(sample["match"], sample["issues"])
                    self.assertEqual(sample["middlebox_action"], "forwarded")
                    self.assertEqual(sample["policy_result"], "VERIFIED_HYBRID" if group == "X25519MLKEM768" else "NOT_READY")
                    self.assert_group_observed(sample, group)
                    m = sample["measurement"]
                    self.assertEqual(m["client_hello_record_bytes"], m["client_hello_bytes"] + 5)
                    self.assertGreater(m["server_bytes_forwarded"], 0)
                    self.assertGreaterEqual(m["duration_ms"], 0)
                    self.assertGreaterEqual(m["first_server_byte_ms"], 0)
                hm = hs["measurement"]
                cm = cs["measurement"]
                self.assertGreater(hm["client_hello_record_bytes"], cm["client_hello_record_bytes"])
                self.assertGreater(hm["client_hello_record_bytes"], 1200)
                self.assertLess(hm["client_hello_record_bytes"], 2048)
                self.assertLess(cm["client_hello_record_bytes"], 1200)
                self.assertGreater(cm["client_hello_record_bytes"], 128)
                self.assertGreater(hm["total_bytes_forwarded"], cm["total_bytes_forwarded"])

    def test_limit_1200_blocks_hybrid_and_allows_classical_for_every_stack(self):
        for client in ("openssl", "go", "rustls", "boringssl"):
            with self.subTest(client=client):
                hyb = self.run_case(f"limit1200-hybrid-{client}-to-openssl")
                hrep = hyb["sample"]
                self.assertNotEqual(hyb["exit_code"], 0)
                self.assertTrue(hrep["match"], hrep["issues"])
                self.assertEqual(hrep["policy_result"], "ERROR")
                self.assertEqual(hrep["middlebox_action"], "reject_oversize")
                self.assertIsNone(hrep["negotiated_group"])
                self.assertGreater(hrep["measurement"]["client_hello_record_bytes"], 1200)
                self.assertEqual(hrep["measurement"]["total_bytes_forwarded"], 0)
                self.assertEqual(hrep["measurement"]["first_server_byte_ms"], -1)
                for side in ("client", "server"):
                    self.assertEqual(hrep["observations"][side]["evidence_status"], "missing")
                    self.assertNotEqual(hrep["policy_result"], "VERIFIED_HYBRID")
                cls = self.run_case(f"limit1200-classical-{client}-to-openssl")
                crep = cls["sample"]
                self.assertEqual(cls["exit_code"], 0, cls["stderr"])
                self.assertTrue(crep["match"], crep["issues"])
                self.assertEqual(crep["policy_result"], "NOT_READY")
                self.assertEqual(crep["middlebox_action"], "forwarded")
                self.assert_group_observed(crep, "X25519")
                self.assertLessEqual(crep["measurement"]["client_hello_record_bytes"], 1200)

    def test_high_limit_2048_allows_hybrid_for_every_stack(self):
        for client in ("openssl", "go", "rustls", "boringssl"):
            with self.subTest(client=client):
                res = self.run_case(f"limit2048-hybrid-{client}-to-openssl")
                sample = res["sample"]
                self.assertEqual(res["exit_code"], 0, res["stderr"])
                self.assertTrue(sample["match"], sample["issues"])
                self.assertEqual(sample["policy_result"], "VERIFIED_HYBRID")
                self.assertEqual(sample["middlebox_action"], "forwarded")
                self.assert_group_observed(sample, "X25519MLKEM768")
                self.assertLessEqual(sample["measurement"]["client_hello_record_bytes"], 2048)

    def test_low_limit_128_blocks_classical_too(self):
        res = self.run_case("limit128-classical-openssl-to-openssl")
        sample = res["sample"]
        self.assertNotEqual(res["exit_code"], 0)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertEqual(sample["middlebox_action"], "reject_oversize")
        self.assertGreater(sample["measurement"]["client_hello_record_bytes"], 128)
        self.assertEqual(sample["measurement"]["total_bytes_forwarded"], 0)
        for side in ("client", "server"):
            self.assertEqual(sample["observations"][side]["evidence_status"], "missing")

    def test_fragmentation_preserves_groups_and_adds_chunks_and_cost(self):
        for mode, group, result in (
            ("hybrid", "X25519MLKEM768", "VERIFIED_HYBRID"),
            ("classical", "X25519", "NOT_READY"),
        ):
            with self.subTest(mode=mode):
                pass_res = self.run_case(f"size-{mode}-openssl-to-openssl")
                frag_res = self.run_case(f"fragment-{mode}-openssl-to-openssl")
                p = pass_res["sample"]
                f = frag_res["sample"]
                self.assertEqual(pass_res["exit_code"], 0, pass_res["stderr"])
                self.assertEqual(frag_res["exit_code"], 0, frag_res["stderr"])
                self.assertTrue(p["match"], p["issues"])
                self.assertTrue(f["match"], f["issues"])
                self.assertEqual(f["policy_result"], result)
                self.assertEqual(f["middlebox_action"], "forwarded")
                self.assert_group_observed(f, group)
                pm = p["measurement"]
                fm = f["measurement"]
                self.assertGreater(fm["client_chunks"], pm["client_chunks"])
                self.assertGreater(fm["server_chunks"], pm["server_chunks"])
                self.assertGreaterEqual(fm["client_chunks"], math.ceil(fm["client_bytes_forwarded"] / 64))
                self.assertGreaterEqual(fm["server_chunks"], math.ceil(fm["server_bytes_forwarded"] / 64))
                self.assertGreaterEqual(fm["duration_ms"], fm["first_server_byte_ms"])
                if mode == "hybrid":
                    self.assertGreaterEqual(fm["first_server_byte_ms"], 15)
                    self.assertGreater(fm["first_server_byte_ms"], pm["first_server_byte_ms"])
                    self.assertGreater(fm["duration_ms"], pm["duration_ms"])

    def test_silent_drop_oversize_fails_closed_with_wait_cost(self):
        res = self.run_case("limit1200-drop-hybrid-openssl-to-openssl")
        sample = res["sample"]
        self.assertNotEqual(res["exit_code"], 0)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertEqual(sample["middlebox_action"], "drop_oversize")
        m = sample["measurement"]
        self.assertGreater(m["client_hello_record_bytes"], 1200)
        self.assertEqual(m["total_bytes_forwarded"], 0)
        self.assertEqual(m["first_server_byte_ms"], -1)
        self.assertGreaterEqual(m["duration_ms"], 800 - 5)
        for side in ("client", "server"):
            self.assertEqual(sample["observations"][side]["evidence_status"], "missing")

    def test_truncated_client_hello_fails_closed(self):
        res = self.run_case("truncate64-hybrid-openssl-to-openssl")
        sample = res["sample"]
        self.assertNotEqual(res["exit_code"], 0)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertEqual(sample["middlebox_action"], "drop_after_bytes")
        m = sample["measurement"]
        self.assertEqual(m["client_bytes_forwarded"], 64)
        self.assertEqual(m["server_bytes_forwarded"], 0)
        self.assertEqual(m["total_bytes_forwarded"], 64)
        self.assertEqual(m["first_server_byte_ms"], -1)
        for side in ("client", "server"):
            self.assertEqual(sample["observations"][side]["evidence_status"], "missing")

    def test_evidence_events_are_sanitized(self):
        for name in (
            "size-hybrid-openssl-to-openssl",
            "limit1200-hybrid-openssl-to-openssl",
        ):
            with self.subTest(scenario=name):
                evidence = []
                res = self.run_case(name, evidence=evidence)
                sample = res["sample"]
                self.assertTrue(sample["match"], sample["issues"])
                self.assertEqual(len(evidence), 3)
                self.assertEqual(len(res["events"]), 3)
                self.assertIn(MIDDLEBOX_SCHEMA, {ev.get("schema") for ev in evidence})
                for ev in evidence:
                    self.assertIn("request_id", ev)
                    self.assertNotIn("secret_key", ev)
                    self.assertNotIn("raw_body", ev)
                    self.assertNotIn("payload", ev)
                mb = [ev for ev in evidence if ev.get("schema") == MIDDLEBOX_SCHEMA]
                self.assertEqual(len(mb), 1)
                self.assertEqual(set(mb[0]) - ALLOWED_MB_FIELDS, set())
                self.assertEqual(mb[0]["event_type"], "middlebox_result")

    def test_no_leftover_middlebox_containers(self):
        r = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        leftovers = [
            name for name in (r.stdout or "").splitlines() if name.startswith("pqcutover-middlebox-")
        ]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
