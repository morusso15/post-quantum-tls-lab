import json
import tempfile
import unittest
from pathlib import Path

from pqcutover.events import is_uuid
from pqcutover.proxy import (
    NGINX_EXPECTED_VERSION,
    PROXY_CASE_NAMES,
    ensure_proxy_image,
    load_proxy_fixture,
    proxy_runtime_metadata,
    run_proxy_case,
    validate_proxy_runtime,
)
from pqcutover.report import check_policy
from pqcutover.runner import run_cmd

ALLOWED_EVENT_FIELDS = {
    "schema",
    "event_type",
    "hop",
    "side",
    "from",
    "to",
    "request_id",
    "observation_id",
    "tls_version",
    "group",
    "session_reused",
    "stage",
    "reason",
    "observed_at",
}


class ProxyLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_proxy_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"proxy image unavailable: {detail}")
        cls.runtime = proxy_runtime_metadata()
        problems = validate_proxy_runtime(cls.runtime)
        if problems:
            raise RuntimeError("proxy runtime pins failed: " + "; ".join(problems))
        cls.fixture = load_proxy_fixture()

    def run_case(self, name, **kwargs):
        return run_proxy_case(self.fixture[name], runtime=self.runtime, **kwargs)

    def assert_group_observed(self, report, hop_id, group, source):
        hop = next(h for h in report["hops"] if h["id"] == hop_id)
        self.assertEqual(hop["evidence_status"], "observed", report["reasons"])
        self.assertEqual(hop["group"], group)
        self.assertEqual(hop["tls_version"], "TLSv1.3")
        self.assertEqual(hop["evidence_source"], source)
        for oid in hop["observation_ids"]:
            self.assertTrue(is_uuid(oid))

    def test_pinned_runtime_and_nginx_version(self):
        self.assertEqual(validate_proxy_runtime(self.runtime), [], self.runtime)
        self.assertIn("OpenSSL 3.5.6", self.runtime["openssl_version"])
        self.assertEqual(self.runtime["nginx_version"], NGINX_EXPECTED_VERSION)
        self.assertEqual(self.runtime["nginx_openssl"], "3.5.6")
        self.assertTrue(self.runtime["platform"].startswith("linux/"))
        self.assertRegex(self.runtime["proxy_image_digest"], r"^sha256:[0-9a-f]{64}$")

    def test_hybrid_hybrid_logs_both_nginx_hops_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = run_cmd(
                ["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=30
            )
            res = self.run_case("proxy-hybrid-hybrid", evidence_dir=Path(tmp))
            self.assertTrue(res["teardown_ok"], res["teardown_detail"])
            self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
            report = res["report"]
            self.assertEqual(report["policy_result"], "VERIFIED_HYBRID", report["reasons"])
            self.assertTrue(report["fixture_match"], report["reasons"])
            self.assertEqual(report["reasons"], [])
            self.assertEqual(report["transport_status"], "ok")
            self.assert_group_observed(
                report, "A", "X25519MLKEM768", "client+edge"
            )
            self.assert_group_observed(report, "B", "X25519MLKEM768", "backend")
            self.assertTrue(check_policy(report, require_hybrid=True)[0])

            events = res["events"]
            self.assertEqual(len(events), 3)
            by_side = {(ev["hop"], ev["side"]): ev for ev in events}
            self.assertEqual(set(by_side), {("A", "client"), ("A", "edge"), ("B", "backend")})
            obs_ids = [ev["observation_id"] for ev in events]
            self.assertEqual(len(set(obs_ids)), 3)
            for ev in events:
                self.assertEqual(ev["request_id"], report["request_id"])
                self.assertEqual(ev["schema"], "pqcutover.event.v1")
                self.assertEqual(set(ev) - ALLOWED_EVENT_FIELDS, set())
                self.assertNotIn("payload", ev)
                self.assertNotIn("secret_key", ev)
                self.assertNotIn("raw_body", ev)
            lines = (Path(tmp) / "proxy-hybrid-hybrid.jsonl").read_text().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertEqual(
                {json.loads(line)["side"] for line in lines},
                {"client", "edge", "backend"},
            )

            after = run_cmd(
                ["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=30
            )
            new_names = set(after.stdout.split()) - set(before.stdout.split())
            self.assertEqual(
                [n for n in new_names if n.startswith("pqcutover-proxy-")],
                [],
            )
            self.assertEqual(
                [n for n in new_names if res["project"] in n],
                [],
            )

    def test_hybrid_classical_is_not_ready_and_unobserved_is_unknown(self):
        res = self.run_case("proxy-hybrid-classical")
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        report = res["report"]
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        self.assertEqual(report["policy_result"], "NOT_READY", report["reasons"])
        self.assertTrue(report["fixture_match"], report["reasons"])
        self.assert_group_observed(report, "A", "X25519MLKEM768", "client+edge")
        self.assert_group_observed(report, "B", "X25519", "backend")
        ok, message = check_policy(report, require_hybrid=True)
        self.assertFalse(ok)
        self.assertIn("hop B", message)

        res = self.run_case("proxy-hybrid-unobserved")
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        report = res["report"]
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        self.assertEqual(report["policy_result"], "UNKNOWN", report["reasons"])
        self.assertTrue(report["fixture_match"], report["reasons"])
        self.assertEqual(report["reasons"], ["hop_b_observation_missing"])
        by_id = {h["id"]: h for h in report["hops"]}
        self.assertEqual(by_id["B"]["evidence_status"], "missing")
        self.assertIsNone(by_id["B"]["group"])
        self.assertFalse(by_id["B"].get("observation_ids"))
        self.assertEqual(len(res["events"]), 2)
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_fixture_case_names_are_complete(self):
        self.assertEqual(tuple(self.fixture), PROXY_CASE_NAMES)


if __name__ == "__main__":
    unittest.main()
