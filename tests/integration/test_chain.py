import json
import tempfile
import unittest
from pathlib import Path

from pqcutover.chain import (
    CHAIN_PIN,
    CHAIN_SCHEMA,
    chain_runtime_metadata,
    ensure_chain_image,
    load_chain_fixture,
    run_chain_case,
    validate_chain_runtime,
)
from pqcutover.events import is_uuid
from pqcutover.report import check_policy
from pqcutover.runner import ROOT, run_cmd

ALLOWED_CHAIN_FIELDS = {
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
    "stage",
    "reason",
    "observed_at",
}


class ChainLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_chain_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"chain image unavailable: {detail}")
        cls.runtime = chain_runtime_metadata()
        problems = validate_chain_runtime(cls.runtime)
        if problems:
            raise RuntimeError("chain runtime pins failed: " + "; ".join(problems))
        cls.fixture = load_chain_fixture()
        cls.topologies = cls.fixture["topologies"]
        cls.cases = {case["name"]: case for case in cls.fixture["cases"]}

    def run_case(self, name, **kwargs):
        case = self.cases[name]
        topology = self.topologies[case["chain"]]
        return run_chain_case(case, topology, runtime=self.runtime, **kwargs)

    def assert_group_observed(self, report, hop_id, group, source):
        hop = next(h for h in report["hops"] if h["id"] == hop_id)
        self.assertEqual(hop["evidence_status"], "observed", report["reasons"])
        self.assertEqual(hop["group"], group)
        self.assertEqual(hop["tls_version"], "TLSv1.3")
        self.assertEqual(hop["evidence_source"], source)
        self.assertEqual(len(hop["observation_ids"]), 2)
        for oid in hop["observation_ids"]:
            self.assertTrue(is_uuid(oid))

    def test_pinned_runtime_and_chain_node_version(self):
        problems = validate_chain_runtime(self.runtime)
        self.assertEqual(problems, [], self.runtime)
        self.assertIn("OpenSSL 3.5.6", self.runtime["openssl_version"])
        self.assertEqual(self.runtime["chain_node"], CHAIN_PIN)
        self.assertTrue(self.runtime["platform"].startswith("linux/"), self.runtime)
        self.assertTrue(self.runtime["image_architecture"], self.runtime)

    def test_three_hop_hybrid_reports_every_hop_and_sanitized_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = run_cmd(
                ["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=20
            )
            res = self.run_case("chain3-hybrid", evidence_dir=Path(tmp))
            self.assertTrue(res["teardown_ok"], res["teardown_detail"])
            self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
            report = res["report"]
            self.assertEqual(report["policy_result"], "VERIFIED_HYBRID", report["reasons"])
            self.assertTrue(report["fixture_match"], report["reasons"])
            self.assertEqual(report["reasons"], [])
            self.assertEqual(report["transport_status"], "ok")
            self.assertEqual(report["hop_count"], 3)
            self.assertEqual(report["nodes"], ["client", "edge", "gateway1", "backend"])
            self.assertEqual(len(report["hops"]), 3)
            for hop_id, source in (
                ("A", "client+edge"),
                ("B", "edge+gateway1"),
                ("C", "gateway1+backend"),
            ):
                self.assert_group_observed(report, hop_id, "X25519MLKEM768", source)
            self.assertTrue(check_policy(report, require_hybrid=True)[0])

            events = res["events"]
            self.assertEqual(len(events), 6)
            self.assertEqual(len(json.loads(json.dumps(events))), 6)
            obs_ids = [
                ev["observation_id"]
                for ev in events
                if ev["event_type"] == "chain_hop_observation"
            ]
            self.assertEqual(len(obs_ids), 6)
            self.assertEqual(len(set(obs_ids)), 6)
            for ev in events:
                self.assertEqual(ev["schema"], CHAIN_SCHEMA)
                self.assertEqual(ev["request_id"], report["request_id"])
                self.assertEqual(set(ev) - ALLOWED_CHAIN_FIELDS, set())
                self.assertNotIn("payload", ev)
                self.assertNotIn("secret_key", ev)
                self.assertNotIn("raw_body", ev)
            evidence_path = Path(tmp) / "chain3-hybrid.jsonl"
            lines = evidence_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 6)
            self.assertEqual(
                {json.loads(line)["schema"] for line in lines}, {CHAIN_SCHEMA}
            )
            after = run_cmd(
                ["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=20
            )
            new_names = set(after.stdout.splitlines()) - set(before.stdout.splitlines())
            self.assertFalse(
                [n for n in new_names if n.startswith("pqcutover-chain-")],
                new_names,
            )

    def test_three_hop_classical_middle_is_not_ready(self):
        res = self.run_case("chain3-classical-middle")
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        report = res["report"]
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        self.assertEqual(report["policy_result"], "NOT_READY", report["reasons"])
        self.assertTrue(report["fixture_match"], report["reasons"])
        self.assert_group_observed(report, "A", "X25519MLKEM768", "client+edge")
        self.assert_group_observed(report, "B", "X25519", "edge+gateway1")
        self.assert_group_observed(report, "C", "X25519MLKEM768", "gateway1+backend")
        self.assertEqual(len(res["events"]), 6)
        ok, message = check_policy(report, require_hybrid=True)
        self.assertFalse(ok)
        self.assertIn("hop B", message)
        self.assertTrue(check_policy(report, require_hybrid=False)[0])

    def test_three_hop_unobserved_middle_is_unknown(self):
        res = self.run_case("chain3-unobserved-middle")
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        report = res["report"]
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        self.assertEqual(report["policy_result"], "UNKNOWN", report["reasons"])
        self.assertTrue(report["fixture_match"], report["reasons"])
        self.assertEqual(report["reasons"], ["hop_b_observation_missing"])
        by_id = {h["id"]: h for h in report["hops"]}
        self.assertEqual(by_id["B"]["evidence_status"], "missing")
        self.assertIsNone(by_id["B"]["group"])
        self.assertEqual(by_id["B"]["observation_ids"], [])
        self.assert_group_observed(report, "A", "X25519MLKEM768", "client+edge")
        self.assert_group_observed(report, "C", "X25519MLKEM768", "gateway1+backend")
        self.assertEqual(len(res["events"]), 4)
        self.assertFalse(check_policy(report, require_hybrid=True)[0])
        self.assertTrue(check_policy(report, require_hybrid=False)[0])

    def test_four_hop_hybrid_and_classical_middle(self):
        for name, expected_result, classical_hop in (
            ("chain4-hybrid", "VERIFIED_HYBRID", None),
            ("chain4-classical-middle", "NOT_READY", "C"),
        ):
            with self.subTest(name=name):
                res = self.run_case(name)
                self.assertTrue(res["teardown_ok"], res["teardown_detail"])
                report = res["report"]
                self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
                self.assertEqual(report["policy_result"], expected_result, report["reasons"])
                self.assertTrue(report["fixture_match"], report["reasons"])
                self.assertEqual(report["hop_count"], 4)
                self.assertEqual(len(report["hops"]), 4)
                self.assertEqual(len(res["events"]), 8)
                for hop_id, source in (
                    ("A", "client+edge"),
                    ("B", "edge+gateway1"),
                    ("C", "gateway1+gateway2"),
                    ("D", "gateway2+backend"),
                ):
                    group = "X25519" if hop_id == classical_hop else "X25519MLKEM768"
                    self.assert_group_observed(report, hop_id, group, source)
                self.assertEqual(
                    check_policy(report, require_hybrid=True)[0],
                    expected_result == "VERIFIED_HYBRID",
                )

    def test_negative_wrong_ca_middle_hop_fails_closed(self):
        res = self.run_case(
            "chain3-hybrid",
            env_overrides={"CHAIN_EDGE_CA": "/fixtures/certs/wrong-ca.crt"},
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        report = res["report"]
        self.assertNotEqual(res["client_exit_code"], 0)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertEqual(report["transport_status"], "failed")
        self.assertFalse(report["fixture_match"])
        self.assertIn(
            "transport_edge_upstream_handshake_handshake_failed", report["reasons"]
        )
        self.assertIn("transport_client_response_http_status_502", report["reasons"])
        by_id = {h["id"]: h for h in report["hops"]}
        self.assertEqual(by_id["A"]["evidence_status"], "partial")
        self.assertEqual(by_id["A"]["group"], "X25519MLKEM768")
        self.assertEqual(by_id["B"]["evidence_status"], "missing")
        self.assertIsNone(by_id["B"]["group"])
        self.assertEqual(by_id["C"]["evidence_status"], "missing")
        self.assertFalse(check_policy(report, require_hybrid=True)[0])
        self.assertFalse(check_policy(report, require_hybrid=False)[0])
        self.assertTrue(
            any(ev["event_type"] == "chain_transport_error" for ev in res["events"])
        )

    def test_compose_chain_config_is_isolated(self):
        r = run_cmd(
            [
                "docker",
                "compose",
                "--profile",
                "client",
                "-f",
                str(ROOT / "compose.chain.yaml"),
                "config",
                "--format",
                "json",
            ],
            timeout=30,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        cfg = json.loads(r.stdout)
        self.assertEqual(
            set(cfg["services"]),
            {"backend", "edge", "gateway1", "gateway2", "client"},
        )
        self.assertTrue(cfg["networks"]["chainnet"].get("internal"))
        for name, svc in cfg["services"].items():
            self.assertNotIn("ports", svc, f"{name} publishes ports")
            self.assertNotIn("volumes", svc, f"{name} mounts volumes")
            self.assertNotIn("network_mode", svc, f"{name} sets network mode")
            self.assertNotIn("pid", svc, f"{name} sets pid mode")
            self.assertFalse(svc.get("privileged", False), f"{name} privileged")
            self.assertNotIn("docker.sock", json.dumps(svc))
            self.assertTrue(svc.get("read_only"), f"{name} not read-only")
            self.assertEqual(svc.get("user"), "10001:10001")
            self.assertIn("ALL", svc.get("cap_drop", []))
            self.assertIn("no-new-privileges:true", svc.get("security_opt", []))

    def test_zz_no_leftover_chain_containers_or_networks(self):
        r = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        leftovers = [
            name for name in r.stdout.splitlines() if name.startswith("pqcutover-chain-")
        ]
        self.assertEqual(leftovers, [], f"leftover chain containers: {leftovers}")
        r2 = run_cmd(
            ["docker", "network", "ls", "--format", "{{.Name}}"], timeout=20
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        nets = [
            name for name in r2.stdout.splitlines() if name.startswith("pqcutover-chain-")
        ]
        self.assertEqual(nets, [], f"leftover chain networks: {nets}")


if __name__ == "__main__":
    unittest.main()
