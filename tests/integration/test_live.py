import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pqcutover.events import is_uuid, parse_event_lines
from pqcutover.report import canonical_group
from pqcutover.runner import (
    IMAGE,
    ROOT,
    ensure_image,
    run_cmd,
    run_matrix,
    run_scenario,
)

STUB_RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 test",
    "platform": "linux/test",
    "image_architecture": "test",
    "build_identity": "test",
    "git_commit": "test",
}


def loopback(mode, extra_env=None):
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "-e",
        "PQ_TIMEOUT_MS=2500",
    ]
    for key, value in (extra_env or {}).items():
        cmd.extend(["-e", f"{key}={value}"])
    cmd.extend([IMAGE, "/usr/local/bin/loopback-smoke.sh", mode])
    return run_cmd(cmd, timeout=40)


class LiveFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"image unavailable: {detail}")

    def test_loopback_classical_actual_group(self):
        r = loopback("classical")
        self.assertEqual(r.returncode, 0, r.stderr)
        events = parse_event_lines(r.stdout.splitlines())
        client = [e for e in events if e.get("side") == "client"]
        backend = [e for e in events if e.get("side") == "backend"]
        self.assertEqual(len(client), 1, r.stdout)
        self.assertEqual(canonical_group(client[0]["group"]), "X25519")
        self.assertEqual(client[0]["tls_version"], "TLSv1.3")
        self.assertTrue(is_uuid(client[0]["request_id"]))
        self.assertTrue(is_uuid(client[0]["observation_id"]))
        self.assertEqual(len(backend), 1)
        self.assertEqual(canonical_group(backend[0]["group"]), "X25519")
        self.assertEqual(backend[0]["request_id"], client[0]["request_id"])

    def test_loopback_hybrid_actual_group(self):
        r = loopback("hybrid")
        self.assertEqual(r.returncode, 0, r.stderr)
        events = parse_event_lines(r.stdout.splitlines())
        client = [e for e in events if e.get("side") == "client"]
        backend = [e for e in events if e.get("side") == "backend"]
        self.assertEqual(len(client), 1, r.stdout)
        self.assertEqual(client[0]["group"], "X25519MLKEM768")
        self.assertEqual(client[0]["tls_version"], "TLSv1.3")
        self.assertEqual(len(backend), 1)
        self.assertEqual(backend[0]["group"], "X25519MLKEM768")
        self.assertEqual(backend[0]["request_id"], client[0]["request_id"])

    def test_loopback_wrong_ca_fails_closed(self):
        r = loopback(
            "hybrid",
            {
                "PQ_SERVER_CERT": "/fixtures/certs/server-wrongca.crt",
                "PQ_SERVER_KEY": "/fixtures/certs/server-wrongca.key",
            },
        )
        self.assertNotEqual(r.returncode, 0)
        events = parse_event_lines(r.stdout.splitlines())
        self.assertFalse([e for e in events if e.get("event_type") == "hop_observation" and e.get("side") == "client"])
        errs = [e for e in events if e.get("event_type") == "transport_error" and e.get("side") == "client"]
        self.assertEqual(len(errs), 1, r.stdout + r.stderr)
        self.assertEqual(errs[0]["stage"], "handshake")
        self.assertEqual(errs[0]["reason"], "handshake_failed")

    def test_loopback_hostname_mismatch_fails_closed(self):
        r = loopback(
            "hybrid",
            {
                "PQ_SERVER_CERT": "/fixtures/certs/wronghost.crt",
                "PQ_SERVER_KEY": "/fixtures/certs/wronghost.key",
            },
        )
        self.assertNotEqual(r.returncode, 0)
        events = parse_event_lines(r.stdout.splitlines())
        self.assertFalse([e for e in events if e.get("event_type") == "hop_observation" and e.get("side") == "client"])
        errs = [e for e in events if e.get("event_type") == "transport_error" and e.get("side") == "client"]
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["stage"], "handshake")

    def test_loopback_no_common_groups_fails_closed(self):
        r = loopback(
            "hybrid",
            {
                "PQ_SERVER_GROUPS": "X25519",
                "PQ_CLIENT_GROUPS": "X25519MLKEM768",
            },
        )
        self.assertNotEqual(r.returncode, 0)
        events = parse_event_lines(r.stdout.splitlines())
        self.assertFalse([e for e in events if e.get("event_type") == "hop_observation"])
        errs = [e for e in events if e.get("event_type") == "transport_error" and e.get("side") == "client"]
        self.assertEqual(len(errs), 1)
        self.assertEqual(errs[0]["reason"], "handshake_failed")

    def test_five_live_scenarios(self):
        fixture = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        with tempfile.TemporaryDirectory() as tmp:
            for name, spec in fixture.items():
                with self.subTest(scenario=name):
                    res = run_scenario(
                        name,
                        runtime=STUB_RUNTIME,
                        evidence_dir=Path(tmp),
                    )
                    self.assertTrue(res["teardown_ok"], res["teardown_detail"])
                    rep = res["report"]
                    exp = spec["expected"]
                    self.assertEqual(rep["transport_status"], "ok", rep["reasons"])
                    self.assertEqual(rep["policy_result"], exp["result"], rep["reasons"])
                    self.assertTrue(rep["fixture_match"], rep["reasons"])
                    hops = {h["id"]: h for h in rep["hops"]}
                    if exp["hop_a"] == "omitted":
                        self.assertEqual(hops["A"]["evidence_status"], "missing")
                    else:
                        self.assertEqual(hops["A"]["evidence_status"], "observed")
                        self.assertEqual(hops["A"]["group"], exp["hop_a"])
                        self.assertEqual(hops["A"]["tls_version"], "TLSv1.3")
                    if exp["hop_b"] == "omitted":
                        self.assertEqual(hops["B"]["evidence_status"], "missing")
                        self.assertIsNone(hops["B"]["group"])
                    else:
                        self.assertEqual(hops["B"]["evidence_status"], "observed")
                        self.assertEqual(hops["B"]["group"], exp["hop_b"])
                        self.assertEqual(hops["B"]["tls_version"], "TLSv1.3")
                    evidence = (Path(tmp) / f"{name}.jsonl").read_text(encoding="utf-8").splitlines()
                    self.assertTrue(evidence)
                    self.assertTrue(all(is_uuid(e.get("observation_id", "")) for e in map(json.loads, evidence)
                                        if e.get("event_type") == "hop_observation"))

    def test_negative_edge_request_rejections(self):
        cases = {
            "missing": "missing_request_id",
            "duplicate": "duplicate_request_id",
            "mismatch-body": "request_id_body_mismatch",
        }
        for mode, expected_reason in cases.items():
            with self.subTest(mode=mode):
                res = run_scenario(
                    "hybrid-hybrid",
                    env_overrides={"PQ_CLIENT_ID_MODE": mode},
                    runtime=STUB_RUNTIME,
                )
                self.assertTrue(res["teardown_ok"])
                rep = res["report"]
                self.assertNotEqual(res["client_exit_code"], 0)
                self.assertEqual(rep["policy_result"], "ERROR")
                self.assertEqual(rep["transport_status"], "failed")
                self.assertFalse(rep["fixture_match"])
                self.assertIn(f"edge_reject_{expected_reason}", rep["reasons"])
                self.assertNotEqual(rep["policy_result"], "VERIFIED_HYBRID")

    def test_negative_backend_wrong_ca(self):
        res = run_scenario(
            "hybrid-hybrid",
            env_overrides={"PQ_EDGE_UPSTREAM_CA": "/fixtures/certs/wrong-ca.crt"},
            runtime=STUB_RUNTIME,
        )
        rep = res["report"]
        self.assertNotEqual(res["client_exit_code"], 0)
        self.assertEqual(rep["policy_result"], "ERROR")
        self.assertFalse(rep["fixture_match"])
        self.assertIn("transport_edge_upstream_handshake_handshake_failed", rep["reasons"])
        # Hop B must not be reported as verified.
        hop_b = {h["id"]: h for h in rep["hops"]}["B"]
        self.assertEqual(hop_b["evidence_status"], "missing")
        self.assertIsNone(hop_b["group"])

    def test_negative_absent_response(self):
        res = run_scenario(
            "hybrid-hybrid",
            env_overrides={"PQ_BACKEND_NO_RESPONSE": "1"},
            runtime=STUB_RUNTIME,
        )
        rep = res["report"]
        self.assertNotEqual(res["client_exit_code"], 0)
        self.assertEqual(rep["policy_result"], "ERROR")
        self.assertEqual(rep["transport_status"], "failed")
        self.assertFalse(rep["fixture_match"])
        self.assertIn("transport_edge_upstream_response_absent_or_malformed_response", rep["reasons"])

    def test_negative_unexpected_group_error(self):
        res = run_scenario(
            "hybrid-hybrid",
            env_overrides={
                "PQ_CLIENT_GROUPS": "P-256",
                "PQ_EDGE_HOP_A_GROUPS": "P-256",
            },
            runtime=STUB_RUNTIME,
        )
        rep = res["report"]
        self.assertEqual(rep["policy_result"], "ERROR")
        self.assertFalse(rep["fixture_match"])
        self.assertIn("unknown_group_hop_A", rep["reasons"])
        self.assertEqual(rep["transport_status"], "ok")

    def test_check_cli_policy(self):
        matrix_path = ROOT / "reports" / "run.json"
        if not matrix_path.exists():
            matrix_path.parent.mkdir(parents=True, exist_ok=True)
            run_matrix(matrix_path)
        base = [sys.executable, "-m", "pqcutover", "check", "--report", str(matrix_path)]

        r_ok = run_cmd(base + ["--require-hybrid", "--scenario", "hybrid-hybrid"], timeout=30)
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr + r_ok.stdout)
        self.assertIn("PASS", r_ok.stdout)

        for scenario in ("classical-classical", "hybrid-classical", "classical-hybrid", "hybrid-unobserved"):
            with self.subTest(scenario=scenario):
                r = run_cmd(base + ["--require-hybrid", "--scenario", scenario], timeout=30)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("FAIL", r.stderr + r.stdout)

        r_missing = run_cmd(
            [sys.executable, "-m", "pqcutover", "check", "--report",
             str(ROOT / "reports" / "does-not-exist.json"), "--require-hybrid"],
            timeout=30,
        )
        self.assertNotEqual(r_missing.returncode, 0)

    def test_compose_has_no_published_ports_and_internal_network(self):
        r = run_cmd(["docker", "compose", "-f", str(ROOT / "compose.yaml"), "config", "--format", "json"], timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        cfg = json.loads(r.stdout)
        for name, svc in cfg.get("services", {}).items():
            self.assertNotIn("ports", svc, f"{name} publishes ports")
            self.assertNotIn("network_mode", svc, f"{name} sets host networking")
            self.assertNotIn("pid", svc, f"{name} sets pid mode")
        labnet = cfg.get("networks", {}).get("labnet", {})
        self.assertTrue(labnet.get("internal"), "labnet must be internal")
        for name, svc in cfg.get("services", {}).items():
            self.assertNotIn("volumes", svc, f"{name} mounts volumes")
            self.assertFalse(svc.get("privileged", False))
            self.assertNotIn("docker.sock", json.dumps(svc))

    def test_teardown_leaves_no_project_containers_or_networks(self):
        r = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}"], timeout=20)
        self.assertEqual(r.returncode, 0, r.stderr)
        leftovers = [n for n in r.stdout.splitlines() if n.startswith("pqcutover-")]
        self.assertEqual(leftovers, [], f"leftover containers: {leftovers}")
        r2 = run_cmd(["docker", "network", "ls", "--format", "{{.Name}}"], timeout=20)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        nets = [n for n in r2.stdout.splitlines() if n.startswith("pqcutover-")]
        self.assertEqual(nets, [], f"leftover networks: {nets}")

    def test_doctor_failure_on_missing_prerequisite(self):
        env = os.environ.copy()
        env["PATH"] = "/nonexistent"
        r = run_cmd(
            [sys.executable, "-m", "pqcutover", "doctor"],
            env=env,
            timeout=30,
        )
        self.assertNotEqual(r.returncode, 0)
        out = r.stdout + r.stderr
        self.assertIn("FAIL", out)
        self.assertIn("docker CLI", out)
        self.assertIn("Install Docker", out)


if __name__ == "__main__":
    unittest.main()
