import json
import tempfile
import unittest
from pathlib import Path

from pqcutover.events import is_uuid
from pqcutover.interop import (
    INTEROP_IMAGE,
    STACKS,
    ensure_interop_image,
    interop_runtime_metadata,
    run_interop_case,
    validate_interop_runtime,
)


class InteropLiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_interop_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"interop image unavailable: {detail}")
        cls.runtime = interop_runtime_metadata()
        cls.evidence_tmp = tempfile.TemporaryDirectory()
        cls.evidence_dir = Path(cls.evidence_tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.evidence_tmp.cleanup()

    def run_case(self, client, server, mode="hybrid", env=None, expected=None):
        return run_interop_case(
            client,
            server,
            mode=mode,
            env_overrides=env,
            runtime=self.runtime,
            evidence_dir=self.evidence_dir,
            fixture_expected_override=expected,
        )

    def test_pinned_runtime_versions(self):
        problems = validate_interop_runtime(self.runtime)
        self.assertEqual(problems, [], self.runtime)
        self.assertIn("OpenSSL 3.5.6", self.runtime["openssl"])
        self.assertEqual(self.runtime["go"], "go1.27.5")
        self.assertIn("rustls 0.23.49", self.runtime["rustls"])
        self.assertIn("aws-lc-rs 1.20.0", self.runtime["rustls"])
        self.assertIn("f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3", self.runtime["boringssl"])
        self.assertTrue(self.runtime["platform"].startswith("linux/"), self.runtime)

    def test_hybrid_cross_stack_cycle(self):
        # Covers every stack as both client and server with a fresh container
        # and direct one-hop request per pair.
        pairs = [
            ("openssl", "go"),
            ("go", "rustls"),
            ("rustls", "boringssl"),
            ("boringssl", "openssl"),
        ]
        for client, server in pairs:
            with self.subTest(client=client, server=server):
                res = self.run_case(client, server, "hybrid")
                rep = res["report"]
                self.assertEqual(res["exit_code"], 0, res["stderr"])
                self.assertEqual(rep["transport_status"], "ok", rep["reasons"])
                self.assertEqual(rep["policy_result"], "VERIFIED_HYBRID", rep["reasons"])
                self.assertEqual(rep["negotiated_group"], "X25519MLKEM768")
                self.assertTrue(rep["fixture_match"], rep["reasons"])
                obs = rep["observations"]
                for side, stack in (("client", client), ("server", server)):
                    self.assertEqual(obs[side]["evidence_status"], "observed")
                    self.assertEqual(obs[side]["stack"], stack)
                    self.assertEqual(obs[side]["group"], "X25519MLKEM768")
                    self.assertEqual(obs[side]["tls_version"], "TLSv1.3")
                    self.assertTrue(is_uuid(obs[side]["observation_id"]))
                self.assertTrue(is_uuid(rep["request_id"]))
                self.assertEqual(len(res["events"]), 2, res["events"])

    def test_classical_cross_stack_pairs(self):
        for client, server in (("go", "rustls"), ("boringssl", "openssl")):
            with self.subTest(client=client, server=server):
                res = self.run_case(client, server, "classical")
                rep = res["report"]
                self.assertEqual(res["exit_code"], 0, res["stderr"])
                self.assertEqual(rep["policy_result"], "NOT_READY", rep["reasons"])
                self.assertEqual(rep["negotiated_group"], "X25519")
                self.assertTrue(rep["fixture_match"], rep["reasons"])
                for side in ("client", "server"):
                    self.assertEqual(rep["observations"][side]["group"], "X25519")

    def test_wrong_ca_fails_closed_for_every_client_stack(self):
        env = {
            "PQ_SERVER_CERT": "/fixtures/certs/server-wrongca.crt",
            "PQ_SERVER_KEY": "/fixtures/certs/server-wrongca.key",
        }
        for client in STACKS:
            with self.subTest(client=client):
                res = self.run_case(client, "openssl", "hybrid", env=env)
                rep = res["report"]
                self.assertNotEqual(res["exit_code"], 0)
                self.assertEqual(rep["policy_result"], "ERROR", rep["reasons"])
                self.assertEqual(rep["transport_status"], "failed")
                self.assertFalse(rep["fixture_match"])
                self.assertEqual(rep["observations"]["client"]["evidence_status"], "missing")
                self.assertEqual(rep["observations"]["server"]["evidence_status"], "missing")
                self.assertIn(
                    "transport_client_handshake_handshake_failed", rep["reasons"]
                )
                self.assertNotEqual(rep["policy_result"], "VERIFIED_HYBRID")

    def test_hostname_mismatch_fails_closed_for_every_client_stack(self):
        env = {
            "PQ_SERVER_CERT": "/fixtures/certs/wronghost.crt",
            "PQ_SERVER_KEY": "/fixtures/certs/wronghost.key",
        }
        for client in STACKS:
            with self.subTest(client=client):
                res = self.run_case(client, "go", "hybrid", env=env)
                rep = res["report"]
                self.assertNotEqual(res["exit_code"], 0)
                self.assertEqual(rep["policy_result"], "ERROR", rep["reasons"])
                self.assertEqual(rep["transport_status"], "failed")
                self.assertEqual(rep["observations"]["client"]["evidence_status"], "missing")
                self.assertIn(
                    "transport_client_handshake_handshake_failed", rep["reasons"]
                )

    def test_no_common_groups_fails_closed(self):
        for client, server in (("openssl", "rustls"), ("go", "boringssl")):
            with self.subTest(client=client, server=server):
                res = self.run_case(
                    client,
                    server,
                    "hybrid",
                    env={
                        "PQ_CLIENT_GROUPS": "X25519MLKEM768",
                        "PQ_SERVER_GROUPS": "X25519",
                    },
                )
                rep = res["report"]
                self.assertNotEqual(res["exit_code"], 0)
                self.assertEqual(rep["policy_result"], "ERROR", rep["reasons"])
                self.assertFalse(rep["fixture_match"])
                self.assertEqual(rep["observations"]["client"]["evidence_status"], "missing")
                self.assertEqual(rep["observations"]["server"]["evidence_status"], "missing")
                self.assertIn(
                    "transport_client_handshake_handshake_failed", rep["reasons"]
                )

    def test_hybrid_offer_downgrades_to_classical_server_is_not_ready(self):
        # Client offers hybrid first plus classical; server allows only
        # classical. The measured group must be X25519 and NOT_READY.
        for client, server in (("openssl", "go"), ("rustls", "boringssl")):
            with self.subTest(client=client, server=server):
                res = self.run_case(
                    client,
                    server,
                    "classical",
                    env={
                        "PQ_CLIENT_GROUPS": "X25519MLKEM768:X25519",
                        "PQ_SERVER_GROUPS": "X25519",
                    },
                )
                rep = res["report"]
                self.assertEqual(res["exit_code"], 0, res["stderr"])
                self.assertEqual(rep["policy_result"], "NOT_READY", rep["reasons"])
                self.assertEqual(rep["negotiated_group"], "X25519")
                self.assertTrue(rep["fixture_match"], rep["reasons"])
                self.assertEqual(rep["observations"]["client"]["group"], "X25519")
                self.assertEqual(rep["observations"]["server"]["group"], "X25519")

    def test_hybrid_server_still_selected_when_client_allows_both(self):
        # Client allows both groups; server requires hybrid. Every stack must
        # negotiate X25519MLKEM768 when both sides allow hybrid.
        for client, server in (("go", "openssl"), ("boringssl", "rustls")):
            with self.subTest(client=client, server=server):
                res = self.run_case(
                    client,
                    server,
                    "hybrid",
                    env={
                        "PQ_CLIENT_GROUPS": "X25519MLKEM768:X25519",
                        "PQ_SERVER_GROUPS": "X25519MLKEM768",
                    },
                )
                rep = res["report"]
                self.assertEqual(res["exit_code"], 0, res["stderr"])
                self.assertEqual(rep["policy_result"], "VERIFIED_HYBRID", rep["reasons"])
                self.assertEqual(rep["negotiated_group"], "X25519MLKEM768")
                self.assertTrue(rep["fixture_match"], rep["reasons"])

    def test_interop_image_is_local_only(self):
        self.assertEqual(INTEROP_IMAGE, "pqcutover-interop:local")

    def test_evidence_file_is_sanitized(self):
        res = self.run_case("openssl", "go", "hybrid")
        path = self.evidence_dir / f"{res['scenario']}.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)
        for line in lines:
            ev = json.loads(line)
            self.assertEqual(ev["schema"], "pqcutover.interop.event.v1")
            self.assertNotIn("secret_key", ev)
            self.assertRegex(ev["observation_id"], r"^[0-9a-f-]{36}$")


if __name__ == "__main__":
    unittest.main()
