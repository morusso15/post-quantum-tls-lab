import json
import unittest
import uuid
from pathlib import Path

from pqcutover.report import build_report, check_policy, render_markdown

ROOT = Path(__file__).resolve().parents[2]
RID = "11111111-1111-4111-8111-111111111111"
RUN = "22222222-2222-4222-8222-222222222222"
RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 test",
    "platform": "linux/arm64",
    "build_identity": "sha256:test",
}


def obs(hop, side, group, version="TLSv1.3", rid=RID, oid=None):
    return {
        "schema": "pqcutover.event.v1",
        "event_type": "hop_observation",
        "hop": hop,
        "side": side,
        "request_id": rid,
        "observation_id": oid or str(uuid.uuid4()),
        "tls_version": version,
        "group": group,
    }


def full_events(a_client, a_edge, b_edge, b_backend):
    return [
        obs("A", "client", a_client),
        obs("A", "edge", a_edge),
        obs("B", "edge", b_edge),
        obs("B", "backend", b_backend),
    ]


def make(events, expected, exit_code=0, extra=None):
    return build_report(
        scenario="unit",
        fixture_expected=expected,
        events=events,
        request_id=RID,
        run_id=RUN,
        client_exit_code=exit_code,
        runtime=RUNTIME,
        extra_reasons=extra,
    )


EXPECTED = {
    "hybrid-hybrid": {"hop_a": "X25519MLKEM768", "hop_b": "X25519MLKEM768", "result": "VERIFIED_HYBRID"},
    "hybrid-classical": {"hop_a": "X25519MLKEM768", "hop_b": "X25519", "result": "NOT_READY"},
    "classical-hybrid": {"hop_a": "X25519", "hop_b": "X25519MLKEM768", "result": "NOT_READY"},
    "classical-classical": {"hop_a": "X25519", "hop_b": "X25519", "result": "NOT_READY"},
    "hybrid-unobserved": {"hop_a": "X25519MLKEM768", "hop_b": "omitted", "result": "UNKNOWN"},
}


class ReportClassificationTests(unittest.TestCase):
    def test_hybrid_hybrid_verified(self):
        r = make(full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768"),
                 EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "VERIFIED_HYBRID")
        self.assertTrue(r["fixture_match"])
        self.assertEqual(r["transport_status"], "ok")
        self.assertTrue(all(h["evidence_status"] == "observed" for h in r["hops"]))
        self.assertEqual(r["hops"][0]["evidence_source"], "client+edge")
        self.assertEqual(r["hops"][1]["evidence_source"], "edge+backend")
        self.assertEqual(r["version"], 1)
        self.assertEqual(r["request_id"], RID)
        ok, _ = check_policy(r, require_hybrid=True)
        self.assertTrue(ok)

    def test_hybrid_classical_not_ready(self):
        r = make(full_events("X25519MLKEM768", "X25519MLKEM768", "X25519", "X25519"),
                 EXPECTED["hybrid-classical"])
        self.assertEqual(r["policy_result"], "NOT_READY")
        self.assertTrue(r["fixture_match"])
        ok, _ = check_policy(r, require_hybrid=True)
        self.assertFalse(ok)

    def test_classical_hybrid_not_ready(self):
        r = make(full_events("X25519", "X25519", "X25519MLKEM768", "X25519MLKEM768"),
                 EXPECTED["classical-hybrid"])
        self.assertEqual(r["policy_result"], "NOT_READY")
        self.assertTrue(r["fixture_match"])

    def test_classical_classical_not_ready(self):
        r = make(full_events("X25519", "X25519", "X25519", "X25519"),
                 EXPECTED["classical-classical"])
        self.assertEqual(r["policy_result"], "NOT_READY")
        self.assertTrue(r["fixture_match"])

    def test_missing_hop_b_observation_unknown(self):
        events = [
            obs("A", "client", "X25519MLKEM768"),
            obs("A", "edge", "X25519MLKEM768"),
        ]
        r = make(events, EXPECTED["hybrid-unobserved"])
        self.assertEqual(r["policy_result"], "UNKNOWN")
        self.assertTrue(r["fixture_match"])
        hop_b = r["hops"][1]
        self.assertIsNone(hop_b["group"])
        self.assertIsNone(hop_b["tls_version"])
        self.assertEqual(hop_b["evidence_status"], "missing")
        self.assertIsNone(hop_b["evidence_source"])
        self.assertIsNone(hop_b["observation_id"])
        self.assertIn("hop_b_observation_missing", r["reasons"])
        ok, _ = check_policy(r, require_hybrid=True)
        self.assertFalse(ok)

    def test_missing_hop_a_observation_unknown_not_verified(self):
        events = [
            obs("B", "edge", "X25519MLKEM768"),
            obs("B", "backend", "X25519MLKEM768"),
        ]
        r = make(events, {"hop_a": "X25519MLKEM768", "hop_b": "X25519MLKEM768", "result": "UNKNOWN"})
        self.assertEqual(r["policy_result"], "UNKNOWN")
        self.assertFalse(r["fixture_match"])

    def test_contradictory_observations_error(self):
        events = full_events("X25519MLKEM768", "X25519", "X25519MLKEM768", "X25519MLKEM768")
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("contradictory_observation_hop_A", r["reasons"])
        self.assertFalse(r["fixture_match"])
        ok, _ = check_policy(r, require_hybrid=True)
        self.assertFalse(ok)

    def test_contradictory_hop_b_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519")
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("contradictory_observation_hop_B", r["reasons"])

    def test_duplicate_observation_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events.append(obs("A", "client", "X25519MLKEM768"))
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_hop_A_client", r["reasons"])

    def test_duplicate_observation_id_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        dup_id = events[0]["observation_id"]
        events[1]["observation_id"] = dup_id
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_id", r["reasons"])

    def test_mismatched_request_id_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events[2]["request_id"] = str(uuid.uuid4())
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("mismatched_request_id", r["reasons"])

    def test_missing_or_malformed_request_id_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events[1]["request_id"] = None
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("malformed_event", r["reasons"])

        events2 = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events2[0]["request_id"] = "not-a-uuid"
        r2 = make(events2, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r2["policy_result"], "ERROR")

    def test_unknown_group_error(self):
        events = full_events("P-256", "P-256", "X25519MLKEM768", "X25519MLKEM768")
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("unknown_group_hop_A", r["reasons"])
        self.assertFalse(r["fixture_match"])

    def test_unexpected_version_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events[0]["tls_version"] = "TLSv1.2"
        events[1]["tls_version"] = "TLSv1.2"
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("unexpected_tls_version_hop_A", r["reasons"])

    def test_transport_failure_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events.append({
            "schema": "pqcutover.event.v1",
            "event_type": "transport_error",
            "hop": "A",
            "side": "client",
            "stage": "handshake",
            "reason": "handshake_failed",
        })
        r = make(events, EXPECTED["hybrid-hybrid"], exit_code=4)
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertEqual(r["transport_status"], "failed")
        self.assertIn("transport_client_handshake_handshake_failed", r["reasons"])
        self.assertIn("client_exit_4", r["reasons"])
        self.assertFalse(r["fixture_match"])

    def test_edge_reject_error(self):
        events = [{
            "schema": "pqcutover.event.v1",
            "event_type": "edge_reject",
            "hop": "A",
            "side": "edge",
            "stage": "request_parse",
            "reason": "duplicate_request_id",
        }]
        r = make(events, EXPECTED["hybrid-hybrid"], exit_code=8)
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("edge_reject_duplicate_request_id", r["reasons"])
        self.assertEqual(r["transport_status"], "failed")

    def test_session_reused_flag_propagates(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events[0]["session_reused"] = False
        events[1]["session_reused"] = False
        events[2]["session_reused"] = True
        events[3]["session_reused"] = True
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "VERIFIED_HYBRID")
        self.assertFalse(r["hops"][0]["session_reused"])
        self.assertTrue(r["hops"][1]["session_reused"])

    def test_contradictory_session_reused_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        events[2]["session_reused"] = True
        events[3]["session_reused"] = False
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("contradictory_session_reused_hop_B", r["reasons"])
        self.assertFalse(r["fixture_match"])

    def test_fixture_mismatch_not_verified(self):
        # Actual all hybrid, but fixture expected hybrid-classical.
        r = make(full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768"),
                 EXPECTED["hybrid-classical"])
        self.assertEqual(r["policy_result"], "VERIFIED_HYBRID")
        self.assertFalse(r["fixture_match"])

    def test_unknown_fixture_deviation(self):
        # Suppressed hop B but fixture expected hybrid-hybrid: UNKNOWN not verified, mismatch.
        events = [obs("A", "client", "X25519MLKEM768"), obs("A", "edge", "X25519MLKEM768")]
        r = make(events, EXPECTED["hybrid-hybrid"])
        self.assertEqual(r["policy_result"], "UNKNOWN")
        self.assertFalse(r["fixture_match"])

    def test_extra_reason_forces_error(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        r = make(events, EXPECTED["hybrid-hybrid"], extra=["compose_up_failed"])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertFalse(r["fixture_match"])

    def test_scenario_fixtures_match_spec(self):
        data = json.loads((ROOT / "fixtures" / "scenarios.json").read_text(encoding="utf-8"))
        scenarios = data["scenarios"]
        self.assertEqual(set(scenarios), set(EXPECTED))
        for name, expected in EXPECTED.items():
            self.assertEqual(scenarios[name]["expected"], expected)

    def test_render_markdown_contains_rows(self):
        events = full_events("X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768", "X25519MLKEM768")
        report = make(events, EXPECTED["hybrid-hybrid"])
        md = render_markdown({"generated_at": "2026-01-01T00:00:00Z", "run_id": RUN,
                              "runtime": RUNTIME, "cases": [report]})
        self.assertIn("VERIFIED_HYBRID", md)
        self.assertIn("X25519MLKEM768", md)


if __name__ == "__main__":
    unittest.main()
