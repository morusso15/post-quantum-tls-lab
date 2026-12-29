import unittest

from pqcutover.report import build_report, canonical_group
from pqcutover.runner import ensure_image, run_scenario

STUB_RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 test",
    "platform": "linux/test",
    "image_architecture": "test",
    "build_identity": "test",
    "git_commit": "test",
}

HYBRID_BOTH = {
    "hop_a": "X25519MLKEM768",
    "hop_b": "X25519MLKEM768",
    "result": "VERIFIED_HYBRID",
}
CLASSICAL_BOTH = {
    "hop_a": "X25519",
    "hop_b": "X25519",
    "result": "NOT_READY",
}
RESUME_ALL = {
    "PQ_CLIENT_SESSION_RESUME": "1",
    "PQ_CLIENT_SESSION_REQUESTS": "2",
    "PQ_EDGE_TICKETS": "1",
    "PQ_BACKEND_TICKETS": "1",
    "PQ_UPSTREAM_RESUME": "1",
}
RESUME_CLASSICAL = {
    **RESUME_ALL,
    "PQ_CLIENT_GROUPS": "X25519",
    "PQ_EDGE_HOP_A_GROUPS": "X25519",
    "PQ_EDGE_HOP_B_GROUPS": "X25519",
    "PQ_BACKEND_GROUPS": "X25519",
}


def hops_by_id(report):
    return {h["id"]: h for h in report["hops"]}


def observation_groups(events):
    """Group hop observations by request ID; drop transport errors."""
    groups = {}
    for ev in events:
        if ev.get("event_type") == "hop_observation":
            groups.setdefault(ev["request_id"], []).append(ev)
    return groups


def per_request_reports(events, expected):
    reports = {}
    for rid, obs in observation_groups(events).items():
        reports[rid] = build_report(
            scenario="resumption-probe",
            fixture_expected=expected,
            events=obs,
            request_id=rid,
            run_id="33333333-3333-4333-8333-333333333333",
            client_exit_code=0,
            runtime=STUB_RUNTIME,
        )
    return reports


class DowngradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"image unavailable: {detail}")

    def test_hybrid_offer_but_edge_selects_classical_on_hop_a(self):
        # Client offers hybrid first, but the edge does not enable hybrid on
        # hop A. Actual negotiated group must be X25519 and NOT_READY.
        expected = {
            "hop_a": "X25519",
            "hop_b": "X25519MLKEM768",
            "result": "NOT_READY",
        }
        res = run_scenario(
            "downgrade-hop-a",
            env_overrides={
                "PQ_CLIENT_GROUPS": "X25519MLKEM768:X25519",
                "PQ_EDGE_HOP_A_GROUPS": "X25519",
            },
            runtime=STUB_RUNTIME,
            fixture_expected_override=expected,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        rep = res["report"]
        hops = hops_by_id(rep)
        self.assertEqual(rep["policy_result"], "NOT_READY", rep["reasons"])
        self.assertEqual(rep["transport_status"], "ok")
        self.assertTrue(rep["fixture_match"], rep["reasons"])
        self.assertEqual(hops["A"]["group"], "X25519")
        self.assertEqual(hops["B"]["group"], "X25519MLKEM768")

    def test_hybrid_offer_but_backend_selects_classical_on_hop_b(self):
        # Edge offers both upstream, backend supports only classical. The
        # selected hop B group is X25519, not the offered hybrid choice.
        expected = {
            "hop_a": "X25519MLKEM768",
            "hop_b": "X25519",
            "result": "NOT_READY",
        }
        res = run_scenario(
            "downgrade-hop-b",
            env_overrides={
                "PQ_EDGE_HOP_B_GROUPS": "X25519MLKEM768:X25519",
                "PQ_BACKEND_GROUPS": "X25519",
            },
            runtime=STUB_RUNTIME,
            fixture_expected_override=expected,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        rep = res["report"]
        hops = hops_by_id(rep)
        self.assertEqual(rep["policy_result"], "NOT_READY", rep["reasons"])
        self.assertEqual(rep["transport_status"], "ok")
        self.assertTrue(rep["fixture_match"], rep["reasons"])
        self.assertEqual(hops["A"]["group"], "X25519MLKEM768")
        self.assertEqual(hops["B"]["group"], "X25519")

    def test_classical_offer_still_selects_hybrid_when_edge_requires_it(self):
        # Client lists classical first but also offers hybrid. Edge requires
        # hybrid, so TLS selects hybrid (via HelloRetryRequest if needed).
        res = run_scenario(
            "classical-offer-hybrid-required",
            env_overrides={
                "PQ_CLIENT_GROUPS": "X25519:X25519MLKEM768",
                "PQ_EDGE_HOP_A_GROUPS": "X25519MLKEM768",
            },
            runtime=STUB_RUNTIME,
            fixture_expected_override=HYBRID_BOTH,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        rep = res["report"]
        hops = hops_by_id(rep)
        self.assertEqual(rep["policy_result"], "VERIFIED_HYBRID", rep["reasons"])
        self.assertTrue(rep["fixture_match"], rep["reasons"])
        self.assertEqual(hops["A"]["group"], "X25519MLKEM768")

    def test_edge_group_order_does_not_override_hybrid_offer(self):
        # Measured behavior of pinned OpenSSL 3.5.6: listing classical first
        # on the server did not force classical when the client offered hybrid
        # first. Lock this observed behavior; policy still reads actual group.
        res = run_scenario(
            "edge-prefers-classical",
            env_overrides={
                "PQ_CLIENT_GROUPS": "X25519MLKEM768:X25519",
                "PQ_EDGE_HOP_A_GROUPS": "X25519:X25519MLKEM768",
            },
            runtime=STUB_RUNTIME,
            fixture_expected_override=HYBRID_BOTH,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        rep = res["report"]
        hops = hops_by_id(rep)
        self.assertEqual(rep["policy_result"], "VERIFIED_HYBRID", rep["reasons"])
        self.assertTrue(rep["fixture_match"], rep["reasons"])
        self.assertEqual(hops["A"]["group"], "X25519MLKEM768")


class ResumptionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ok, detail = ensure_image(rebuild=False)
        if not ok:
            raise RuntimeError(f"image unavailable: {detail}")

    def test_resumed_hybrid_sessions_keep_hybrid_on_both_hops(self):
        res = run_scenario(
            "resumption-hybrid",
            env_overrides=RESUME_ALL,
            runtime=STUB_RUNTIME,
            fixture_expected_override=HYBRID_BOTH,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])
        # The single-request classifier refuses two request IDs as unsafe.
        self.assertEqual(res["report"]["policy_result"], "ERROR")
        self.assertIn("mismatched_request_id", res["report"]["reasons"])

        # Client events are parsed first and preserve attempt order.
        client_obs = [
            ev
            for ev in res["events"]
            if ev.get("event_type") == "hop_observation"
            and ev.get("side") == "client"
        ]
        self.assertEqual(len(client_obs), 2, res["events"])
        first_rid = client_obs[0]["request_id"]
        second_rid = client_obs[1]["request_id"]
        self.assertNotEqual(first_rid, second_rid)

        groups = observation_groups(res["events"])
        self.assertEqual(set(groups), {first_rid, second_rid})
        for rid, obs in groups.items():
            self.assertEqual(len(obs), 4, obs)
            sides = {(ev["hop"], ev["side"]) for ev in obs}
            self.assertEqual(
                sides,
                {("A", "client"), ("A", "edge"), ("B", "edge"), ("B", "backend")},
            )
            for ev in obs:
                self.assertIsInstance(ev.get("session_reused"), bool, ev)

        reports = per_request_reports(res["events"], HYBRID_BOTH)
        for rep in reports.values():
            self.assertEqual(rep["policy_result"], "VERIFIED_HYBRID", rep["reasons"])
            self.assertTrue(rep["fixture_match"], rep["reasons"])
            self.assertEqual(rep["transport_status"], "ok")
            for hop in rep["hops"]:
                self.assertEqual(hop["group"], "X25519MLKEM768")
                self.assertEqual(hop["tls_version"], "TLSv1.3")
                self.assertEqual(hop["evidence_source"], "client+edge" if hop["id"] == "A" else "edge+backend")

        first = hops_by_id(reports[first_rid])
        second = hops_by_id(reports[second_rid])
        self.assertFalse(first["A"]["session_reused"])
        self.assertFalse(first["B"]["session_reused"])
        self.assertTrue(second["A"]["session_reused"])
        self.assertTrue(second["B"]["session_reused"])

    def test_resumed_classical_sessions_stay_not_ready(self):
        res = run_scenario(
            "resumption-classical",
            env_overrides=RESUME_CLASSICAL,
            runtime=STUB_RUNTIME,
            fixture_expected_override=CLASSICAL_BOTH,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertEqual(res["client_exit_code"], 0, res["client_stderr"])

        client_obs = [
            ev
            for ev in res["events"]
            if ev.get("event_type") == "hop_observation"
            and ev.get("side") == "client"
        ]
        self.assertEqual(len(client_obs), 2, res["events"])
        first_rid = client_obs[0]["request_id"]
        second_rid = client_obs[1]["request_id"]

        reports = per_request_reports(res["events"], CLASSICAL_BOTH)
        self.assertEqual(set(reports), {first_rid, second_rid})
        for rep in reports.values():
            self.assertEqual(rep["policy_result"], "NOT_READY", rep["reasons"])
            self.assertTrue(rep["fixture_match"], rep["reasons"])
            self.assertEqual(rep["transport_status"], "ok")
            for hop in rep["hops"]:
                self.assertEqual(hop["group"], "X25519")
                self.assertEqual(hop["tls_version"], "TLSv1.3")

        second = hops_by_id(reports[second_rid])
        self.assertTrue(second["A"]["session_reused"])
        self.assertTrue(second["B"]["session_reused"])
        for ev in res["events"]:
            if ev.get("event_type") == "hop_observation":
                self.assertEqual(canonical_group(ev.get("group")), "X25519")

    def test_missing_tickets_fail_closed_instead_of_full_handshake_fallback(self):
        # Client asks for resumption, but the servers issue no tickets. The
        # second handshake silently falls back to a full handshake; the client
        # must reject that fallback with a transport error.
        res = run_scenario(
            "resumption-missing-tickets",
            env_overrides={
                "PQ_CLIENT_SESSION_RESUME": "1",
                "PQ_CLIENT_SESSION_REQUESTS": "2",
            },
            runtime=STUB_RUNTIME,
            fixture_expected_override=HYBRID_BOTH,
        )
        self.assertTrue(res["teardown_ok"], res["teardown_detail"])
        self.assertNotEqual(res["client_exit_code"], 0)
        rep = res["report"]
        self.assertEqual(rep["policy_result"], "ERROR")
        self.assertEqual(rep["transport_status"], "failed")
        self.assertFalse(rep["fixture_match"])
        self.assertNotEqual(rep["policy_result"], "VERIFIED_HYBRID")
        errs = [
            ev
            for ev in res["events"]
            if ev.get("event_type") == "transport_error"
            and ev.get("side") == "client"
            and ev.get("stage") == "resumption"
        ]
        self.assertEqual(len(errs), 1, res["events"])
        self.assertIn(errs[0].get("reason"), {"session_not_reused", "session_not_available"})
        self.assertNotIn("VERIFIED_HYBRID", rep["policy_result"])


if __name__ == "__main__":
    unittest.main()
