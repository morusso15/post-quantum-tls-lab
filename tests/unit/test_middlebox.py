import json
import math
import unittest
import uuid
from pathlib import Path

from pqcutover.middlebox import (
    BLOCK_ACTIONS,
    MIDDLEBOX_ACTIONS,
    MIDDLEBOX_PIN,
    MIDDLEBOX_SCHEMA,
    build_middlebox_case_report,
    build_middlebox_sample,
    expand_middlebox_cases,
    format_middlebox_table,
    load_middlebox_fixture,
    parse_middlebox_event_line,
    parse_middlebox_event_lines,
    render_middlebox_markdown,
    sanitize_middlebox_event,
    validate_middlebox_measurement,
    validate_middlebox_runtime,
)

ROOT = Path(__file__).resolve().parents[2]
RID = "11111111-1111-4111-8111-111111111111"
RUN = "22222222-2222-4222-8222-222222222222"
RUNTIME = {
    "openssl": "OpenSSL 3.5.6 7 Apr 2026",
    "go": "go1.27.5",
    "rustls": "rustls-peer 0.1.0 (rustls 0.23.49, aws-lc-rs 1.20.0, rustls-pemfile 2.2.0)",
    "boringssl": "BoringSSL f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3",
    "platform": "linux/arm64",
    "middlebox": MIDDLEBOX_PIN,
}
CASES = {c["scenario"]: c for c in expand_middlebox_cases(load_middlebox_fixture())}


def peer_obs(side, stack, group, version="TLSv1.3", rid=RID):
    return {
        "schema": "pqcutover.interop.event.v1",
        "event_type": "handshake_observation",
        "side": side,
        "stack": stack,
        "request_id": rid,
        "observation_id": str(uuid.uuid4()),
        "tls_version": version,
        "group": group,
    }


def peer_err(side, stack, stage="handshake", reason="handshake_failed"):
    return {
        "schema": "pqcutover.interop.event.v1",
        "event_type": "transport_error",
        "side": side,
        "stack": stack,
        "stage": stage,
        "reason": reason,
    }


def base_mb_event():
    return {
        "schema": MIDDLEBOX_SCHEMA,
        "event_type": "middlebox_result",
        "request_id": RID,
        "mode": "pass",
        "action": "forwarded",
        "observed_at": "2026-12-30T00:00:00Z",
        "limit_bytes": 0,
        "chunk_bytes": 0,
        "chunk_delay_ms": 0,
        "drop_after_client_bytes": 0,
        "drop_wait_ms": 0,
        "client_hello_bytes": 1402,
        "client_hello_record_bytes": 1407,
        "client_bytes_forwarded": 1709,
        "server_bytes_forwarded": 2105,
        "total_bytes_forwarded": 3814,
        "client_chunks": 4,
        "server_chunks": 3,
        "duration_ms": 44,
        "client_hello_ms": 0,
        "first_server_byte_ms": 1,
    }


def mb_event(**overrides):
    ev = base_mb_event()
    ev.update(overrides)
    return ev


def event_for_case(case):
    cond = case["conditions"]
    expected = case["expected"]
    action = expected["action"]
    classical = case["mode"] == "classical"
    hello = 226 if classical else 1402
    record = hello + 5
    client_bytes = 533 if classical else 1709
    server_bytes = 1017 if classical else 2105
    chunks_c = 4
    chunks_s = 3
    if cond["chunk_bytes"] > 0 and action == "forwarded":
        chunks_c = math.ceil(client_bytes / cond["chunk_bytes"])
        chunks_s = math.ceil(server_bytes / cond["chunk_bytes"])
    ev = mb_event(
        mode=cond["middlebox_mode"],
        action=action,
        limit_bytes=cond["limit_bytes"],
        chunk_bytes=cond["chunk_bytes"],
        chunk_delay_ms=cond["chunk_delay_ms"],
        drop_after_client_bytes=cond["drop_after_client_bytes"],
        drop_wait_ms=cond["drop_wait_ms"],
        client_hello_bytes=hello,
        client_hello_record_bytes=record,
        client_bytes_forwarded=client_bytes,
        server_bytes_forwarded=server_bytes,
        total_bytes_forwarded=client_bytes + server_bytes,
        client_chunks=chunks_c,
        server_chunks=chunks_s,
        duration_ms=44,
        client_hello_ms=0,
        first_server_byte_ms=1,
    )
    if action in ("reject_oversize", "drop_oversize"):
        ev.update(
            {
                "reason": "oversize_client_hello",
                "client_bytes_forwarded": 0,
                "server_bytes_forwarded": 0,
                "total_bytes_forwarded": 0,
                "client_chunks": 0,
                "server_chunks": 0,
                "duration_ms": cond["drop_wait_ms"]
                if action == "drop_oversize"
                else 1,
                "client_hello_ms": 1,
                "first_server_byte_ms": -1,
            }
        )
    elif action == "drop_after_bytes":
        forwarded = min(cond["drop_after_client_bytes"], record)
        ev.update(
            {
                "reason": "client_byte_limit",
                "client_bytes_forwarded": forwarded,
                "server_bytes_forwarded": 0,
                "total_bytes_forwarded": forwarded,
                "client_chunks": 1 if forwarded else 0,
                "server_chunks": 0,
                "duration_ms": 0,
                "client_hello_ms": 0,
                "first_server_byte_ms": -1,
            }
        )
    elif action == "forwarded":
        if cond["limit_bytes"] > 0 and record > cond["limit_bytes"]:
            # Keep synthetic event valid for forwarded limit cases by using a
            # smaller record only when the case itself is malformed; fixture
            # cases have matching size thresholds.
            pass
    return ev


def default_peer_events(case):
    expected = case["expected"]
    if expected["result"] == "ERROR":
        return [
            peer_err("client", case["client_stack"]),
            peer_err("server", case["server_stack"]),
        ], 4
    group = expected["group"]
    return [
        peer_obs("client", case["client_stack"], group),
        peer_obs("server", case["server_stack"], group),
    ], 0


def sample_for(case, peer_events=None, mb_events=None, exit_code=None, extra=None):
    if peer_events is None:
        peer_events, default_rc = default_peer_events(case)
        if exit_code is None:
            exit_code = default_rc
    if mb_events is None:
        mb_events = [event_for_case(case)]
    if exit_code is None:
        exit_code = 0
    return build_middlebox_sample(
        case=case,
        request_id=RID,
        peer_events=peer_events,
        mb_events=mb_events,
        exit_code=exit_code,
        runtime=RUNTIME,
        extra_reasons=extra,
    )


class MiddleboxFixtureTests(unittest.TestCase):
    def test_fixture_expands_to_expected_cases(self):
        fixture = load_middlebox_fixture()
        cases = expand_middlebox_cases(fixture)
        self.assertEqual(len(cases), 25)
        names = [c["scenario"] for c in cases]
        self.assertEqual(len(set(names)), 25)
        categories = {}
        for case in cases:
            categories[case["category"]] = categories.get(case["category"], 0) + 1
        self.assertEqual(
            categories,
            {"size": 8, "limit": 8, "high-limit": 4, "fragment": 2, "failure": 3},
        )
        self.assertEqual(fixture["tunables"]["limit_bytes"], 1200)
        self.assertEqual(fixture["tunables"]["high_limit_bytes"], 2048)
        self.assertEqual(fixture["tunables"]["low_limit_bytes"], 128)
        self.assertEqual(fixture["tunables"]["chunk_bytes"], 64)
        self.assertEqual(fixture["tunables"]["chunk_delay_ms"], 1)
        self.assertEqual(fixture["tunables"]["cost_repeats"], 5)
        self.assertEqual(CASES["size-hybrid-openssl-to-openssl"]["repeats"], 5)
        self.assertEqual(CASES["size-classical-openssl-to-openssl"]["repeats"], 5)
        self.assertEqual(CASES["size-hybrid-go-to-openssl"]["repeats"], 1)
        self.assertEqual(CASES["fragment-hybrid-openssl-to-openssl"]["repeats"], 5)
        self.assertEqual(CASES["fragment-classical-openssl-to-openssl"]["repeats"], 5)

    def test_fixture_expected_outcomes(self):
        self.assertEqual(
            CASES["size-hybrid-openssl-to-openssl"]["expected"],
            {"result": "VERIFIED_HYBRID", "group": "X25519MLKEM768", "action": "forwarded"},
        )
        self.assertEqual(
            CASES["limit1200-hybrid-go-to-openssl"]["expected"],
            {"result": "ERROR", "group": None, "action": "reject_oversize"},
        )
        self.assertEqual(
            CASES["limit1200-classical-go-to-openssl"]["expected"],
            {"result": "NOT_READY", "group": "X25519", "action": "forwarded"},
        )
        self.assertEqual(
            CASES["limit1200-drop-hybrid-openssl-to-openssl"]["expected"]["action"],
            "drop_oversize",
        )
        self.assertEqual(
            CASES["truncate64-hybrid-openssl-to-openssl"]["expected"]["action"],
            "drop_after_bytes",
        )
        for case in CASES.values():
            self.assertIn(case["expected"]["action"], ("forwarded",) + BLOCK_ACTIONS)

    def test_build_pins_middlebox_and_script(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("src/middlebox.c -o /out/middlebox", dockerfile)
        self.assertIn("-Wall -Wextra -Werror", dockerfile)
        self.assertIn("/out/middlebox /usr/local/bin/", dockerfile)
        interop_dockerfile = (ROOT / "Dockerfile.interop").read_text(encoding="utf-8")
        self.assertIn("scripts/middlebox-pair.sh /usr/local/bin/middlebox-pair.sh", interop_dockerfile)
        self.assertIn('ARG OPENSSL_VERSION=3.5.6', dockerfile)


class MiddleboxEventTests(unittest.TestCase):
    def test_valid_event_parsed_and_sanitized(self):
        ev = mb_event()
        line = json.dumps({**ev, "secret_key": "drop-me", "raw_body": "drop-me"})
        parsed = parse_middlebox_event_line(line)
        self.assertIsNotNone(parsed)
        clean = sanitize_middlebox_event(parsed)
        self.assertNotIn("secret_key", clean)
        self.assertNotIn("raw_body", clean)
        self.assertEqual(clean["schema"], MIDDLEBOX_SCHEMA)
        self.assertEqual(clean["client_hello_record_bytes"], 1407)

    def test_parser_rejects_wrong_schema_type_mode_action(self):
        ev = mb_event()
        bad = [
            {**ev, "schema": "pqcutover.event.v1"},
            {**ev, "event_type": "handshake_observation"},
            {**ev, "mode": "bogus"},
            {**ev, "action": "bogus"},
            {**ev, "request_id": "not-a-uuid"},
            {**ev, "client_hello_bytes": "1402"},
            {**ev, "client_hello_bytes": True},
            {**ev, "client_chunks": -1},
            {**ev, "duration_ms": -2},
            {k: v for k, v in ev.items() if k != "total_bytes_forwarded"},
        ]
        for item in bad:
            with self.subTest(item=item.get("schema")):
                self.assertIsNone(parse_middlebox_event_line(json.dumps(item)))
        self.assertIsNone(parse_middlebox_event_line("noise"))
        self.assertIsNone(parse_middlebox_event_line("{not json"))
        self.assertEqual(parse_middlebox_event_lines([json.dumps(ev), "noise"]), [ev])

    def test_parser_ignores_interop_events(self):
        interop = peer_obs("client", "openssl", "X25519MLKEM768")
        self.assertEqual(parse_middlebox_event_lines([json.dumps(interop)]), [])


class MiddleboxClassificationTests(unittest.TestCase):
    def test_pass_hybrid_verified_and_measured(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "VERIFIED_HYBRID")
        self.assertEqual(sample["negotiated_group"], "X25519MLKEM768")
        self.assertEqual(sample["middlebox_action"], "forwarded")
        self.assertEqual(sample["measurement"]["client_hello_record_bytes"], 1407)
        self.assertEqual(sample["exit_code"], 0)
        self.assertEqual(sample["issues"], [])

    def test_pass_classical_not_ready(self):
        case = CASES["size-classical-openssl-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "NOT_READY")
        self.assertEqual(sample["negotiated_group"], "X25519")

    def test_fragment_hybrid_verified_with_chunks(self):
        case = CASES["fragment-hybrid-openssl-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "VERIFIED_HYBRID")
        self.assertEqual(sample["middlebox_action"], "forwarded")

    def test_limit_reject_oversize_matches_expected_failure(self):
        case = CASES["limit1200-hybrid-go-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertEqual(sample["middlebox_action"], "reject_oversize")
        self.assertIsNone(sample["negotiated_group"])
        self.assertEqual(sample["observations"]["client"]["evidence_status"], "missing")
        self.assertEqual(sample["observations"]["server"]["evidence_status"], "missing")
        self.assertEqual(sample["measurement"]["total_bytes_forwarded"], 0)
        self.assertIn("transport_client_handshake_handshake_failed", sample["reasons"])
        self.assertEqual(sample["issues"], [])

    def test_limit_drop_oversize_matches_expected_failure_and_wait(self):
        case = CASES["limit1200-drop-hybrid-openssl-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["middlebox_action"], "drop_oversize")
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertGreaterEqual(
            sample["measurement"]["duration_ms"], case["conditions"]["drop_wait_ms"] - 5
        )
        bad = sample_for(case, mb_events=[mb_event(**{**event_for_case(case), "duration_ms": 100})])
        self.assertIn("middlebox_drop_wait_not_observed", bad["issues"])
        self.assertFalse(bad["match"])

    def test_drop_after_truncated_flight(self):
        case = CASES["truncate64-hybrid-openssl-to-openssl"]
        sample = sample_for(case)
        self.assertTrue(sample["match"], sample["issues"])
        self.assertEqual(sample["middlebox_action"], "drop_after_bytes")
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertEqual(sample["measurement"]["client_bytes_forwarded"], 64)
        self.assertEqual(sample["measurement"]["server_bytes_forwarded"], 0)
        self.assertEqual(sample["measurement"]["first_server_byte_ms"], -1)
        bad = sample_for(
            case,
            mb_events=[mb_event(**{**event_for_case(case), "client_bytes_forwarded": 100, "total_bytes_forwarded": 100})],
        )
        self.assertIn("middlebox_drop_after_bytes_mismatch", bad["issues"])

    def test_missing_middlebox_event_fails_closed_even_if_peers_verified(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        sample = sample_for(case, mb_events=[])
        self.assertIn("middlebox_event_missing", sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertFalse(sample["match"])
        self.assertIsNone(sample["measurement"])

    def test_duplicate_middlebox_event_fails(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        sample = sample_for(case, mb_events=[event_for_case(case), event_for_case(case)])
        self.assertIn("duplicate_middlebox_event", sample["issues"])
        self.assertFalse(sample["match"])

    def test_mismatched_middlebox_request_id_fails(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        other = "33333333-3333-4333-8333-333333333333"
        sample = sample_for(case, mb_events=[mb_event(request_id=other)])
        self.assertIn("middlebox_request_id_mismatch", sample["issues"])
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertFalse(sample["match"])

    def test_mode_and_limit_mismatch_fails(self):
        case = CASES["limit1200-hybrid-openssl-to-openssl"]
        ev = event_for_case(case)
        bad = dict(ev)
        bad.pop("reason")
        bad["mode"] = "pass"
        bad["limit_bytes"] = 0
        sample = sample_for(case, mb_events=[bad])
        self.assertIn("middlebox_mode_mismatch", sample["issues"])
        self.assertIn("middlebox_limit_bytes_mismatch", sample["issues"])
        self.assertFalse(sample["match"])

    def test_expected_failure_but_peer_verified_hybrid_fails_fixture(self):
        case = CASES["limit1200-hybrid-openssl-to-openssl"]
        peer = [
            peer_obs("client", "openssl", "X25519MLKEM768"),
            peer_obs("server", "openssl", "X25519MLKEM768"),
        ]
        # Middlebox event still claims it blocked the record.
        sample = sample_for(case, peer_events=peer, exit_code=0)
        self.assertEqual(sample["policy_result"], "VERIFIED_HYBRID")
        self.assertIn("expected_failure_not_error", sample["issues"])
        self.assertIn("expected_failure_transport_not_failed", sample["issues"])
        self.assertIn("expected_failure_client_observed", sample["issues"])
        self.assertFalse(sample["match"])

    def test_expected_success_but_peer_failed_fails_fixture(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        peer = [peer_err("client", "openssl"), peer_err("server", "openssl")]
        sample = sample_for(case, peer_events=peer, exit_code=4)
        self.assertIn("policy_result_mismatch", sample["issues"])
        self.assertIn("negotiated_group_mismatch", sample["issues"])
        self.assertIn("transport_not_ok", sample["issues"])
        self.assertFalse(sample["match"])

    def test_contradictory_peer_observations_fail_success_case(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        peer = [
            peer_obs("client", "openssl", "X25519MLKEM768"),
            peer_obs("server", "openssl", "X25519"),
        ]
        sample = sample_for(case, peer_events=peer, exit_code=0)
        self.assertEqual(sample["policy_result"], "ERROR")
        self.assertIn("contradictory_group", sample["reasons"])
        self.assertFalse(sample["match"])

    def test_action_mismatch_and_measurement_integrity(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        bad_action = sample_for(case, mb_events=[mb_event(action="reject_oversize")])
        self.assertIn("middlebox_action_mismatch", bad_action["issues"])
        self.assertFalse(bad_action["match"])
        bad_total = sample_for(case, mb_events=[mb_event(total_bytes_forwarded=9999)])
        self.assertIn("middlebox_byte_total_mismatch", bad_total["issues"])
        too_small = sample_for(
            case,
            mb_events=[
                mb_event(
                    client_bytes_forwarded=100,
                    server_bytes_forwarded=100,
                    total_bytes_forwarded=200,
                )
            ],
        )
        self.assertIn("middlebox_forwarded_bytes_too_small", too_small["issues"])
        bad_time = sample_for(case, mb_events=[mb_event(first_server_byte_ms=-1)])
        self.assertIn("middlebox_timing_missing", bad_time["issues"])

    def test_limit_not_enforced_and_blocked_bytes_forwarded(self):
        high = CASES["limit1200-classical-openssl-to-openssl"]
        ev = event_for_case(high)
        ev["client_hello_bytes"] = 1402
        ev["client_hello_record_bytes"] = 1407
        ev["client_bytes_forwarded"] = 1709
        ev["server_bytes_forwarded"] = 2105
        ev["total_bytes_forwarded"] = 3814
        sample = sample_for(high, mb_events=[ev])
        self.assertIn("middlebox_limit_not_enforced", sample["issues"])
        blocked = CASES["limit1200-hybrid-openssl-to-openssl"]
        bev = event_for_case(blocked)
        bev["client_bytes_forwarded"] = 10
        bev["total_bytes_forwarded"] = 10
        bsample = sample_for(blocked, mb_events=[bev])
        self.assertIn("middlebox_blocked_bytes_forwarded", bsample["issues"])

    def test_fragment_chunks_too_few_fails(self):
        case = CASES["fragment-hybrid-openssl-to-openssl"]
        ev = event_for_case(case)
        ev["client_chunks"] = 2
        sample = sample_for(case, mb_events=[ev])
        self.assertIn("middlebox_fragment_chunks_too_few", sample["issues"])
        self.assertFalse(sample["match"])

    def test_validate_measurement_ok_for_valid_event(self):
        for case in (
            CASES["size-hybrid-openssl-to-openssl"],
            CASES["limit1200-hybrid-openssl-to-openssl"],
            CASES["limit1200-drop-hybrid-openssl-to-openssl"],
            CASES["truncate64-hybrid-openssl-to-openssl"],
            CASES["fragment-classical-openssl-to-openssl"],
        ):
            with self.subTest(scenario=case["scenario"]):
                self.assertEqual(
                    validate_middlebox_measurement(event_for_case(case), case["conditions"]),
                    [],
                )


class MiddleboxAggregationTests(unittest.TestCase):
    def test_repeated_samples_summary_stats(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        samples = []
        for i, dur in enumerate((40, 42, 44, 46, 48)):
            ev = event_for_case(case)
            ev["duration_ms"] = dur
            ev["server_bytes_forwarded"] = 2100 + i
            ev["total_bytes_forwarded"] = ev["client_bytes_forwarded"] + ev["server_bytes_forwarded"]
            samples.append(sample_for(case, mb_events=[ev]))
        report = build_middlebox_case_report(case, samples, RUNTIME, RUN)
        self.assertTrue(report["fixture_match"], report["issues"])
        self.assertEqual(report["repeats"], 5)
        self.assertEqual(report["summary"]["duration_ms"], {"min": 40, "median": 44, "max": 48})
        self.assertEqual(report["summary"]["client_hello_bytes"], 1402)
        self.assertEqual(report["summary"]["client_hello_record_bytes"], 1407)
        self.assertEqual(report["summary"]["server_bytes_forwarded"]["min"], 2100)
        self.assertEqual(report["summary"]["server_bytes_forwarded"]["max"], 2104)
        self.assertEqual(report["policy_result"], "VERIFIED_HYBRID")
        self.assertEqual(report["issues"], [])

    def test_inconsistent_client_hello_size_across_repeats_fails(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        samples = []
        for i in range(5):
            ev = event_for_case(case)
            if i == 0:
                ev["client_hello_bytes"] = 1403
                ev["client_hello_record_bytes"] = 1408
            samples.append(sample_for(case, mb_events=[ev]))
        report = build_middlebox_case_report(case, samples, RUNTIME, RUN)
        self.assertFalse(report["fixture_match"])
        self.assertIn("inconsistent_client_hello_size", report["issues"])
        self.assertIn("inconsistent_client_hello_record_size", report["issues"])
        self.assertIsNone(report["summary"]["client_hello_bytes"])

    def test_sample_count_mismatch_and_no_samples(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        one = build_middlebox_case_report(case, [sample_for(case)], RUNTIME, RUN)
        self.assertFalse(one["fixture_match"])
        self.assertIn("sample_count_mismatch", one["issues"])
        empty = build_middlebox_case_report(case, [], RUNTIME, RUN)
        self.assertFalse(empty["fixture_match"])
        self.assertIn("no_samples", empty["issues"])

    def test_mixed_actions_fail_case(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        samples = []
        for i in range(5):
            ev = event_for_case(case)
            if i == 0:
                ev["action"] = "reject_oversize"
                ev["reason"] = "oversize_client_hello"
            samples.append(sample_for(case, mb_events=[ev]))
        report = build_middlebox_case_report(case, samples, RUNTIME, RUN)
        self.assertFalse(report["fixture_match"])
        self.assertIsNone(report["middlebox_action"])
        self.assertIn("mixed_middlebox_actions", report["issues"])

    def test_extra_failure_reason_fails_case(self):
        case = CASES["size-hybrid-openssl-to-openssl"]
        report = build_middlebox_case_report(
            case, [sample_for(case) for _ in range(5)], RUNTIME, RUN, extra_reasons=["middlebox_case_failed: boom"]
        )
        self.assertFalse(report["fixture_match"])
        self.assertIn("middlebox_case_failed: boom", report["issues"])


class MiddleboxRuntimeAndRenderTests(unittest.TestCase):
    def test_runtime_pin_validation(self):
        self.assertEqual(validate_middlebox_runtime(RUNTIME), [])
        bad = dict(RUNTIME)
        bad["middlebox"] = "pqcutover-middlebox 0"
        self.assertTrue(any("middlebox is not pinned" in p for p in validate_middlebox_runtime(bad)))
        missing = dict(RUNTIME)
        del missing["middlebox"]
        self.assertTrue(any("middlebox is not pinned" in p for p in validate_middlebox_runtime(missing)))
        bad_go = dict(RUNTIME)
        bad_go["go"] = "go1.24.0"
        self.assertTrue(any("go is not pinned" in p for p in validate_middlebox_runtime(bad_go)))

    def test_table_and_markdown_show_measured_values(self):
        success_case = CASES["size-hybrid-openssl-to-openssl"]
        fail_case = CASES["limit1200-hybrid-openssl-to-openssl"]
        frag_case = CASES["fragment-hybrid-openssl-to-openssl"]
        pass_case = CASES["size-classical-openssl-to-openssl"]
        reports = []
        for case in (success_case, pass_case, frag_case, fail_case):
            samples = [sample_for(case) for _ in range(case["repeats"])]
            reports.append(build_middlebox_case_report(case, samples, RUNTIME, RUN))
        matrix = {
            "runtime": RUNTIME,
            "generated_at": "2026-12-30T00:00:00Z",
            "run_id": RUN,
            "cases": reports,
        }
        table = format_middlebox_table(matrix)
        self.assertIn("size-hybrid-openssl-to-openssl", table)
        self.assertIn("reject_oversize", table)
        self.assertIn("VERIFIED_HYBRID", table)
        self.assertIn("ERROR", table)
        md = render_middlebox_markdown(matrix)
        self.assertIn("# Post-Quantum TLS Lab middlebox and packet-size tests", md)
        self.assertIn("1407", md)
        self.assertIn("reject_oversize", md)
        self.assertIn("Measured deltas from pass to fragment", md)
        self.assertIn("ClientHello bytes", md)
        self.assertNotIn("<script", md)


if __name__ == "__main__":
    unittest.main()
