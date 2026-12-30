import json
import unittest
import uuid
from pathlib import Path

from pqcutover.interop import (
    PINNED_VERSIONS,
    STACKS,
    build_interop_report,
    format_interop_table,
    load_interop_fixture,
    parse_interop_event_line,
    parse_interop_event_lines,
    sanitize_interop_event,
    validate_interop_runtime,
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
}
HYBRID = {"group": "X25519MLKEM768", "result": "VERIFIED_HYBRID"}
CLASSICAL = {"group": "X25519", "result": "NOT_READY"}


def obs(side, stack, group, version="TLSv1.3", rid=RID, oid=None):
    return {
        "schema": "pqcutover.interop.event.v1",
        "event_type": "handshake_observation",
        "side": side,
        "stack": stack,
        "request_id": rid,
        "observation_id": oid or str(uuid.uuid4()),
        "tls_version": version,
        "group": group,
    }


def err(side, stack, stage="handshake", reason="handshake_failed"):
    return {
        "schema": "pqcutover.interop.event.v1",
        "event_type": "transport_error",
        "side": side,
        "stack": stack,
        "stage": stage,
        "reason": reason,
    }


def make(events, expected=None, exit_code=0, client="go", server="rustls", extra=None):
    return build_interop_report(
        scenario="hybrid-go-to-rustls",
        client_stack=client,
        server_stack=server,
        fixture_expected=expected or HYBRID,
        events=events,
        request_id=RID,
        run_id=RUN,
        exit_code=exit_code,
        runtime=RUNTIME,
        extra_reasons=extra,
    )


class InteropEventTests(unittest.TestCase):
    def test_valid_events_parsed(self):
        line = json.dumps(obs("client", "go", "X25519MLKEM768"))
        ev = parse_interop_event_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["stack"], "go")
        err_line = json.dumps(err("server", "rustls"))
        errors = parse_interop_event_lines([line, err_line, "noise", ""])
        self.assertEqual(len(errors), 2)

    def test_wrong_schema_type_side_or_stack_ignored(self):
        base = {
            "schema": "pqcutover.interop.event.v1",
            "event_type": "handshake_observation",
            "side": "client",
            "stack": "go",
        }
        self.assertIsNone(parse_interop_event_line(json.dumps({**base, "schema": "x"})))
        self.assertIsNone(parse_interop_event_line(json.dumps({**base, "event_type": "x"})))
        self.assertIsNone(parse_interop_event_line(json.dumps({**base, "side": "edge"})))
        self.assertIsNone(parse_interop_event_line(json.dumps({**base, "stack": "openssl3"})))
        self.assertIsNone(parse_interop_event_line("{not json"))

    def test_sanitize_drops_extra_fields(self):
        ev = {
            **obs("client", "go", "X25519MLKEM768"),
            "secret_key": "should-not-persist",
            "raw_body": "PQPROBE ...",
        }
        clean = sanitize_interop_event(ev)
        self.assertNotIn("secret_key", clean)
        self.assertNotIn("raw_body", clean)
        self.assertEqual(clean["group"], "X25519MLKEM768")

    def test_fixture_has_all_stacks_and_modes(self):
        fixture = load_interop_fixture()
        self.assertEqual(fixture["stacks"], list(STACKS))
        self.assertEqual(fixture["modes"]["hybrid"]["group"], "X25519MLKEM768")
        self.assertEqual(fixture["modes"]["classical"]["group"], "X25519")


class InteropClassificationTests(unittest.TestCase):
    def test_hybrid_both_sides_verified(self):
        r = make([obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519MLKEM768")])
        self.assertEqual(r["policy_result"], "VERIFIED_HYBRID")
        self.assertEqual(r["negotiated_group"], "X25519MLKEM768")
        self.assertEqual(r["transport_status"], "ok")
        self.assertTrue(r["fixture_match"])
        self.assertTrue(all(o["evidence_status"] == "observed" for o in r["observations"].values()))

    def test_classical_both_sides_not_ready(self):
        r = make(
            [obs("client", "go", "X25519"), obs("server", "rustls", "X25519")],
            expected=CLASSICAL,
        )
        self.assertEqual(r["policy_result"], "NOT_READY")
        self.assertEqual(r["negotiated_group"], "X25519")
        self.assertTrue(r["fixture_match"])

    def test_openssl_group_name_is_canonicalized(self):
        r = make(
            [obs("client", "openssl", "x25519"), obs("server", "go", "x25519")],
            expected=CLASSICAL,
            client="openssl",
            server="go",
        )
        self.assertEqual(r["policy_result"], "NOT_READY")
        self.assertEqual(r["negotiated_group"], "X25519")
        self.assertEqual(r["observations"]["client"]["group"], "X25519")

    def test_missing_server_observation_is_unknown_not_verified(self):
        r = make([obs("client", "go", "X25519MLKEM768")])
        self.assertEqual(r["policy_result"], "UNKNOWN")
        self.assertFalse(r["fixture_match"])
        self.assertIsNone(r["negotiated_group"])
        self.assertIn("server_observation_missing", r["reasons"])
        self.assertEqual(r["observations"]["server"]["evidence_status"], "missing")
        self.assertNotEqual(r["policy_result"], "VERIFIED_HYBRID")

    def test_missing_client_observation_is_unknown(self):
        r = make([obs("server", "rustls", "X25519MLKEM768")])
        self.assertEqual(r["policy_result"], "UNKNOWN")
        self.assertFalse(r["fixture_match"])
        self.assertIn("client_observation_missing", r["reasons"])

    def test_contradictory_groups_error(self):
        r = make([obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519")])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("contradictory_group", r["reasons"])
        self.assertIsNone(r["negotiated_group"])
        self.assertFalse(r["fixture_match"])

    def test_unknown_group_error(self):
        r = make([obs("client", "go", "P-256"), obs("server", "rustls", "P-256")])
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("unknown_group_client", r["reasons"])
        self.assertIn("unknown_group_server", r["reasons"])
        self.assertIsNone(r["negotiated_group"])

    def test_unexpected_tls_version_error(self):
        r = make(
            [
                obs("client", "go", "X25519MLKEM768", version="TLSv1.2"),
                obs("server", "rustls", "X25519MLKEM768", version="TLSv1.2"),
            ]
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("unexpected_tls_version_client", r["reasons"])
        self.assertIn("unexpected_tls_version_server", r["reasons"])

    def test_mismatched_request_id_error(self):
        other = "33333333-3333-4333-8333-333333333333"
        r = make(
            [
                obs("client", "go", "X25519MLKEM768"),
                obs("server", "rustls", "X25519MLKEM768", rid=other),
            ]
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("mismatched_request_id", r["reasons"])
        self.assertFalse(r["fixture_match"])

    def test_duplicate_observation_error(self):
        r = make(
            [
                obs("client", "go", "X25519MLKEM768"),
                obs("client", "go", "X25519MLKEM768"),
                obs("server", "rustls", "X25519MLKEM768"),
            ]
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_client", r["reasons"])

    def test_duplicate_observation_id_error(self):
        oid = str(uuid.uuid4())
        r = make(
            [
                obs("client", "go", "X25519MLKEM768", oid=oid),
                obs("server", "rustls", "X25519MLKEM768", oid=oid),
            ]
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_id", r["reasons"])

    def test_stack_mismatch_error(self):
        r = make(
            [
                obs("client", "openssl", "X25519MLKEM768"),
                obs("server", "rustls", "X25519MLKEM768"),
            ],
            client="go",
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("stack_mismatch_client", r["reasons"])

    def test_transport_error_and_nonzero_exit_fail_closed(self):
        r = make([err("client", "go")], exit_code=4)
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertEqual(r["transport_status"], "failed")
        self.assertFalse(r["fixture_match"])
        self.assertIn("transport_client_handshake_handshake_failed", r["reasons"])
        self.assertIn("exit_4", r["reasons"])
        self.assertEqual(r["observations"]["client"]["evidence_status"], "missing")

    def test_nonzero_exit_with_observations_still_error(self):
        r = make(
            [obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519MLKEM768")],
            exit_code=7,
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertIn("exit_7", r["reasons"])
        self.assertFalse(r["fixture_match"])

    def test_fixture_mismatch_without_error(self):
        r = make(
            [obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519MLKEM768")],
            expected=CLASSICAL,
        )
        self.assertEqual(r["policy_result"], "VERIFIED_HYBRID")
        self.assertFalse(r["fixture_match"])

    def test_extra_runner_failure_fails_closed(self):
        r = make(
            [obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519MLKEM768")],
            extra=["interop_run_failed: boom"],
        )
        self.assertEqual(r["policy_result"], "ERROR")
        self.assertEqual(r["transport_status"], "failed")
        self.assertFalse(r["fixture_match"])


class InteropRuntimePinTests(unittest.TestCase):
    def test_pinned_runtime_accepted(self):
        self.assertEqual(validate_interop_runtime(RUNTIME), [])

    def test_unpinned_runtime_rejected(self):
        bad = dict(RUNTIME)
        bad["openssl"] = "OpenSSL 3.0.0"
        bad["go"] = "go1.24.0"
        bad["rustls"] = "rustls-peer 0.1.0 (rustls 0.23.1, aws-lc-rs 1.0.0)"
        bad["boringssl"] = "BoringSSL deadbeef"
        problems = validate_interop_runtime(bad)
        self.assertTrue(any("openssl" in p for p in problems))
        self.assertTrue(any("go" in p for p in problems))
        self.assertEqual(sum("rustls runtime" in p for p in problems), 2)
        self.assertTrue(any("boringssl" in p for p in problems))

    def test_missing_runtime_rejected(self):
        problems = validate_interop_runtime({})
        self.assertEqual(len(problems), 4)

    def test_pins_match_committed_build_files(self):
        dockerfile_interop = (ROOT / "Dockerfile.interop").read_text(encoding="utf-8")
        self.assertIn("ARG GO_VERSION=1.27.5", dockerfile_interop)
        self.assertIn("ARG RUST_VERSION=1.94.0", dockerfile_interop)
        self.assertIn(f"ARG BORINGSSL_COMMIT={PINNED_VERSIONS['boringssl']}", dockerfile_interop)
        self.assertIn("ARG GO_SHA256_AMD64=", dockerfile_interop)
        self.assertIn("ARG GO_SHA256_ARM64=", dockerfile_interop)
        self.assertIn("ARG RUSTUP_INIT_SHA256_AMD64=", dockerfile_interop)
        self.assertIn("ARG RUSTUP_INIT_SHA256_ARM64=", dockerfile_interop)
        self.assertIn("ARG BORINGSSL_SHA256=", dockerfile_interop)
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("ARG OPENSSL_VERSION=3.5.6", dockerfile)
        cargo_toml = (ROOT / "interop" / "rustls" / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn(f'version = "={PINNED_VERSIONS["rustls"].split()[1]}"', cargo_toml)
        self.assertIn("aws_lc_rs", cargo_toml)
        lock = (ROOT / "interop" / "rustls" / "Cargo.lock").read_text(encoding="utf-8")
        self.assertIn(f'name = "rustls"\nversion = "{PINNED_VERSIONS["rustls"].split()[1]}"', lock)
        self.assertIn(
            f'name = "aws-lc-rs"\nversion = "{PINNED_VERSIONS["aws-lc-rs"].split()[1]}"',
            lock,
        )


class InteropTableTests(unittest.TestCase):
    def test_table_contains_measured_rows(self):
        matrix = {
            "cases": [
                make(
                    [obs("client", "go", "X25519MLKEM768"), obs("server", "rustls", "X25519MLKEM768")]
                )
            ]
        }
        table = format_interop_table(matrix)
        self.assertIn("hybrid-go-to-rustls", table)
        self.assertIn("VERIFIED_HYBRID", table)
        self.assertIn("X25519MLKEM768 (TLSv1.3)", table)


if __name__ == "__main__":
    unittest.main()
