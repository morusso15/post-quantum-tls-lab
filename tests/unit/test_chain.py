import json
import tempfile
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from pqcutover.__main__ import main
from pqcutover.chain import (
    CHAIN_PIN,
    CHAIN_SCHEMA,
    build_chain_report,
    chain_runtime_metadata,
    ensure_chain_image,
    format_chain_table,
    load_chain_fixture,
    parse_chain_event_line,
    render_chain_markdown,
    sanitize_chain_event,
    validate_chain_runtime,
)
from pqcutover.report import check_policy
from pqcutover.runner import RunnerError

ROOT = Path(__file__).resolve().parents[2]
RID = "11111111-1111-4111-8111-111111111111"
OTHER_RID = "99999999-9999-4999-8999-999999999999"
RUN = "22222222-2222-4222-8222-222222222222"
RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 test",
    "platform": "linux/aarch64",
    "image_architecture": "arm64",
    "build_identity": "sha256:test",
    "git_commit": "abc123",
    "chain_node": CHAIN_PIN,
}
FIXTURE = load_chain_fixture()
TOPOLOGIES = FIXTURE["topologies"]
CASES = {case["name"]: case for case in FIXTURE["cases"]}


def obs_event(
    hop,
    side,
    from_node,
    to_node,
    group="X25519MLKEM768",
    version="TLSv1.3",
    rid=RID,
    oid=None,
):
    return {
        "schema": CHAIN_SCHEMA,
        "event_type": "chain_hop_observation",
        "hop": hop,
        "side": side,
        "from": from_node,
        "to": to_node,
        "request_id": rid,
        "observation_id": oid or str(uuid.uuid4()),
        "tls_version": version,
        "group": group,
        "observed_at": "2026-12-29T00:00:00Z",
    }


def err_event(side, hop, from_node, to_node, stage, reason, rid=RID):
    ev = {
        "schema": CHAIN_SCHEMA,
        "event_type": "chain_transport_error",
        "hop": hop,
        "side": side,
        "from": from_node,
        "to": to_node,
        "stage": stage,
        "reason": reason,
        "observed_at": "2026-12-29T00:00:00Z",
    }
    if rid is not None:
        ev["request_id"] = rid
    return ev


def events_for(case, group_overrides=None, skip_sides=None):
    topology = TOPOLOGIES[case["chain"]]
    overrides = group_overrides or {}
    skipped = skip_sides or set()
    events = []
    for spec in topology["hops"]:
        hid = spec["id"]
        if hid in case["unobserved_hops"]:
            continue
        group = overrides.get(hid, case["groups"][hid])
        for side in (spec["from"], spec["to"]):
            if (hid, side) in skipped:
                continue
            events.append(
                obs_event(
                    hid,
                    side,
                    spec["from"],
                    spec["to"],
                    group=group,
                )
            )
    return events


def report_for(name, events=None, exit_code=0, extra_reasons=None):
    case = CASES[name]
    if events is None:
        events = events_for(case)
    return build_chain_report(
        case=case,
        topology=TOPOLOGIES[case["chain"]],
        events=events,
        request_id=RID,
        run_id=RUN,
        client_exit_code=exit_code,
        runtime=RUNTIME,
        extra_reasons=extra_reasons,
    )


class ChainFixtureTests(unittest.TestCase):
    def test_topologies_are_three_and_four_hops(self):
        self.assertEqual(set(TOPOLOGIES), {"three-hop", "four-hop"})
        three = TOPOLOGIES["three-hop"]
        self.assertEqual(three["nodes"], ["client", "edge", "gateway1", "backend"])
        self.assertEqual(
            [(h["id"], h["from"], h["to"]) for h in three["hops"]],
            [("A", "client", "edge"), ("B", "edge", "gateway1"), ("C", "gateway1", "backend")],
        )
        four = TOPOLOGIES["four-hop"]
        self.assertEqual(
            four["nodes"], ["client", "edge", "gateway1", "gateway2", "backend"]
        )
        self.assertEqual(
            [(h["id"], h["from"], h["to"]) for h in four["hops"]],
            [
                ("A", "client", "edge"),
                ("B", "edge", "gateway1"),
                ("C", "gateway1", "gateway2"),
                ("D", "gateway2", "backend"),
            ],
        )

    def test_cases_cover_hybrid_classical_middle_and_unobserved(self):
        self.assertEqual(
            list(CASES),
            [
                "chain3-hybrid",
                "chain3-classical-first",
                "chain3-classical-middle",
                "chain3-unobserved-middle",
                "chain4-hybrid",
                "chain4-classical-middle",
            ],
        )
        self.assertEqual(CASES["chain3-hybrid"]["expected"]["result"], "VERIFIED_HYBRID")
        self.assertEqual(
            CASES["chain3-classical-middle"]["groups"],
            {"A": "X25519MLKEM768", "B": "X25519", "C": "X25519MLKEM768"},
        )
        self.assertEqual(
            CASES["chain3-classical-middle"]["expected"]["result"], "NOT_READY"
        )
        self.assertEqual(CASES["chain3-classical-first"]["groups"]["A"], "X25519")
        self.assertEqual(CASES["chain4-hybrid"]["expected"]["result"], "VERIFIED_HYBRID")
        self.assertEqual(
            CASES["chain4-classical-middle"]["groups"],
            {
                "A": "X25519MLKEM768",
                "B": "X25519MLKEM768",
                "C": "X25519",
                "D": "X25519MLKEM768",
            },
        )
        self.assertEqual(
            CASES["chain4-classical-middle"]["expected"]["result"], "NOT_READY"
        )
        unobs = CASES["chain3-unobserved-middle"]
        self.assertEqual(unobs["unobserved_hops"], ["B"])
        self.assertEqual(unobs["expected"]["result"], "UNKNOWN")
        self.assertEqual(unobs["expected"]["hops"]["B"], "omitted")

    def test_loader_rejects_invalid_fixture_data(self):
        base = json.loads((ROOT / "fixtures" / "chains.json").read_text(encoding="utf-8"))

        def check(mutator, label):
            data = json.loads(json.dumps(base))
            mutator(data)
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "chains.json"
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.subTest(label=label):
                    with self.assertRaises(RunnerError):
                        load_chain_fixture(path)

        check(lambda d: d.update({"schema_version": 2}), "schema")
        check(lambda d: d["topologies"].pop("four-hop"), "missing topology")
        check(
            lambda d: d["topologies"]["three-hop"].update(
                {"nodes": ["client", "gateway1", "edge", "backend"]}
            ),
            "node order",
        )
        check(
            lambda d: d["topologies"]["three-hop"]["hops"][1].update({"to": "gateway2"}),
            "hop endpoint",
        )
        check(lambda d: d["cases"][0]["groups"].update({"A": "P-256"}), "unknown group")
        check(
            lambda d: d["cases"][0]["unobserved_hops"].append("D"),
            "unobserved hop outside topology",
        )
        check(
            lambda d: d["cases"][3]["expected"]["hops"].update({"B": "X25519"}),
            "unobserved hop not omitted",
        )
        check(
            lambda d: d["cases"][2]["expected"].update({"result": "VERIFIED_HYBRID"}),
            "expected result mismatch",
        )
        check(lambda d: d["cases"].append(dict(d["cases"][0])), "duplicate case")
        check(lambda d: d.update({"cases": []}), "no cases")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{bad", encoding="utf-8")
            with self.assertRaises(RunnerError):
                load_chain_fixture(path)

    def test_build_pins_chain_node_compose_and_certs(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("src/chain_node.c", dockerfile)
        self.assertIn("-o /out/chain-node", dockerfile)
        self.assertIn("-Wall -Wextra -Werror", dockerfile)
        runtime_copy = next(
            line for line in dockerfile.splitlines() if line.startswith("COPY --from=app-build")
        )
        self.assertIn("/out/chain-node", runtime_copy)
        self.assertIn("/usr/local/bin/", runtime_copy)
        self.assertIn("ARG OPENSSL_VERSION=3.5.6", dockerfile)
        compose = (ROOT / "compose.chain.yaml").read_text(encoding="utf-8")
        for needle in (
            "internal: true",
            "read_only: true",
            'cap_drop: ["ALL"]',
            'security_opt: ["no-new-privileges:true"]',
            'user: "10001:10001"',
            "/usr/local/bin/chain-node",
            "image: pqcutover:local",
            "gateway1:",
            "gateway2:",
            "chainnet:",
        ):
            self.assertIn(needle, compose)
        for forbidden in ("ports:", "volumes:", "privileged:", "docker.sock", "network_mode:", "pid:"):
            self.assertNotIn(forbidden, compose)
        cert_script = (ROOT / "scripts" / "generate-fixture-certs.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("DNS:gateway1,DNS:gateway2", cert_script)
        self.assertEqual(cert_script.count("DNS:gateway1,DNS:gateway2"), 2)

    def test_runtime_validation(self):
        self.assertEqual(validate_chain_runtime(RUNTIME), [])
        cases = [
            ({**RUNTIME, "openssl_version": "OpenSSL 3.0.0"}, "pinned 3.5.6"),
            ({**RUNTIME, "openssl_version": None}, "missing"),
            ({**RUNTIME, "platform": "darwin/arm64"}, "linux"),
            ({**RUNTIME, "chain_node": "pqcutover-chain-node 2"}, CHAIN_PIN),
            ({**RUNTIME, "chain_node": None}, CHAIN_PIN),
        ]
        for runtime, needle in cases:
            with self.subTest(runtime=runtime):
                problems = validate_chain_runtime(runtime)
                self.assertTrue(problems)
                self.assertIn(needle, "\n".join(problems))


class ChainEventTests(unittest.TestCase):
    def test_valid_observation_parsed_and_sanitized(self):
        ev = obs_event("B", "gateway1", "edge", "gateway1")
        raw = {**ev, "secret_key": "drop-me", "raw_body": "drop-me", "payload": "x"}
        parsed = parse_chain_event_line(json.dumps(raw))
        self.assertIsNotNone(parsed)
        clean = sanitize_chain_event(parsed)
        self.assertEqual(clean["schema"], CHAIN_SCHEMA)
        self.assertEqual(clean["hop"], "B")
        self.assertEqual(clean["side"], "gateway1")
        self.assertNotIn("secret_key", clean)
        self.assertNotIn("raw_body", clean)
        self.assertNotIn("payload", clean)

    def test_valid_transport_error_parsed(self):
        ev = err_event("edge", "B", "edge", "gateway1", "upstream_handshake", "handshake_failed")
        parsed = parse_chain_event_line(json.dumps({**ev, "extra": "x"}))
        self.assertIsNotNone(parsed)
        clean = sanitize_chain_event(parsed)
        self.assertEqual(clean["event_type"], "chain_transport_error")
        self.assertEqual(clean["stage"], "upstream_handshake")
        self.assertNotIn("extra", clean)

    def test_parser_rejects_noise_wrong_schema_type_side_hop(self):
        ev = obs_event("A", "client", "client", "edge")
        bad_lines = [
            "noise",
            "{bad json",
            "[]",
            json.dumps({**ev, "schema": "pqcutover.event.v1"}),
            json.dumps({**ev, "schema": "pqcutover.interop.event.v1"}),
            json.dumps({**ev, "event_type": "hop_observation"}),
            json.dumps({**ev, "side": "unknown"}),
            json.dumps({**ev, "hop": "E"}),
        ]
        for line in bad_lines:
            with self.subTest(line=line[:60]):
                self.assertIsNone(parse_chain_event_line(line))
        self.assertIsNone(parse_chain_event_line("null"))

    def test_runtime_metadata_uses_chain_node_marker(self):
        with patch("pqcutover.chain.runtime_metadata") as meta, patch(
            "pqcutover.chain.run_cmd"
        ) as run_cmd:
            meta.return_value = {"openssl_version": "OpenSSL 3.5.6", "platform": "linux/aarch64"}
            run_cmd.return_value = type("R", (), {"returncode": 0, "stdout": CHAIN_PIN + "\n"})()
            runtime = chain_runtime_metadata()
        self.assertEqual(runtime["chain_node"], CHAIN_PIN)
        self.assertTrue(run_cmd.called)

    def test_ensure_chain_image_returns_false_without_docker(self):
        with patch("pqcutover.chain.shutil.which", return_value=None):
            ok, detail = ensure_chain_image()
        self.assertFalse(ok)
        self.assertIn("docker CLI", detail)


class ChainClassificationTests(unittest.TestCase):
    def test_all_hybrid_three_hop_is_verified(self):
        report = report_for("chain3-hybrid")
        self.assertEqual(report["policy_result"], "VERIFIED_HYBRID")
        self.assertTrue(report["fixture_match"])
        self.assertEqual(report["reasons"], [])
        self.assertEqual(report["transport_status"], "ok")
        self.assertEqual(report["hop_count"], 3)
        self.assertEqual(report["nodes"], ["client", "edge", "gateway1", "backend"])
        self.assertEqual(len(report["hops"]), 3)
        expected_sources = ["client+edge", "edge+gateway1", "gateway1+backend"]
        for hop, source in zip(report["hops"], expected_sources):
            self.assertEqual(hop["evidence_status"], "observed")
            self.assertEqual(hop["group"], "X25519MLKEM768")
            self.assertEqual(hop["tls_version"], "TLSv1.3")
            self.assertEqual(hop["evidence_source"], source)
            self.assertEqual(len(hop["observation_ids"]), 2)
            self.assertEqual(len(set(hop["observation_ids"])), 2)
        self.assertTrue(check_policy(report, require_hybrid=True)[0])

    def test_all_hybrid_four_hop_is_verified(self):
        report = report_for("chain4-hybrid")
        self.assertEqual(report["policy_result"], "VERIFIED_HYBRID")
        self.assertTrue(report["fixture_match"])
        self.assertEqual(report["hop_count"], 4)
        self.assertEqual(len(report["hops"]), 4)
        self.assertEqual(
            [(h["id"], h["from"], h["to"]) for h in report["hops"]],
            [
                ("A", "client", "edge"),
                ("B", "edge", "gateway1"),
                ("C", "gateway1", "gateway2"),
                ("D", "gateway2", "backend"),
            ],
        )
        for hop in report["hops"]:
            self.assertEqual(hop["evidence_status"], "observed")
            self.assertEqual(hop["group"], "X25519MLKEM768")
            self.assertEqual(len(hop["observation_ids"]), 2)
        self.assertTrue(check_policy(report, require_hybrid=True)[0])

    def test_classical_middle_hop_is_not_ready_three_and_four(self):
        for name, expected_hop in (
            ("chain3-classical-middle", "B"),
            ("chain4-classical-middle", "C"),
        ):
            with self.subTest(case=name):
                report = report_for(name)
                self.assertEqual(report["policy_result"], "NOT_READY")
                self.assertTrue(report["fixture_match"])
                self.assertEqual(len(report["hops"]), report["hop_count"])
                by_id = {h["id"]: h for h in report["hops"]}
                for hop in report["hops"]:
                    self.assertEqual(hop["evidence_status"], "observed")
                    expected_group = (
                        "X25519" if hop["id"] == expected_hop else "X25519MLKEM768"
                    )
                    self.assertEqual(hop["group"], expected_group)
                self.assertEqual(
                    [h["id"] for h in report["hops"] if h["group"] == "X25519"],
                    [expected_hop],
                )
                ok, message = check_policy(report, require_hybrid=True)
                self.assertFalse(ok)
                self.assertIn(f"hop {expected_hop}", message)
                self.assertTrue(check_policy(report, require_hybrid=False)[0])
                self.assertEqual(by_id[expected_hop]["group"], "X25519")

    def test_classical_first_hop_is_not_ready(self):
        report = report_for("chain3-classical-first")
        self.assertEqual(report["policy_result"], "NOT_READY")
        self.assertTrue(report["fixture_match"])
        self.assertEqual(
            [h["group"] for h in report["hops"]],
            ["X25519", "X25519MLKEM768", "X25519MLKEM768"],
        )
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_unobserved_middle_hop_is_unknown(self):
        report = report_for("chain3-unobserved-middle")
        self.assertEqual(report["policy_result"], "UNKNOWN")
        self.assertTrue(report["fixture_match"])
        self.assertEqual(report["reasons"], ["hop_b_observation_missing"])
        by_id = {h["id"]: h for h in report["hops"]}
        self.assertEqual(by_id["A"]["evidence_status"], "observed")
        self.assertEqual(by_id["C"]["evidence_status"], "observed")
        self.assertEqual(by_id["B"]["evidence_status"], "missing")
        self.assertIsNone(by_id["B"]["group"])
        self.assertEqual(by_id["B"]["observation_ids"], [])
        self.assertFalse(check_policy(report, require_hybrid=True)[0])
        self.assertTrue(check_policy(report, require_hybrid=False)[0])

    def test_partial_middle_evidence_is_unknown_not_verified(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case, skip_sides={("B", "gateway1")})
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "UNKNOWN")
        self.assertFalse(report["fixture_match"])
        self.assertIn("hop_b_partial_observation", report["reasons"])
        hop_b = {h["id"]: h for h in report["hops"]}["B"]
        self.assertEqual(hop_b["evidence_status"], "partial")
        self.assertEqual(hop_b["evidence_source"], "edge")
        self.assertEqual(hop_b["group"], "X25519MLKEM768")
        self.assertEqual(len(hop_b["observation_ids"]), 1)
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_missing_whole_hop_is_unknown_and_not_verified(self):
        case = CASES["chain3-hybrid"]
        events = [e for e in events_for(case) if e["hop"] != "C"]
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "UNKNOWN")
        self.assertFalse(report["fixture_match"])
        self.assertIn("hop_c_observation_missing", report["reasons"])
        hop_c = {h["id"]: h for h in report["hops"]}["C"]
        self.assertEqual(hop_c["evidence_status"], "missing")
        self.assertIsNone(hop_c["group"])

    def test_contradictory_sides_are_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        for ev in events:
            if ev["hop"] == "B" and ev["side"] == "gateway1":
                ev["group"] = "X25519"
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertFalse(report["fixture_match"])
        self.assertIn("contradictory_observation_hop_B", report["reasons"])
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_contradictory_tls_version_is_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        for ev in events:
            if ev["hop"] == "C" and ev["side"] == "backend":
                ev["tls_version"] = "TLSv1.2"
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("contradictory_observation_hop_C", report["reasons"])
        self.assertIn("unexpected_tls_version_hop_C", report["reasons"])

    def test_duplicate_side_observation_is_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        dup = next(e for e in events if e["hop"] == "B" and e["side"] == "gateway1")
        events.append({**dup, "observation_id": str(uuid.uuid4())})
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_hop_B_gateway1", report["reasons"])
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_duplicate_observation_id_is_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        dup = events[0]["observation_id"]
        events[1]["observation_id"] = dup
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_id", report["reasons"])

    def test_mismatched_and_malformed_request_id_are_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        events[0]["request_id"] = OTHER_RID
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("mismatched_request_id", report["reasons"])
        events = events_for(case)
        events[0]["request_id"] = "not-a-uuid"
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("malformed_event", report["reasons"])
        events = events_for(case)
        events[0]["observation_id"] = "not-a-uuid"
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("malformed_event", report["reasons"])

    def test_malformed_and_wrong_side_events_are_error(self):
        case = CASES["chain3-hybrid"]
        base = events_for(case)
        mutations = [
            ({"side": "backend"}, "malformed_observation_side_A_backend"),
            ({"hop": "D"}, "malformed_observation_hop_D"),
            ({"from": "gateway1"}, "mismatched_hop_endpoints_A"),
            ({"tls_version": ""}, "malformed_event"),
            ({"group": ""}, "malformed_event"),
        ]
        for changes, needle in mutations:
            with self.subTest(changes=changes):
                events = [dict(e) for e in base]
                events[0].update(changes)
                report = report_for("chain3-hybrid", events=events)
                self.assertEqual(report["policy_result"], "ERROR")
                self.assertFalse(report["fixture_match"])
                self.assertIn(needle, report["reasons"])
                self.assertNotEqual(report["policy_result"], "VERIFIED_HYBRID")

    def test_extra_hop_evidence_is_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        events.append(
            obs_event("D", "gateway2", "gateway2", "backend")
        )
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("malformed_observation_hop_D", report["reasons"])
        self.assertFalse(report["fixture_match"])

    def test_unknown_group_and_wrong_tls_version_are_error(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case, group_overrides={"B": "P-256"})
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("unknown_group_hop_B", report["reasons"])
        self.assertFalse(report["fixture_match"])
        events = events_for(case)
        for ev in events:
            if ev["hop"] == "C":
                ev["tls_version"] = "TLSv1.2"
        report = report_for("chain3-hybrid", events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("unexpected_tls_version_hop_C", report["reasons"])

    def test_openssl_raw_classical_name_is_canonicalized(self):
        case = CASES["chain3-classical-middle"]
        events = events_for(case, group_overrides={"B": "x25519"})
        report = report_for("chain3-classical-middle", events=events)
        self.assertEqual(report["policy_result"], "NOT_READY")
        self.assertTrue(report["fixture_match"])
        hop_b = {h["id"]: h for h in report["hops"]}["B"]
        self.assertEqual(hop_b["group"], "X25519")
        self.assertEqual(report["reasons"], [])

    def test_transport_error_fails_closed(self):
        case = CASES["chain3-hybrid"]
        events = events_for(case)
        events = [e for e in events if e["hop"] == "A"]
        events.append(
            err_event(
                "edge",
                "B",
                "edge",
                "gateway1",
                "upstream_handshake",
                "handshake_failed",
            )
        )
        report = report_for("chain3-hybrid", events=events, exit_code=1)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertEqual(report["transport_status"], "failed")
        self.assertFalse(report["fixture_match"])
        self.assertIn(
            "transport_edge_upstream_handshake_handshake_failed", report["reasons"]
        )
        self.assertIn("client_exit_1", report["reasons"])
        self.assertIn("hop_b_observation_missing", report["reasons"])
        self.assertIn("hop_c_observation_missing", report["reasons"])
        self.assertFalse(check_policy(report, require_hybrid=True)[0])
        self.assertFalse(check_policy(report, require_hybrid=False)[0])

    def test_malformed_transport_error_events_fail_closed(self):
        case = CASES["chain3-hybrid"]
        base = events_for(case)
        bad_events = [
            (
                err_event("edge", "B", "edge", "gateway1", "upstream_handshake", "x", rid=None),
                "malformed_transport_error_request_id",
            ),
            (
                err_event("edge", "B", "edge", "gateway1", "upstream_handshake", "x", rid=OTHER_RID),
                "mismatched_request_id",
            ),
            (
                err_event("edge", "D", "edge", "gateway1", "upstream_handshake", "x"),
                "malformed_transport_error_hop_D",
            ),
            (
                err_event("edge", None, "edge", "gateway1", "upstream_handshake", "x"),
                "malformed_transport_error_hop_None",
            ),
            (
                err_event("bogus", "B", "edge", "gateway1", "upstream_handshake", "x"),
                "malformed_event",
            ),
            (
                err_event("edge", "B", "edge", "gateway1", "", "x"),
                "malformed_event",
            ),
        ]
        for bad, needle in bad_events:
            with self.subTest(needle=needle):
                report = report_for("chain3-hybrid", events=base + [bad])
                self.assertEqual(report["policy_result"], "ERROR")
                self.assertFalse(report["fixture_match"])
                self.assertIn(needle, report["reasons"])
                self.assertNotEqual(report["policy_result"], "VERIFIED_HYBRID")

    def test_runner_extra_reasons_and_exit_code_fail_closed(self):
        report = report_for("chain3-hybrid", extra_reasons=["teardown_failed"])
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertFalse(report["fixture_match"])
        self.assertIn("teardown_failed", report["reasons"])
        report = report_for("chain3-hybrid", exit_code=2)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("client_exit_2", report["reasons"])
        self.assertFalse(report["fixture_match"])

    def test_fixture_match_compares_each_hop_not_just_result(self):
        # Expected result NOT_READY, but actual has classical on hop A instead
        # of hop B: result matches, per-hop evidence does not.
        case = CASES["chain3-classical-middle"]
        events = events_for(case, group_overrides={"A": "X25519", "B": "X25519MLKEM768"})
        report = report_for("chain3-classical-middle", events=events)
        self.assertEqual(report["policy_result"], "NOT_READY")
        self.assertFalse(report["fixture_match"])
        # All-hybrid actual for a classical fixture is verified but mismatched.
        events = events_for(case, group_overrides={"B": "X25519MLKEM768"})
        report = report_for("chain3-classical-middle", events=events)
        self.assertEqual(report["policy_result"], "VERIFIED_HYBRID")
        self.assertFalse(report["fixture_match"])
        # Policy check rejects a fixture mismatch even when observed hybrid.
        self.assertFalse(check_policy(report, require_hybrid=True)[0])

    def test_policy_check_cli_accepts_chain_matrix(self):
        matrix = {
            "cases": [
                report_for("chain3-hybrid"),
                report_for("chain3-classical-middle"),
                report_for("chain3-unobserved-middle"),
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chains.json"
            path.write_text(json.dumps(matrix), encoding="utf-8")
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = main(
                    [
                        "check",
                        "--report",
                        str(path),
                        "--scenario",
                        "chain3-hybrid",
                        "--require-hybrid",
                    ]
                )
            self.assertEqual(rc, 0, out.getvalue() + err.getvalue())
            self.assertIn("PASS", out.getvalue())
            for name in ("chain3-classical-middle", "chain3-unobserved-middle"):
                with self.subTest(name=name):
                    out, err = StringIO(), StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        rc = main(
                            [
                                "check",
                                "--report",
                                str(path),
                                "--scenario",
                                name,
                                "--require-hybrid",
                            ]
                        )
                    self.assertNotEqual(rc, 0)
                    self.assertIn("FAIL", err.getvalue())

    def test_policy_check_rejects_error_chain(self):
        report = report_for("chain3-hybrid", extra_reasons=["teardown_failed"])
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertFalse(check_policy(report, require_hybrid=True)[0])
        self.assertFalse(check_policy(report, require_hybrid=False)[0])

    def test_table_and_markdown_report_every_hop(self):
        matrix = {
            "schema_version": 1,
            "kind": "pqcutover.chain.matrix.v1",
            "run_id": RUN,
            "generated_at": "2026-12-29T00:00:00Z",
            "runtime": RUNTIME,
            "fixture": {"topologies": TOPOLOGIES},
            "cases": [report_for(name) for name in CASES],
        }
        table = format_chain_table(matrix)
        for name in CASES:
            self.assertIn(name, table)
        self.assertIn("UNKNOWN (missing)", table)
        self.assertIn("NOT_READY", table)
        self.assertIn("VERIFIED_HYBRID", table)
        markdown = render_chain_markdown(matrix)
        for needle in (
            "three-hop",
            "four-hop",
            "client -> edge -> gateway1 -> backend",
            "client -> edge -> gateway1 -> gateway2 -> backend",
            "Hop A",
            "Hop B",
            "Hop C",
            "Hop D",
            "UNKNOWN (missing)",
            "hop_b_observation_missing",
            "reports/chain-evidence/",
            CHAIN_PIN,
            "X25519MLKEM768",
        ):
            self.assertIn(needle, markdown)
        for name in CASES:
            self.assertIn(name, markdown)


if __name__ == "__main__":
    unittest.main()
