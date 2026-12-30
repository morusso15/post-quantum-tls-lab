import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from pqcutover.gate import REPORT_SPECS, SPEC_BY_NAME, policy_problems
from pqcutover.proxy import (
    NGINX_EXPECTED_VERSION,
    NGINX_VERSION_PIN,
    PROXY_CASE_NAMES,
    PROXY_SCHEMA,
    load_proxy_fixture,
    parse_proxy_events,
    parse_proxy_log_line,
    proxy_event_from_log,
    validate_proxy_runtime,
)
from pqcutover.report import build_report, canonical_group
from pqcutover.runner import ROOT, RunnerError

RID = "11111111-1111-4111-8111-111111111111"
RUN = "22222222-2222-4222-8222-222222222222"
DIGEST = "sha256:" + "a" * 64
RUNTIME = {
    "openssl_version": "OpenSSL 3.5.6 7 Apr 2026",
    "platform": "linux/aarch64",
    "image_architecture": "arm64",
    "build_identity": DIGEST,
    "git_commit": "abc1234",
    "nginx_version": NGINX_EXPECTED_VERSION,
    "nginx_openssl": "3.5.6",
    "proxy_image_digest": DIGEST,
}
FIXTURE = load_proxy_fixture()


def obs(hop, side, from_node, to_node, group, rid=RID, oid=None):
    return {
        "schema": "pqcutover.event.v1",
        "event_type": "hop_observation",
        "hop": hop,
        "side": side,
        "from": from_node,
        "to": to_node,
        "request_id": rid,
        "observation_id": oid or str(uuid.uuid4()),
        "tls_version": "TLSv1.3",
        "group": group,
        "observed_at": "2026-12-30T00:00:00Z",
    }


def events_for(case):
    env = case["env"]
    events = [
        obs("A", "client", "client", "edge", env["PQ_CLIENT_GROUPS"]),
        obs("A", "edge", "client", "edge", env["PQ_EDGE_HOP_A_GROUPS"]),
    ]
    if env["PQ_BACKEND_SUPPRESS"] != "1":
        events.append(obs("B", "backend", "edge", "backend", env["PQ_BACKEND_GROUPS"]))
    return events


def report_for(name, events=None, exit_code=0):
    case = FIXTURE[name]
    return build_report(
        scenario=name,
        fixture_expected=case["expected"],
        events=events_for(case) if events is None else events,
        request_id=RID,
        run_id=RUN,
        client_exit_code=exit_code,
        runtime=RUNTIME,
    )


class ProxyFixtureTests(unittest.TestCase):
    def test_fixture_has_five_cases_with_hybrid_classical_and_unobserved(self):
        self.assertEqual(tuple(FIXTURE), PROXY_CASE_NAMES)
        self.assertEqual(
            FIXTURE["proxy-hybrid-hybrid"]["expected"],
            {
                "hop_a": "X25519MLKEM768",
                "hop_b": "X25519MLKEM768",
                "result": "VERIFIED_HYBRID",
            },
        )
        self.assertEqual(
            FIXTURE["proxy-hybrid-classical"]["expected"]["result"], "NOT_READY"
        )
        self.assertEqual(
            FIXTURE["proxy-classical-hybrid"]["expected"]["result"], "NOT_READY"
        )
        self.assertEqual(
            FIXTURE["proxy-classical-classical"]["expected"]["result"], "NOT_READY"
        )
        self.assertEqual(
            FIXTURE["proxy-hybrid-unobserved"]["expected"],
            {
                "hop_a": "X25519MLKEM768",
                "hop_b": "omitted",
                "result": "UNKNOWN",
            },
        )

    def test_loader_rejects_missing_or_invalid_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "proxy.json"
            path.write_text(json.dumps({"schema_version": 1, "cases": {}}))
            with patch("pqcutover.proxy.PROXY_FIXTURE", path):
                with self.assertRaises(RunnerError):
                    load_proxy_fixture()
            data = json.loads((ROOT / "fixtures" / "proxy.json").read_text())
            data["cases"]["proxy-hybrid-hybrid"]["expected"]["result"] = "MAYBE"
            path.write_text(json.dumps(data))
            with patch("pqcutover.proxy.PROXY_FIXTURE", path):
                with self.assertRaises(RunnerError):
                    load_proxy_fixture()
            path.write_text("{bad")
            with patch("pqcutover.proxy.PROXY_FIXTURE", path):
                with self.assertRaises(RunnerError):
                    load_proxy_fixture()


class ProxyBuildPinTests(unittest.TestCase):
    def test_proxy_dockerfile_pins_nginx_and_openssl(self):
        text = (ROOT / "Dockerfile.proxy").read_text(encoding="utf-8")
        self.assertIn(f"ARG NGINX_VERSION={NGINX_VERSION_PIN}", text)
        self.assertIn(
            "ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039", text
        )
        self.assertIn("--with-http_ssl_module", text)
        self.assertIn("-I/opt/openssl/include", text)
        self.assertIn("-L/opt/openssl/lib", text)
        self.assertIn("libpcre2-8-0", text)
        self.assertIn("USER pquser", text)
        self.assertIn("nginx-proxy-entrypoint.sh", text)

    def test_proxy_entrypoint_logs_group_and_verifies_upstream(self):
        text = (ROOT / "scripts" / "nginx-proxy-entrypoint.sh").read_text()
        self.assertIn("ssl_ecdh_curve ${IN_GROUPS};", text)
        self.assertIn('"group":"\\$ssl_curve"', text)
        self.assertIn("proxy_ssl_conf_command Groups ${UPSTREAM_GROUPS};", text)
        self.assertIn("proxy_ssl_verify on;", text)
        self.assertIn("proxy_ssl_trusted_certificate ${UPSTREAM_CA};", text)
        self.assertIn("proxy_ssl_session_reuse off;", text)
        self.assertIn("ssl_session_tickets off;", text)
        self.assertIn("ssl_protocols TLSv1.3;", text)
        self.assertIn('return 200 "PQPROBE \\$http_x_request_id";', text)
        self.assertIn("access_log off;", text)

    def test_proxy_compose_is_isolated_and_has_no_published_ports(self):
        text = (ROOT / "compose.proxy.yaml").read_text(encoding="utf-8")
        self.assertIn("image: pqcutover-proxy:local", text)
        self.assertIn("image: pqcutover:local", text)
        self.assertIn("internal: true", text)
        self.assertIn("read_only: true", text)
        self.assertIn("cap_drop: [\"ALL\"]", text)
        self.assertIn("no-new-privileges:true", text)
        self.assertNotIn("ports:", text)
        self.assertNotIn("privileged:", text)
        self.assertNotIn("network_mode: host", text)
        self.assertNotIn("docker.sock", text)


class ProxyLogParserTests(unittest.TestCase):
    def test_valid_edge_and_backend_lines(self):
        edge = (
            'PQPROXY {"role":"edge","request_id":"%s","tls_version":"TLSv1.3",'
            '"group":"X25519MLKEM768","status":"200"}' % RID
        )
        backend = (
            'PQPROXY {"role":"backend","request_id":"%s","tls_version":"TLSv1.3",'
            '"group":"X25519","status":"200"}' % RID
        )
        parsed_edge = parse_proxy_log_line(edge)
        parsed_backend = parse_proxy_log_line(backend)
        self.assertEqual(parsed_edge["role"], "edge")
        self.assertEqual(parsed_backend["group"], "X25519")
        edge_ev = proxy_event_from_log(parsed_edge)
        backend_ev = proxy_event_from_log(parsed_backend)
        self.assertEqual(
            (edge_ev["event_type"], edge_ev["hop"], edge_ev["side"]),
            ("hop_observation", "A", "edge"),
        )
        self.assertEqual(
            (backend_ev["hop"], backend_ev["side"], backend_ev["from"], backend_ev["to"]),
            ("B", "backend", "edge", "backend"),
        )
        self.assertEqual(edge_ev["request_id"], RID)
        self.assertEqual(edge_ev["tls_version"], "TLSv1.3")

    def test_noise_and_bad_fields_rejected(self):
        bad = [
            "nginx: configuration file test is successful",
            "",
            "PQPROXY not-json",
            'PQPROXY {"role":"client","request_id":"%s","tls_version":"TLSv1.3",'
            '"group":"X25519","status":"200"}' % RID,
            'PQPROXY {"role":"edge","request_id":"nope","tls_version":"TLSv1.3",'
            '"group":"X25519","status":"200"}',
            'PQPROXY {"role":"edge","request_id":"%s","tls_version":"","group":"X25519",'
            '"status":"200"}' % RID,
            'PQPROXY {"role":"edge","request_id":"%s","tls_version":"TLSv1.3",'
            '"group":"","status":"200"}' % RID,
            'PQPROXY {"role":"edge","request_id":"%s","tls_version":"TLSv1.3",'
            '"group":"X25519","status":"ok"}' % RID,
        ]
        for line in bad:
            self.assertIsNone(parse_proxy_log_line(line), line)
        self.assertEqual(parse_proxy_events("\n".join(bad)), [])


class ProxyRuntimeTests(unittest.TestCase):
    def test_runtime_pins_accept_good_metadata(self):
        self.assertEqual(validate_proxy_runtime(RUNTIME), [])

    def test_runtime_pins_reject_wrong_versions_and_digests(self):
        for key, bad in (
            ("openssl_version", "OpenSSL 3.4.0"),
            ("platform", "darwin/arm64"),
            ("image_architecture", ""),
            ("build_identity", "not-a-digest"),
            ("nginx_version", "nginx/1.28.0"),
            ("nginx_openssl", "3.4.0"),
            ("proxy_image_digest", None),
            ("git_commit", "xyz"),
        ):
            runtime = dict(RUNTIME)
            runtime[key] = bad
            with self.subTest(key=key):
                problems = validate_proxy_runtime(runtime)
                self.assertTrue(problems, key)


class ProxyClassificationTests(unittest.TestCase):
    def test_all_fixture_cases_match_expected_results(self):
        for name, case in FIXTURE.items():
            with self.subTest(name=name):
                report = report_for(name)
                self.assertEqual(
                    report["policy_result"], case["expected"]["result"], report["reasons"]
                )
                self.assertTrue(report["fixture_match"], report["reasons"])
                self.assertEqual(report["transport_status"], "ok")
                hops = {h["id"]: h for h in report["hops"]}
                if case["expected"]["hop_b"] == "omitted":
                    self.assertEqual(hops["B"]["evidence_status"], "missing")
                    self.assertEqual(report["reasons"], ["hop_b_observation_missing"])
                else:
                    self.assertEqual(hops["B"]["evidence_status"], "observed")
                    self.assertEqual(
                        canonical_group(hops["B"]["group"]),
                        case["expected"]["hop_b"],
                    )
                self.assertEqual(hops["A"]["evidence_sources"], ["client", "edge"])

    def test_contradictory_proxy_and_client_group_is_error(self):
        case = FIXTURE["proxy-hybrid-hybrid"]
        events = events_for(case)
        events[1]["group"] = "X25519"
        report = report_for(case["name"], events=events, exit_code=1)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("contradictory_observation_hop_A", report["reasons"])

    def test_missing_hop_b_log_stays_unknown_not_verified(self):
        case = FIXTURE["proxy-hybrid-hybrid"]
        events = [ev for ev in events_for(case) if ev["hop"] == "A"]
        report = report_for(case["name"], events=events)
        self.assertEqual(report["policy_result"], "UNKNOWN")
        self.assertFalse(report["fixture_match"])
        self.assertIn("hop_b_observation_missing", report["reasons"])

    def test_missing_all_hop_a_observations_is_unknown_not_error(self):
        case = FIXTURE["proxy-hybrid-hybrid"]
        events = [ev for ev in events_for(case) if ev["hop"] == "B"]
        report = report_for(case["name"], events=events)
        self.assertEqual(report["policy_result"], "UNKNOWN")
        self.assertIn("hop_a_observation_missing", report["reasons"])

    def test_unknown_group_and_wrong_request_id_are_error(self):
        case = FIXTURE["proxy-hybrid-hybrid"]
        events = events_for(case)
        events[2]["group"] = "0x11ec"
        report = report_for(case["name"], events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("unknown_group_hop_B", report["reasons"])

        events = events_for(case)
        events[2]["request_id"] = "99999999-9999-4999-8999-999999999999"
        report = report_for(case["name"], events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("mismatched_request_id", report["reasons"])

    def test_duplicate_backend_log_is_error(self):
        case = FIXTURE["proxy-hybrid-hybrid"]
        events = events_for(case)
        events.append(dict(events[2], observation_id=str(uuid.uuid4())))
        report = report_for(case["name"], events=events)
        self.assertEqual(report["policy_result"], "ERROR")
        self.assertIn("duplicate_observation_hop_B_backend", report["reasons"])


class ProxyGatePolicyTests(unittest.TestCase):
    def matrix_doc(self, cases=None):
        if cases is None:
            cases = [report_for(name) for name in PROXY_CASE_NAMES]
        return {
            "schema_version": 1,
            "kind": PROXY_SCHEMA,
            "run_id": RUN,
            "generated_at": "2026-12-30T00:00:00Z",
            "runtime": RUNTIME,
            "cases": cases,
        }

    def test_gate_policy_accepts_proxy_matrix(self):
        spec = SPEC_BY_NAME["proxy"]
        self.assertEqual(spec["expected_cases"], 5)
        self.assertIn("proxy", [s["name"] for s in REPORT_SPECS])
        self.assertEqual(policy_problems(spec, self.matrix_doc()), [])

    def test_gate_policy_rejects_report_without_proxy_log_evidence(self):
        cases = [report_for(name) for name in PROXY_CASE_NAMES]
        cases[0]["hops"][0]["evidence_sources"] = ["client"]
        problems = policy_problems(SPEC_BY_NAME["proxy"], self.matrix_doc(cases))
        self.assertTrue(
            any("no edge log observation" in p for p in problems), problems
        )

    def test_gate_policy_rejects_changed_observation(self):
        cases = [report_for(name) for name in PROXY_CASE_NAMES]
        cases[0]["hops"][1]["group"] = "X25519"
        problems = policy_problems(SPEC_BY_NAME["proxy"], self.matrix_doc(cases))
        self.assertTrue(
            any("observation does not match" in p for p in problems), problems
        )


if __name__ == "__main__":
    unittest.main()
