import json
import unittest

from pqcutover.events import parse_event_line, parse_event_lines, sanitize_event


class EventParsingTests(unittest.TestCase):
    def test_valid_event_parsed(self):
        line = json.dumps({
            "schema": "pqcutover.event.v1",
            "event_type": "hop_observation",
            "hop": "A",
            "side": "client",
            "group": "X25519MLKEM768",
            "tls_version": "TLSv1.3",
        })
        ev = parse_event_line(line)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["group"], "X25519MLKEM768")

    def test_non_json_and_noise_ignored(self):
        self.assertIsNone(parse_event_line("container started"))
        self.assertIsNone(parse_event_line("{not json"))
        self.assertIsNone(parse_event_line(""))

    def test_wrong_schema_or_type_ignored(self):
        bad_schema = json.dumps({"schema": "other", "event_type": "hop_observation", "side": "client"})
        bad_type = json.dumps({"schema": "pqcutover.event.v1", "event_type": "bogus", "side": "client"})
        bad_side = json.dumps({"schema": "pqcutover.event.v1", "event_type": "hop_observation", "side": "x"})
        self.assertIsNone(parse_event_line(bad_schema))
        self.assertIsNone(parse_event_line(bad_type))
        self.assertIsNone(parse_event_line(bad_side))

    def test_parse_multiple_lines(self):
        good = json.dumps({
            "schema": "pqcutover.event.v1",
            "event_type": "transport_error",
            "side": "client",
            "stage": "handshake",
            "reason": "handshake_failed",
        })
        events = parse_event_lines([good, "noise"])
        self.assertEqual(len(events), 1)

    def test_session_reused_is_optional_boolean(self):
        base = {
            "schema": "pqcutover.event.v1",
            "event_type": "hop_observation",
            "hop": "A",
            "side": "client",
            "group": "X25519MLKEM768",
        }
        self.assertIsNone(parse_event_line(json.dumps({**base, "session_reused": "true"})))
        ev = parse_event_line(json.dumps({**base, "session_reused": True}))
        self.assertIsNotNone(ev)
        self.assertTrue(ev["session_reused"])
        self.assertTrue(sanitize_event(ev)["session_reused"])
        old = parse_event_line(json.dumps(base))
        self.assertNotIn("session_reused", sanitize_event(old))

    def test_sanitize_drops_extra_fields(self):
        ev = {
            "schema": "pqcutover.event.v1",
            "event_type": "hop_observation",
            "side": "client",
            "group": "X25519",
            "secret_key": "should-not-persist",
            "raw_body": "PQPROBE ...",
        }
        clean = sanitize_event(ev)
        self.assertNotIn("secret_key", clean)
        self.assertNotIn("raw_body", clean)
        self.assertEqual(clean["group"], "X25519")


if __name__ == "__main__":
    unittest.main()
