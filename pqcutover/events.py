"""Parsing and sanitizing of structured JSONL evidence events."""

import json
import re
from typing import Any, Dict, List, Optional

EVENT_SCHEMA = "pqcutover.event.v1"
EVENT_TYPES = {"hop_observation", "transport_error", "edge_reject"}
SIDES = {"client", "edge", "backend"}
HOPS = {"A", "B"}

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_ALLOWED_FIELDS = {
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
    "session_reused",
    "stage",
    "reason",
    "observed_at",
}


def is_uuid(value: Any) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.match(value))


def parse_event_line(line: str) -> Optional[Dict[str, Any]]:
    """Return a validated event dict, or None for non-event/malformed lines."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("schema") != EVENT_SCHEMA:
        return None
    if obj.get("event_type") not in EVENT_TYPES:
        return None
    if obj.get("side") not in SIDES:
        return None
    if obj.get("hop") is not None and obj.get("hop") not in HOPS:
        return None
    if "session_reused" in obj and not isinstance(obj.get("session_reused"), bool):
        return None
    return obj


def parse_event_lines(lines: List[str]) -> List[Dict[str, Any]]:
    events = []
    for line in lines:
        ev = parse_event_line(line)
        if ev is not None:
            events.append(ev)
    return events


def sanitize_event(ev: Dict[str, Any]) -> Dict[str, Any]:
    """Keep only schema fields; never keep arbitrary payload or key material."""
    return {k: ev[k] for k in _ALLOWED_FIELDS if k in ev}
