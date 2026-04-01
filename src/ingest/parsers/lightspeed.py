from __future__ import annotations

from typing import Any

from .base import ParseResult, pick_first


def parse(record: dict[str, Any]) -> ParseResult:
    url_or_domain = pick_first(record, "url", "URL", "domain", "Domain")
    action = pick_first(record, "action", "Action", "decision", "Decision") or "unknown"
    reason_codes: list[str] = []
    if url_or_domain is not None:
        reason_codes.append("parser.lightspeed.url_or_domain.found")
    if pick_first(record, "timestamp", "Timestamp", "time", "event_time") is not None:
        reason_codes.append("parser.lightspeed.timestamp.found")

    data = {
        "timestamp": pick_first(record, "timestamp", "Timestamp", "time", "event_time"),
        "event_type": pick_first(record, "event_type", "type", "Type") or "web",
        "severity": pick_first(record, "severity", "Severity"),
        "action": action,
        "user": pick_first(record, "user", "User", "student", "Student"),
        "device": pick_first(record, "device", "Device", "device_name"),
        "src_ip": pick_first(record, "ip", "IP", "src_ip"),
        "dst_ip": None,
        "message": pick_first(record, "message", "Message") or f"Lightspeed {action}: {url_or_domain or 'n/a'}",
        "event_id": pick_first(record, "event_id", "EventId", "id", "Id"),
    }
    return ParseResult(
        data=data,
        parser_id="lightspeed_parser_v1",
        confidence=0.85 if reason_codes else 0.65,
        reason_codes=reason_codes,
    )
