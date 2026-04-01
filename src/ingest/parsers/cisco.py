from __future__ import annotations

from typing import Any

from .base import ParseResult, pick_first


def parse(record: dict[str, Any]) -> ParseResult:
    reason_codes: list[str] = []
    if pick_first(record, "timestamp", "Timestamp", "time", "event_time") is not None:
        reason_codes.append("parser.cisco.timestamp.found")
    if pick_first(record, "message", "Message", "syslog_message") is not None:
        reason_codes.append("parser.cisco.message.found")

    data = {
        "timestamp": pick_first(record, "timestamp", "Timestamp", "time", "event_time"),
        "event_type": pick_first(record, "event_type", "EventType", "type") or "network",
        "severity": pick_first(record, "severity", "Severity", "facility_severity", "level"),
        "action": pick_first(record, "action", "Action", "disposition") or "unknown",
        "user": pick_first(record, "user", "identity", "umbrella_identity"),
        "device": pick_first(record, "device", "host", "hostname"),
        "src_ip": pick_first(record, "src_ip", "source_ip", "SrcIP"),
        "dst_ip": pick_first(record, "dst_ip", "destination_ip", "DstIP"),
        "message": pick_first(record, "message", "Message", "syslog_message") or "Cisco event",
        "event_id": pick_first(record, "event_id", "message_id", "asa_code"),
    }
    return ParseResult(
        data=data,
        parser_id="cisco_parser_v1",
        confidence=0.85 if reason_codes else 0.65,
        reason_codes=reason_codes,
    )
