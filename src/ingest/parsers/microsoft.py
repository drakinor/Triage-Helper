from __future__ import annotations

from typing import Any

from .base import ParseResult, pick_first


def parse(record: dict[str, Any]) -> ParseResult:
    reason_codes: list[str] = []
    if pick_first(record, "CreationTime", "TimeGenerated", "timestamp", "event_time") is not None:
        reason_codes.append("parser.microsoft.timestamp.found")
    if pick_first(record, "Operation", "ActivityDisplayName", "event_type") is not None:
        reason_codes.append("parser.microsoft.event_type.found")

    data = {
        "timestamp": pick_first(record, "CreationTime", "TimeGenerated", "timestamp", "event_time"),
        "event_type": pick_first(record, "Operation", "ActivityDisplayName", "event_type") or "audit",
        "severity": pick_first(record, "Level", "Severity", "riskLevelAggregated"),
        "action": pick_first(record, "ResultStatus", "Result", "action") or "unknown",
        "user": pick_first(record, "UserId", "UserPrincipalName", "user"),
        "device": pick_first(record, "DeviceName", "DeviceId", "device"),
        "src_ip": pick_first(record, "ClientIP", "IPAddress", "IpAddress", "src_ip"),
        "dst_ip": pick_first(record, "ResourceIpAddress", "dst_ip"),
        "message": pick_first(record, "Activity", "Message", "message") or "Microsoft event",
        "event_id": pick_first(record, "Id", "CorrelationId", "event_id"),
    }
    return ParseResult(
        data=data,
        parser_id="microsoft_parser_v1",
        confidence=0.9 if reason_codes else 0.7,
        reason_codes=reason_codes,
    )
