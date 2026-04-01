from __future__ import annotations

from typing import Any

from .schema import SCHEMA_VERSION
from .severity import map_severity
from .time_utils import parse_timestamp_with_provenance

CANONICAL_KEYS = {
    "timestamp",
    "event_type",
    "severity",
    "action",
    "user",
    "device",
    "src_ip",
    "dst_ip",
    "message",
    "event_id",
}


def normalize_event(
    raw_record: dict[str, Any],
    parsed_data: dict[str, Any],
    vendor: str,
    product: str,
    source_timezone: str,
    file_sha256: str,
    filename: str,
    row_index: int,
    detection_reason: str,
    parser_id: str = "unknown_parser",
    parser_confidence: float = 0.5,
    reason_codes: list[str] | None = None,
    parse_status: str = "ok",
    parse_error: str | None = None,
) -> dict[str, Any]:
    ts = parse_timestamp_with_provenance(parsed_data.get("timestamp"), source_timezone)

    vendor_fields = {
        k: v for k, v in raw_record.items() if k not in CANONICAL_KEYS
    }

    normalized = {
        "schema_version": SCHEMA_VERSION,
        "file_sha256": file_sha256,
        "filename": filename,
        "row_index": row_index,
        "event_time_utc": ts["event_time_utc"],
        "vendor": vendor,
        "product": product,
        "detection_reason": detection_reason,
        "parser_id": parser_id,
        "parser_confidence": max(0.0, min(1.0, float(parser_confidence))),
        "reason_codes": reason_codes or [],
        "event_type": str(parsed_data.get("event_type") or "unknown"),
        "severity": map_severity(parsed_data.get("severity")),
        "action": str(parsed_data.get("action") or "unknown"),
        "user": _to_nullable_str(parsed_data.get("user")),
        "device": _to_nullable_str(parsed_data.get("device")),
        "src_ip": _to_nullable_str(parsed_data.get("src_ip")),
        "dst_ip": _to_nullable_str(parsed_data.get("dst_ip")),
        "message": str(parsed_data.get("message") or ""),
        "event_id": _to_nullable_str(parsed_data.get("event_id")),
        "timestamp_original": _to_nullable_str(ts["timestamp_original"]),
        "timestamp_parse_method": str(ts["timestamp_parse_method"]),
        "timestamp_timezone_assumed": _to_nullable_str(ts["timestamp_timezone_assumed"]),
        "vendor_fields": vendor_fields,
        "parse_status": parse_status,
        "parse_error": parse_error,
    }

    return normalized


def _to_nullable_str(value: Any) -> str | None:
    if value in (None, ""):
        return None
    return str(value)
