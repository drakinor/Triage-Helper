from __future__ import annotations

from typing import Any

VALID_SEVERITY = {"low", "medium", "high", "critical"}
VALID_PARSE_STATUS = {"ok", "partial", "failed"}


def validate_event(event: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    if not event.get("schema_version"):
        errors.append("missing_schema_version")
    if not event.get("file_sha256"):
        errors.append("missing_file_sha256")
    if event.get("row_index") is None:
        errors.append("missing_row_index")
    if not event.get("parser_id"):
        errors.append("missing_parser_id")
    if not event.get("detection_reason"):
        errors.append("missing_detection_reason")

    if not event.get("event_time_utc"):
        errors.append("missing_event_time_utc")
    if not event.get("timestamp_parse_method"):
        errors.append("missing_timestamp_parse_method")
    if event.get("severity") not in VALID_SEVERITY:
        errors.append("invalid_severity")
    if not event.get("vendor"):
        errors.append("missing_vendor")
    if not event.get("message"):
        errors.append("missing_message")
    if not isinstance(event.get("vendor_fields"), dict):
        errors.append("invalid_vendor_fields")

    parse_status = event.get("parse_status")
    if parse_status not in VALID_PARSE_STATUS:
        errors.append("invalid_parse_status")

    confidence = event.get("parser_confidence")
    if not isinstance(confidence, (float, int)):
        errors.append("invalid_parser_confidence_type")
    elif confidence < 0.0 or confidence > 1.0:
        errors.append("invalid_parser_confidence_range")

    reason_codes = event.get("reason_codes")
    if not isinstance(reason_codes, list):
        errors.append("invalid_reason_codes")
    elif parse_status in {"partial", "failed"} and len(reason_codes) == 0:
        errors.append("missing_reason_codes_for_non_ok")

    return errors
