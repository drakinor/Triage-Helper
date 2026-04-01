from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

SCHEMA_VERSION = "1.1.0"

Severity = Literal["low", "medium", "high", "critical"]
ParseStatus = Literal["ok", "partial", "failed"]


@dataclass(slots=True)
class NormalizedEvent:
    event_time_utc: str
    schema_version: str
    file_sha256: str
    filename: str
    row_index: int
    vendor: str
    product: str
    detection_reason: str
    parser_id: str
    parser_confidence: float
    reason_codes: list[str]
    event_type: str
    severity: Severity
    action: str
    user: str | None
    device: str | None
    src_ip: str | None
    dst_ip: str | None
    message: str
    event_id: str | None
    timestamp_original: str | None
    timestamp_parse_method: str
    timestamp_timezone_assumed: str | None
    vendor_fields: dict[str, Any]
    parse_status: ParseStatus
    parse_error: str | None = None
