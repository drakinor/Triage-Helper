from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo


def parse_to_utc_iso(value: object, source_timezone: str) -> str:
    parsed = parse_timestamp_with_provenance(value, source_timezone)
    return parsed["event_time_utc"]


def parse_timestamp_with_provenance(value: object, source_timezone: str) -> dict[str, str | None]:
    if value is None:
        raise ValueError("missing timestamp")

    raw = str(value).strip()
    if not raw:
        raise ValueError("blank timestamp")

    normalized = raw.replace("Z", "+00:00")
    dt = datetime.fromisoformat(normalized)
    parse_method = "timestamp.parse.iso_with_tz"
    timezone_assumed: str | None = None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ZoneInfo(source_timezone))
        parse_method = "timestamp.parse.iso_naive_with_source_timezone"
        timezone_assumed = source_timezone

    return {
        "event_time_utc": dt.astimezone(timezone.utc).isoformat(),
        "timestamp_original": raw,
        "timestamp_parse_method": parse_method,
        "timestamp_timezone_assumed": timezone_assumed,
    }
