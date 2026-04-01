from __future__ import annotations


def map_severity(value: object) -> str:
    if value is None:
        return "medium"

    s = str(value).strip().lower()
    if not s:
        return "medium"

    if s in {"critical", "crit", "fatal", "emergency", "emerg", "0", "1"}:
        return "critical"
    if s in {"high", "error", "err", "severe", "2", "3"}:
        return "high"
    if s in {"medium", "med", "warning", "warn", "4", "5", "6"}:
        return "medium"
    if s in {"low", "info", "informational", "notice", "debug", "7", "8", "9"}:
        return "low"

    return "medium"
