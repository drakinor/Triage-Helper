from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class ParseResult:
    data: dict[str, Any]
    status: str = "ok"
    error: str | None = None
    parser_id: str = "unknown_parser"
    confidence: float = 0.5
    reason_codes: list[str] | None = None


def pick_first(record: dict[str, Any], *keys: str) -> Any:
    lowered = {k.lower(): k for k in record.keys()}
    for key in keys:
        real = lowered.get(key.lower())
        if real is not None:
            value = record.get(real)
            if value not in (None, ""):
                return value
    return None
