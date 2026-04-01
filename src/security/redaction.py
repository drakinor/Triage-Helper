from __future__ import annotations

import re
from typing import Any

import pandas as pd

_SENSITIVE_KEY_RE = re.compile(
    r"password|passwd|secret|token|apikey|api_key|authorization|cookie|session|bearer|private|client_secret",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_LONG_SECRET_RE = re.compile(r"\b[A-Za-z0-9_\-]{32,}\b")


def safe_error_message(error: Exception) -> str:
    msg = str(error).strip().replace("\n", " ")
    if len(msg) > 220:
        msg = msg[:220] + "..."
    return msg or "Unknown error"


def redact_text(value: str) -> str:
    redacted = value
    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    redacted = _BEARER_RE.sub("[REDACTED_BEARER_TOKEN]", redacted)
    redacted = _IPV4_RE.sub("[REDACTED_IP]", redacted)
    redacted = _LONG_SECRET_RE.sub("[REDACTED_SECRET]", redacted)
    if len(redacted) > 1000:
        redacted = redacted[:1000] + "..."
    return redacted


def redact_record(obj: Any, key_hint: str = "") -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if _SENSITIVE_KEY_RE.search(str(k)):
                out[str(k)] = "[REDACTED]"
            else:
                out[str(k)] = redact_record(v, str(k))
        return out

    if isinstance(obj, list):
        return [redact_record(x, key_hint) for x in obj]

    if obj is None:
        return None

    if _SENSITIVE_KEY_RE.search(key_hint):
        return "[REDACTED]"

    if isinstance(obj, str):
        return redact_text(obj)

    return obj


def sanitize_dataframe(df: pd.DataFrame, max_rows: int = 5000) -> pd.DataFrame:
    if df.empty:
        return df

    safe_df = df.head(max_rows).copy()

    for col in safe_df.columns:
        col_name = str(col)
        if _SENSITIVE_KEY_RE.search(col_name):
            safe_df[col] = "[REDACTED]"
            continue

        if safe_df[col].dtype == "object":
            safe_df[col] = safe_df[col].map(
                lambda x: redact_record(x, col_name) if isinstance(x, (dict, list)) else redact_text(str(x)) if x is not None else None
            )

    return safe_df
