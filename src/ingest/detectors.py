from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def detect_format(filename: str, raw_text: str) -> str:
    ext = Path(filename).suffix.lower()
    if ext == ".csv":
        return "csv"
    if ext == ".json":
        return "json"
    if ext == ".jsonl":
        return "jsonl"

    sample = raw_text[:2000].strip()
    if sample.startswith("{") or sample.startswith("["):
        return "json"
    if "\n" in sample and all(line.strip().startswith("{") for line in sample.splitlines()[:5] if line.strip()):
        return "jsonl"
    if "," in sample and "\n" in sample:
        return "csv"
    return "text"


def detect_vendor(record: dict[str, Any], fallback: str = "unknown") -> tuple[str, str]:
    vendor, product, _reason = detect_vendor_details(record, fallback)
    return vendor, product


def detect_vendor_details(record: dict[str, Any], fallback: str = "unknown") -> tuple[str, str, str]:
    keys = {k.lower() for k in record.keys()}
    values_blob = " ".join(str(v).lower() for v in record.values() if v is not None)

    if any(k in keys for k in {"operation", "workload", "resultstatus", "userprincipalname", "correlationid"}):
        return "microsoft", _microsoft_product(keys), "vendor.detected.microsoft.key_match"
    if "microsoft" in values_blob or "entra" in values_blob or "azure" in values_blob:
        return "microsoft", "unknown", "vendor.detected.microsoft.value_match"

    if any(k in keys for k in {"category", "policy", "url", "domain", "student"}) and "lightspeed" in values_blob:
        return "lightspeed", "filter", "vendor.detected.lightspeed.key_value_match"
    if "lightspeed" in values_blob:
        return "lightspeed", "unknown", "vendor.detected.lightspeed.value_match"

    if any(k in keys for k in {"message_id", "facility", "asa_code", "meraki_network", "umbrella_identity"}):
        return "cisco", _cisco_product(keys), "vendor.detected.cisco.key_match"
    if "cisco" in values_blob or "%asa" in values_blob or "meraki" in values_blob or "umbrella" in values_blob:
        return "cisco", _cisco_product(keys), "vendor.detected.cisco.value_match"

    return fallback, "unknown", "vendor.detected.fallback"


def _microsoft_product(keys: set[str]) -> str:
    if "workload" in keys:
        return "m365_audit"
    if "risklevelaggregated" in keys or "conditionalaccessstatus" in keys:
        return "entra"
    return "unknown"


def _cisco_product(keys: set[str]) -> str:
    if "asa_code" in keys or "message_id" in keys:
        return "asa"
    if "umbrella_identity" in keys or "dns_query" in keys:
        return "umbrella"
    if "meraki_network" in keys:
        return "meraki"
    return "unknown"


def coerce_json_line(line: str) -> dict[str, Any]:
    try:
        obj = json.loads(line)
        if isinstance(obj, dict):
            return obj
        return {"message": str(obj)}
    except json.JSONDecodeError:
        return {"message": line}
