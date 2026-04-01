from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Any, Iterable

from .config import IngestConfig
from .detectors import coerce_json_line, detect_format, detect_vendor_details
from .normalize import normalize_event
from .parsers.base import ParseResult
from .parsers import parse_cisco, parse_lightspeed, parse_microsoft
from .validate import validate_event


@dataclass(slots=True)
class IngestResult:
    events: list[dict[str, Any]]
    rejects: list[dict[str, Any]]
    stats: dict[str, Any]


def ingest_bytes(file_bytes: bytes, filename: str, config: IngestConfig | None = None) -> IngestResult:
    cfg = config or IngestConfig()
    file_size_mb = len(file_bytes) / (1024 * 1024)
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()
    if file_size_mb > cfg.max_file_mb:
        raise ValueError(f"File size {file_size_mb:.1f}MB exceeds limit of {cfg.max_file_mb}MB")

    text = file_bytes.decode("utf-8", errors="replace")

    file_format = detect_format(filename, text)
    records = _iter_records(text, file_format)

    events: list[dict[str, Any]] = []
    rejects: list[dict[str, Any]] = []
    batch: list[dict[str, Any]] = []

    total = 0
    rejected_total = 0
    commits = 0
    rows_since_commit = 0
    batches_written = 0
    chunks_processed = 0
    peak_chunk_rows = 0

    for idx, record in enumerate(records):
        total += 1
        vendor, product, detection_reason = detect_vendor_details(record, fallback=cfg.default_vendor)
        parser = _choose_parser(vendor)
        parse_result = parser(record)
        reason_codes = list(parse_result.reason_codes or [])
        reason_codes.append(detection_reason)

        try:
            normalized = normalize_event(
                raw_record=record,
                parsed_data=parse_result.data,
                vendor=vendor,
                product=product or cfg.default_product,
                source_timezone=cfg.source_timezone,
                file_sha256=file_sha256,
                filename=filename,
                row_index=idx,
                detection_reason=detection_reason,
                parser_id=parse_result.parser_id,
                parser_confidence=parse_result.confidence,
                reason_codes=reason_codes,
                parse_status=parse_result.status,
                parse_error=parse_result.error,
            )
        except Exception as ex:
            if cfg.strict_timestamp:
                rejected_total += 1
                _append_reject(
                    rejects,
                    cfg.reject_store_limit,
                    {
                        "row": idx,
                        "reason": f"timestamp_conversion_error: {ex}",
                        "file_sha256": file_sha256,
                        "detection_reason": detection_reason,
                        "parser_id": parse_result.parser_id,
                        "reason_codes": reason_codes,
                        "record": record,
                    },
                )
                continue

            repaired_data = dict(parse_result.data)
            repaired_data["timestamp"] = datetime.now(timezone.utc).isoformat()
            normalized = normalize_event(
                raw_record=record,
                parsed_data=repaired_data,
                vendor=vendor,
                product=product or cfg.default_product,
                source_timezone=cfg.source_timezone,
                file_sha256=file_sha256,
                filename=filename,
                row_index=idx,
                detection_reason=detection_reason,
                parser_id=parse_result.parser_id,
                parser_confidence=parse_result.confidence,
                reason_codes=reason_codes + ["timestamp.fallback.ingest_time"],
                parse_status="partial",
                parse_error=f"timestamp_fallback_to_ingest_time:{ex}",
            )

        errors = validate_event(normalized)
        if errors:
            rejected_total += 1
            _append_reject(
                rejects,
                cfg.reject_store_limit,
                {
                    "row": idx,
                    "reason": ",".join(errors),
                    "file_sha256": file_sha256,
                    "detection_reason": detection_reason,
                    "parser_id": parse_result.parser_id,
                    "reason_codes": reason_codes,
                    "record": record,
                },
            )
            continue

        batch.append(normalized)

        if len(batch) >= cfg.rows_per_batch:
            events.extend(batch)
            batch_size = len(batch)
            batch.clear()
            batches_written += 1
            chunks_processed += 1
            peak_chunk_rows = max(peak_chunk_rows, batch_size)
            rows_since_commit += batch_size
            if rows_since_commit >= cfg.commit_every_rows:
                commits += 1
                rows_since_commit = 0

    if batch:
        events.extend(batch)
        batch_size = len(batch)
        batches_written += 1
        chunks_processed += 1
        peak_chunk_rows = max(peak_chunk_rows, batch_size)
        rows_since_commit += batch_size
    if rows_since_commit > 0:
        commits += 1

    stats = {
        "file_format": file_format,
        "profile": cfg.profile,
        "file_size_mb": round(file_size_mb, 2),
        "max_file_mb": cfg.max_file_mb,
        "file_sha256": file_sha256,
        "total": total,
        "ingested": len(events),
        "rejected": rejected_total,
        "rejected_total": rejected_total,
        "rejected_stored": len(rejects),
        "rejects_truncated": max(0, rejected_total - len(rejects)),
        "rows_per_batch": cfg.rows_per_batch,
        "commit_every_rows": cfg.commit_every_rows,
        "batches_written": batches_written,
        "chunks_processed": chunks_processed,
        "peak_chunk_rows": peak_chunk_rows,
        "commits": commits,
        "vendor_counts": _vendor_counts(events),
    }

    return IngestResult(events=events, rejects=rejects, stats=stats)


def _iter_records(text: str, file_format: str) -> Iterable[dict[str, Any]]:
    if file_format == "json":
        obj = json.loads(text)
        if isinstance(obj, list):
            for row in obj:
                if isinstance(row, dict):
                    yield row
                else:
                    yield {"message": str(row)}
            return
        if isinstance(obj, dict):
            yield obj
            return
        yield {"message": str(obj)}
        return

    if file_format == "jsonl":
        for line in text.splitlines():
            stripped = line.strip()
            if stripped:
                yield coerce_json_line(stripped)
        return

    if file_format == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            yield dict(row)
        return

    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            yield {"message": stripped}


def _append_reject(rejects: list[dict[str, Any]], limit: int, reject: dict[str, Any]) -> None:
    if len(rejects) < limit:
        rejects.append(reject)


def _choose_parser(vendor: str):
    if vendor == "microsoft":
        return parse_microsoft
    if vendor == "lightspeed":
        return parse_lightspeed
    if vendor == "cisco":
        return parse_cisco
    return _fallback_parse


def _fallback_parse(record: dict[str, Any]):
    msg = record.get("message") or record.get("Message") or str(record)
    return ParseResult(
        data={
            "timestamp": record.get("timestamp") or record.get("time") or record.get("Timestamp"),
            "event_type": record.get("event_type") or "unknown",
            "severity": record.get("severity") or record.get("level"),
            "action": record.get("action") or "unknown",
            "user": record.get("user"),
            "device": record.get("device"),
            "src_ip": record.get("src_ip"),
            "dst_ip": record.get("dst_ip"),
            "message": msg,
            "event_id": record.get("event_id"),
        },
        status="partial",
        error="fallback_parser_used",
        parser_id="fallback_parser_v1",
        confidence=0.35,
        reason_codes=["parser.fallback.used"],
    )


def _vendor_counts(events: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for event in events:
        vendor = str(event.get("vendor") or "unknown")
        counts[vendor] = counts.get(vendor, 0) + 1
    return counts
