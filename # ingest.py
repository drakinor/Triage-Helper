from __future__ import annotations

from typing import BinaryIO

from src.ingest import IngestConfig, ingest_bytes


def ingest_file(file_obj: BinaryIO, filename: str, source_timezone: str = "UTC") -> dict:
    """
    Ingest a log file and return a dict with events, rejects, and stats.
    """
    config = IngestConfig(source_timezone=source_timezone, strict_timestamp=True)
    result = ingest_bytes(file_obj.read(), filename, config)
    return {
        "events": result.events,
        "rejects": result.rejects,
        "stats": result.stats,
    }