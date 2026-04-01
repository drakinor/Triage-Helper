from dataclasses import dataclass
from typing import Literal


IngestProfile = Literal["strict", "large_file_optimized"]


@dataclass(slots=True)
class IngestConfig:
    source_timezone: str = "UTC"
    strict_timestamp: bool = True
    default_vendor: str = "unknown"
    default_product: str = "unknown"
    profile: IngestProfile = "strict"
    max_file_mb: int = 220
    chunk_size_mb: int = 4
    rows_per_batch: int = 2000
    commit_every_rows: int = 10000
    reject_store_limit: int = 50000

    @classmethod
    def from_profile(cls, profile: IngestProfile, source_timezone: str) -> "IngestConfig":
        if profile == "large_file_optimized":
            return cls(
                profile=profile,
                source_timezone=source_timezone,
                strict_timestamp=False,
                max_file_mb=220,
                chunk_size_mb=4,
                rows_per_batch=2000,
                commit_every_rows=10000,
                reject_store_limit=50000,
            )

        return cls(
            profile="strict",
            source_timezone=source_timezone,
            strict_timestamp=True,
            max_file_mb=220,
            chunk_size_mb=4,
            rows_per_batch=2000,
            commit_every_rows=10000,
            reject_store_limit=50000,
        )
