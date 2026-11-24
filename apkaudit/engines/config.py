"""Engine configuration as a plain dataclass — built from a mapping, never from Django settings directly."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ArchiveBudgets:
    max_entries: int = 50_000
    max_uncompressed_bytes: int = 2_048 * 1024 * 1024
    max_entry_bytes: int = 512 * 1024 * 1024
    max_compression_ratio: float = 200.0


@dataclass(frozen=True)
class EngineConfig:
    jadx_bin: str = "jadx"
    jadx_timeout_s: int = 600
    jadx_heap_mb: int = 2048
    jadx_threads: int = 2
    jadx_max_output_mb: int = 1024
    archive: ArchiveBudgets = field(default_factory=ArchiveBudgets)
    engine_time_limits: Mapping[str, int] = field(default_factory=dict)
    # thresholds used by rules
    min_sdk_warn_below: int = 23
    target_sdk_warn_below: int = 33
    target_sdk_high_below: int = 30
    rsa_min_bits: int = 2048
    extra: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_mapping(cls, m: Mapping[str, Any]) -> EngineConfig:
        mb = 1024 * 1024
        return cls(
            jadx_bin=str(m.get("JADX_BIN", "jadx")),
            jadx_timeout_s=int(m.get("JADX_TIMEOUT_SECONDS", 600)),
            jadx_heap_mb=int(m.get("JADX_HEAP_MB", 2048)),
            jadx_threads=int(m.get("JADX_THREADS", 2)),
            jadx_max_output_mb=int(m.get("JADX_MAX_OUTPUT_MB", 1024)),
            archive=ArchiveBudgets(
                max_entries=int(m.get("MAX_ARCHIVE_ENTRIES", 50_000)),
                max_uncompressed_bytes=int(m.get("MAX_UNCOMPRESSED_MB", 2048)) * mb,
                max_entry_bytes=int(m.get("MAX_ENTRY_MB", 512)) * mb,
                max_compression_ratio=float(m.get("MAX_COMPRESSION_RATIO", 200)),
            ),
            engine_time_limits=dict(m.get("ENGINE_TIME_LIMITS", {})),
            extra={k: v for k, v in m.items() if k not in {
                "JADX_BIN", "JADX_TIMEOUT_SECONDS", "JADX_HEAP_MB", "JADX_THREADS",
                "JADX_MAX_OUTPUT_MB", "MAX_ARCHIVE_ENTRIES", "MAX_UNCOMPRESSED_MB",
                "MAX_ENTRY_MB", "MAX_COMPRESSION_RATIO", "ENGINE_TIME_LIMITS"}},
        )
