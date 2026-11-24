"""
Engine contract.

Every detection engine consumes an immutable AnalysisContext and returns an
EngineResult made of RawFindings. Engines never touch the database, the network,
or Django. That boundary is what makes them unit-testable and benchmarkable.
"""
from __future__ import annotations

import hashlib
import logging
import time
import traceback
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any

from .enums import Attribution, Confidence, EngineStatus, EnvelopeFlag, EvidenceKind, Severity

if TYPE_CHECKING:
    from .config import EngineConfig
    from .context import AnalysisContext

log = logging.getLogger(__name__)


class Deadline:
    """
    A wall-clock budget for one engine.

    Enforced cooperatively: engines check `expired` in their own loops and stop.
    A hard kill (signals, threads) is not used because it would leave engine state
    half-written, and because partial results are genuinely useful — a scan that
    reports "E3 timed out after 300s with 12 findings" is better than one that
    hangs, and far better than one that silently drops the engine.
    """

    __slots__ = ("limit", "_started")

    def __init__(self, seconds: float | None):
        self.limit = float(seconds) if seconds else None
        self._started = time.monotonic()

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self._started

    @property
    def expired(self) -> bool:
        return self.limit is not None and self.elapsed > self.limit

    @property
    def remaining(self) -> float | None:
        return None if self.limit is None else max(0.0, self.limit - self.elapsed)


@dataclass(frozen=True)
class Evidence:
    kind: EvidenceKind
    locator: str                      # "AndroidManifest.xml//application[@debuggable]" | "Lcom/x/A;->b()V"
    summary: str                      # one line, human readable
    snippet: str | None = None        # rendered code / xml when available
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["kind"] = self.kind.value
        return d


@dataclass(frozen=True)
class RuleMeta:
    """Static description of a rule. Lives next to the engine that emits it."""
    rule_id: str
    title: str
    description: str
    remediation: str
    default_severity: Severity
    masvs: tuple[str, ...] = ()       # e.g. ("MASVS-PLATFORM-1",)
    maswe: tuple[str, ...] = ()       # e.g. ("MASWE-0067",)
    cwe: tuple[int, ...] = ()         # e.g. (489,)
    mastg: tuple[str, ...] = ()       # e.g. ("MASTG-TEST-0226",)
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["default_severity"] = self.default_severity.value
        return d


@dataclass
class RawFinding:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    evidence: list[Evidence]
    attribution: Attribution = Attribution.APP_CODE
    sdk_name: str | None = None
    description: str | None = None    # overrides RuleMeta.description when instance-specific
    extra: dict[str, Any] = field(default_factory=dict)
    fingerprint_key: str | None = None  # stable per-instance key; defaults to evidence locators

    @property
    def fingerprint(self) -> str:
        """
        Stable identity across scans of different versions of the same app.
        Deliberately position-independent: rule + normalised locator key.
        """
        key = self.fingerprint_key or "|".join(sorted(e.locator for e in self.evidence))
        return hashlib.sha256(f"{self.rule_id}::{key}".encode()).hexdigest()[:24]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "attribution": self.attribution.value,
            "sdk_name": self.sdk_name,
            "description": self.description,
            "evidence": [e.to_dict() for e in self.evidence],
            "extra": self.extra,
            "fingerprint": self.fingerprint,
        }


@dataclass
class EngineResult:
    engine_id: str
    status: EngineStatus
    findings: list[RawFinding] = field(default_factory=list)
    flags: set[EnvelopeFlag] = field(default_factory=set)
    stats: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine_id": self.engine_id,
            "status": self.status.value,
            "findings": [f.to_dict() for f in self.findings],
            "flags": sorted(f.value for f in self.flags),
            "stats": self.stats,
            "error": self.error,
            "duration_s": round(self.duration_s, 3),
        }


class Engine(ABC):
    """
    Subclasses implement `analyse`. `run` wraps it with timing and failure isolation
    so a crashing engine degrades the report instead of killing the scan.
    """

    engine_id: str = "E0_BASE"
    name: str = "Base engine"
    requires_dex: bool = False
    requires_decompiled: bool = False
    rules: dict[str, RuleMeta] = {}

    #: Set for the duration of `analyse`; engines check `self.deadline.expired`
    #: inside their own loops to stop cleanly within budget.
    deadline: Deadline

    def run(self, ctx: AnalysisContext, cfg: EngineConfig) -> EngineResult:
        started = time.perf_counter()
        self.deadline = Deadline(cfg.engine_time_limits.get(self.engine_id))
        result = EngineResult(engine_id=self.engine_id, status=EngineStatus.RUNNING)
        try:
            if self.requires_dex and not ctx.has_dex:
                result.status = EngineStatus.SKIPPED
                result.error = "APK contains no DEX code"
                result.flags.add(EnvelopeFlag.NO_DEX)
            elif self.requires_decompiled and ctx.jadx_dir is None:
                result.status = EngineStatus.SKIPPED
                result.error = "Decompiled sources unavailable"
                result.flags.add(EnvelopeFlag.DECOMPILATION_SKIPPED)
            else:
                self.analyse(ctx, cfg, result)
                if result.status == EngineStatus.RUNNING:
                    # An engine that ran out of budget keeps whatever it found, but
                    # must not be reported as a complete pass over the APK.
                    if self.deadline.expired:
                        result.status = EngineStatus.TIMED_OUT
                        result.error = (f"Exceeded its {self.deadline.limit:.0f}s budget; "
                                        f"results are partial.")
                        result.stats["timed_out"] = True
                    else:
                        result.status = EngineStatus.SUCCEEDED
        except Exception as exc:  # noqa: BLE001 — isolation is the point
            log.exception("engine %s failed", self.engine_id)
            result.status = EngineStatus.FAILED
            result.error = f"{exc.__class__.__name__}: {exc}\n{traceback.format_exc()[-2000:]}"
            result.flags.add(EnvelopeFlag.ENGINE_FAILED)
        finally:
            result.duration_s = time.perf_counter() - started
            result.stats.setdefault("finding_count", len(result.findings))
            if self.deadline.limit:
                result.stats.setdefault("time_budget_s", self.deadline.limit)
        return result

    def out_of_time(self, out: EngineResult) -> bool:
        """Check the budget inside a loop; records the stop point when it fires."""
        if self.deadline.expired:
            out.stats["timed_out"] = True
            out.stats.setdefault("stopped_after_s", round(self.deadline.elapsed, 2))
            return True
        return False

    @abstractmethod
    def analyse(self, ctx: AnalysisContext, cfg: EngineConfig, out: EngineResult) -> None: ...

    # Convenience for subclasses -------------------------------------------------
    def emit(
        self,
        out: EngineResult,
        rule_id: str,
        evidence: list[Evidence],
        *,
        severity: Severity | None = None,
        confidence: Confidence = Confidence.HIGH,
        title: str | None = None,
        description: str | None = None,
        attribution: Attribution = Attribution.APP_CODE,
        sdk_name: str | None = None,
        fingerprint_key: str | None = None,
        **extra: Any,
    ) -> RawFinding:
        meta = self.rules[rule_id]
        f = RawFinding(
            rule_id=rule_id,
            title=title or meta.title,
            severity=severity or meta.default_severity,
            confidence=confidence,
            evidence=evidence,
            attribution=attribution,
            sdk_name=sdk_name,
            # Default to the rule's own text so a finding always carries a
            # description, whether it is read from the engine or from the database.
            description=description or meta.description,
            extra=extra,
            fingerprint_key=fingerprint_key,
        )
        out.findings.append(f)
        return f
