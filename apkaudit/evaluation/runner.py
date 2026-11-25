"""
Running the engines over a corpus APK, without Django.

This is the whole payoff of the `engines never import Django` rule: the
benchmark drives the exact same detection code the web app runs, with none of
the database, Celery or web stack around it. A finding here is a `RawFinding`,
the same object the orchestrator would persist.
"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from apkaudit.engines.base import RawFinding
from apkaudit.engines.config import EngineConfig
from apkaudit.engines.context import build_context
from apkaudit.engines.enums import EngineStatus
from apkaudit.engines.registry import ENGINE_ORDER, ENGINES


@dataclass
class RunResult:
    """Every finding one APK produced, with per-engine status for the report."""
    findings: list[RawFinding] = field(default_factory=list)
    engine_status: dict[str, str] = field(default_factory=dict)
    durations: dict[str, float] = field(default_factory=dict)

    @property
    def rule_ids(self) -> set[str]:
        return {f.rule_id for f in self.findings}

    @property
    def total_duration(self) -> float:
        return sum(self.durations.values())


def run_engines(apk_bytes: bytes, *, decompile: bool = False,
                cfg: EngineConfig | None = None) -> RunResult:
    """
    Run every engine over one APK's bytes and collect the findings.

    `decompile=False` by default: the benchmark runs without a JVM, so JADX is
    skipped. No detection decision depends on decompilation — it only adds
    human-readable snippets — so the numbers are unaffected, and the harness
    stays runnable on the development machine and in CI.
    """
    cfg = cfg or EngineConfig(jadx_bin="jadx-not-installed")
    result = RunResult()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        apk_path = tmp_path / "app.apk"
        apk_path.write_bytes(apk_bytes)
        ctx = build_context(apk_path, tmp_path / "ws", cfg, decompile=decompile)
        for engine_id in ENGINE_ORDER:
            res = ENGINES[engine_id]().run(ctx, cfg)
            result.findings.extend(res.findings)
            result.engine_status[engine_id] = res.status.value
            result.durations[engine_id] = res.duration_s
            if res.status not in (EngineStatus.SUCCEEDED, EngineStatus.SKIPPED):
                # A failed or timed-out engine is recorded, not swallowed: a
                # benchmark that silently dropped an engine would overstate
                # precision (fewer findings) and understate recall.
                result.engine_status[engine_id] = res.status.value
    return result
