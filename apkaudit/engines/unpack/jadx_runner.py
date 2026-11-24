"""
Sandboxed JADX invocation.

JADX (Apache-2.0, 1.5.6) needs a JVM and exposes no timeout flag, so the wrapper
enforces wall-clock timeout, heap cap and output-size cap itself. Partial output is
treated as valid: decompilers routinely fail on individual classes and a partial
source tree is still useful evidence. Nothing in detection depends on this output —
it renders human-readable snippets only.
"""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..config import EngineConfig

log = logging.getLogger(__name__)


@dataclass
class JadxResult:
    status: str                  # "ok" | "partial" | "timeout" | "failed" | "skipped"
    duration_s: float = 0.0
    out_dir: Path | None = None
    java_files: int = 0
    output_bytes: int = 0
    returncode: int | None = None
    stderr_tail: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def usable(self) -> bool:
        return self.status in {"ok", "partial"} and self.java_files > 0


def jadx_available(cfg: EngineConfig) -> str | None:
    return shutil.which(cfg.jadx_bin)


def run_jadx(apk_path: str | os.PathLike, out_dir: str | os.PathLike, cfg: EngineConfig) -> JadxResult:
    binary = jadx_available(cfg)
    if binary is None:
        return JadxResult(status="skipped", detail={"reason": f"{cfg.jadx_bin} not found on PATH"})

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cmd = [
        binary,
        "-d", str(out),
        "-r",                                  # --no-res: sources only
        "-j", str(cfg.jadx_threads),           # --threads-count
        "--log-level", "ERROR",
        "--no-imports",
        str(apk_path),
    ]
    env = {
        **os.environ,
        "JAVA_OPTS": f"-Xmx{cfg.jadx_heap_mb}m -XX:+UseSerialGC -Djava.awt.headless=true",
        "JAVA_TOOL_OPTIONS": "-Djava.io.tmpdir=/tmp",
    }
    started = time.perf_counter()
    try:
        proc = subprocess.run(  # noqa: S603 — fixed argv, no shell, attacker input is a file path we created
            cmd,
            cwd=str(out),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=cfg.jadx_timeout_s,
            check=False,
        )
        status = "ok" if proc.returncode == 0 else "partial"
        rc, stderr = proc.returncode, proc.stderr
    except subprocess.TimeoutExpired as exc:
        status, rc, stderr = "timeout", None, exc.stderr or b""
    except OSError as exc:
        return JadxResult(status="failed", duration_s=time.perf_counter() - started,
                          stderr_tail=str(exc)[-2000:])

    duration = time.perf_counter() - started
    java_files, total = _measure(out, cfg.jadx_max_output_mb * 1024 * 1024)
    if java_files == 0 and status == "ok":
        status = "failed"
    res = JadxResult(
        status=status,
        duration_s=duration,
        out_dir=out,
        java_files=java_files,
        output_bytes=total,
        returncode=rc,
        stderr_tail=(stderr or b"").decode("utf-8", "replace")[-2000:],
    )
    log.info("jadx %s: %d java files, %.1f MB, %.1fs", status, java_files, total / 1e6, duration)
    return res


def _measure(out: Path, cap_bytes: int) -> tuple[int, int]:
    """Count .java files and bytes; delete overflow beyond cap to bound disk use."""
    count = 0
    total = 0
    for p in out.rglob("*.java"):
        size = p.stat().st_size
        if total + size > cap_bytes:
            p.unlink(missing_ok=True)
            continue
        total += size
        count += 1
    return count, total


def source_path_for_class(out_dir: Path, class_name: str) -> Path | None:
    """
    Map a Dalvik class name (Lcom/x/Foo$Bar;) to the JADX source file.
    Inner classes live in the outer class's file.
    """
    name = class_name
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    outer = name.split("$", 1)[0]
    candidate = out_dir / "sources" / f"{outer}.java"
    if candidate.exists():
        return candidate
    # jadx may also emit without the sources/ prefix when -ds was used
    candidate = out_dir / f"{outer}.java"
    return candidate if candidate.exists() else None
