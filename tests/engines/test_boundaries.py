"""
Architectural invariants that are cheaper to test than to remember:
  1. apkaudit.engines never imports Django.
  2. No GPL-only tool is imported anywhere in apkaudit (license boundary).
"""
import importlib
import pkgutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_engines_import_without_django():
    code = (
        "import sys, builtins\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "real = builtins.__import__\n"
        "def guard(name, *a, **k):\n"
        "    if name == 'django' or name.startswith('django.') or name.startswith('rest_framework'):\n"
        "        raise ImportError('django imported from engines: ' + name)\n"
        "    return real(name, *a, **k)\n"
        "builtins.__import__ = guard\n"
        "import apkaudit.engines.registry, apkaudit.engines.context, apkaudit.engines.manifest, "
        "apkaudit.engines.signature, apkaudit.engines.unpack.safe_zip\n"
        "print('OK')\n"
    )
    proc = subprocess.run([sys.executable, "-I", "-c", code], cwd=str(ROOT), capture_output=True, text=True)
    assert proc.returncode == 0 and "OK" in proc.stdout, proc.stderr


GPL_ONLY_MODULES = {"apkid", "quark", "mobsf", "MobSF"}


def test_no_gpl_only_imports_in_apkaudit():
    offenders = []
    for py in (ROOT / "apkaudit").rglob("*.py"):
        text = py.read_text("utf-8", errors="ignore")
        for mod in GPL_ONLY_MODULES:
            if f"import {mod}" in text or f"from {mod}" in text:
                offenders.append((str(py.relative_to(ROOT)), mod))
    assert not offenders, f"GPL-only modules must be invoked as subprocesses, not imported: {offenders}"


def test_all_engine_rule_ids_are_unique():
    from apkaudit.engines.registry import ENGINES
    seen = {}
    for eid, eng in ENGINES.items():
        for rid in eng.rules:
            assert rid not in seen, f"{rid} defined in both {seen[rid]} and {eid}"
            seen[rid] = eid


def test_every_engine_module_imports():
    import apkaudit.engines as pkg
    for m in pkgutil.walk_packages(pkg.__path__, pkg.__name__ + "."):
        importlib.import_module(m.name)
