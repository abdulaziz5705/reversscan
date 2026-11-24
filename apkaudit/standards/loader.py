from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

_HERE = Path(__file__).parent


@lru_cache(maxsize=1)
def masvs() -> dict:
    with open(_HERE / "masvs.yaml", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def masvs_group(control_id: str) -> str:
    """'MASVS-NETWORK-1' → 'MASVS-NETWORK'."""
    return control_id.rsplit("-", 1)[0] if control_id.count("-") >= 2 else control_id


def masvs_title(control_id: str) -> str:
    data = masvs()
    group = masvs_group(control_id)
    g = data["groups"].get(group, {})
    return g.get("controls", {}).get(control_id) or g.get("title", control_id)
