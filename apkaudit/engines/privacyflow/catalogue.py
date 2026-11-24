"""Source and sink catalogues, loaded from YAML so a revision is a data change."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import yaml

from ..enums import Severity

_DATA = Path(__file__).parent / "data"


@dataclass(frozen=True)
class Source:
    id: str
    cls: str
    method: str
    category: str
    sensitivity: str                       # high | medium | low
    permissions: tuple[str, ...]
    label: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.cls, self.method)


@dataclass(frozen=True)
class Sink:
    id: str
    cls: str
    method: str
    channel: str
    data_args: tuple[int, ...]
    label: str
    receiver_is_data: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return (self.cls, self.method)


@dataclass
class Catalogue:
    sources: tuple[Source, ...] = ()
    sinks: tuple[Sink, ...] = ()
    source_version: str = ""
    sink_version: str = ""
    _by_source_key: dict = field(default_factory=dict)
    _by_sink_key: dict = field(default_factory=dict)

    def source_for(self, cls: str, method: str) -> Source | None:
        return self._by_source_key.get((cls, method))

    def sink_for(self, cls: str, method: str) -> Sink | None:
        return self._by_sink_key.get((cls, method))

    @property
    def permissions_covered(self) -> set[str]:
        return {p for s in self.sources for p in s.permissions}


@lru_cache(maxsize=1)
def catalogue() -> Catalogue:
    with open(_DATA / "sources.yaml", encoding="utf-8") as fh:
        src_doc = yaml.safe_load(fh)
    with open(_DATA / "sinks.yaml", encoding="utf-8") as fh:
        sink_doc = yaml.safe_load(fh)

    sources = tuple(
        Source(
            id=s["id"], cls=s["class"], method=s["method"], category=s["category"],
            sensitivity=s.get("sensitivity", "medium"),
            permissions=tuple(s.get("permissions") or ()), label=s.get("label", s["id"]),
        )
        for s in src_doc["sources"]
    )
    sinks = tuple(
        Sink(
            id=s["id"], cls=s["class"], method=s["method"], channel=s["channel"],
            data_args=tuple(s.get("data_args") or ()), label=s.get("label", s["id"]),
            receiver_is_data=bool(s.get("receiver_is_data", False)),
        )
        for s in sink_doc["sinks"]
    )
    cat = Catalogue(
        sources=sources, sinks=sinks,
        source_version=src_doc.get("version", "?"), sink_version=sink_doc.get("version", "?"),
    )
    for s in sources:
        cat._by_source_key[s.key] = s
    for k in sinks:
        cat._by_sink_key[k.key] = k
    return cat


# --- severity matrix --------------------------------------------------------
# Severity is a function of how sensitive the data is and where it goes. Stated as
# a table rather than scattered through the engine so it can be cited and argued
# with. A low-sensitivity source cannot produce a high-severity finding.
_CHANNEL_WEIGHT = {
    "NETWORK": 3, "SMS": 3, "ANALYTICS": 3, "WEBVIEW": 2,
    "IPC": 2, "CLIPBOARD": 2,
    # The log is weighted 2, not 1: it is not readable by other ordinary apps on
    # modern Android, but it is collected by bug reports, by ADB, and by crash
    # SDKs that attach logs — so an identifier in the log does leave the device.
    "LOG": 2,
    # A file write is usually app-private storage, which does not leave the sandbox.
    "FILE": 1,
}
_SENSITIVITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}

# Categories whose exposure is a regulated-data problem, not merely a privacy smell.
_REGULATED_CATEGORIES = {"CONTENT_PROVIDER", "ACCOUNTS", "MICROPHONE", "CAMERA", "PHONE_NUMBER"}


def flow_severity(source: Source, sink: Sink) -> Severity:
    score = _SENSITIVITY_WEIGHT.get(source.sensitivity, 2) * _CHANNEL_WEIGHT.get(sink.channel, 1)
    if source.category in _REGULATED_CATEGORIES and sink.channel in ("NETWORK", "SMS", "ANALYTICS"):
        return Severity.CRITICAL
    if score >= 9:
        return Severity.HIGH
    if score >= 4:
        return Severity.MEDIUM
    if score >= 2:
        return Severity.LOW
    return Severity.INFO
