"""Network Security Config resolution and parsing (res/xml/*.xml, binary AXML inside the APK)."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from androguard.core.axml import AXMLPrinter

log = logging.getLogger(__name__)


@dataclass
class NetworkSecurityConfig:
    path: str
    base_cleartext_permitted: bool | None = None
    cleartext_domains: list[str] = field(default_factory=list)
    user_trust_anchors_outside_debug: bool = False
    has_debug_overrides: bool = False
    pinned_domains: list[str] = field(default_factory=list)
    raw_excerpt: str | None = None

    @property
    def any_domain_cleartext(self) -> bool:
        return bool(self.cleartext_domains)


def _resolve_xml_path(apk, ref: str) -> str | None:
    """
    `ref` is either a resource id like '@7F100000' / '@xml/network_security_config'
    or an int-like string. Resolve via the ARSC table to a res/xml/*.xml path.
    """
    if not ref:
        return None
    ref = ref.strip()
    try:
        arsc = apk.get_android_resources()
    except Exception:  # noqa: BLE001
        arsc = None
    rid = None
    if ref.startswith("@") and ref[1:].lower().startswith(("7f", "0x7f")):
        try:
            rid = int(ref[1:], 16)
        except ValueError:
            rid = None
    elif ref.isdigit():
        rid = int(ref)
    if arsc is not None and rid is not None:
        try:
            for _cfg, value in arsc.get_resolved_res_configs(rid):
                if isinstance(value, str) and value.endswith(".xml"):
                    return value
        except Exception as exc:  # noqa: BLE001 — fall back to the name-based path
            log.debug("resource id %#x did not resolve to a file: %s", rid, exc)
    # name-based fallback: @xml/foo → res/xml/foo.xml
    if ref.startswith("@xml/"):
        return f"res/xml/{ref[5:]}.xml"
    # last resort: conventional name
    if "res/xml/network_security_config.xml" in apk.get_files():
        return "res/xml/network_security_config.xml"
    return None


def parse_network_security_config(apk, ref: str) -> NetworkSecurityConfig | None:
    path = _resolve_xml_path(apk, ref)
    if not path:
        return None
    try:
        raw = apk.get_file(path)
        root = AXMLPrinter(raw).get_xml_obj()
    except Exception as exc:  # noqa: BLE001
        log.warning("NSC parse failed for %s: %s", path, exc)
        return None

    nsc = NetworkSecurityConfig(path=path)
    try:
        from lxml import etree
        nsc.raw_excerpt = etree.tostring(root, pretty_print=True, encoding="unicode")[:4000]
    except Exception as exc:  # noqa: BLE001 — the excerpt is evidence sugar, not a finding
        log.debug("could not render %s for evidence: %s", path, exc)

    base = root.find("base-config")
    if base is not None:
        v = base.get("cleartextTrafficPermitted")
        nsc.base_cleartext_permitted = None if v is None else v.lower() == "true"
        if _has_user_anchor(base):
            nsc.user_trust_anchors_outside_debug = True

    for dc in root.findall("domain-config"):
        domains = [d.text.strip() for d in dc.findall("domain") if d.text]
        if (dc.get("cleartextTrafficPermitted") or "").lower() == "true":
            nsc.cleartext_domains.extend(domains)
        if _has_user_anchor(dc):
            nsc.user_trust_anchors_outside_debug = True
        if dc.find("pin-set") is not None:
            nsc.pinned_domains.extend(domains)

    nsc.has_debug_overrides = root.find("debug-overrides") is not None
    return nsc


def _has_user_anchor(elem) -> bool:
    ta = elem.find("trust-anchors")
    if ta is None:
        return False
    return any((c.get("src") or "").lower() == "user" for c in ta.findall("certificates"))
