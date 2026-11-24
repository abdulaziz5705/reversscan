"""Closed vocabularies shared by every engine. No Django imports in this package."""
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}[self.value]


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class Attribution(StrEnum):
    APP_CODE = "APP_CODE"
    THIRD_PARTY_SDK = "THIRD_PARTY_SDK"
    UNKNOWN = "UNKNOWN"


class EvidenceKind(StrEnum):
    MANIFEST_NODE = "MANIFEST_NODE"
    CODE_SITE = "CODE_SITE"
    CALL_PATH = "CALL_PATH"
    STRING_REF = "STRING_REF"
    CERT_FIELD = "CERT_FIELD"
    FLOW_TRACE = "FLOW_TRACE"
    ARCHIVE_ENTRY = "ARCHIVE_ENTRY"


class EnvelopeFlag(StrEnum):
    """Analysis-confidence envelope: conditions that degrade what static analysis can claim."""
    NATIVE_CODE_PRESENT = "NATIVE_CODE_PRESENT"
    DYNAMIC_LOADING = "DYNAMIC_LOADING"
    REFLECTION_USED = "REFLECTION_USED"
    OBFUSCATED = "OBFUSCATED"
    MULTIDEX = "MULTIDEX"
    NO_DEX = "NO_DEX"
    DECOMPILATION_PARTIAL = "DECOMPILATION_PARTIAL"
    DECOMPILATION_FAILED = "DECOMPILATION_FAILED"
    DECOMPILATION_SKIPPED = "DECOMPILATION_SKIPPED"
    ENGINE_FAILED = "ENGINE_FAILED"


class EngineStatus(StrEnum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    TIMED_OUT = "TIMED_OUT"
