"""Hash format validation analyzer"""

from __future__ import annotations

import re

from ..config import get_delta
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

# Hash type → (length, regex)
HASH_PATTERNS = {
    "md5": (32, re.compile(r'^[0-9a-f]{32}$')),
    "sha1": (40, re.compile(r'^[0-9a-f]{40}$')),
    "sha256": (64, re.compile(r'^[0-9a-f]{64}$')),
    "sha512": (128, re.compile(r'^[0-9a-f]{128}$')),
}

# Prefer matching long hashes first (SHA256 may contain MD5 prefix, avoid misclassification)
HASH_TYPE_ORDER = ["sha512", "sha256", "sha1", "md5"]


def detect_hash_type(value: str) -> str | None:
    """Detect hash type, returns 'md5'/'sha1'/'sha256'/'sha512' or None"""
    value = value.strip().lower()
    for hash_type in HASH_TYPE_ORDER:
        pattern = HASH_PATTERNS[hash_type][1]
        if pattern.match(value):
            return hash_type
    return None


class HashFormatAnalyzer(BaseAnalyzer):
    """Hash format validation + type detection"""
    name = "hash_format"
    requires_network = False
    priority = 10

    def analyze(self, hash_value: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        if context is None:
            context = {}

        hash_value = hash_value.strip().lower()
        hash_type = detect_hash_type(hash_value)

        if hash_type:
            result.raw_data = {"valid": True, "hash_type": hash_type}
            context["_hash_type"] = hash_type
        else:
            delta = get_delta("hash_format", "invalid_hash", -40)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="invalid_hash",
                value=hash_value[:20] + "..." if len(hash_value) > 20 else hash_value,
                delta=delta,
                description=f"Invalid hash format (length={len(hash_value)})"))
            result.raw_data = {"valid": False, "hash_type": None}

        return result
