"""Trusted domain matching — reads from trusted_domains.json, weights from thresholds.json

Performance: set index built on first call, subsequent O(k) lookup (k = domain levels, typically 2-4).
"""

from __future__ import annotations

from ..config import get_delta, get_trusted_domains
from ..utils.tld_extract import extract_tld
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

# Category definitions: (config key, signal name, description template)
_CATEGORIES = [
    ("company_a",     "company_a",     "Company A internal domain"),
    ("company_b",     "company_b",     "Company B internal domain"),
    ("well_known",    "well_known",    "Well-known enterprise domain"),
    ("cdn_cloud",     "cdn_cloud",     "CDN/Cloud service domain"),
    ("dev_platforms",  "dev_platform",  "Developer platform domain"),
    ("ai_platforms",  "ai_platform",   "AI service platform domain"),
]

# Cache: {suffix: (cfg_key, signal, desc_tpl)}
_suffix_index: dict[str, tuple[str, str, str]] | None = None


def _build_index() -> dict[str, tuple[str, str, str]]:
    """Build suffix → category set index from trusted_domains.json (triggered on first call)"""
    global _suffix_index
    if _suffix_index is not None:
        return _suffix_index
    cfg = get_trusted_domains()
    idx: dict[str, tuple[str, str, str]] = {}
    for cfg_key, signal, desc_tpl in _CATEGORIES:
        for suffix in cfg.get(cfg_key, []):
            if suffix not in idx:
                idx[suffix] = (cfg_key, signal, desc_tpl)
    _suffix_index = idx
    return _suffix_index


class TrustedDomainAnalyzer(BaseAnalyzer):
    name = "trusted"
    requires_network = False
    priority = 20

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        cfg = get_trusted_domains()
        tld = extract_tld(domain)
        idx = _build_index()

        # Match from full domain upward: sub.a.example.com → a.example.com → example.com
        parts = domain.split(".")
        for i in range(len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in idx:
                cfg_key, signal, desc_tpl = idx[candidate]
                delta = get_delta("trusted_domain", signal)
                result.trust_signals.append(RiskSignal(
                    analyzer=self.name, signal=signal,
                    value=candidate, delta=delta,
                    description=f"{desc_tpl} (suffix: {candidate})"))
                result.raw_data = {"match_type": cfg_key, "suffix": candidate}
                return result

        # Freenom free TLD (high risk)
        freenom_tlds = set(cfg.get("freenom_tlds", []))
        if tld in freenom_tlds:
            delta = get_delta("trusted_domain", "freenom_tld", 25)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="freenom_tld",
                value=f".{tld}", delta=delta,
                description=f"Freenom free high-risk TLD: .{tld}"))
            result.raw_data = {"match_type": "freenom_tld", "tld": tld}
            return result

        # Suspicious TLD
        suspicious_tlds = set(cfg.get("suspicious_tlds", []))
        if tld in suspicious_tlds:
            delta = get_delta("trusted_domain", "suspicious_tld", 15)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="suspicious_tld",
                value=f".{tld}", delta=delta,
                description=f"Suspicious TLD: .{tld}"))
            result.raw_data = {"match_type": "suspicious_tld", "tld": tld}
            return result

        result.raw_data = {"match_type": "none"}
        return result
