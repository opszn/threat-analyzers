"""Whois registration info analysis — thresholds read from thresholds.json

Optimizations:
  - Unified UTC timezone, eliminates local timezone bias
  - LRU cache, reuse results for same registered domain in batch analysis
  - no_whois_record delta configurable
"""

from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache

from ..config import get_delta, get_threshold
from ..utils.tld_extract import extract_registered_domain
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

try:
    import whois
    _HAS_WHOIS = True
except ImportError:
    _HAS_WHOIS = False

PRIVACY_KEYWORDS = (
    "privacy", "proxy", "guard", "protect", "redacted",
    "whoisguard", "domainsbyproxy", "contactprivacy",
    "withheld", "not disclosed",
)


def _normalize_date(d) -> datetime | None:
    """Normalize Whois dates to UTC naive datetime"""
    if d is None:
        return None
    if isinstance(d, list):
        d = d[0]
    if isinstance(d, datetime):
        # Convert timezone-aware to UTC then strip tzinfo
        if d.tzinfo is not None:
            d = d.astimezone(timezone.utc)
        return d.replace(tzinfo=None)
    if isinstance(d, str):
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%d", "%d-%b-%Y"):
            try:
                return datetime.strptime(d.strip(), fmt)
            except ValueError:
                continue
    return None


@lru_cache(maxsize=256)
def _whois_query(reg_domain: str):
    """Whois query with LRU cache, reuses results for same domain in batch"""
    return whois.whois(reg_domain)


class WhoisAnalyzer(BaseAnalyzer):
    name = "whois"
    requires_network = True
    priority = 40

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)

        if not _HAS_WHOIS:
            result.error = "python-whois not installed"
            return result

        reg_domain = extract_registered_domain(domain)

        try:
            w = _whois_query(reg_domain)
        except Exception as e:
            result.error = f"Whois query failed: {e}"
            return result

        if not w or not w.domain_name:
            delta = get_delta("whois_analyzer", "no_whois_record", 10)
            result.raw_data = {"found": False}
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="no_whois_record",
                value="no record", delta=delta,
                description="No Whois record, may be newly registered or non-standard domain"))
            return result

        now = datetime.now(timezone.utc).replace(tzinfo=None)
        creation = _normalize_date(w.creation_date)
        expiration = _normalize_date(w.expiration_date)
        registrar = w.registrar or ""

        # Pre-compute age_days (computed once)
        age_days = (now - creation).days if creation else None

        result.raw_data = {
            "found": True,
            "registrar": registrar,
            "creation_date": str(creation) if creation else None,
            "expiration_date": str(expiration) if expiration else None,
            "name_servers": w.name_servers if w.name_servers else [],
            "age_days": age_days,
        }

        # Read thresholds from config
        recent_days = get_threshold("whois_analyzer", "thresholds.recent_days", 90)
        new_days = get_threshold("whois_analyzer", "thresholds.new_days", 300)
        short_reg_days = get_threshold("whois_analyzer", "thresholds.short_reg_days", 366)
        established_years = get_threshold("whois_analyzer", "thresholds.established_years", 5)

        # 1. Expired domain
        if expiration and expiration < now:
            delta = get_delta("whois_analyzer", "expired_domain", 15)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="expired_domain",
                value=f"expired {expiration.date()}", delta=delta,
                description="Expired domain"))

        # 2. Short registration period
        if creation and expiration and expiration > now:
            reg_duration = (expiration - creation).days
            if reg_duration <= short_reg_days:
                delta = get_delta("whois_analyzer", "short_registration", 10)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="short_registration",
                    value=f"{reg_duration}d validity", delta=delta,
                    description=f"Short registration (≤{short_reg_days}d)"))

        # 3. Recently registered
        if age_days is not None:
            if age_days <= recent_days:
                delta = get_delta("whois_analyzer", "recently_registered", 20)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="very_recently_registered",
                    value=f"registered {age_days}d ago", delta=delta,
                    description=f"Very recently registered (≤{recent_days}d)"))
            elif age_days <= new_days:
                delta = get_delta("whois_analyzer", "newly_registered", 10)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="recently_registered",
                    value=f"registered {age_days}d ago", delta=delta,
                    description=f"Recently registered (≤{new_days}d)"))

        # 4. Privacy protection
        registrar_lower = registrar.lower()
        org = str(w.org or "").lower()
        for kw in PRIVACY_KEYWORDS:
            if kw in registrar_lower or kw in org:
                delta = get_delta("whois_analyzer", "privacy_protected", 5)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="privacy_protected",
                    value=registrar or org, delta=delta,
                    description="Whois privacy protection"))
                break

        # 5. Old domain = trust signal
        if age_days is not None and age_days > established_years * 365:
            delta = get_delta("whois_analyzer", "established_domain", -10)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="established_domain",
                value=f"{age_days // 365} years", delta=delta,
                description="Long-established domain"))

        return result
