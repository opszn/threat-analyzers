"""Domain format validation (ported from domain_validator.py + Westen v2.2 decision tree P1)"""

from __future__ import annotations

import re

from ..config import get_delta, get_valid_tlds
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

_DOMAIN_RE = re.compile(
    r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

_SRV_RE = re.compile(r'^_[a-zA-Z0-9]+\._[a-zA-Z]+\.')
_URL_PARAM_RE = re.compile(r'[?&=]')
_IP_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')


class FormatValidator(BaseAnalyzer):
    name = "format"
    requires_network = False
    priority = 10

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        issues = []

        # Empty domain
        if not domain:
            issues.append("empty domain")

        # IP address (not a domain)
        elif _IP_RE.match(domain):
            result.raw_data = {"type": "ip_address", "value": domain}
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="ip_address",
                value=domain, delta=0,
                description="IP address, not a domain format"))
            return result

        # SRV record format _service._tcp.example.com
        elif _SRV_RE.match(domain):
            issues.append("SRV record format")

        # URL parameters mixed in
        elif _URL_PARAM_RE.search(domain):
            issues.append("contains URL parameter characters")

        # No dot (not a domain)
        elif "." not in domain:
            issues.append("no dot separator")

        # Numeric TLD
        else:
            tld = domain.rsplit(".", 1)[-1]
            if tld.isdigit():
                issues.append(f"numeric TLD(.{tld})")
            # Basic format check
            elif not _DOMAIN_RE.match(domain):
                # Allow domains containing Chinese characters
                if not any('一' <= c <= '鿿' for c in domain):
                    issues.append("invalid format")
            # TLD validity check (based on IANA list)
            elif tld.lower() not in get_valid_tlds():
                issues.append(f"invalid TLD(.{tld})")

        if issues:
            desc = ", ".join(issues)
            result.raw_data = {"valid": False, "issues": issues}
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="invalid_format",
                value=desc, delta=-get_delta("format_validator", "invalid_format", 40),
                description=f"Invalid domain format: {desc}"))
        else:
            result.raw_data = {"valid": True, "issues": []}

        return result
