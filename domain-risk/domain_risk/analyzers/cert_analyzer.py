"""SSL Certificate analysis — CA list and timeout from thresholds.json

Optimizations:
  - Two-phase certificate retrieval: verified mode first, CERT_NONE fallback
  - Self-signed detection compares full issuer/subject tuples
  - datetime.utcnow() unified to UTC
  - Wildcard SAN matches only first-level subdomains
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone

from ..config import get_delta, get_threshold, get_threshold_list
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal


def _get_cert(domain: str, port: int = 443, timeout: float = 5.0) -> tuple[dict | None, str | None]:
    """Two-phase cert retrieval: verified mode first, CERT_NONE fallback.
    Returns (cert_dict_or_none, error_message_or_none)."""
    # Phase 1: Normal verification, gets full cert fields
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                if cert:
                    return cert, None
    except (ssl.SSLCertVerificationError, ssl.SSLError):
        # Cert verification failed (self-signed, expired, etc.), go to phase 2
        pass
    except (socket.timeout, socket.gaierror, ConnectionRefusedError,
            ConnectionResetError, OSError) as e:
        return None, f"SSL connection failed: {e}"

    # Phase 2: CERT_NONE skip verification, try to get cert
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)
                if der:
                    return {"has_cert": True, "binary_only": True}, None
                return None, None
    except (socket.timeout, socket.gaierror, ConnectionRefusedError,
            ConnectionResetError, OSError, ssl.SSLError) as e:
        return None, f"SSL connection failed: {e}"


def _parse_cert_date(date_str: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue
    return None


def _wildcard_match(domain: str, san: str) -> bool:
    """Wildcard SAN match, only allow first-level subdomains (*.example.com doesn't match a.b.example.com)"""
    if not san.startswith("*."):
        return domain == san
    # *.example.com → requires domain exactly X.example.com (X contains no dots)
    suffix = san[1:]  # .example.com
    if not domain.endswith(suffix):
        return False
    prefix = domain[:-len(suffix)]  # X part
    return "." not in prefix and len(prefix) > 0


class CertAnalyzer(BaseAnalyzer):
    name = "cert"
    requires_network = True
    priority = 50

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)

        # Read from config
        trusted_cas = set(
            ca.lower() for ca in
            get_threshold_list("cert_analyzer", "trusted_cas", [
                "DigiCert", "Let's Encrypt", "GlobalSign", "Sectigo",
                "GeoTrust", "Comodo", "GoDaddy", "Amazon",
                "Google Trust Services", "Cloudflare"
            ])
        )
        timeout = get_threshold("cert_analyzer", "timeout_seconds", 5)

        cert, cert_error = _get_cert(domain, timeout=timeout)

        if cert_error:
            result.raw_data = {"has_cert": False, "connection_failed": True}
            result.error = cert_error
            return result

        if cert is None:
            delta = get_delta("cert_analyzer", "no_cert", 5)
            result.raw_data = {"has_cert": False}
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="no_cert",
                value="No SSL certificate or connection failed", delta=delta,
                description="Unable to retrieve SSL certificate"))
            return result

        if cert.get("binary_only"):
            result.raw_data = {"has_cert": True, "parse_failed": True}
            return result

        issuer_tuple = cert.get("issuer", ())
        subject_tuple = cert.get("subject", ())
        issuer_parts = dict(x[0] for x in issuer_tuple if x)
        issuer_org = issuer_parts.get("organizationName", "")
        issuer_cn = issuer_parts.get("commonName", "")
        subject_parts = dict(x[0] for x in subject_tuple if x)
        subject_cn = subject_parts.get("commonName", "")

        not_before = _parse_cert_date(cert.get("notBefore", ""))
        not_after = _parse_cert_date(cert.get("notAfter", ""))

        san_list = [v for _, v in cert.get("subjectAltName", [])]

        result.raw_data = {
            "has_cert": True,
            "issuer_org": issuer_org, "issuer_cn": issuer_cn,
            "subject_cn": subject_cn,
            "not_before": str(not_before) if not_before else None,
            "not_after": str(not_after) if not_after else None,
            "san": san_list[:10],
        }

        now = datetime.now(timezone.utc).replace(tzinfo=None)

        # 1. Expired certificate
        if not_after and not_after < now:
            delta = get_delta("cert_analyzer", "expired_cert", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="expired_cert",
                value=f"expired {not_after.date()}", delta=delta,
                description="SSL certificate has expired"))

        # 2. Self-signed — compare full issuer/subject tuple
        is_self_signed = (issuer_tuple == subject_tuple and
                          not any(t in issuer_org.lower() for t in trusted_cas))
        if is_self_signed:
            delta = get_delta("cert_analyzer", "self_signed", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="self_signed",
                value=issuer_org or issuer_cn or "unknown",
                delta=delta,
                description="Self-signed certificate"))

        # 3. Trusted CA
        if any(t in issuer_org.lower() for t in trusted_cas):
            delta = get_delta("cert_analyzer", "trusted_ca", -5)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="trusted_issuer",
                value=issuer_org, delta=delta,
                description=f"Issued by trusted CA: {issuer_org}"))

        # 4. SAN mismatch — wildcard only matches first-level subdomain
        if san_list and not any(_wildcard_match(domain, s) for s in san_list):
            delta = get_delta("cert_analyzer", "san_mismatch", 5)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="san_mismatch",
                value=f"{domain} not in SAN", delta=delta,
                description="Certificate SAN does not match current domain"))

        return result
