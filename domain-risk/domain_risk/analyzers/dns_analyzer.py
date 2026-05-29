"""DNS record analysis — lists and thresholds from thresholds.json

Optimizations:
  - Concurrent DNS queries (ThreadPoolExecutor), 7 queries run in parallel
  - _safe_resolve returns TTL along with records, eliminates duplicate A record queries
  - Parking NS uses suffix matching to avoid substring false positives
  - DMARC detection queries _dmarc.{domain} TXT record
  - parking_ip/parking_ns delta unified from config
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from ..config import get_delta, get_threshold, get_threshold_list
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

try:
    import dns.rdatatype
    import dns.resolver
    _HAS_DNS = True
except ImportError:
    _HAS_DNS = False


def _safe_resolve(domain: str, rdtype: str, timeout: float = 5.0) -> tuple[list, int | None, str | None]:
    """DNS query, returns (records, ttl, error). error is set on resolver failure."""
    try:
        answers = dns.resolver.resolve(domain, rdtype, lifetime=timeout)
        records = [str(rr) for rr in answers]
        ttl = answers.rrset.ttl if answers.rrset and rdtype == "A" else None
        return records, ttl, None
    except dns.resolver.NXDOMAIN:
        return [], None, None
    except dns.resolver.NoAnswer:
        return [], None, None
    except (dns.resolver.NoNameservers, dns.resolver.LifetimeTimeout,
            dns.exception.DNSException) as e:
        return [], None, str(e)


class DNSAnalyzer(BaseAnalyzer):
    name = "dns"
    requires_network = True
    priority = 45

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)

        if not _HAS_DNS:
            result.error = "dnspython not installed"
            return result

        # Read lists and thresholds from config
        parking_ips = set(get_threshold_list("dns_analyzer", "parking_ips",
                                              ["0.0.0.0", "127.0.0.1"]))
        parking_ns = get_threshold_list("dns_analyzer", "parking_ns", [])
        ff_min_ips = get_threshold("dns_analyzer", "thresholds.fast_flux_min_ips", 5)
        ff_max_ttl = get_threshold("dns_analyzer", "thresholds.fast_flux_max_ttl", 300)
        low_ttl_thresh = get_threshold("dns_analyzer", "thresholds.low_ttl_threshold", 60)

        # Concurrent queries for all DNS record types (including _dmarc TXT)
        query_tasks = {
            "a": (domain, "A"),
            "aaaa": (domain, "AAAA"),
            "cname": (domain, "CNAME"),
            "mx": (domain, "MX"),
            "ns": (domain, "NS"),
            "txt": (domain, "TXT"),
            "dmarc": (f"_dmarc.{domain}", "TXT"),
        }

        dns_results: dict[str, tuple[list, int | None, str | None]] = {}
        query_errors: list[str] = []
        with ThreadPoolExecutor(max_workers=7) as executor:
            futures = {
                executor.submit(_safe_resolve, d, rt): key
                for key, (d, rt) in query_tasks.items()
            }
            for future in as_completed(futures):
                key = futures[future]
                dns_results[key] = future.result()
                _, _, err = dns_results[key]
                if err:
                    query_errors.append(f"{key}: {err}")

        a_records, ttl, _ = dns_results["a"]
        aaaa_records, _, _ = dns_results["aaaa"]
        cname_records, _, _ = dns_results["cname"]
        mx_records, _, _ = dns_results["mx"]
        ns_records, _, _ = dns_results["ns"]
        txt_records, _, _ = dns_results["txt"]
        dmarc_records, _, _ = dns_results["dmarc"]

        result.raw_data = {
            "a": a_records, "aaaa": aaaa_records, "cname": cname_records,
            "mx": mx_records, "ns": ns_records, "txt": txt_records,
            "dmarc": dmarc_records, "ttl": ttl,
        }
        if query_errors:
            result.raw_data["query_errors"] = query_errors

        # If ALL queries failed, report error
        if len(query_errors) == len(query_tasks):
            result.error = f"DNS resolver unavailable: {query_errors[0]}"
            return result

        # 1. No records
        if not a_records and not aaaa_records and not cname_records:
            delta = get_delta("dns_analyzer", "no_dns_records", 5)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="no_dns_records",
                value="No A/AAAA/CNAME records", delta=delta,
                description="Domain cannot be resolved"))
            return result

        # 2. Fast-flux detection
        if ttl is not None and ttl < ff_max_ttl and len(a_records) >= ff_min_ips:
            delta = get_delta("dns_analyzer", "fast_flux", 15)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="fast_flux",
                value=f"TTL={ttl}s, A records={len(a_records)}",
                delta=delta,
                description="Suspected fast-flux network (low TTL + multiple IPs)"))
        elif ttl is not None and ttl < low_ttl_thresh:
            delta = get_delta("dns_analyzer", "low_ttl", 3)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="low_ttl",
                value=f"TTL={ttl}s", delta=delta,
                description="Abnormally low TTL"))

        # 3. Parking/Sinkhole IP — delta from config
        for ip in a_records:
            if ip in parking_ips:
                delta = get_delta("dns_analyzer", "parking_detected", 10)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="parking_detected",
                    value=ip, delta=delta,
                    description=f"Resolves to known parking/sinkhole IP: {ip}"))
                break

        # 4. Parking NS — suffix matching + delta from config
        parking_matched = False
        for ns in ns_records:
            ns_lower = ns.rstrip(".").lower()
            for pns in parking_ns:
                if ns_lower == pns or ns_lower.endswith("." + pns):
                    delta = get_delta("dns_analyzer", "parking_detected", 10)
                    result.risk_signals.append(RiskSignal(
                        analyzer=self.name, signal="parking_detected",
                        value=ns, delta=delta,
                        description=f"Parking nameserver: {ns}"))
                    parking_matched = True
                    break
            if parking_matched:
                break

        # 5. MX trust signal
        if mx_records:
            delta = get_delta("dns_analyzer", "has_mx", -3)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="has_mx",
                value=f"{len(mx_records)} MX records", delta=delta,
                description="Email service configured"))

        # 6. SPF/DMARC trust signal — SPF from domain TXT, DMARC from _dmarc.{domain} TXT
        has_spf = any("v=spf1" in txt.lower() for txt in txt_records)
        has_dmarc = any("v=dmarc1" in txt.lower() for txt in dmarc_records)
        if has_spf or has_dmarc:
            auth_types = []
            if has_spf:
                auth_types.append("SPF")
            if has_dmarc:
                auth_types.append("DMARC")
            delta = get_delta("dns_analyzer", "has_email_auth", -3)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="has_email_auth",
                value="/".join(auth_types), delta=delta,
                description="Email authentication configured"))

        return result
