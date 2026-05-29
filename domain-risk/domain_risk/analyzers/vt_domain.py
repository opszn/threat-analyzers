"""VirusTotal domain analyzer — public threat intelligence

VT v3 API: GET https://www.virustotal.com/api/v3/domains/{domain}
Free Key: 4 req/min, 500/day
Auth: x-apikey header

Credential priority:
1. context["vt_api_key"]
2. Environment variable VT_API_KEY
3. ~/.domain-risk/virustotal.json

Extracted:
- Multi-engine detection rate (malicious/total)
- Reputation score
- Categories
- Whois summary
- Associated threats
- Tags
"""

from __future__ import annotations

import logging
import os

from ..config import get_delta, get_threshold
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

logger = logging.getLogger(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"


def _query_vt_domain(domain: str, api_key: str,
                     timeout: int = 15) -> dict:
    """Query VirusTotal v3 domain report"""
    import warnings

    import requests
    from urllib3.exceptions import InsecureRequestWarning
    warnings.filterwarnings("ignore", category=InsecureRequestWarning)

    url = f"{VT_BASE}/domains/{domain}"
    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
    }

    try:
        resp = requests.get(url, headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return {"status": "not_found"}
        if resp.status_code == 429:
            return {"status": "rate_limited", "error": "VT API quota exceeded"}
        if resp.status_code == 401:
            return {"status": "auth_error", "error": "Invalid VT API Key"}
        resp.raise_for_status()
        return {"status": "ok", "data": resp.json()}
    except requests.exceptions.Timeout:
        return {"status": "error", "error": f"VT query timed out ({timeout}s)"}
    except requests.exceptions.RequestException as e:
        return {"status": "error", "error": f"VT request failed: {str(e)[:100]}"}
    except Exception as e:
        return {"status": "error", "error": f"VT exception: {str(e)[:100]}"}


class VTDomainAnalyzer(BaseAnalyzer):
    """VirusTotal domain intelligence analyzer

    Extracted:
    - Multi-engine detection rate
    - Reputation score
    - Security categories
    - Whois summary
    - Associated threats
    """
    name = "vt_domain"
    requires_network = True
    priority = 55  # After cert(50), same level as ti(55)

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        context = context if context is not None else {}

        # Get API Key
        api_key = context.get("vt_api_key") or os.environ.get("VT_API_KEY", "")
        if not api_key:
            cfg = self._load_vt_config()
            api_key = cfg.get("api_key", "")

        if not api_key:
            result.skipped = True
            result.raw_data = {"reason": "VT API Key not configured (set VT_API_KEY or run domain-risk config init)"}
            return result

        timeout = get_threshold("vt_domain", "timeout_seconds", 15)
        vt_result = _query_vt_domain(domain, api_key, timeout=timeout)
        result.raw_data = vt_result

        if vt_result["status"] != "ok":
            if vt_result["status"] == "not_found":
                result.raw_data["note"] = "No VT record"
            elif vt_result["status"] == "rate_limited":
                result.skipped = True
                result.raw_data = {"reason": "VT API quota exceeded"}
            elif vt_result["status"] == "auth_error":
                result.skipped = True
                result.raw_data = {"reason": "Invalid VT API Key"}
            return result

        # Extract key data
        attrs = vt_result["data"].get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        reputation = attrs.get("reputation", 0)
        categories = attrs.get("categories", {})
        tags = attrs.get("tags", [])
        whois = attrs.get("whois", "")

        # Summarize engine detections
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + undetected + harmless
        detection_ratio = malicious / total if total > 0 else 0

        # Extract engine detection details
        results_map = attrs.get("last_analysis_results", {})
        malicious_engines = [
            {"engine": k, "category": v.get("category", ""),
             "result": v.get("result", "")}
            for k, v in results_map.items()
            if v.get("category") == "malicious"
        ][:5]  # Only keep first 5

        # Associated IPs / subdomains
        resolved_ips = attrs.get("resolutions", [])[:5]
        subdomains = attrs.get("subdomains", [])[:10]

        # Store in raw_data
        result.raw_data = {
            "status": "ok",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": total,
            "detection_ratio": round(detection_ratio, 3),
            "reputation": reputation,
            "categories": categories,
            "tags": tags[:10],
            "malicious_engines": malicious_engines,
            "resolved_ips": [
                {"ip": r.get("ip_address", ""), "last_resolved": r.get("last_resolved", "")}
                for r in resolved_ips
            ],
            "subdomains": subdomains,
            "whois_summary": whois[:500] if whois else "",
        }

        self._score(result, detection_ratio, malicious, total,
                    harmless, reputation, categories, tags, malicious_engines)
        return result

    def _score(self, result: AnalyzerResult,
               detection_ratio: float, malicious: int, total: int,
               harmless: int, reputation: int, categories: dict, tags: list,
               malicious_engines: list):
        """Score based on VT domain results"""

        # Detection rate scoring
        if total > 0:
            high_threshold = get_threshold("vt_domain", "detection_thresholds.high", 0.5)
            medium_threshold = get_threshold("vt_domain", "detection_thresholds.medium", 0.2)
            low_threshold = get_threshold("vt_domain", "detection_thresholds.low", 0.05)

            if detection_ratio >= high_threshold:
                delta = get_delta("vt_domain", "high_detection", 20)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_high_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT high detection rate: {malicious}/{total} engines flagged"))
            elif detection_ratio >= medium_threshold:
                delta = get_delta("vt_domain", "medium_detection", 10)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_medium_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT medium detection rate: {malicious}/{total} engines flagged"))
            elif detection_ratio >= low_threshold:
                delta = get_delta("vt_domain", "low_detection", 5)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_low_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT low detection rate: {malicious}/{total} engines flagged"))
            elif malicious == 0 and harmless > 0:
                delta = get_delta("vt_domain", "clean", -10)
                result.trust_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_clean",
                    value=f"0/{total}",
                    delta=delta,
                    description="All VT engines clean"))

        # Reputation scoring
        if reputation < -50:
            delta = get_delta("vt_domain", "bad_reputation", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_bad_reputation",
                value=f"reputation={reputation}",
                delta=delta,
                description=f"VT very low reputation: {reputation}"))
        elif reputation > 50:
            delta = get_delta("vt_domain", "good_reputation", -10)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_good_reputation",
                value=f"reputation={reputation}",
                delta=delta,
                description=f"VT high reputation: {reputation}"))

        # Malicious categories
        malicious_categories = [
            cat for cat in categories.values()
            if cat and any(kw in cat.lower() for kw in
                          ["malware", "phishing", "malicious", "suspicious"])
        ]
        if malicious_categories:
            delta = get_delta("vt_domain", "malicious_category", 15)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_malicious_category",
                value=", ".join(malicious_categories[:2]),
                delta=delta,
                description=f"VT malicious category: {', '.join(malicious_categories[:2])}"))

        # Malicious tags
        malicious_tags = [t for t in tags if t in {
            "malware", "phishing", "suspicious", "dga", "c2",
            "ransomware", "trojan", "botnet",
        }]
        if malicious_tags:
            delta = get_delta("vt_domain", "malicious_tags", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_malicious_tags",
                value=", ".join(malicious_tags[:3]),
                delta=delta,
                description=f"VT malicious tags: {', '.join(malicious_tags[:3])}"))

    def _load_vt_config(self) -> dict:
        import json
        from pathlib import Path
        cfg_path = Path.home() / ".domain-risk" / "virustotal.json"
        if cfg_path.exists():
            try:
                return json.loads(cfg_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {}
