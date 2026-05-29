"""VirusTotal analyzer — multi-engine cross-detection

VT v3 API: GET https://www.virustotal.com/api/v3/files/{hash}
Free Key: 4 req/min, 500/day
Auth: x-apikey header

Credential priority:
1. context["vt_api_key"]
2. Environment variable VT_API_KEY
3. ~/.process-risk/virustotal.json
"""

from __future__ import annotations

import logging
import os

from ..config import get_delta, get_threshold, load_vt_config
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

logger = logging.getLogger(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"


def _query_vt(hash_value: str, api_key: str,
              timeout: int = 15) -> dict:
    """Query VirusTotal v3 file report"""
    import warnings

    import requests
    from urllib3.exceptions import InsecureRequestWarning
    warnings.filterwarnings("ignore", category=InsecureRequestWarning)

    url = f"{VT_BASE}/files/{hash_value}"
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


class VirusTotalAnalyzer(BaseAnalyzer):
    """VirusTotal multi-engine detection analyzer

    Extracted:
    - Multi-engine detection rate (malicious/total)
    - Reputation score
    - Tags
    - Filenames (names)
    - Malware signature (popular_threat_classification)
    """
    name = "virustotal"
    requires_network = True
    priority = 35  # After ti(30)

    def analyze(self, hash_value: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        context = context if context is not None else {}

        if context.get("_skip_remaining"):
            result.skipped = True
            result.raw_data = {"reason": "Invalid hash format, skipping VT query"}
            return result

        # Get API Key
        api_key = context.get("vt_api_key") or os.environ.get("VT_API_KEY", "")
        if not api_key:
            cfg = load_vt_config()
            api_key = cfg.get("api_key", "")

        if not api_key:
            result.skipped = True
            result.raw_data = {"reason": "VT API Key not configured (set VT_API_KEY or run process-risk config init)"}
            return result

        timeout = get_threshold("virustotal", "timeout_seconds", 15)

        vt_result = _query_vt(hash_value, api_key, timeout=timeout)
        result.raw_data = vt_result

        if vt_result["status"] != "ok":
            if vt_result["status"] == "not_found":
                # VT no record → light trust signal (unknown file, no penalty)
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
        tags = attrs.get("tags", [])
        names = attrs.get("names", [])

        # Malware classification
        threat_class = attrs.get("popular_threat_classification", {})
        threat_label = threat_class.get("suggested_threat_label", "")
        threat_categories = []
        for cat in threat_class.get("popular_threat_category", []):
            threat_categories.append(cat.get("value", ""))

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        undetected = stats.get("undetected", 0)
        harmless = stats.get("harmless", 0)
        total = malicious + suspicious + undetected + harmless

        detection_ratio = malicious / total if total > 0 else 0

        # Store in raw_data for output use
        result.raw_data = {
            "status": "ok",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": total,
            "detection_ratio": round(detection_ratio, 3),
            "reputation": reputation,
            "tags": tags[:10],
            "names": names[:3],
            "threat_label": threat_label,
            "threat_categories": threat_categories[:5],
        }

        self._score(result, detection_ratio, malicious, total,
                    harmless, reputation, tags, threat_label, threat_categories)
        return result

    def _score(self, result: AnalyzerResult,
               detection_ratio: float, malicious: int, total: int,
               harmless: int, reputation: int, tags: list,
               threat_label: str, threat_categories: list):
        """Score based on VT results"""

        # Detection rate scoring
        if total > 0:
            high_threshold = get_threshold("virustotal", "detection_thresholds.high", 0.5)
            medium_threshold = get_threshold("virustotal", "detection_thresholds.medium", 0.2)
            low_threshold = get_threshold("virustotal", "detection_thresholds.low", 0.05)

            if detection_ratio >= high_threshold:
                delta = get_delta("virustotal", "high_detection", 20)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_high_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT high detection rate: {malicious}/{total} engines flagged"))
            elif detection_ratio >= medium_threshold:
                delta = get_delta("virustotal", "medium_detection", 10)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_medium_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT medium detection rate: {malicious}/{total} engines flagged"))
            elif detection_ratio >= low_threshold:
                delta = get_delta("virustotal", "low_detection", 5)
                result.risk_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_low_detection",
                    value=f"{malicious}/{total} ({detection_ratio:.0%})",
                    delta=delta,
                    description=f"VT low detection rate: {malicious}/{total} engines flagged"))
            elif malicious == 0 and harmless > 0:
                delta = get_delta("virustotal", "clean", -10)
                result.trust_signals.append(RiskSignal(
                    analyzer=self.name, signal="vt_clean",
                    value=f"0/{total}",
                    delta=delta,
                    description="All VT engines clean"))

        # Reputation scoring
        if reputation < -50:
            delta = get_delta("virustotal", "bad_reputation", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_bad_reputation",
                value=f"reputation={reputation}",
                delta=delta,
                description=f"VT very low reputation: {reputation}"))
        elif reputation > 50:
            delta = get_delta("virustotal", "good_reputation", -10)
            result.trust_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_good_reputation",
                value=f"reputation={reputation}",
                delta=delta,
                description=f"VT high reputation: {reputation}"))

        # Malware signature
        if threat_label:
            delta = get_delta("virustotal", "known_malware", 15)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_known_malware",
                value=threat_label,
                delta=delta,
                description=f"VT malware signature: {threat_label}"))

        # Malicious tags
        malicious_tags = [t for t in tags if t in {
            "malware", "trojan", "ransomware", "backdoor",
            "rootkit", "keylogger", "worm", "downloader",
            "dropper", "botnet", "c2", "exploit", "phishing",
        }]
        if malicious_tags:
            delta = get_delta("virustotal", "malicious_tags", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="vt_malicious_tags",
                value=", ".join(malicious_tags[:3]),
                delta=delta,
                description=f"VT malicious tags: {', '.join(malicious_tags[:3])}"))
