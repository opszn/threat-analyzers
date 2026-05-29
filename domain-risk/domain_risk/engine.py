"""Domain risk analysis orchestration engine"""

from __future__ import annotations

from datetime import datetime, timezone

from .analyzers.base import AnalyzerResult, BaseAnalyzer
from .utils.scoring import ScoreResult, calculate_score


class DomainRiskEngine:
    def __init__(self, analyzers: list[BaseAnalyzer]):
        self.analyzers = sorted(analyzers, key=lambda a: a.priority)

    def analyze(self, domain: str, context: dict | None = None) -> dict:
        """Analyze a single domain, returns full report"""
        domain = domain.strip().rstrip(".").lower()
        context = dict(context) if context else {}
        results: list[AnalyzerResult] = []

        for analyzer in self.analyzers:
            try:
                result = analyzer.analyze(domain, context)
                results.append(result)
                # Inject trusted domain trust match into context for downstream analyzers to skip brand/DGA checks
                if (analyzer.name == "trusted"
                        and result.trust_signals
                        and result.raw_data.get("match_type") not in ("none", "suspicious_tld")):
                    context["_trusted_match"] = result.raw_data.get("match_type")
            except Exception as e:
                results.append(AnalyzerResult(
                    analyzer_name=analyzer.name, error=str(e)))

        score_result = calculate_score(results)
        verdict = self._make_verdict(score_result, results)

        details = {}
        for r in results:
            if not r.error and not r.skipped and r.raw_data:
                details[r.analyzer_name] = r.raw_data

        analyzer_status = {}
        for r in results:
            if r.error:
                analyzer_status[r.analyzer_name] = {"status": "error", "reason": r.error}
            elif r.skipped:
                analyzer_status[r.analyzer_name] = {"status": "skipped"}
            else:
                analyzer_status[r.analyzer_name] = {"status": "ok"}

        report = {
            "domain": domain,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            **score_result.to_dict(),
            "verdict": verdict,
            "details": details,
            "_analyzer_status": analyzer_status,
        }

        errors = {r.analyzer_name: r.error for r in results if r.error}
        if errors:
            report["errors"] = errors

        return report

    def analyze_batch(self, domains: list[str],
                      context: dict | None = None) -> list[dict]:
        """Batch analysis"""
        return [self.analyze(d, context) for d in domains]

    def _make_verdict(self, score: ScoreResult,
                      results: list[AnalyzerResult]) -> dict:
        """Generate action recommendation"""
        action_map = {
            "unknown": "manual_review",
            "low": "auto_dispose",
            "suspicious": "manual_review",
            "high": "manual_review",
            "confirmed": "escalate",
        }
        action = action_map.get(score.risk_level, "manual_review")

        # Build reason summary
        reasons = []
        for f in score.risk_factors[:3]:
            reasons.append(f.signal)
        for f in score.trust_factors[:2]:
            reasons.append(f.signal)
        reason = " + ".join(reasons) if reasons else "insufficient data"

        # Confidence: more signals, more consistent direction → higher confidence
        total_signals = len(score.risk_factors) + len(score.trust_factors)
        if total_signals == 0:
            confidence = 0.3
        elif score.risk_level == "low" and not score.risk_factors:
            confidence = 0.95
        elif score.risk_level == "confirmed" and not score.trust_factors:
            confidence = 0.90
        else:
            confidence = min(0.5 + total_signals * 0.1, 0.85)

        return {
            "action": action,
            "confidence": round(confidence, 2),
            "reason": reason,
        }
