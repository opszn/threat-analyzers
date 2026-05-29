"""风险评分计算器 — 从 thresholds.json 读取基准分和等级阈值"""

from __future__ import annotations

from dataclasses import dataclass

from ..analyzers.base import AnalyzerResult, RiskSignal
from ..config import get_threshold


@dataclass
class ScoreResult:
    score: int
    risk_level: str  # unknown / low / suspicious / high / confirmed
    risk_factors: list[RiskSignal]
    trust_factors: list[RiskSignal]

    def to_dict(self) -> dict:
        return {
            "risk_score": self.score,
            "risk_level": self.risk_level,
            "risk_factors": [
                {"analyzer": s.analyzer, "signal": s.signal,
                 "value": s.value, "delta": s.delta}
                for s in self.risk_factors
            ],
            "trust_factors": [
                {"analyzer": s.analyzer, "signal": s.signal,
                 "value": s.value, "delta": s.delta}
                for s in self.trust_factors
            ],
        }


def calculate_score(results: list[AnalyzerResult]) -> ScoreResult:
    """汇总所有分析器结果，计算最终分数和风险等级"""
    base_score = get_threshold("scoring", "base_score", 0)
    level_unknown = get_threshold("scoring", "levels.unknown", 0)
    level_suspicious = get_threshold("scoring", "levels.suspicious", 30)
    level_high = get_threshold("scoring", "levels.high", 70)

    risk_factors = []
    trust_factors = []

    for r in results:
        if r.error or r.skipped:
            continue
        risk_factors.extend(r.risk_signals)
        trust_factors.extend(r.trust_signals)

    total_delta = sum(s.delta for s in risk_factors) + sum(s.delta for s in trust_factors)
    score = max(-100, min(100, base_score + total_delta))

    if score == level_unknown:
        level = "unknown"
    elif score < level_unknown:
        level = "low"
    elif score <= level_suspicious:
        level = "suspicious"
    elif score <= level_high:
        level = "high"
    else:
        level = "confirmed"

    # 按 delta 绝对值排序，最显著的因素排前面
    risk_factors.sort(key=lambda s: abs(s.delta), reverse=True)
    trust_factors.sort(key=lambda s: abs(s.delta), reverse=True)

    return ScoreResult(score=score, risk_level=level,
                       risk_factors=risk_factors, trust_factors=trust_factors)
