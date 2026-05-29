"""domain-risk 引擎与评分测试"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "domain-risk"))

from domain_risk.analyzers import OFFLINE_ANALYZERS
from domain_risk.engine import DomainRiskEngine


def _make_engine():
    return DomainRiskEngine([cls() for cls in OFFLINE_ANALYZERS])


def test_score_range():
    """评分必须在 -100~100 之间"""
    engine = _make_engine()
    report = engine.analyze("example.com")
    score = report["risk_score"]
    assert -100 <= score <= 100


def test_report_has_required_fields():
    """报告必须包含必要字段"""
    engine = _make_engine()
    report = engine.analyze("example.com")
    for key in ("domain", "risk_score", "risk_level", "verdict", "analyzed_at", "details"):
        assert key in report, f"Missing field: {key}"


def test_verdict_is_dict():
    """verdict 应是一个包含 action/reason/confidence 的 dict"""
    engine = _make_engine()
    report = engine.analyze("example.com")
    v = report["verdict"]
    assert isinstance(v, dict)
    assert "action" in v
    assert "reason" in v
    assert "confidence" in v


def test_batch_analysis():
    """批量分析应返回与输入数量一致的结果"""
    engine = _make_engine()
    domains = ["google.com", "microsoft.com", "example.xyz"]
    reports = engine.analyze_batch(domains)
    assert len(reports) == 3
    assert all("risk_score" in r for r in reports)


def test_batch_report_order():
    """批量分析结果顺序应与输入一致"""
    engine = _make_engine()
    domains = ["google.com", "microsoft.com", "apple.com"]
    reports = engine.analyze_batch(domains)
    assert reports[0]["domain"] == "google.com"
    assert reports[1]["domain"] == "microsoft.com"
    assert reports[2]["domain"] == "apple.com"


def test_risk_level_classification():
    """风险等级分类应正确"""
    engine = _make_engine()

    # 可信域名 → low
    report = engine.analyze("google.com")
    assert report["risk_level"] == "low"

    # 可疑 TLD → 至少 suspicious
    report = engine.analyze("example.xyz")
    assert report["risk_level"] in ("suspicious", "high", "confirmed")
