"""process-risk 引擎与评分测试"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "process-risk"))

from process_risk.analyzers import OFFLINE_ANALYZERS
from process_risk.engine import ProcessRiskEngine


def _make_engine():
    return ProcessRiskEngine([cls() for cls in OFFLINE_ANALYZERS])


def test_score_range():
    """评分必须在 -100~100 之间"""
    engine = _make_engine()
    md5_hash = "d41d8cd98f00b204e9800998ecf8427e"
    report = engine.analyze(md5_hash)
    score = report["risk_score"]
    assert -100 <= score <= 100


def test_valid_hash_analysis():
    """合法 hash 应正常返回报告"""
    engine = _make_engine()
    md5_hash = "d41d8cd98f00b204e9800998ecf8427e"
    report = engine.analyze(md5_hash)
    assert "hash" in report
    assert "risk_score" in report
    assert "risk_level" in report


def test_invalid_hash():
    """无效 hash 应返回报告（含风险信号）"""
    engine = _make_engine()
    report = engine.analyze("not-a-hash")
    assert "risk_score" in report


def test_sha256_hash():
    """SHA256 hash 应被正确识别"""
    engine = _make_engine()
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    report = engine.analyze(sha256)
    assert report["hash"] == sha256.lower()


def test_batch_analysis():
    """批量分析应返回与输入数量一致的结果"""
    engine = _make_engine()
    hashes = [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    ]
    reports = engine.analyze_batch(hashes)
    assert len(reports) == 2
