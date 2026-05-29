"""domain-risk 分析器测试 — dga_detector"""

from domain_risk.analyzers.dga_detector import DGADetector

analyzer = DGADetector()


def test_normal_domain_not_dga():
    """正常英文域名不应被标记为 DGA"""
    result = analyzer.analyze("example.com")
    assert not result.risk_signals


def test_dga_random_domain():
    """随机长字符串域名应被标记为 DGA"""
    result = analyzer.analyze("asdkjhqwezxcmnb.com")
    assert result.risk_signals


def test_short_domain_not_dga():
    """短域名不应被标记"""
    result = analyzer.analyze("abc.com")
    assert not result.risk_signals
