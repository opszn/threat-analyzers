"""domain-risk 分析器测试 — brand_detector"""

from domain_risk.analyzers.brand_detector import BrandDetector

analyzer = BrandDetector()


def test_official_domain_no_risk():
    """官方域名本身不应标记风险"""
    result = analyzer.analyze("paypal.com")
    assert result.raw_data.get("is_official") is True
    assert not result.risk_signals


def test_levenshtein_similar():
    """Levenshtein 编辑距离为 1 的域名应标记高相似"""
    result = analyzer.analyze("ppaypal.com")
    assert result.risk_signals


def test_no_brand_match():
    """无品牌匹配的域名不应有风险信号"""
    result = analyzer.analyze("xyz123random.com")
    assert not result.risk_signals


def test_brand_variant_has_match_info():
    """仿冒域名应在 raw_data 中包含匹配信息"""
    result = analyzer.analyze("paypal-fake.com")
    assert result.raw_data.get("best_match") is not None
    assert result.raw_data.get("similarity") is not None
