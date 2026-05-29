"""domain-risk 分析器测试 — trusted_domain"""

from domain_risk.analyzers.trusted_domain import TrustedDomainAnalyzer

analyzer = TrustedDomainAnalyzer()


def test_company_a_empty_by_default():
    """company_a/company_b are empty by default, users should fill in their own"""
    result = analyzer.analyze("example-company.com")
    assert not any(s.signal == "company_a" for s in result.trust_signals)
    assert not any(s.signal == "company_b" for s in result.trust_signals)


def test_trusted_well_known():
    result = analyzer.analyze("google.com")
    assert result.trust_signals
    assert any(s.signal == "well_known" for s in result.trust_signals)


def test_trusted_cdn():
    result = analyzer.analyze("cdn.cloudflare.com")
    assert result.trust_signals
    assert any(s.signal == "cdn_cloud" for s in result.trust_signals)


def test_trusted_dev_platform():
    result = analyzer.analyze("user.github.io")
    assert result.trust_signals
    assert any(s.signal == "dev_platform" for s in result.trust_signals)


def test_trusted_ai_platform():
    result = analyzer.analyze("chat.openai.com")
    assert result.trust_signals
    assert any(s.signal == "ai_platform" for s in result.trust_signals)


def test_suspicious_tld():
    result = analyzer.analyze("example.xyz")
    assert result.risk_signals
    assert any(s.signal == "suspicious_tld" for s in result.risk_signals)


def test_freenom_tld():
    result = analyzer.analyze("example.tk")
    assert result.risk_signals
    assert any(s.signal == "freenom_tld" for s in result.risk_signals)


def test_unknown_domain_no_match():
    result = analyzer.analyze("random-unknown-domain.com")
    assert not result.risk_signals
    assert not result.trust_signals
    assert result.raw_data.get("match_type") == "none"
