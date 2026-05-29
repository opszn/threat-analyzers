"""domain-risk 分析器测试 — format_validator"""

from domain_risk.analyzers.format_validator import FormatValidator

analyzer = FormatValidator()


def test_valid_simple_domain():
    result = analyzer.analyze("example.com")
    assert not result.risk_signals
    assert result.raw_data.get("valid") is True


def test_valid_subdomain():
    result = analyzer.analyze("api.example.com")
    assert not result.risk_signals
    assert result.raw_data.get("valid") is True


def test_valid_with_hyphen():
    result = analyzer.analyze("my-domain.com")
    assert not result.risk_signals


def test_valid_numeric_domain():
    result = analyzer.analyze("123.com")
    assert not result.risk_signals


def test_invalid_empty_domain():
    result = analyzer.analyze("")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False


def test_invalid_double_dot():
    result = analyzer.analyze("example..com")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False


def test_invalid_url_params():
    result = analyzer.analyze("example.com?foo=bar")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False


def test_invalid_srv_record():
    result = analyzer.analyze("_http._tcp.example.com")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False


def test_no_dot_domain():
    """无点号域名应被标记"""
    result = analyzer.analyze("localhost")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False


def test_ip_address():
    """IP 地址应被识别为非域名"""
    result = analyzer.analyze("192.168.1.1")
    assert result.trust_signals
    assert any(s.signal == "ip_address" for s in result.trust_signals)


def test_numeric_tld():
    """纯数字 TLD 应被标记"""
    result = analyzer.analyze("example.123")
    assert result.risk_signals
    assert result.raw_data.get("valid") is False
