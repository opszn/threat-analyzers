"""process-risk 分析器测试 — hash_format"""

from process_risk.analyzers.hash_format import HashFormatAnalyzer

analyzer = HashFormatAnalyzer()


def test_valid_md5():
    result = analyzer.analyze("d41d8cd98f00b204e9800998ecf8427e")
    assert result.raw_data.get("hash_type") == "md5"
    assert not result.risk_signals


def test_valid_sha1():
    result = analyzer.analyze("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    assert result.raw_data.get("hash_type") == "sha1"
    assert not result.risk_signals


def test_valid_sha256():
    result = analyzer.analyze("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert result.raw_data.get("hash_type") == "sha256"
    assert not result.risk_signals


def test_valid_sha512():
    result = analyzer.analyze(
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    )
    assert result.raw_data.get("hash_type") == "sha512"
    assert not result.risk_signals


def test_invalid_hash():
    """无效 hash 应产生风险信号"""
    result = analyzer.analyze("not-a-valid-hash")
    assert result.risk_signals
    assert any(s.signal == "invalid_hash" for s in result.risk_signals)


def test_empty_hash():
    """空 hash 应产生风险信号"""
    result = analyzer.analyze("")
    assert result.risk_signals
    assert any(s.signal == "invalid_hash" for s in result.risk_signals)


def test_valid_sha256_uppercase():
    result = analyzer.analyze("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
    assert result.raw_data.get("hash_type") == "sha256"
    assert not result.risk_signals


def test_hash_with_whitespace():
    """带空格的 hash 应正常处理"""
    result = analyzer.analyze("  d41d8cd98f00b204e9800998ecf8427e  ")
    assert result.raw_data.get("hash_type") == "md5"
