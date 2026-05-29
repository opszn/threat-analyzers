"""domain-risk 输出格式测试"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "domain-risk"))

from domain_risk.output import output_report


def _make_report(domain="example.com", score=45, level="suspicious"):
    return {
        "domain": domain,
        "risk_score": score,
        "risk_level": level,
        "verdict": {
            "action": "manual_review",
            "confidence": 0.6,
            "reason": "suspicious_tld",
        },
        "risk_factors": [],
        "trust_factors": [],
        "analyzed_at": "2026-01-01T00:00:00+00:00",
        "details": {},
        "_analyzer_status": {"format": {"status": "ok"}, "trusted": {"status": "ok"}},
    }


def test_output_summary(capsys):
    """summary 输出应包含关键信息"""
    report = _make_report()
    output_report([report], "summary")
    captured = capsys.readouterr()
    assert "example.com" in captured.out
    assert "45" in captured.out
    assert "suspicious" in captured.out


def test_output_json(capsys):
    """json 输出应为合法 JSON"""
    import json
    report = _make_report()
    output_report([report], "json")
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["domain"] == "example.com"
    assert data["risk_score"] == 45


def test_output_table(capsys):
    """table 输出应包含表头和数据行"""
    report = _make_report()
    output_report([report], "table")
    captured = capsys.readouterr()
    assert "example.com" in captured.out


def test_output_jsonl(capsys):
    """jsonl 输出每行一个 JSON 对象"""
    import json
    reports = [
        _make_report("a.com", -10, "low"),
        _make_report("b.com", 80, "confirmed"),
    ]
    output_report(reports, "jsonl")
    captured = capsys.readouterr()
    lines = [line for line in captured.out.strip().split("\n") if line.strip()]
    assert len(lines) == 2
    for line in lines:
        data = json.loads(line)
        assert "domain" in data


def test_output_summary_low(capsys):
    """low 级别输出应正确显示"""
    report = _make_report("google.com", -10, "low")
    output_report([report], "summary")
    captured = capsys.readouterr()
    assert "low" in captured.out


def test_output_summary_confirmed(capsys):
    """confirmed 级别输出应正确显示"""
    report = _make_report("evil.xyz", 85, "confirmed")
    output_report([report], "summary")
    captured = capsys.readouterr()
    assert "confirmed" in captured.out


def test_output_report(capsys):
    """report 格式输出应包含所有章节"""
    report = _make_report("evil.xyz", 75, "high")
    output_report([report], "report")
    captured = capsys.readouterr()
    assert "DOMAIN RISK REPORT" in captured.out
    assert "EXECUTIVE SUMMARY" in captured.out
    assert "RECOMMENDATIONS" in captured.out
    assert "THREAT INTELLIGENCE FINDINGS" in captured.out
    assert "TRUST SIGNALS" in captured.out
    assert "CONFIDENCE ANALYSIS" in captured.out
    assert "ANALYZER STATUS" in captured.out
    assert "ANALYSIS DETAILS" in captured.out


def test_classify_error():
    """错误分类应正确识别错误类型"""
    from domain_risk.output import _classify_error
    assert _classify_error("VT query timed out (15s)") == "timeout"
    assert _classify_error("VT API quota exceeded") == "quota_exceeded"
    assert _classify_error("VT API Key not configured") == "not_configured"
    assert _classify_error("Invalid VT API Key") == "auth_error"
    assert _classify_error("SSL connection failed") == "connection_error"
    assert _classify_error("Some random failure") == "error"


def test_json_has_enriched_fields(capsys):
    """JSON 输出应包含 summary, recommendations, _analyzer_status 字段"""
    import json
    report = _make_report()
    output_report([report], "json")
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "summary" in data
    assert "recommendations" in data
    assert "_analyzer_status" in data
    assert data["_analyzer_status"] == {"format": {"status": "ok"}, "trusted": {"status": "ok"}}


def test_i18n_english(capsys):
    """英文 locale 下报告应为英文"""
    from domain_risk.i18n import t
    assert t("report_title") == "DOMAIN RISK REPORT"
    assert t("executive_summary") == "EXECUTIVE SUMMARY"
    assert t("level_low") == "low"
    assert t("level_high") == "high"
    assert t("rec_high_text") == "This domain shows strong indicators of malicious activity"


def test_i18n_chinese(capsys):
    """中文 locale 下报告应为中文"""
    from domain_risk.i18n import t
    assert t("report_title", "zh") == "域名风险报告"
    assert t("executive_summary", "zh") == "执行摘要"
    assert t("level_low", "zh") == "可信"
    assert t("level_high", "zh") == "高风险"
    assert t("rec_high_text", "zh") == "该域名显示强烈恶意活动迹象"


def test_i18n_get_locale_env(monkeypatch):
    """get_locale 应根据环境变量返回"""
    from domain_risk import i18n
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    assert i18n.get_locale() == "zh"
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert i18n.get_locale() == "en"
    monkeypatch.delenv("LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.delenv("LANGUAGE", raising=False)
    assert i18n.get_locale() == "en"
