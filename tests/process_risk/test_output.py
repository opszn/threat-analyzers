"""process-risk 输出格式测试"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "process-risk"))

from process_risk.output import output_report


def _make_report(hash_val="d41d8cd98f00b204e9800998ecf8427e", score=30, level="low"):
    return {
        "hash": hash_val,
        "risk_score": score,
        "risk_level": level,
        "verdict": {
            "action": "auto_dispose",
            "confidence": 0.8,
            "reason": "no_threat_intel",
        },
        "risk_factors": [],
        "trust_factors": [],
        "analyzed_at": "2026-01-01T00:00:00+00:00",
        "details": {},
        "_analyzer_status": {"hash_format": {"status": "ok"}},
    }


def test_output_summary(capsys):
    """summary 输出应包含 hash 和评分"""
    report = _make_report()
    output_report([report], "summary")
    captured = capsys.readouterr()
    assert "d41d8cd9" in captured.out


def test_output_json(capsys):
    """json 输出应为合法 JSON"""
    import json
    report = _make_report()
    output_report([report], "json")
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["hash"] == "d41d8cd98f00b204e9800998ecf8427e"


def test_output_table(capsys):
    """table 输出应包含表头"""
    report = _make_report()
    output_report([report], "table")
    captured = capsys.readouterr()
    assert "d41d8cd9" in captured.out


def test_output_report(capsys):
    """report 格式输出应包含所有章节"""
    report = _make_report()
    output_report([report], "report")
    captured = capsys.readouterr()
    assert "PROCESS RISK REPORT" in captured.out
    assert "EXECUTIVE SUMMARY" in captured.out
    assert "RECOMMENDATIONS" in captured.out
    assert "THREAT INTELLIGENCE FINDINGS" in captured.out
    assert "TRUST SIGNALS" in captured.out
    assert "CONFIDENCE ANALYSIS" in captured.out
    assert "ANALYZER STATUS" in captured.out
    assert "ANALYSIS DETAILS" in captured.out


def test_classify_error():
    """错误分类应正确识别错误类型"""
    from process_risk.output import _classify_error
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
    assert data["_analyzer_status"] == {"hash_format": {"status": "ok"}}


def test_i18n_english():
    """英文 locale 下翻译应为英文"""
    from process_risk.i18n import t
    assert t("rpt_process_title") == "PROCESS RISK REPORT"
    assert t("executive_summary") == "EXECUTIVE SUMMARY"
    assert t("rec_high_text") == "This hash shows strong indicators of malicious activity"


def test_i18n_chinese():
    """中文 locale 下翻译应为中文"""
    from process_risk.i18n import t
    assert t("rpt_process_title", "zh") == "进程风险报告"
    assert t("executive_summary", "zh") == "执行摘要"
    assert t("rec_high_text", "zh") == "该哈希值显示强烈恶意活动迹象"


def test_i18n_get_locale_env(monkeypatch):
    """get_locale 应根据环境变量返回"""
    from process_risk import i18n
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    assert i18n.get_locale() == "zh"
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert i18n.get_locale() == "en"
    monkeypatch.delenv("LANG", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.delenv("LC_MESSAGES", raising=False)
    monkeypatch.delenv("LANGUAGE", raising=False)
    assert i18n.get_locale() == "en"
