"""Internationalization (i18n) support"""

from __future__ import annotations

import os


def get_locale() -> str:
    """Detect locale from environment variables. Returns 'zh' or 'en'."""
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        val = os.environ.get(var, "")
        if "zh" in val.lower() or "cn" in val.lower() or "tw" in val.lower():
            return "zh"
    return "en"


_LOCALE = get_locale()

TRANSLATIONS: dict[str, dict[str, str]] = {
    # Section headers
    "report_title": {"en": "PROCESS RISK REPORT", "zh": "进程风险报告"},
    "executive_summary": {"en": "EXECUTIVE SUMMARY", "zh": "执行摘要"},
    "recommendations": {"en": "RECOMMENDATIONS", "zh": "建议动作"},
    "threat_findings": {"en": "THREAT INTELLIGENCE FINDINGS", "zh": "威胁情报发现"},
    "trust_signals": {"en": "TRUST SIGNALS", "zh": "信任信号"},
    "confidence_analysis": {"en": "CONFIDENCE ANALYSIS", "zh": "置信度分析"},
    "analyzer_status": {"en": "ANALYZER STATUS", "zh": "分析器状态"},
    "analysis_details": {"en": "ANALYSIS DETAILS", "zh": "分析详情"},
    "errors": {"en": "ERRORS", "zh": "错误信息"},

    # Level labels
    "level_unknown": {"en": "unknown", "zh": "未知"},
    "level_low": {"en": "low", "zh": "可信"},
    "level_suspicious": {"en": "suspicious", "zh": "可疑"},
    "level_high": {"en": "high", "zh": "高风险"},
    "level_confirmed": {"en": "confirmed", "zh": "已确认"},

    # Action labels
    "action_auto_dispose": {"en": "auto_dispose", "zh": "自动处置"},
    "action_manual_review": {"en": "manual_review", "zh": "人工研判"},
    "action_escalate": {"en": "escalate", "zh": "升级处置"},

    # Error classification
    "err_timeout": {"en": "TIMEOUT", "zh": "超时"},
    "err_quota": {"en": "QUOTA", "zh": "配额不足"},
    "err_not_configured": {"en": "NOT CONFIGURED", "zh": "未配置"},
    "err_auth": {"en": "AUTH ERROR", "zh": "认证失败"},
    "err_connection": {"en": "CONNECTION", "zh": "连接失败"},
    "err_unknown": {"en": "ERROR", "zh": "错误"},

    # Analyzer status
    "analyzer_ok": {"en": "Completed", "zh": "完成"},
    "analyzer_skip": {"en": "Skipped", "zh": "跳过"},

    # Recommendations
    "rec_high_text": {"en": "This hash shows strong indicators of malicious activity", "zh": "该哈希值显示强烈恶意活动迹象"},  # noqa: E501
    "rec_high_action": {"en": "Quarantine associated files and investigate execution context", "zh": "隔离相关文件并调查执行上下文"},  # noqa: E501
    "rec_high_vt_text": {"en": "VirusTotal detects this as malicious", "zh": "VirusTotal 检测为恶意样本"},
    "rec_high_vt_action": {"en": "Add hash to endpoint detection blocklist", "zh": "将哈希值加入终端检测封禁列表"},
    "rec_suspicious_text": {"en": "This hash has suspicious characteristics warranting further investigation", "zh": "该哈希值具有可疑特征，建议进一步调查"},  # noqa: E501
    "rec_suspicious_action": {"en": "Manual review and sandbox analysis recommended", "zh": "建议人工审核并进行沙箱分析"},  # noqa: E501
    "rec_low_text": {"en": "This hash appears benign based on available signals", "zh": "基于现有信号，该哈希值看似可信"},  # noqa: E501
    "rec_low_action": {"en": "No action required", "zh": "无需操作"},
    "rec_unknown_text": {"en": "Insufficient data to assess this hash", "zh": "数据不足，无法评估该哈希值"},
    "rec_unknown_action": {"en": "Run with --vt flag or enable network analyzers for more data", "zh": "使用 --vt 参数或启用网络分析器获取更多数据"},  # noqa: E501

    # Table headers
    "tbl_domain": {"en": "Domain", "zh": "域名"},
    "tbl_hash": {"en": "Hash", "zh": "哈希值"},
    "tbl_type": {"en": "Type", "zh": "类型"},
    "tbl_risk": {"en": "Risk", "zh": "风险等级"},
    "tbl_score": {"en": "Score", "zh": "评分"},
    "tbl_action": {"en": "Action", "zh": "建议动作"},
    "tbl_factor": {"en": "Top Factor", "zh": "主要因素"},
    "tbl_no_data": {"en": "No data", "zh": "无数据"},

    # Report fields
    "rpt_target": {"en": "Target", "zh": "目标"},
    "rpt_analyzed": {"en": "Analyzed", "zh": "分析时间"},
    "rpt_source": {"en": "Source", "zh": "来源"},
    "rpt_file_size": {"en": "File Size", "zh": "文件大小"},
    "rpt_risk_level": {"en": "Risk Level", "zh": "风险等级"},
    "rpt_score": {"en": "Score", "zh": "评分"},
    "rpt_action": {"en": "Action", "zh": "建议动作"},
    "rpt_confidence": {"en": "Confidence", "zh": "置信度"},
    "rpt_reason": {"en": "Reason", "zh": "判定原因"},
    "rpt_top_signals": {"en": "Top scoring signals (by impact)", "zh": "主要评分信号（按影响排序）"},
    "rpt_no_signals": {"en": "No signals contributed to score", "zh": "无评分信号"},
    "rpt_no_findings": {"en": "No threat intelligence findings available", "zh": "无威胁情报发现"},
    "rpt_no_trust": {"en": "No trust signals found", "zh": "无信任信号"},
    "rpt_no_details": {"en": "No detailed analysis available", "zh": "无详细分析"},
    "rpt_analyzer_not_avail": {"en": "Analyzer status not available", "zh": "分析器状态不可用"},

    # Summary labels
    "sum_whois": {"en": "Whois", "zh": "Whois"},
    "sum_dns": {"en": "DNS", "zh": "DNS"},
    "sum_cert": {"en": "Cert", "zh": "证书"},
    "sum_ti": {"en": "TI", "zh": "威胁情报"},
    "sum_vt": {"en": "VT", "zh": "VirusTotal"},
    "sum_mb": {"en": "MB", "zh": "MalwareBazaar"},
    "sum_dga": {"en": "DGA", "zh": "DGA检测"},
    "sum_brand": {"en": "Brand", "zh": "品牌匹配"},
    "sum_format": {"en": "Format", "zh": "格式验证"},
    "sum_summary": {"en": "Summary", "zh": "摘要"},
    "sum_scoring_signals": {"en": "Scoring Signals", "zh": "评分信号"},
    "sum_analysis_details": {"en": "Analysis Details", "zh": "分析详情"},
    "sum_analyzer_errors": {"en": "Analyzer Errors", "zh": "分析器错误"},

    # Misc
    "rpt_error_rows": {"en": "row(s) had analyzer errors (use -o report for details)", "zh": "行存在分析器错误（使用 -o report 查看详情）"},  # noqa: E501
    "rpt_process_title": {"en": "PROCESS RISK REPORT", "zh": "进程风险报告"},
}


def t(key: str, locale: str | None = None) -> str:
    """Translate a key to the current (or specified) locale."""
    entry = TRANSLATIONS.get(key)
    if entry is None:
        return key
    loc = locale if locale is not None else _LOCALE
    return entry.get(loc, entry.get("en", key))
