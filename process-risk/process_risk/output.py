"""Output formatting"""

from __future__ import annotations

import json
import sys

from .i18n import t


def format_json(report: dict) -> str:
    enriched = dict(report)
    enriched["summary"] = _generate_summary(report)
    enriched["recommendations"] = _generate_recommendations(report)
    if "_analyzer_status" not in enriched:
        enriched["_analyzer_status"] = {}
    return json.dumps(enriched, ensure_ascii=False, indent=2)


def format_jsonl(reports: list[dict]) -> str:
    lines = [json.dumps(r, ensure_ascii=False) for r in reports]
    return "\n".join(lines)


LEVEL_LABELS = {
    "unknown": "unknown",
    "low": "low",
    "suspicious": "suspicious",
    "high": "high",
    "confirmed": "confirmed",
}

ACTION_LABELS = {
    "auto_dispose": "auto_dispose",
    "manual_review": "manual_review",
    "escalate": "escalate",
}

ERROR_CLASS_LABELS = {
    "timeout": "err_timeout",
    "quota_exceeded": "err_quota",
    "not_configured": "err_not_configured",
    "auth_error": "err_auth",
    "connection_error": "err_connection",
    "error": "err_unknown",
}

SEPARATOR = "=" * 60
SECTION_SEP = "-" * 60


def _classify_error(error_msg: str) -> str:
    msg = error_msg.lower()
    if "timed out" in msg or "timeout" in msg:
        return "timeout"
    if "quota" in msg or "429" in msg:
        return "quota_exceeded"
    if "not configured" in msg or "not installed" in msg or "not found" in msg:
        return "not_configured"
    if "auth" in msg or "key" in msg or "401" in msg:
        return "auth_error"
    if "connection" in msg or "refused" in msg:
        return "connection_error"
    return "error"


def _level_label(level: str) -> str:
    return t(f"level_{level}")


def _action_label(action: str) -> str:
    _mod = __import__("process_risk.i18n", fromlist=["TRANSLATIONS"])
    return t(f"action_{action}") if f"action_{action}" in _mod.TRANSLATIONS else action


def _generate_summary(report: dict) -> str:
    """Generate summary from analyzer results"""
    details = report.get("details", {})
    parts = []

    # Hash format
    hf = details.get("hash_format", {})
    if hf and hf.get("valid"):
        parts.append(f"{t('sum_format')}: {hf['hash_type'].upper()}")

    # TI
    ti = details.get("ti", {})
    ioc = ti.get("ioc_severity", {}) if ti else {}
    sev = ioc.get("severity")
    if sev is not None and sev > 0:
        tag_str = ""
        ioc_tags = ioc.get("tags", [])
        if ioc_tags:
            tag_str = f" ({', '.join(str(x) for x in ioc_tags[:2])})"
        cg = ioc.get("criminal_group")
        cg_str = f", group: {cg}" if cg else ""
        parts.append(f"{t('sum_ti')}: {t('level_high')} {sev}{tag_str}{cg_str}")
    elif sev == 0:
        parts.append(f"{t('sum_ti')}: {t('rpt_no_findings')}")
    elif sev is not None and sev < 0:
        parts.append(f"{t('sum_ti')}: {t('rpt_no_findings')}")

    # VT
    vt = details.get("virustotal", {})
    if vt:
        if vt.get("status") == "ok":
            mal = vt.get("malicious", 0)
            total = vt.get("total", 0)
            if mal > 0:
                label = vt.get("threat_label", "")
                label_str = f" ({label})" if label else ""
                parts.append(f"{t('sum_vt')}: {mal}/{total}{label_str}")
            else:
                parts.append(f"{t('sum_vt')}: {t('rpt_no_findings')}")
        elif vt.get("status") == "not_found":
            parts.append(f"{t('sum_vt')}: {t('rpt_no_findings')}")

    # MB
    mb = details.get("malware_bazaar", {})
    if mb:
        if mb.get("status") == "ok":
            sig = mb.get("signature", "")
            sig_str = f" ({sig})" if sig else ""
            parts.append(f"{t('sum_mb')}: malicious{sig_str}")
        elif mb.get("status") == "not_found":
            parts.append(f"{t('sum_mb')}: {t('rpt_no_findings')}")

    if not parts:
        return ""

    return "; ".join(parts)


def format_table(reports: list[dict]) -> str:
    if not reports:
        return t("tbl_no_data")

    header = f"{'#':>3}  {t('tbl_hash'):<66} {t('tbl_type'):>6} {t('tbl_risk'):<12} {t('tbl_score'):>5}  {t('tbl_action'):<14} {t('tbl_factor')}"  # noqa: E501
    sep = "-" * len(header)
    lines = [header, sep]

    error_rows = 0
    for i, r in enumerate(reports, 1):
        level = _level_label(r["risk_level"])
        action = _action_label(r.get("verdict", {}).get("action", ""))
        top_factor = r.get("verdict", {}).get("reason", "")[:30]
        hash_val = r["hash"]
        hash_type = r.get("hash_type", "?").upper()
        # Truncate long hashes
        if len(hash_val) > 64:
            display_hash = hash_val[:32] + "..." + hash_val[-8:]
        else:
            display_hash = hash_val
        lines.append(
            f"{i:>3}  {display_hash:<66} {hash_type:>6} {level:<12} {r['risk_score']:>5}  "
            f"{action:<14} {top_factor}")
        if r.get("errors"):
            error_rows += 1

    if error_rows:
        lines.append("")
        lines.append(f"  ! {error_rows} {t('rpt_error_rows')}")

    return "\n".join(lines)


def format_summary(report: dict) -> str:
    """Detailed summary for a single hash"""
    lines = []
    level = _level_label(report["risk_level"])
    hash_type = report.get("hash_type", "unknown").upper()
    lines.append(f"{t('tbl_hash')}: {report['hash']} ({hash_type})")
    lines.append(f"{t('rpt_risk_level')}: {level} ({t('rpt_score')}: {report['risk_score']})")
    lines.append(f"{t('rpt_action')}: {_action_label(report.get('verdict', {}).get('action', ''))}")
    lines.append(f"{t('rpt_reason')}: {report.get('verdict', {}).get('reason', '')}")
    lines.append("")

    # Summary
    summary = _generate_summary(report)
    if summary:
        lines.append(f"{t('sum_summary')}: {summary}")
        lines.append("")

    if report.get("risk_factors") or report.get("trust_factors"):
        lines.append(f"--- {t('sum_scoring_signals')} ---")
        for f in report.get("risk_factors", []):
            lines.append(f"  [{f['analyzer']}] {f['signal']}: {f['value']} ({f['delta']:+d})")
        for f in report.get("trust_factors", []):
            lines.append(f"  [{f['analyzer']}] {f['signal']}: {f['value']} ({f['delta']})")
        lines.append("")

    # Key details
    details = report.get("details", {})
    if details:
        detail_lines = []

        # Hash format
        hf = details.get("hash_format", {})
        if hf:
            if hf.get("valid"):
                detail_lines.append(f"{t('sum_format')}: {hf['hash_type'].upper()}")
            else:
                detail_lines.append(f"{t('sum_format')}: {t('rpt_no_findings')}")

        # TI info
        ti = details.get("ti", {})
        if ti:
            parts = []
            ioc = ti.get("ioc_severity", {})
            if ioc.get("severity") is not None:
                sev_str = f"severity={ioc['severity']}"
                conf = ioc.get("max_confidence")
                if conf is not None:
                    sev_str += f" (confidence {conf}%)"
                parts.append(sev_str)
            if ioc.get("status") == "no_result":
                parts.append(f"IOC: {t('rpt_no_findings')}")
            if ioc.get("description"):
                parts.append(f"Description: {ioc['description'][:60]}")
            if ioc.get("criminal_group"):
                parts.append(f"Threat group: {ioc['criminal_group']}")
            ioc_tags = ioc.get("tags", [])
            if ioc_tags:
                tag_str = ", ".join(str(x) for x in ioc_tags[:3])
                parts.append(f"tags: [{tag_str}]")
            intel = ti.get("intel_query", {})
            if intel and intel.get("status") == "ok":
                intel_count = intel.get("count", 0)
                if intel_count > 0:
                    parts.append(f"Intel: {intel_count}")
                all_intel_tags = []
                for item in intel.get("intel_list", []):
                    for tt in item.get("tags", []):
                        if tt not in all_intel_tags:
                            all_intel_tags.append(tt)
                if all_intel_tags:
                    tag_str = ", ".join(str(x) for x in all_intel_tags[:3])
                    parts.append(f"intel_tags: [{tag_str}]")
            events = ti.get("events", {})
            if events and events.get("status") == "ok":
                count = events.get("event_count", 0)
                if count > 0:
                    parts.append(f"Events: {count}")
                    if events.get("has_high_severity"):
                        parts.append("Includes high-severity events")
            if parts:
                detail_lines.append(f"{t('sum_ti')}: " + " | ".join(parts))

        # VirusTotal
        vt = details.get("virustotal", {})
        if vt:
            parts = []
            if vt.get("status") == "ok":
                mal = vt.get("malicious", 0)
                total = vt.get("total", 0)
                ratio = vt.get("detection_ratio", 0)
                parts.append(f"{mal}/{total} engines flagged ({ratio:.0%})")
                if vt.get("threat_label"):
                    parts.append(f"Signature: {vt['threat_label']}")
                if vt.get("reputation") is not None:
                    parts.append(f"Reputation: {vt['reputation']}")
                vt_tags = vt.get("tags", [])
                if vt_tags:
                    tag_str = ", ".join(str(x) for x in vt_tags[:3])
                    parts.append(f"tags: [{tag_str}]")
            elif vt.get("status") == "not_found":
                parts.append(t("rpt_no_findings"))
            elif vt.get("reason"):
                parts.append(vt["reason"])
            if parts:
                detail_lines.append(f"{t('sum_vt')}: " + " | ".join(parts))

        # MalwareBazaar
        mb = details.get("malware_bazaar", {})
        if mb:
            parts = []
            if mb.get("status") == "ok":
                sig = mb.get("signature", "")
                parts.append("Known malicious" + (f": {sig}" if sig else ""))
                if mb.get("file_type"):
                    parts.append(f"Type: {mb['file_type']}")
                if mb.get("delivery_method"):
                    parts.append(f"Delivery: {mb['delivery_method']}")
                mb_tags = mb.get("tags", [])
                if mb_tags:
                    tag_str = ", ".join(str(x) for x in mb_tags[:3])
                    parts.append(f"tags: [{tag_str}]")
            elif mb.get("status") == "not_found":
                parts.append(t("rpt_no_findings"))
            if parts:
                detail_lines.append(f"{t('sum_mb')}: " + " | ".join(parts))

        if detail_lines:
            lines.append("")
            lines.append(f"{t('sum_analysis_details')}:")
            for dl in detail_lines:
                lines.append(f"  {dl}")

    # Errors
    if report.get("errors"):
        lines.append("")
        lines.append(f"{t('sum_analyzer_errors')}:")
        for name, err in report["errors"].items():
            cls = _classify_error(err)
            label_key = ERROR_CLASS_LABELS.get(cls, "err_unknown")
            lines.append(f"  [{t(label_key)}] [{name}] {err}")

    return "\n".join(lines)


def format_report(report: dict) -> str:
    """Full structured report for a single hash"""
    lines = []
    level = _level_label(report["risk_level"])
    action = _action_label(report.get("verdict", {}).get("action", ""))
    verdict = report.get("verdict", {})
    hash_type = report.get("hash_type", "unknown").upper()

    # Header
    lines.append(SEPARATOR)
    lines.append(f" {t('rpt_process_title')}")
    lines.append(SEPARATOR)
    lines.append(f"{t('rpt_target')}:   {report['hash']} ({hash_type})")
    lines.append(f"{t('rpt_analyzed')}: {report['analyzed_at']}")
    if report.get("source"):
        lines.append(f"{t('rpt_source')}:   {report['source']}")
    if report.get("file_size") is not None:
        size = report["file_size"]
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024:
                lines.append(f"{t('rpt_file_size')}: {size:.1f} {unit}")
                break
            size /= 1024
    lines.append("")

    # Executive Summary
    lines.append(t("executive_summary"))
    lines.append(SECTION_SEP)
    lines.append(f"{t('rpt_risk_level')}:   {level.upper()} ({t('rpt_score')}: {report['risk_score']})")
    lines.append(f"{t('rpt_action')}:       {action}")
    lines.append(f"{t('rpt_confidence')}:   {verdict.get('confidence', 'N/A')}")
    lines.append(f"{t('rpt_reason')}:       {verdict.get('reason', 'N/A')}")
    lines.append("")

    # Recommendations
    lines.append(t("recommendations"))
    lines.append(SECTION_SEP)
    recs = _generate_recommendations(report)
    for rec in recs:
        lines.append(f"  [{rec['severity']}] {rec['text']}")
        lines.append(f"    {t('rpt_action')}: {rec['action']}")
    lines.append("")

    # Threat Intelligence
    lines.append(t("threat_findings"))
    lines.append(SECTION_SEP)
    ti_lines = _format_ti_findings(report)
    if ti_lines:
        lines.extend(ti_lines)
    else:
        lines.append(f"  {t('rpt_no_findings')}")
    lines.append("")

    # Trust Signals
    lines.append(t("trust_signals"))
    lines.append(SECTION_SEP)
    trust_lines_list = _format_trust_findings(report)
    if trust_lines_list:
        lines.extend(trust_lines_list)
    else:
        lines.append(f"  {t('rpt_no_trust')}")
    lines.append("")

    # Confidence Analysis
    lines.append(t("confidence_analysis"))
    lines.append(SECTION_SEP)
    lines.append(f"{t('rpt_top_signals')}:")
    all_signals = []
    for f in report.get("risk_factors", []):
        all_signals.append((f["analyzer"], f["signal"], f["value"], f["delta"]))
    for f in report.get("trust_factors", []):
        all_signals.append((f["analyzer"], f["signal"], f["value"], f["delta"]))
    all_signals.sort(key=lambda x: abs(x[3]), reverse=True)
    for analyzer, signal, value, delta in all_signals[:8]:
        val_str = f" ({value})" if value else ""
        delta_str = f"+{delta}" if delta >= 0 else str(delta)
        lines.append(f"  {delta_str:>4}  [{analyzer}] {signal}{val_str}")
    if not all_signals:
        lines.append(f"  {t('rpt_no_signals')}")
    lines.append("")

    # Analyzer Status
    lines.append(t("analyzer_status"))
    lines.append(SECTION_SEP)
    status = report.get("_analyzer_status", {})
    if status:
        for name, info in status.items():
            st = info.get("status", "unknown")
            if st == "ok":
                lines.append(f"  [OK]   {name:<18} {t('analyzer_ok')}")
            elif st == "error":
                cls = _classify_error(info.get("reason", ""))
                label_key = ERROR_CLASS_LABELS.get(cls, "err_unknown")
                lines.append(f"  [ERR]  {name:<18} {t(label_key)}")
            else:
                lines.append(f"  [SKIP] {name:<18} {t('analyzer_skip')}")
    else:
        lines.append(f"  {t('rpt_analyzer_not_avail')}")
    lines.append("")

    # Analysis Details
    lines.append(t("analysis_details"))
    lines.append(SECTION_SEP)
    detail_lines = _format_analysis_details(report)
    if detail_lines:
        lines.extend(detail_lines)
    else:
        lines.append(f"  {t('rpt_no_details')}")
    lines.append("")

    # Errors
    if report.get("errors"):
        lines.append(t("errors"))
        lines.append(SECTION_SEP)
        for name, err in report["errors"].items():
            cls = _classify_error(err)
            label_key = ERROR_CLASS_LABELS.get(cls, "err_unknown")
            lines.append(f"  [{t(label_key)}] [{name}] {err}")
        lines.append("")

    return "\n".join(lines)


def _generate_recommendations(report: dict) -> list[dict]:
    """Generate 1-3 recommendations based on risk level and signals"""
    level = report["risk_level"]
    details = report.get("details", {})
    recs = []

    if level in ("high", "confirmed"):
        recs.append({
            "severity": t("level_high").upper(),
            "text": t("rec_high_text"),
            "action": t("rec_high_action"),
        })
        vt = details.get("virustotal", {})
        if vt and vt.get("malicious", 0) > 0:
            label = vt.get("threat_label", "")
            label_str = f" ({label})" if label else ""
            recs.append({
                "severity": t("level_high").upper(),
                "text": f"{t('sum_vt')} {t('rpt_no_findings')}{label_str}",
                "action": t("rec_high_vt_action"),
            })
    elif level == "suspicious":
        recs.append({
            "severity": t("level_suspicious").upper(),
            "text": t("rec_suspicious_text"),
            "action": t("rec_suspicious_action"),
        })
    elif level == "low":
        recs.append({
            "severity": t("level_low").upper(),
            "text": t("rec_low_text"),
            "action": t("rec_low_action"),
        })
    else:  # unknown
        recs.append({
            "severity": t("level_unknown").upper(),
            "text": t("rec_unknown_text"),
            "action": t("rec_unknown_action"),
        })

    return recs[:3]


def _format_ti_findings(report: dict) -> list[str]:
    """Format threat intelligence findings for report"""
    details = report.get("details", {})
    findings = []

    hf = details.get("hash_format", {})
    if hf and hf.get("valid"):
        findings.append(f"  [{t('sum_format')}] Valid {hf['hash_type'].upper()} hash")

    ti = details.get("ti", {})
    if ti:
        ioc = ti.get("ioc_severity", {})
        parts = []
        if ioc.get("severity") is not None:
            parts.append(f"severity={ioc['severity']}")
        if ioc.get("criminal_group"):
            parts.append(f"group: {ioc['criminal_group']}")
        ioc_tags = ioc.get("tags", [])
        if ioc_tags:
            parts.append(f"tags: {', '.join(str(x) for x in ioc_tags[:3])}")
        if parts:
            findings.append(f"  [{t('sum_ti')}] {' | '.join(parts)}")
        events = ti.get("events", {})
        if events and events.get("status") == "ok" and events.get("event_count", 0) > 0:
            findings.append(f"  [{t('sum_ti')}] Events: {events['event_count']}")

    vt = details.get("virustotal", {})
    if vt:
        if vt.get("status") == "ok":
            mal = vt.get("malicious", 0)
            total = vt.get("total", 0)
            ratio = vt.get("detection_ratio", 0)
            parts = [f"{mal}/{total} engines flagged ({ratio:.0%})"]
            if vt.get("threat_label"):
                parts.append(f"Signature: {vt['threat_label']}")
            if vt.get("reputation") is not None:
                parts.append(f"Reputation: {vt['reputation']}")
            findings.append(f"  [{t('sum_vt')}] {' | '.join(parts)}")
        elif vt.get("status") == "not_found":
            findings.append(f"  [{t('sum_vt')}] {t('rpt_no_findings')}")

    mb = details.get("malware_bazaar", {})
    if mb:
        if mb.get("status") == "ok":
            sig = mb.get("signature", "")
            parts = [t("tbl_no_data")]
            if sig:
                parts = [f"Signature: {sig}"]
            if mb.get("file_type"):
                parts.append(f"Type: {mb['file_type']}")
            findings.append(f"  [{t('sum_mb')}] {' | '.join(parts)}")
        elif mb.get("status") == "not_found":
            findings.append(f"  [{t('sum_mb')}] {t('rpt_no_findings')}")

    return findings


def _format_trust_findings(report: dict) -> list[str]:
    """Format trust findings for report"""
    trust_factors = report.get("trust_factors", [])
    lines = []
    if trust_factors:
        for f in trust_factors:
            val_str = f" ({f['value']})" if f.get("value") else ""
            lines.append(f"  [{f['analyzer']}] {f['signal']}{val_str} [{f['delta']}]")
    else:
        lines.append(f"  {t('rpt_no_trust')}")
    return lines


def _format_analysis_details(report: dict) -> list[str]:
    """Format detailed analysis sections"""
    details = report.get("details", {})
    lines = []

    vt = details.get("virustotal", {})
    if vt and vt.get("status") == "ok" and vt.get("tags"):
        lines.append(f"  VT tags: {', '.join(str(x) for x in vt['tags'][:10])}")

    mb = details.get("malware_bazaar", {})
    if mb and mb.get("status") == "ok" and mb.get("tags"):
        lines.append(f"  MB tags: {', '.join(str(x) for x in mb['tags'][:10])}")

    return lines


def output_report(reports: list[dict], fmt: str = "report",
                  file=None, force_list: bool = False) -> None:
    file = file or sys.stdout
    if fmt == "json":
        if len(reports) == 1 and not force_list:
            text = format_json(reports[0])
        else:
            text = format_json(reports)
    elif fmt == "jsonl":
        text = format_jsonl(reports)
    elif fmt == "summary":
        text = "\n\n".join(format_summary(r) for r in reports)
    elif fmt == "report":
        if len(reports) == 1 and not force_list:
            text = format_report(reports[0])
        else:
            text = "\n\n".join(format_report(r) for r in reports)
    else:
        text = format_table(reports)

    print(text, file=file)
