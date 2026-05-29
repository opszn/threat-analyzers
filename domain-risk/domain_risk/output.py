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
    _mod = __import__("domain_risk.i18n", fromlist=["TRANSLATIONS"])
    return t(f"action_{action}") if f"action_{action}" in _mod.TRANSLATIONS else action


def _generate_summary(report: dict) -> str:
    """Generate summary from analyzer results"""
    details = report.get("details", {})
    parts = []

    # Whois
    whois = details.get("whois", {})
    if whois:
        if whois.get("found"):
            age = whois.get("age_days")
            age_str = f"Age: {age}d" if age is not None else ""
            reg = whois.get("registrar", "")
            reg_str = f"Registrar: {reg[:30]}" if reg else ""
            info = ", ".join(x for x in [age_str, reg_str] if x)
            parts.append(f"{t('sum_whois')}: {info}" if info else f"{t('sum_whois')}: {t('rpt_no_findings')}")
        elif whois.get("found") is False:
            parts.append(f"{t('sum_whois')}: {t('rpt_no_findings')}")

    # DNS
    dns = details.get("dns", {})
    if dns:
        a = dns.get("a", [])
        cname = dns.get("cname", [])
        mx = dns.get("mx", [])
        if not a and not cname:
            parts.append(f"{t('sum_dns')}: {t('rpt_no_findings')}")
        else:
            record_parts = []
            if a:
                record_parts.append(f"A={len(a)}")
            if cname:
                record_parts.append(f"CNAME={' -> '.join(cname[:2])}")
            if mx:
                record_parts.append(f"MX={len(mx)}")
            parts.append(f"{t('sum_dns')}: {', '.join(record_parts)}")

    # Cert
    cert = details.get("cert", {})
    if cert:
        if cert.get("has_cert") is False:
            if cert.get("connection_failed"):
                parts.append(f"{t('sum_cert')}: {t('err_connection')}")
            else:
                parts.append(f"{t('sum_cert')}: {t('rpt_no_findings')}")
        elif cert.get("issuer_org"):
            parts.append(f"{t('sum_cert')}: {cert['issuer_org']}")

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

    # DGA
    dga = details.get("dga", {})
    if dga:
        label = dga.get("label", "")
        if label:
            score = dga.get("dga_score")
            score_str = f" (score: {score})" if score is not None else ""
            parts.append(f"{t('sum_dga')}: {label}{score_str}")

    # Brand
    brand = details.get("brand", {})
    if brand and brand.get("best_match"):
        sim = brand.get("similarity", "?")
        parts.append(f"{t('sum_brand')}: {brand['best_match']} ({sim})")

    if not parts:
        return ""

    return "; ".join(parts)


def format_table(reports: list[dict]) -> str:
    if not reports:
        return t("tbl_no_data")

    header = f"{'#':>3}  {t('tbl_domain'):<40} {t('tbl_risk'):<12} {t('tbl_score'):>5}  {t('tbl_action'):<14} {t('tbl_factor')}"  # noqa: E501
    sep = "-" * len(header)
    lines = [header, sep]

    error_rows = 0
    for i, r in enumerate(reports, 1):
        level = _level_label(r["risk_level"])
        action = _action_label(r.get("verdict", {}).get("action", ""))
        top_factor = r.get("verdict", {}).get("reason", "")[:30]
        lines.append(
            f"{i:>3}  {r['domain']:<40} {level:<12} {r['risk_score']:>5}  "
            f"{action:<14} {top_factor}")
        if r.get("errors"):
            error_rows += 1

    if error_rows:
        lines.append("")
        lines.append(f"  ! {error_rows} {t('rpt_error_rows')}")

    return "\n".join(lines)


def format_summary(report: dict) -> str:
    """Detailed summary for a single domain"""
    lines = []
    level = _level_label(report["risk_level"])
    lines.append(f"{t('tbl_domain')}: {report['domain']}")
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

        # Whois
        whois = details.get("whois", {})
        if whois.get("found"):
            parts = []
            if whois.get("registrar"):
                parts.append(f"Registrar: {whois['registrar']}")
            if whois.get("age_days") is not None:
                parts.append(f"Age: {whois['age_days']}d")
            if whois.get("expiration_date"):
                parts.append(f"Expires: {whois['expiration_date']}")
            if parts:
                detail_lines.append(f"{t('sum_whois')}: " + " | ".join(parts))
        elif whois.get("found") is False:
            detail_lines.append(f"{t('sum_whois')}: {t('rpt_no_findings')}")

        # DNS
        dns = details.get("dns", {})
        if dns:
            parts = []
            a_records = dns.get("a", [])
            if a_records:
                parts.append(f"A: {', '.join(a_records[:3])}")
            cname = dns.get("cname", [])
            if cname:
                parts.append(f"CNAME: {', '.join(cname)}")
            mx = dns.get("mx", [])
            if mx:
                parts.append(f"MX: {len(mx)}")
            if dns.get("query_errors"):
                errs = dns["query_errors"][:2]
                parts.append(f"DNS errors: {'; '.join(errs)}")
            if parts:
                detail_lines.append(f"{t('sum_dns')}: " + " | ".join(parts))

        # Certificate
        cert = details.get("cert", {})
        if cert:
            parts = []
            if cert.get("issuer_org"):
                parts.append(f"CA: {cert['issuer_org']}")
            if cert.get("subject_cn"):
                parts.append(f"CN: {cert['subject_cn']}")
            san = cert.get("san", [])
            if san:
                parts.append(f"SAN: {', '.join(san[:3])}")
            if cert.get("has_cert") is False:
                if cert.get("connection_failed"):
                    parts.append(f"{t('err_connection')}")
                else:
                    parts.append(f"{t('rpt_no_findings')}")
            if parts:
                detail_lines.append(f"{t('sum_cert')}: " + " | ".join(parts))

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
                    high_sev = events.get("has_high_severity", False)
                    if high_sev:
                        parts.append("Includes high-severity events")
            tags_q = ti.get("tags_query", {})
            if tags_q and tags_q.get("tags"):
                tag_str = ", ".join(str(x) for x in tags_q["tags"][:3])
                parts.append(f"intel_tags: [{tag_str}]")
            if parts:
                detail_lines.append(f"{t('sum_ti')}: " + " | ".join(parts))

        # DGA
        dga = details.get("dga", {})
        if dga:
            parts = []
            if dga.get("label"):
                parts.append(f"Label: {dga['label']}")
            if dga.get("entropy") is not None:
                parts.append(f"Entropy: {dga['entropy']}")
            if dga.get("dga_score") is not None:
                parts.append(f"DGA Score: {dga['dga_score']}")
            if parts:
                detail_lines.append(f"{t('sum_dga')}: " + " | ".join(parts))

        # Brand
        brand = details.get("brand", {})
        if brand and brand.get("best_match"):
            parts = [f"Best match: {brand['best_match']} (similarity: {brand.get('similarity', '?')})"]
            if brand.get("match_type"):
                parts.append(f"Match type: {brand['match_type']}")
            detail_lines.append(f"{t('sum_brand')}: " + " | ".join(parts))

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
    """Full structured report for a single domain"""
    lines = []
    level = _level_label(report["risk_level"])
    action = _action_label(report.get("verdict", {}).get("action", ""))
    verdict = report.get("verdict", {})

    # Header
    lines.append(SEPARATOR)
    lines.append(f" {t('report_title')}")
    lines.append(SEPARATOR)
    lines.append(f"{t('rpt_target')}:   {report['domain']}")
    lines.append(f"{t('rpt_analyzed')}: {report['analyzed_at']}")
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
    trust_lines = _format_trust_findings(report)
    if trust_lines:
        lines.extend(trust_lines)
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
                lines.append(f"  [OK]   {name:<16} {t('analyzer_ok')}")
            elif st == "error":
                cls = _classify_error(info.get("reason", ""))
                label_key = ERROR_CLASS_LABELS.get(cls, "err_unknown")
                lines.append(f"  [ERR]  {name:<16} {t(label_key)}")
            else:
                lines.append(f"  [SKIP] {name:<16} {t('analyzer_skip')}")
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
        ti = details.get("ti", {})
        if ti.get("ioc_severity", {}).get("severity", 0) > 0:
            recs.append({
                "severity": t("level_high").upper(),
                "text": f"{t('sum_ti')} {t('rpt_no_findings')}",
                "action": t("rec_high_action"),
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

    whois = details.get("whois", {})
    if whois.get("found"):
        parts = []
        if whois.get("age_days") is not None:
            parts.append(f"Age: {whois['age_days']}d")
        if whois.get("registrar"):
            parts.append(f"Registrar: {whois['registrar']}")
        if parts:
            findings.append(f"  [{t('sum_whois')}] {' | '.join(parts)}")
    elif whois.get("found") is False:
        findings.append(f"  [{t('sum_whois')}] {t('rpt_no_findings')}")

    dns = details.get("dns", {})
    if dns:
        parts = []
        a = dns.get("a", [])
        if a:
            parts.append(f"A: {', '.join(a[:3])}")
        cname = dns.get("cname", [])
        if cname:
            parts.append(f"CNAME: {', '.join(cname)}")
        mx = dns.get("mx", [])
        if mx:
            parts.append(f"MX: {len(mx)} records")
        if not parts:
            parts.append(t("rpt_no_findings"))
        if dns.get("query_errors"):
            parts.append(f"Query errors: {len(dns['query_errors'])}")
        findings.append(f"  [{t('sum_dns')}] {' | '.join(parts)}")

    cert = details.get("cert", {})
    if cert:
        if cert.get("has_cert") is False:
            if cert.get("connection_failed"):
                findings.append(f"  [{t('sum_cert')}] {t('err_connection')}")
            else:
                findings.append(f"  [{t('sum_cert')}] {t('rpt_no_findings')}")
        elif cert.get("issuer_org"):
            findings.append(f"  [{t('sum_cert')}] Issuer: {cert['issuer_org']}")
            if cert.get("subject_cn"):
                findings[-1] += f" | CN: {cert['subject_cn']}"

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

    brand = details.get("brand", {})
    if brand and brand.get("best_match"):
        findings.append(f"  [{t('sum_brand')}] {brand['best_match']} (similarity: {brand.get('similarity', '?')})")

    dga = details.get("dga", {})
    if dga and dga.get("label"):
        findings.append(f"  [{t('sum_dga')}] Label: {dga['label']}")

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

    # DNS details
    dns = details.get("dns", {})
    if dns and (
        dns.get("a") or dns.get("aaaa") or dns.get("cname")
        or dns.get("mx") or dns.get("ns") or dns.get("txt")
    ):
        for key in ("a", "aaaa", "cname", "mx", "ns", "txt", "dmarc"):
            vals = dns.get(key, [])
            if vals:
                lines.append(f"  {key.upper()}: {', '.join(str(v) for v in vals[:5])}")

    # Cert details
    cert = details.get("cert", {})
    if cert and cert.get("has_cert") is True and not cert.get("binary_only"):
        if cert.get("san"):
            lines.append(f"  SAN: {', '.join(cert['san'][:5])}")
        if cert.get("not_before"):
            lines.append(f"  Valid from: {cert['not_before']}")
        if cert.get("not_after"):
            lines.append(f"  Valid until: {cert['not_after']}")

    # Whois details
    whois = details.get("whois", {})
    if whois.get("found"):
        if whois.get("creation_date"):
            lines.append(f"  Created: {whois['creation_date']}")
        if whois.get("expiration_date"):
            lines.append(f"  Expires: {whois['expiration_date']}")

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
