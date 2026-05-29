"""domain-risk CLI entry point"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .analyzers import ALL_ANALYZERS, DEFAULT_ANALYZERS, OFFLINE_ANALYZERS
from .engine import DomainRiskEngine
from .output import output_report

ANALYZER_MAP = {cls.name: cls for cls in ALL_ANALYZERS}


def _build_engine(modules: str | None, offline: bool,
                  enable_vt: bool = False) -> DomainRiskEngine:
    if offline:
        classes = OFFLINE_ANALYZERS
    elif modules:
        names = [m.strip() for m in modules.split(",")]
        unknown = [n for n in names if n not in ANALYZER_MAP]
        if unknown:
            print(f"Unknown analyzer: {', '.join(unknown)}", file=sys.stderr)
            print(f"Available: {', '.join(ANALYZER_MAP.keys())}", file=sys.stderr)
            sys.exit(1)
        classes = [ANALYZER_MAP[n] for n in names]
    elif enable_vt:
        classes = ALL_ANALYZERS
    else:
        classes = DEFAULT_ANALYZERS

    analyzers = [cls() for cls in classes]
    return DomainRiskEngine(analyzers)


def _parse_context(raw: str | None) -> dict | None:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"--context JSON parse error: {e}", file=sys.stderr)
        sys.exit(1)


def cmd_analyze(args):
    engine = _build_engine(args.modules, args.offline, enable_vt=args.vt)
    context = _parse_context(args.context)
    report = engine.analyze(args.domain, context)
    output_report([report], args.output)


def cmd_batch(args):
    engine = _build_engine(args.modules, args.offline, enable_vt=args.vt)
    context = _parse_context(args.context)

    domains = []
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                domains = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
    elif args.stdin or not sys.stdin.isatty():
        domains = [line.strip() for line in sys.stdin if line.strip()]

    if not domains:
        print("No domain input provided", file=sys.stderr)
        sys.exit(1)

    reports = engine.analyze_batch(domains, context)
    output_report(reports, args.output, force_list=True)


def cmd_version(args):
    """Show version number"""
    print(f"domain-risk {__version__}")


def cmd_config_show(args):
    """Show current configuration"""
    from pathlib import Path

    from .config import get_brand_config, get_thresholds, get_trusted_domains

    vt_cfg = Path.home() / ".domain-risk" / "virustotal.json"
    vt_status = "not configured"
    if vt_cfg.exists():
        try:
            vt_data = json.loads(vt_cfg.read_text(encoding="utf-8"))
            if vt_data.get("api_key"):
                vt_status = vt_data["api_key"][:8] + "..."
        except Exception:
            pass

    data = {
        "thresholds": get_thresholds(),
        "trusted_domains_count": len(get_trusted_domains()),
        "brand_config_count": len(get_brand_config().get("brands", [])),
        "vt_api_key": vt_status,
    }
    print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_config_init(args):
    """Interactive initialization of VirusTotal API Key"""
    from pathlib import Path

    cfg_dir = Path.home() / ".domain-risk"
    cfg_file = cfg_dir / "virustotal.json"

    print("=== domain-risk VirusTotal API Key Setup ===")
    print(f"Config path: {cfg_file}")
    print("Apply for free: https://www.virustotal.com/gui/join-us")
    print()

    existing = {}
    if cfg_file.exists():
        try:
            existing = json.loads(cfg_file.read_text(encoding="utf-8"))
            if existing.get("api_key"):
                print(f"(Existing config detected, api_key={existing['api_key'][:8]}...)")
        except Exception:
            pass

    api_key = input(f"VT API Key [{existing.get('api_key', '')}]: ").strip()
    if not api_key and existing.get("api_key"):
        api_key = existing["api_key"]

    if api_key:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file.write_text(json.dumps({"api_key": api_key}, ensure_ascii=False, indent=2), encoding="utf-8")
        cfg_file.chmod(0o600)
        print(f"\nSaved to {cfg_file} (mode 600)")
        print(f"  api_key: {api_key[:8]}...")
        print("\nVT module will auto-load credentials when --vt is enabled.")
    else:
        print("\nVT API Key not configured. VirusTotal module will be skipped.")


def main():
    parser = argparse.ArgumentParser(
        prog="domain-risk",
        description="Domain risk analysis engine — multi-dimensional assessment, structured output")

    sub = parser.add_subparsers(dest="command")

    # version subcommand
    p_version = sub.add_parser("version", help="Show version number")
    p_version.set_defaults(func=cmd_version)

    # analyze subcommand
    p_analyze = sub.add_parser("analyze", help="Analyze a single domain")
    p_analyze.add_argument("domain", help="Domain to analyze")
    p_analyze.add_argument("-m", "--modules", help="Analyzers (comma-separated)")
    p_analyze.add_argument("-o", "--output", default="report",
                           choices=["json", "table", "summary", "report"],
                           help="Output format (default: report)")
    p_analyze.add_argument("--context", help="Additional context (JSON)")
    p_analyze.add_argument("--offline", action="store_true",
                           help="Offline analyzers only")
    p_analyze.add_argument("--vt", action="store_true",
                           help="Enable VirusTotal analysis")
    p_analyze.set_defaults(func=cmd_analyze)

    # batch subcommand
    p_batch = sub.add_parser("batch", help="Batch analyze domains")
    p_batch.add_argument("-f", "--file", help="File with domain list")
    p_batch.add_argument("--stdin", action="store_true", help="Read from stdin")
    p_batch.add_argument("-m", "--modules", help="Analyzers (comma-separated)")
    p_batch.add_argument("-o", "--output", default="table",
                         choices=["json", "jsonl", "table", "summary", "report"],
                         help="Output format (default: table)")
    p_batch.add_argument("--context", help="Additional context (JSON)")
    p_batch.add_argument("--offline", action="store_true",
                         help="Offline analyzers only")
    p_batch.add_argument("--vt", action="store_true",
                         help="Enable VirusTotal analysis")
    p_batch.set_defaults(func=cmd_batch)

    # config subcommand
    p_config = sub.add_parser("config", help="Configuration management")
    config_sub = p_config.add_subparsers(dest="config_command")

    p_config_show = config_sub.add_parser("show", help="Show current configuration")
    p_config_show.set_defaults(func=cmd_config_show)

    p_config_init = config_sub.add_parser("init", help="Interactive VT credential setup")
    p_config_init.set_defaults(func=cmd_config_init)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()
