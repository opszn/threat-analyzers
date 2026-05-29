"""process-risk CLI entry point"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .analyzers import ALL_ANALYZERS, DEFAULT_ANALYZERS, OFFLINE_ANALYZERS
from .engine import ProcessRiskEngine
from .output import output_report

ANALYZER_MAP = {cls.name: cls for cls in ALL_ANALYZERS}


def _build_engine(modules: str | None, offline: bool,
                  enable_vt: bool = False) -> ProcessRiskEngine:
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
    return ProcessRiskEngine(analyzers)


def _parse_context(raw: str | None) -> dict | None:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        print(f"--context JSON parse error: {e}", file=sys.stderr)
        sys.exit(1)


def _resolve_input(value: str) -> tuple[str, str | None]:
    """Determine if input is a file path or hash, returns (hash_value, source)

    source: None=direct hash, "file:{path}"=computed from file
    """
    import hashlib
    from pathlib import Path

    # If it's an existing file, compute SHA256
    path = Path(value)
    if path.is_file():
        sha256 = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                sha256.update(chunk)
        return sha256.hexdigest(), f"file:{path}"
    return value.strip().lower(), None


def cmd_analyze(args):
    engine = _build_engine(args.modules, args.offline, enable_vt=args.vt)
    context = _parse_context(args.context)

    hash_value, source = _resolve_input(args.target)
    report = engine.analyze(hash_value, context)

    # If file input, add file info
    if source:
        report["source"] = source
        from pathlib import Path as _Path
        report["file_size"] = _Path(args.target).stat().st_size

    output_report([report], args.output)


def cmd_batch(args):
    engine = _build_engine(args.modules, args.offline, enable_vt=args.vt)
    context = _parse_context(args.context)

    hashes = []
    sources = []  # Track which are computed from files
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"File not found: {args.file}", file=sys.stderr)
            sys.exit(1)
    elif args.stdin or not sys.stdin.isatty():
        lines = [line.strip() for line in sys.stdin if line.strip()]
    else:
        lines = []

    if not lines:
        print("No hash input provided", file=sys.stderr)
        sys.exit(1)

    for line in lines:
        h, src = _resolve_input(line)
        hashes.append(h)
        sources.append(src)

    reports = engine.analyze_batch(hashes, context)

    # Add file source info
    for report, src in zip(reports, sources):
        if src:
            report["source"] = src
    output_report(reports, args.output, force_list=True)


def cmd_version(args):
    """Show version number"""
    print(f"process-risk {__version__}")


def cmd_config_show(args):
    """Show current configuration"""
    from .config import get_thresholds, load_abusech_config, load_vt_config
    vt_config = load_vt_config()
    abusech_config = load_abusech_config()
    # Redact sensitive info
    if vt_config.get("api_key"):
        vt_config["api_key"] = vt_config["api_key"][:8] + "..."
    if abusech_config.get("auth_key"):
        abusech_config["auth_key"] = abusech_config["auth_key"][:8] + "..."
    data = {
        "thresholds": get_thresholds(),
        "vt_config": vt_config,
        "abusech_config": abusech_config,
    }
    print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_config_init(args):
    """Interactive initialization of VT and abusech credentials"""
    from pathlib import Path

    cfg_dir = Path.home() / ".process-risk"

    # ── VirusTotal API Key ──
    print("=== process-risk VirusTotal API Key Setup ===")
    vt_cfg_file = cfg_dir / "virustotal.json"
    print(f"Config path: {vt_cfg_file}")
    print("Apply for free: https://www.virustotal.com/gui/join-us")
    print()

    existing_vt = {}
    if vt_cfg_file.exists():
        try:
            existing_vt = json.loads(vt_cfg_file.read_text(encoding="utf-8"))
            if existing_vt.get("api_key"):
                print(f"(Existing config detected, api_key={existing_vt['api_key'][:8]}...)")
        except Exception:
            pass

    vt_key = input(f"VT API Key [{existing_vt.get('api_key', '')}]: ").strip()
    if not vt_key and existing_vt.get("api_key"):
        vt_key = existing_vt["api_key"]

    if vt_key:
        cfg_dir.mkdir(parents=True, exist_ok=True)
        vt_cfg_file.write_text(json.dumps({"api_key": vt_key}, ensure_ascii=False, indent=2), encoding="utf-8")
        vt_cfg_file.chmod(0o600)
        print(f"\nSaved to {vt_cfg_file} (mode 600)")
        print(f"  api_key: {vt_key[:8]}...")
    else:
        print("\nVT API Key not configured. VirusTotal module will be skipped.")

    # ── abuse.ch Auth-Key (MalwareBazaar + ThreatFox) ──
    print("\n" + "=" * 40)
    print("=== abuse.ch Auth-Key Setup (MalwareBazaar/ThreatFox) ===")
    abusech_cfg_file = cfg_dir / "abusech.json"
    print(f"Config path: {abusech_cfg_file}")
    print("Apply for free: https://bazaar.abuse.ch/api/#auth_key")
    print()

    existing_abusech = {}
    if abusech_cfg_file.exists():
        try:
            existing_abusech = json.loads(abusech_cfg_file.read_text(encoding="utf-8"))
            if existing_abusech.get("auth_key"):
                print(f"(Existing config detected, auth_key={existing_abusech['auth_key'][:8]}...)")
        except Exception:
            pass

    abusech_key = input(f"abuse.ch Auth-Key [{existing_abusech.get('auth_key', '')}]: ").strip()
    if not abusech_key and existing_abusech.get("auth_key"):
        abusech_key = existing_abusech["auth_key"]

    if abusech_key:
        abusech_config = {"auth_key": abusech_key}
        cfg_dir.mkdir(parents=True, exist_ok=True)
        abusech_cfg_file.write_text(json.dumps(abusech_config, ensure_ascii=False, indent=2), encoding="utf-8")
        abusech_cfg_file.chmod(0o600)
        print(f"\nSaved to {abusech_cfg_file} (mode 600)")
        print(f"  auth_key: {abusech_key[:8]}...")
    else:
        print("\nabuse.ch Auth-Key not configured. MalwareBazaar module will be skipped.")

    # Summary
    print("\n" + "=" * 40)
    print("Configuration Summary:")
    if vt_key:
        print("  VT (external):  [OK] configured")
    else:
        print("  VT (external):  [ ] not configured (optional)")
    if abusech_key:
        print("  MB (external):  [OK] configured")
    else:
        print("  MB (external):  [ ] not configured (optional)")


def main():
    parser = argparse.ArgumentParser(
        prog="process-risk",
        description=(
            "Process/file hash risk analysis engine — multi-source threat intelligence, "
            "structured scoring, pipeline-friendly"
        ))

    sub = parser.add_subparsers(dest="command")

    # version subcommand
    p_version = sub.add_parser("version", help="Show version number")
    p_version.set_defaults(func=cmd_version)

    # analyze subcommand
    p_analyze = sub.add_parser("analyze", help="Analyze a single hash or file")
    p_analyze.add_argument("target", help="hash value (MD5/SHA1/SHA256/SHA512) or file path")
    p_analyze.add_argument("-m", "--modules", help="Analyzers (comma-separated)")
    p_analyze.add_argument("-o", "--output", default="report",
                           choices=["json", "table", "summary", "report"],
                           help="Output format (default: report)")
    p_analyze.add_argument("--context", help="Additional context (JSON)")
    p_analyze.add_argument("--offline", action="store_true",
                           help="Offline analyzers only")
    p_analyze.add_argument("--vt", action="store_true",
                           help="Enable VirusTotal (500/day quota, off by default)")
    p_analyze.set_defaults(func=cmd_analyze)

    # batch subcommand
    p_batch = sub.add_parser("batch", help="Batch analyze hashes")
    p_batch.add_argument("-f", "--file", help="File with hash list")
    p_batch.add_argument("--stdin", action="store_true", help="Read from stdin")
    p_batch.add_argument("-m", "--modules", help="Analyzers (comma-separated)")
    p_batch.add_argument("-o", "--output", default="table",
                         choices=["json", "jsonl", "table", "summary", "report"],
                         help="Output format (default: table)")
    p_batch.add_argument("--context", help="Additional context (JSON)")
    p_batch.add_argument("--offline", action="store_true",
                         help="Offline analyzers only")
    p_batch.add_argument("--vt", action="store_true",
                         help="Enable VirusTotal (500/day quota, off by default)")
    p_batch.set_defaults(func=cmd_batch)

    # config subcommand
    p_config = sub.add_parser("config", help="Configuration management")
    config_sub = p_config.add_subparsers(dest="config_command")

    p_config_show = config_sub.add_parser("show", help="Show current configuration")
    p_config_show.set_defaults(func=cmd_config_show)

    p_config_init = config_sub.add_parser("init", help="Interactive VT/abusech credential setup")
    p_config_init.set_defaults(func=cmd_config_init)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        sys.exit(1)

    args.func(args)


if __name__ == "__main__":
    main()
