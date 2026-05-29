# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- 65 test cases covering analyzers, engines, output formats, and CLI
- GitHub Actions CI (lint + test on Python 3.9–3.12)
- Ruff linting and formatting configuration
- tldextract sandbox-compatible test configuration

### Changed
- Renamed `ant_domains.json` → `trusted_domains.json` (community-friendly naming)
- Timezone changed from CST (UTC+8) to UTC in engine timestamps
- Removed all `# encoding: utf-8` declarations (unnecessary for Python 3.9+)

### Removed
- Dead code references to internal TI (Threat Intelligence) module
- References to `intrusiontipmng.alipay.com` and internal TI endpoints

### Fixed
- `trusted_domains.json` reference consistency across config, CLI, and analyzer
- Output format test compatibility with verdict dict structure

## [0.2.0] — 2026-05-08

### Added
- domain-risk: 8-dimension domain risk analysis (format, trusted, brand, DGA, whois, DNS, cert, VT)
- process-risk: file hash risk analysis (hash_format, VT, MalwareBazaar)
- Configurable scoring system via `thresholds.json`
- Multiple output formats: summary, table, JSON, JSONL
- Batch analysis support (file or stdin input)
- Interactive config init for VT/MalwareBazaar credentials
- Library API support (import as Python package)
