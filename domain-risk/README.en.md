# domain-risk CLI

Domain risk assessment CLI tool — 8 analysis dimensions, structured scoring, pipeline-friendly.

> [中文文档](README.md)

## Architecture

```
Domain Input → 8 Analyzers (by priority) → Scoring Engine → Structured Report
```

**Analyzer pipeline (sorted by priority):**

| # | Analyzer | Type | Capability |
|---|----------|------|------------|
| 1 | format | Offline | Domain format validation, TLD legitimacy |
| 2 | trusted | Offline | Trusted domain matching, high-risk TLD detection |
| 3 | brand | Offline | Brand impersonation detection (Levenshtein + Punycode + homoglyphs) |
| 4 | dga | Offline | DGA detection (entropy + consonant ratio + bigram frequency) |
| 5 | whois | Network | Registration date, expiration, privacy protection |
| 6 | dns | Network | Concurrent A/AAAA/CNAME/MX/NS/TXT/DMARC queries, fast-flux detection |
| 7 | cert | Network | SSL certificate validity, self-signed, CA trust, SAN matching |
| 8 | vt | Network | VirusTotal threat intelligence (requires API Key, 500 req/day) |

**Scoring model:** Bipolar scale `-100 ~ +100`, 5 risk levels (unknown / low / suspicious / high / confirmed).

## Installation

```bash
cd domain-risk
pip3 install -e .

# Verify
domain-risk version
domain-risk --help
```

**Python**: >= 3.10

**Dependencies**: `python-whois`, `dnspython`, `tldextract`, `requests`

## Quick Start

### Single Domain

```bash
# Full analysis (network)
domain-risk analyze baidu.com

# Offline only (no network requests, fast)
domain-risk analyze example.com --offline

# JSON output (pipeline-friendly)
domain-risk analyze suspicious-domain.xyz -o json

# Specific analyzers
domain-risk analyze example.com -m format,trusted,brand
```

### Batch Analysis

```bash
# From file
domain-risk batch -f domains.txt -o table

# From stdin
echo -e "google.com\nmicrosoft.com\nxn--gogle-abc.com" \
  | domain-risk batch --stdin -o table

# Offline batch + JSON
cat domains.txt | domain-risk batch --stdin --offline -o json
```

### Version

```bash
domain-risk version
```

### Config

```bash
domain-risk config init    # Interactive config
domain-risk config show    # View current config
```

## Output Formats

| Format | Usage | Description |
|--------|-------|-------------|
| `report` | Single domain, detailed | 7-section structured report (~60 lines) |
| `summary` | Default | Key info: risk level, score, factors, details |
| `table` | Batch | Tabular overview with columns |
| `json` | API integration | Full structured data |
| `jsonl` | Batch + API | One JSON object per line |

### Report (full structured output)

```
============================================================
 DOMAIN RISK REPORT
============================================================
Target:   google.com
Analyzed: 2026-05-09T03:54:10.765281+00:00

EXECUTIVE SUMMARY
------------------------------------------------------------
Risk Level:   LOW (Score: -41)
Action:       auto_dispose
Confidence:   0.95
Reason:       well_known + established_domain

RECOMMENDATIONS
------------------------------------------------------------
  [LOW] This domain appears benign based on available signals
    Action: No action required

TRUST SIGNALS
------------------------------------------------------------
  [trusted] well_known (google.com) [-20]
  [whois] established_domain (28 years) [-10]
  ...
```

### Internationalization

Output language is auto-detected from `LANG` / `LC_ALL` / `LANGUAGE` environment variables:

```bash
LANG=zh_CN.UTF-8 domain-risk analyze google.com -o report  # Chinese
LANG=en_US.UTF-8 domain-risk analyze google.com -o report  # English
```

## VirusTotal Configuration

VT requires an API Key ([free signup](https://www.virustotal.com/gui/join-us)). Three ways to configure:

**1. Interactive (recommended):**
```bash
domain-risk config init
```

**2. Environment variable:**
```bash
export VT_API_KEY="your-api-key"
```

**3. Config file:**
```bash
mkdir -p ~/.domain-risk
cat > ~/.domain-risk/virustotal.json << 'EOF'
{"api_key": "your-api-key"}
EOF
chmod 600 ~/.domain-risk/virustotal.json
```

VT analyzer is automatically skipped if not configured.

## As a Python Library

```python
from domain_risk.engine import DomainRiskEngine
from domain_risk.analyzers import ALL_ANALYZERS, OFFLINE_ANALYZERS

# Full analysis
engine = DomainRiskEngine([cls() for cls in ALL_ANALYZERS])
report = engine.analyze("example.com")
print(report["risk_score"], report["risk_level"], report["verdict"])

# Offline analysis
engine = DomainRiskEngine([cls() for cls in OFFLINE_ANALYZERS])
report = engine.analyze("example.com")

# With VT credentials
report = engine.analyze("evil.com", context={"vt_api_key": "xxx"})

# Batch
reports = engine.analyze_batch(["a.com", "b.com"])
```

## Configuration

All scoring weights and thresholds are in `domain_risk/config/thresholds.json`. Data files:

- `config/trusted_domains.json` — Trusted domain list (260+ entries)
- `config/brand_targets.json` — Brand impersonation targets (50+ brands)
- `config/valid_tlds.json` — Valid TLD list (1400+ entries)

## License

MIT
