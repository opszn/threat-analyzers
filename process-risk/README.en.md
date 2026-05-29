# process-risk CLI

Process / file hash risk analysis CLI tool — multi-source intelligence driven, structured scoring, pipeline-friendly.

> [中文文档](README.md)

## Architecture

```
Hash Input → Analyzers (by priority) → Scoring Engine → Structured Report
```

**Analyzer pipeline:**

| # | Analyzer | Type | Capability |
|---|----------|------|------------|
| 1 | hash_format | Offline | Hash format validation (MD5/SHA1/SHA256/SHA512), type detection |
| 2 | virustotal | Network | 70+ engine detection rate, reputation, malware signatures |
| 3 | malware_bazaar | Network | Known malicious sample database query |

**Scoring model:** Bipolar scale `-100 ~ +100`, 5 risk levels (unknown / low / suspicious / high / confirmed).

## Installation

```bash
cd process-risk
pip3 install -e .

# Verify
process-risk version
process-risk --help
```

**Python**: >= 3.9

**Dependencies**: `requests`

## Quick Start

### Single Hash

```bash
# Default analysis
process-risk analyze 44d88612fea8a8f36de82e1278abb02f

# Enable VirusTotal (consumes VT quota)
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --vt

# Offline only (hash format validation)
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --offline

# JSON output
process-risk analyze 44d88612fea8a8f36de82e1278abb02f -o json
```

### File Analysis

Pass a file path directly — auto-calculates SHA256 then analyzes:

```bash
process-risk analyze /path/to/suspicious_file
process-risk analyze /path/to/suspicious_file --vt
process-risk analyze /path/to/suspicious_file -o json
```

File input adds `source` (file path) and `file_size` fields to the report.

### Batch Analysis

```bash
# From file
process-risk batch -f hashes.txt -o table

# From stdin
echo -e "hash1\nhash2" | process-risk batch --stdin -o table

# Offline batch + JSON
cat hashes.txt | process-risk batch --stdin --offline -o json
```

### Version

```bash
process-risk version
```

### Config

```bash
process-risk config init    # Interactive config
process-risk config show    # View current config
```

## Output Formats

| Format | Usage | Description |
|--------|-------|-------------|
| `report` | Single hash, detailed | 7-section structured report (~60 lines) |
| `summary` | Default | Key info: risk level, score, factors, details |
| `table` | Batch | Tabular overview with columns |
| `json` | API integration | Full structured data |
| `jsonl` | Batch + API | One JSON object per line |

### Internationalization

Output language is auto-detected from `LANG` / `LC_ALL` / `LANGUAGE` environment variables:

```bash
LANG=zh_CN.UTF-8 process-risk analyze d41d8cd98f00b204e9800998ecf8427e -o report  # Chinese
LANG=en_US.UTF-8 process-risk analyze d41d8cd98f00b204e9800998ecf8427e -o report  # English
```

## Credentials

All credentials are configured via **environment variables** first, then config files.

| Analyzer | Environment Variable | Get it at |
|----------|---------------------|-----------|
| VirusTotal | `VT_API_KEY` | https://www.virustotal.com/gui/join-us |
| MalwareBazaar | `MB_AUTH_KEY` | Email info@abuse.ch |

```bash
# In .bashrc / .zshrc
export VT_API_KEY="your-vt-key"
export MB_AUTH_KEY="your-mb-key"   # optional
```

**Unconfigured analyzers are automatically skipped** — they don't block other analyzers.

**Credential priority:**
1. `--context` runtime argument (highest)
2. Environment variable
3. Config file (`~/.process-risk/*.json`)

```bash
# Runtime (key never touches disk)
process-risk analyze 44d88612fea8a8f36de82e1278abb02f \
  --context '{"vt_api_key": "your-key"}'
```

## Scoring Signals

### virustotal

| Signal | Condition | Default Delta |
|--------|-----------|--------------|
| `vt_high_detection` | Detection rate >= 50% | +20 |
| `vt_medium_detection` | Detection rate >= 20% | +10 |
| `vt_low_detection` | Detection rate >= 5% | +5 |
| `vt_clean` | 0 engines flag + clean verdict | -10 |
| `vt_bad_reputation` | reputation < -50 | +10 |
| `vt_good_reputation` | reputation > 50 | -10 |
| `vt_known_malware` | Has malware signature | +15 |
| `vt_malicious_tags` | Has malicious tags | +10 |

### malware_bazaar

| Signal | Condition | Default Delta |
|--------|-----------|--------------|
| `mb_known_malware` | Hit malicious database | +30 |
| `mb_signature` | Has malware family signature | +10 |
| `mb_malicious_tags` | Has malicious tags | +5 |
| `mb_delivery_method` | Has delivery method info | +5 |
| `mb_not_found` | Not in database | -5 |

## As a Python Library

```python
from process_risk.engine import ProcessRiskEngine
from process_risk.analyzers import ALL_ANALYZERS, OFFLINE_ANALYZERS

# Full analysis
engine = ProcessRiskEngine([cls() for cls in ALL_ANALYZERS])
report = engine.analyze("44d88612fea8a8f36de82e1278abb02f")
print(report["risk_score"], report["risk_level"], report["verdict"])

# Offline analysis
engine = ProcessRiskEngine([cls() for cls in OFFLINE_ANALYZERS])
report = engine.analyze("44d88612fea8a8f36de82e1278abb02f")

# With credentials
report = engine.analyze("evil_hash", context={
    "vt_api_key": "yyy",
    "mb_auth_key": "zzz",
})

# Batch
reports = engine.analyze_batch(["hash1", "hash2", "hash3"])
```

## License

MIT
