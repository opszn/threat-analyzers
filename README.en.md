# Threat Analyzers

CLI tools for security operations, providing multi-dimensional risk assessment for domains and file hashes. Through a pluggable analyzer architecture, bipolar scoring model, and multi-source threat intelligence integration, it delivers structured decision support for SOC analysis, incident response, phishing investigation, and more.

## Why This Tool

In security operations, you often need to quickly determine whether a domain or hash is trustworthy. The traditional approach is to manually check multiple platforms (Whois, VirusTotal, DNS, certificates...) — time-consuming and easy to miss critical signals. Threat Analyzers automates and structures this workflow:

- **One-command analysis** — Input a domain or hash, get a structured report chaining multiple analysis dimensions
- **Explainable scoring** — Every risk/trust signal has a clear +/− score, making decisions transparent and traceable
- **Flexible integration** — CLI for manual use, JSON output for pipelines, Python library for embedding
- **Lightweight offline** — Most analyzers work without network access

## Sub-projects

| Project | Description | Analysis Dimensions |
|---------|-------------|--------------------|
| [**domain-risk**](domain-risk/) | Domain risk analysis | Format validation, trusted domain matching, brand impersonation, DGA detection, Whois, DNS, SSL certificate, VirusTotal |
| [**process-risk**](process-risk/) | Process / file hash risk analysis | Hash format validation, VirusTotal, MalwareBazaar |

## Quick Start

### domain-risk

```bash
cd domain-risk && pip3 install -e .
domain-risk analyze example.com
```

### process-risk

```bash
cd process-risk && pip3 install -e .
process-risk analyze 44d88612fea8a8f36de82e1278abb02f
```

## Key Features

### 1. Bipolar Scoring Model (-100 ~ +100)

Unlike traditional 0-100 scales, the bipolar design separates signals:

- **Trust signals (negative deltas)**: Trusted domains, well-known CA certificates, 28-year-old domains, etc. — pull the score down
- **Risk signals (positive deltas)**: Malicious sample matches, high detection rates, DGA characteristics, etc. — push the score up
- **5 risk levels**: unknown → low → suspicious → high → confirmed

### 2. Multi-Source Threat Intelligence

| Data Source | Coverage | Free Quota |
|-------------|----------|-----------|
| VirusTotal | 70+ security engines, reputation, malicious tags | 500 req/day |
| MalwareBazaar | Known malicious samples, family signatures | Unlimited |
| Whois / DNS / SSL | Registration info, DNS records, certificate chain | Unlimited |
| Built-in rulebase | 260+ trusted domains, 50+ brand keywords, 1400+ valid TLDs | — |

### 3. Multiple Output Formats

```
summary  — Key info summary (default, for quick browsing)
table    — Table view (for batch analysis)
report   — 7-section structured report (for deep investigation)
json     — Full structured data (for pipeline integration)
jsonl    — One JSON per line (for batch pipelines)
```

### 4. Internationalization

Auto-switch output language via `LANG` / `LC_ALL` environment variables:

```bash
LANG=zh_CN.UTF-8 domain-risk analyze google.com   # Chinese
LANG=en_US.UTF-8 domain-risk analyze google.com   # English
```

### 5. Flexible Deployment

- **CLI** — Daily analysis, script integration
- **Python library** — Embed into existing security platforms or orchestration
- **Offline mode** — Format validation, brand detection, DGA detection all work without network

## Architecture

Both CLIs share a unified design pattern:

```
Input → Analyzer Pipeline (by priority) → Scoring Engine → Structured Report
```

- **Analyzer** — Independent analysis unit (offline or network), producing risk/trust signals
- **Engine** — Orchestrates analyzer execution order and aggregates scores
- **Scoring** — Configurable `base_score + delta` weight model
- **Config** — All thresholds and weights centralized in `thresholds.json`, no code changes needed to tune

## Output Example

### domain-risk English report

```
============================================================
 DOMAIN RISK REPORT
============================================================
Target:   google.com
Analyzed: 2026-05-09T03:54:10+00:00

EXECUTIVE SUMMARY
------------------------------------------------------------
Risk Level:   LOW (Score: -41)
Action:       auto_dispose
Confidence:   0.95
Reason:       well_known + established_domain

THREAT INTELLIGENCE FINDINGS
------------------------------------------------------------
  [Whois] Age: 10462d | Registrar: MarkMonitor, Inc.
  [DNS] A: 142.250.71.174 | MX: 1 records
  [Cert] Issuer: Google Trust Services | CN: *.google.com

TRUST SIGNALS
------------------------------------------------------------
  [trusted] well_known (google.com) [-20]
  [whois] established_domain (28 years) [-10]
  [cert] trusted_issuer (Google Trust Services) [-5]

ANALYZER STATUS
------------------------------------------------------------
  [OK]   format           Completed
  [OK]   trusted          Completed
  [OK]   whois            Completed
  [OK]   dns              Completed
  ...
```

## API Configuration

Both projects support VirusTotal for threat intelligence. Configure credentials and relevant analyzers activate automatically; unconfigured analyzers are skipped.

| Analyzer | Projects | Get API Key | Configure |
|----------|----------|-------------|-----------|
| VirusTotal | domain-risk, process-risk | [Free signup](https://www.virustotal.com/gui/join-us) | `config init` in either project |
| MalwareBazaar | process-risk | Email info@abuse.ch | `process-risk config init` |

**Environment variables** (recommended, key never touches disk):

```bash
export VT_API_KEY="your-vt-key"
export MB_AUTH_KEY="your-mb-key"    # optional, process-risk only
```

**Runtime** (single use):

```bash
domain-risk analyze example.com --context '{"vt_api_key": "xxx"}'
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --context '{"vt_api_key": "xxx"}'
```

### How to Get API Keys

**VirusTotal (both projects)**

1. Sign up at [https://www.virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
2. Log in and go to [API Keys](https://www.virustotal.com/gui/user/settings)
3. Copy your API key from the "API key" section
4. Free tier: 500 requests/day, 4 requests/minute

**MalwareBazaar (process-risk only)**

1. Send an email to info@abuse.ch describing your use case
2. Wait for a reply with your API Key (typically within 24 hours)
3. Free usage, no request limits

## Development

```bash
# Install dependencies
pip3 install pytest ruff

# Run tests
python3 -m pytest tests/ -v

# Lint
ruff check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## License

MIT
