# domain-risk CLI

域名风险评估命令行工具 — 8 个分析维度、结构化评分、管道友好。

## 架构

```
输入域名 → 8 个分析器按优先级串行执行 → 评分引擎汇总 → 结构化报告

分析器流水线（按 priority 排序）：
  format(10) → trusted(20) → brand(30) → dga(35)
  → whois(40) → dns(45) → cert(50) → vt(55)

评分模型：
  base_score=40 + Σ(risk_deltas) + Σ(trust_deltas) → clamp [0,100]
  < 40 = no_risk（自动放行）
  40~70 = suspicious（人工审核）
  > 70 = high_risk（升级处置）
```

| 分析器 | 类型 | 能力 |
|--------|------|------|
| **format** | 离线 | 域名格式校验、TLD 合法性 |
| **trusted** | 离线 | 可信域名匹配、高风险 TLD 检测 |
| **brand** | 离线 | 品牌仿冒检测（Levenshtein + Punycode + 同形字） |
| **dga** | 离线 | DGA 随机域名检测（熵 + 辅音比 + 双字母组频率） |
| **whois** | 联网 | 注册时间、到期时间、隐私保护检测 |
| **dns** | 联网 | A/AAAA/CNAME/MX/NS/TXT/DMARC 并发查询、Fast-flux 检测 |
| **cert** | 联网 | SSL 证书有效性、自签名、CA 可信度、SAN 匹配 |
| **vt** | 联网 | VirusTotal 威胁情报查询（需 API Key，500次/天配额） |

## 安装

```bash
# 进入项目目录
cd domain-risk-cli

# 开发模式安装（推荐，代码修改立即生效）
pip3 install -e .

# 或普通安装
pip3 install .

# 验证安装
domain-risk version
domain-risk --help
```

**Python 版本要求**: >= 3.9

**依赖**:
- `python-whois` — Whois 查询
- `dnspython` — DNS 解析
- `tldextract` — TLD 提取
- `requests` — VT API 请求

## 快速开始

### 单域名分析

```bash
# 完整分析（联网）
domain-risk analyze baidu.com

# 仅离线模块（无网络请求，速度快）
domain-risk analyze example.com --offline

# JSON 输出（适合管道处理）
domain-risk analyze suspicious-domain.xyz -o json

# 指定分析模块
domain-risk analyze example.com -m format,trusted,brand
```

### 批量分析

```bash
# 从文件读取
domain-risk batch -f domains.txt -o table

# 从 stdin 管道输入
echo -e "google.com\nmicrosoft.com\nxn--gogle-abc.com\nasdkjhqwe.xyz" \
  | domain-risk batch --stdin -o table

# 离线批量 + JSON 输出
cat domains.txt | domain-risk batch --stdin --offline -o json
```

### 查看版本

```bash
domain-risk version
```

### 配置管理

```bash
# 交互式初始化 VT 凭证
domain-risk config init

# 查看当前配置（阈值、域名列表、品牌库）
domain-risk config show
```

## 输出格式

### summary（默认）

```
域名: api.aigocode.com
风险等级: 可疑 (评分: 45)
建议: 人工研判
原因: recently_registered + trusted_issuer

风险因子:
  [whois] recently_registered: 注册234天 (+10)
信任因子:
  [cert] trusted_issuer: Google Trust Services (-5)

分析详情:
  Whois: 注册商: Cloudflare, Inc. | 注册天数: 234 | 到期: 2028-08-29 13:05:24
  DNS: A: 104.21.34.207, 172.67.208.99
  证书: CA: Google Trust Services | CN: aigocode.com | SAN: aigocode.com, *.aigocode.com
```

### table（批量默认）

```
  #  域名                                         风险   分数  建议         主因
--------------------------------------------------------------------------
  1  google.com                                  无风险   20  自动处置       well_known
  2  microsoft.com                               无风险   20  自动处置       well_known
  3  xn--gogle-abc.com                           高风险   75  上报         punycode_idn_match
  4  asdkjhqwe.xyz                               可疑    55  人工研判       suspicious_tld + possible_dga
```

### json / jsonl

结构化 JSON，包含完整的评分因子、原始数据和处置建议，适合程序消费。

## VirusTotal 配置

VT 模块需要 API Key（免费申请：https://www.virustotal.com/gui/join-us），支持三种配置方式：

### 方式 1：交互式配置（推荐）

```bash
domain-risk config init
```

### 方式 2：环境变量

```bash
export VT_API_KEY="your-api-key"
```

### 方式 3：手动编辑配置文件

```bash
mkdir -p ~/.domain-risk
cat > ~/.domain-risk/virustotal.json << 'EOF'
{
  "api_key": "your-api-key"
}
EOF
chmod 600 ~/.domain-risk/virustotal.json
```

未配置凭证或启用 `--vt` 时 VT 模块自动跳过，不影响其他分析器。

## 配置定制

所有评分权重和判定阈值集中在 `domain_risk/config/thresholds.json`，可按需调整：

```json
{
  "scoring": {
    "base_score": 40,
    "levels": {"no_risk": 40, "suspicious": 70}
  },
  "trusted_domain": {
    "deltas": {
      "company_a": -40,
      "company_b": -35,
      "well_known": -20,
      "suspicious_tld": 15,
      "freenom_tld": 25
    }
  }
}
```

数据文件：
- `config/trusted_domains.json` — 可信域名列表（260+ 条）
- `config/brand_targets.json` — 品牌仿冒检测目标（50+ 品牌）
- `config/valid_tlds.json` — 合法 TLD 列表（1400+）

## 作为 Python 库使用

```python
from domain_risk.engine import DomainRiskEngine
from domain_risk.analyzers import ALL_ANALYZERS, OFFLINE_ANALYZERS

# 完整分析
engine = DomainRiskEngine([cls() for cls in ALL_ANALYZERS])
report = engine.analyze("example.com")
print(report["risk_score"], report["risk_level"], report["verdict"])

# 离线分析
engine = DomainRiskEngine([cls() for cls in OFFLINE_ANALYZERS])
report = engine.analyze("example.com")

# 批量分析
reports = engine.analyze_batch(["a.com", "b.com", "c.com"])

# 带 VT 凭证
report = engine.analyze("evil.com", context={"vt_api_key": "xxx"})
```