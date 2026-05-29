# Threat Analyzers

面向安全运营人员的 CLI 工具集，支持域名和文件 Hash 的多维度风险评估。通过可插拔分析器架构、双极评分模型、多源威胁情报集成，为 SOC 分析、安全响应、钓鱼研判等场景提供结构化决策支持。

## 项目概述

Threat Analyzers 通过自动化串联多个分析维度，将域名和 Hash 的安全评估从"手动逐个平台查询"变为"一键输出结构化报告"：

- **多分析器流水线** — 输入域名或哈希，自动执行格式校验、威胁情报查询、DNS/证书检查等多个维度
- **可解释评分** — 每个风险/信任信号都有明确的加分/减分项，决策透明可追溯
- **灵活集成** — 支持 CLI 手动使用、JSON 输出管道对接、Python 库直接调用
- **离线可用** — 大部分分析器无需联网，离线场景同样可用

## 子项目

| 项目 | 说明 | 分析维度 |
|------|------|----------|
| [**domain-risk**](domain-risk/) | 域名风险分析 | 格式校验、可信域匹配、品牌仿冒、DGA检测、Whois、DNS、SSL证书、VirusTotal |
| [**process-risk**](process-risk/) | 进程/文件 Hash 风险分析 | Hash 格式校验、VirusTotal、MalwareBazaar |

## 快速开始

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

## 核心特性

### 1. 双极评分模型（-100 ~ +100）

不同于传统的 0-100 评分，采用双极设计：

- **信任信号（负分）**：可信域名、知名品牌证书、28年老域名等，将分数拉低
- **风险信号（正分）**：恶意样本匹配、高检测率、DGA 特征等，将分数拉高
- **5 个风险等级**：unknown（未知）→ low（可信）→ suspicious（可疑）→ high（高风险）→ confirmed（已确认）

### 2. 多源威胁情报

| 数据源 | 覆盖范围 | 免费额度 |
|--------|---------|---------|
| VirusTotal | 70+ 安全引擎检测、信誉分、恶意标签 | 500 次/天 |
| MalwareBazaar | 已知恶意样本库、软件家族 | 无限 |
| Whois / DNS / SSL | 域名注册信息、解析记录、证书链 | 无限 |
| 内置规则库 | 260+ 可信域名、50+ 品牌关键词、1400+ 合法 TLD | — |

### 3. 多格式输出

```
summary  — 关键信息摘要（默认，适合快速浏览）
table    — 表格视图（适合批量分析）
report   — 7 段式结构化报告（适合深度研判）
json     — 完整结构化数据（适合管道对接）
jsonl    — 每行一个 JSON（适合批量管道对接）
```

### 4. 国际化支持

通过 `LANG` / `LC_ALL` 环境变量自动切换输出语言：

```bash
LANG=zh_CN.UTF-8 domain-risk analyze google.com   # 中文
LANG=en_US.UTF-8 domain-risk analyze google.com   # English
```

### 5. 灵活部署

- **CLI 命令行** — 日常分析、脚本集成
- **Python 库** — 嵌入现有安全平台或编排流程
- **离线模式** — 无网环境下仍可使用格式校验、品牌检测、DGA 检测等分析器

## 架构

两个 CLI 共享统一的设计模式：

```
输入 → 分析器流水线(按优先级) → 评分引擎 → 结构化报告
```

- **Analyzer** — 独立分析单元，可离线/联网，各自产出 risk/trust signals
- **Engine** — 编排分析器执行顺序，汇总评分
- **Scoring** — 可配置的 base_score + delta 权重模型
- **Config** — 所有阈值/权重集中在 `thresholds.json`，无需改代码即可调参

## 输出示例

### domain-risk 中文 report

```
============================================================
 域名风险报告
============================================================
目标:   google.com
分析时间: 2026-05-09T03:53:58+00:00

执行摘要
------------------------------------------------------------
风险等级:   可信 (评分: -41)
建议动作:   自动处置
置信度:     0.95
判定原因:   well_known + established_domain

威胁情报发现
------------------------------------------------------------
  [Whois] Age: 10462d | Registrar: MarkMonitor, Inc.
  [DNS] A: 142.250.71.174 | MX: 1 records
  [证书] Issuer: Google Trust Services | CN: *.google.com

信任信号
------------------------------------------------------------
  [trusted] well_known (google.com) [-20]
  [whois] established_domain (28 years) [-10]
  [cert] trusted_issuer (Google Trust Services) [-5]

分析器状态
------------------------------------------------------------
  [OK]   format           完成
  [OK]   trusted          完成
  [OK]   whois            完成
  [OK]   dns              完成
  ...
```

## API 配置

domain-risk 和 process-risk 均支持通过 VirusTotal 获取威胁情报。配置凭证后，相关分析器会自动启用；未配置则跳过，不影响其他分析器运行。

| 分析器 | 所属项目 | API Key 申请 | 配置方式 |
|--------|---------|-------------|---------|
| VirusTotal | domain-risk, process-risk | [免费注册](https://www.virustotal.com/gui/join-us) | `domain-risk config init` 或 `process-risk config init` |
| MalwareBazaar | process-risk | 发送邮件至 info@abuse.ch | `process-risk config init` |

**环境变量方式**（推荐，Key 不落盘）：

```bash
export VT_API_KEY="your-vt-key"
export MB_AUTH_KEY="your-mb-key"    # 可选，仅 process-risk 需要
```

**运行时传入**（单次使用）：

```bash
domain-risk analyze example.com --context '{"vt_api_key": "xxx"}'
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --context '{"vt_api_key": "xxx"}'
```

### API Key 申请

**VirusTotal（两个项目均支持）**

1. 访问 [https://www.virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
2. 注册账号并登录
3. 进入 [API Keys](https://www.virustotal.com/gui/user/settings) → "API key" 区域复制你的 Key
4. 免费版配额：500 次请求/天，4 次/分钟

**MalwareBazaar（仅 process-risk）**

1. 发送邮件至 info@abuse.ch，说明使用目的
2. 等待回复获取 API Key（abuse.ch 通常 24 小时内回复）
3. 免费使用，无请求次数限制

## 开发

```bash
# 安装依赖
pip3 install pytest ruff

# 运行测试
python3 -m pytest tests/ -v

# 代码检查
ruff check .
```

详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## License

MIT
