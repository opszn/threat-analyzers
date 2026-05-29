# process-risk CLI

进程/文件哈希风险分析命令行工具 — 多源情报驱动、结构化评分、管道友好。

## 架构

```
输入 Hash → 分析器按优先级执行 → 评分引擎汇总 → 结构化报告

分析器流水线（按 priority 排序）：
  hash_format(10) → virustotal(35) → malware_bazaar(36)

外网分析器：
  VirusTotal(v3 API) — 70+ 引擎检测率 + 信誉分 + 恶意软件签名
  MalwareBazaar(abuse.ch) — 已知恶意样本库查询

评分模型：
  base_score=40 + Σ(risk_deltas) + Σ(trust_deltas) → clamp [0,100]
  < 40 = no_risk（自动放行）
  40~70 = suspicious（人工审核）
  > 70 = high_risk（升级处置）
```

| 分析器 | 类型 | 能力 | 认证 |
|--------|------|------|------|
| **hash_format** | 离线 | Hash 格式校验（MD5/SHA1/SHA256/SHA512）、类型检测 | 无需 |
| **virustotal** | 联网(外网) | 70+引擎检测率、信誉分、恶意软件签名 | API Key（免费） |
| **malware_bazaar** | 联网(外网) | 已知恶意样本库、软件家族、投递方式 | Auth-Key（免费） |

## 安装

```bash
# 进入项目目录
cd process-risk

# 开发模式安装（推荐，代码修改立即生效）
pip3 install -e .

# 或普通安装
pip3 install .

# 验证安装
process-risk version
process-risk --help
```

**Python 版本要求**: >= 3.9

**依赖**:
- `requests` — API 请求

## 快速开始

### 单 Hash 分析

```bash
# 默认分析（VT + MB）
process-risk analyze 44d88612fea8a8f36de82e1278abb02f

# 启用 VirusTotal（消耗 VT 配额）
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --vt

# 仅离线模块（Hash 格式校验）
process-risk analyze 44d88612fea8a8f36de82e1278abb02f --offline

# JSON 输出（适合管道处理）
process-risk analyze 44d88612fea8a8f36de82e1278abb02f -o json

# 指定分析模块
process-risk analyze 44d88612fea8a8f36de82e1278abb02f -m hash_format,virustotal
```

### 文件分析

直接传入文件路径，自动计算 SHA256 后分析：

```bash
# 分析可疑文件
process-risk analyze /path/to/suspicious_file

# 文件 + VT
process-risk analyze /path/to/suspicious_file --vt

# 文件 + JSON 输出
process-risk analyze /path/to/suspicious_file -o json
```

文件输入时报告会多出 `source`（文件路径）和 `file_size` 字段。

### 批量分析

```bash
# 从文件读取
process-risk batch -f hashes.txt -o table

# 从 stdin 管道输入
echo -e "44d88612fea8a8f36de82e1278abb02f\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" \
  | process-risk batch --stdin -o table

# 离线批量 + JSON 输出
cat hashes.txt | process-risk batch --stdin --offline -o json
```

### 查看版本

```bash
process-risk version
```

### 配置管理

```bash
# 交互式初始化所有凭证（VT + MB）
process-risk config init

# 查看当前配置（阈值、凭证状态）
process-risk config show
```

## 输出格式

### summary（默认）

```
Hash: 44d88612fea8a8f36de82e1278abb02f (MD5)
风险等级: 高风险 (评分: 75)
建议: 上报
原因: vt_high_detection + mb_known_malware

风险因子:
  [virustotal] vt_high_detection: 56/72 (78%) (+20)
  [malware_bazaar] mb_known_malware: EICAR (+30)

信任因子:
  (无)

分析详情:
  Hash类型: MD5
  VT: 56/72 引擎报毒 (78%) | 签名: EICAR | 信誉: -50
  MB: 已收录: EICAR | 类型: txt
```

### table（批量默认）

```
  #  Hash                                                               类型    风险   分数  建议         主因
----------------------------------------------------------------------------------------------------------
  1  44d88612fea8a8f36de82e1278abb02f                                   MD5   高风险   75  上报         vt_high_detection
  2  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  SHA256  可疑   40  人工研判       综合评估
```

### json / jsonl

结构化 JSON，包含完整的评分因子、原始数据和处置建议，适合程序消费。

## 凭证配置

所有凭证优先通过**环境变量**配置，Key 不落盘，团队成员各自申请、各自配置。

| 分析器 | 环境变量 | 申请地址 |
|--------|----------|----------|
| VirusTotal | `VT_API_KEY` | https://www.virustotal.com/gui/join-us |
| MalwareBazaar | `MB_AUTH_KEY` | 发邮件 info@abuse.ch 申请 |

```bash
# 在 .bashrc / .zshrc 中添加（推荐）
export VT_API_KEY="your-vt-key"
export MB_AUTH_KEY="your-mb-key"   # 可选
```

**未配置凭证的分析器自动跳过**，不影响其他分析器运行。

### 凭证优先级

每个分析器的凭证查找顺序：

1. `--context` 运行时传入（最高优先级）
2. 环境变量
3. 配置文件（`~/.process-risk/*.json`）

```bash
# 运行时传入（Key 不落盘）
process-risk analyze 44d88612fea8a8f36de82e1278abb02f \
  --context '{"vt_api_key": "your-key"}'
```

### 交互式配置（可选）

```bash
process-risk config init   # 引导配置所有凭证
process-risk config show   # 查看当前配置状态
```

## 评分信号

### hash_format

| 信号 | 条件 | 默认 delta |
|------|------|-----------|
| `invalid_hash` | 无效 hash 格式 | -40 |

### virustotal（外网多引擎检测）

| 信号 | 条件 | 默认 delta |
|------|------|-----------|
| `vt_high_detection` | 检测率 >= 50% | +20 |
| `vt_medium_detection` | 检测率 >= 20% | +10 |
| `vt_low_detection` | 检测率 >= 5% | +5 |
| `vt_clean` | 0 引擎报毒 + 有无害判定 | -10 |
| `vt_bad_reputation` | reputation < -50 | +10 |
| `vt_good_reputation` | reputation > 50 | -10 |
| `vt_known_malware` | 有恶意软件签名 | +15 |
| `vt_malicious_tags` | 恶意标签 | +10 |

### malware_bazaar（外网恶意样本库）

| 信号 | 条件 | 默认 delta |
|------|------|-----------|
| `mb_known_malware` | 命中恶意样本库 | +30 |
| `mb_signature` | 有恶意软件家族签名 | +10 |
| `mb_malicious_tags` | 恶意标签 | +5 |
| `mb_delivery_method` | 有投递方式 | +5 |
| `mb_not_found` | 未收录 | -5 |

## 配置定制

所有评分权重和判定阈值集中在 `process_risk/config/thresholds.json`，可按需调整。

## 作为 Python 库使用

```python
from process_risk.engine import ProcessRiskEngine
from process_risk.analyzers import ALL_ANALYZERS, OFFLINE_ANALYZERS

# 完整分析（所有已配置的分析器）
engine = ProcessRiskEngine([cls() for cls in ALL_ANALYZERS])
report = engine.analyze("44d88612fea8a8f36de82e1278abb02f")
print(report["risk_score"], report["risk_level"], report["verdict"])

# 离线分析（仅 hash 格式校验）
engine = ProcessRiskEngine([cls() for cls in OFFLINE_ANALYZERS])
report = engine.analyze("44d88612fea8a8f36de82e1278abb02f")

# 带 VT 凭证
report = engine.analyze("evil_hash", context={
    "vt_api_key": "yyy",
    "mb_auth_key": "zzz",
})

# 批量分析
reports = engine.analyze_batch(["hash1", "hash2", "hash3"])
```
