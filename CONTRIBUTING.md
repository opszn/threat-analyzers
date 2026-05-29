# Contributing Guide

欢迎贡献！本项目面向安全运营人员、开发者和研究人员。

## 开发环境

```bash
# 克隆仓库
git clone https://github.com/sec-speed/threat-analyzers.git
cd threat-analyzers

# 安装依赖（两个子项目都需要）
cd domain-risk && pip3 install -e .
cd ../process-risk && pip3 install -e .
```

## 运行测试

```bash
# 从仓库根目录运行
python -m pytest tests/ -v
```

## 代码风格

项目使用 [Ruff](https://github.com/astral-sh/ruff) 进行 lint 和格式化。

```bash
# 检查
ruff check .
# 自动修复
ruff check --fix .
```

## 提交 PR

- **添加新分析器**：继承 `BaseAnalyzer`，在对应子项目的 `analyzers/__init__.py` 注册
- **修改评分权重**：编辑 `config/thresholds.json`，不要硬编码 delta 值
- **所有变更需有测试覆盖**：确保 `pytest` 通过
- **保持开源友好**：不要引入内网依赖或硬编码凭证

## 项目结构

```
threat-analyzers/
├── domain-risk/          # 域名风险分析
│   ├── domain_risk/      # 源代码
│   │   ├── analyzers/    # 分析器
│   │   ├── config/       # JSON 配置文件
│   │   └── utils/        # 工具函数
│   └── pyproject.toml
├── process-risk/         # 进程/Hash 风险分析
│   ├── process_risk/     # 源代码
│   └── pyproject.toml
├── tests/                # 共享测试目录
└── .github/workflows/    # CI 配置
```
