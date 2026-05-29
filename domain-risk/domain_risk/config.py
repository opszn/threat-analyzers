"""配置加载 — 统一管理所有数据源和阈值配置"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_CONFIG_DIR = Path(__file__).parent / "config"


def _load_json(name: str) -> dict:
    path = _CONFIG_DIR / name
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {}


# ===== 缓存 =====
_trusted_domains_cache: dict | None = None
_brand_cache: dict | None = None
_thresholds_cache: dict | None = None
_valid_tlds_cache: set | None = None


def get_trusted_domains() -> dict:
    global _trusted_domains_cache
    if _trusted_domains_cache is None:
        _trusted_domains_cache = _load_json("trusted_domains.json")
    return _trusted_domains_cache


def get_brand_config() -> dict:
    global _brand_cache
    if _brand_cache is None:
        _brand_cache = _load_json("brand_targets.json")
    return _brand_cache


def get_thresholds() -> dict:
    """加载统一阈值配置"""
    global _thresholds_cache
    if _thresholds_cache is None:
        _thresholds_cache = _load_json("thresholds.json")
    return _thresholds_cache


def get_valid_tlds() -> set:
    """加载有效 TLD 集合（来自 IANA）

    数据源：config/valid_tlds.json，由 scripts/update_tlds.py 生成。
    文件缺失时回退到内置精简列表。
    """
    global _valid_tlds_cache
    if _valid_tlds_cache is None:
        data = _load_json("valid_tlds.json")
        tlds = data.get("tlds", [])
        if tlds:
            _valid_tlds_cache = set(tlds)
        else:
            # 回退：内置精简列表（覆盖最常见的 TLD）
            _valid_tlds_cache = {
                "com", "org", "net", "edu", "gov", "io", "co", "me",
                "info", "biz", "dev", "app", "ai", "cloud", "tech",
                "online", "site", "store", "shop", "xyz", "top",
                "cn", "uk", "de", "fr", "jp", "kr", "ru", "br",
                "au", "ca", "it", "es", "nl", "se", "sg", "hk", "tw",
            }
    return _valid_tlds_cache


def get_threshold(analyzer: str, key: str, default: Any = None) -> Any:
    """获取指定分析器的阈值配置项

    用法:
        get_threshold("brand_detector", "thresholds.high_similarity", 0.85)
        get_threshold("scoring", "base_score", 40)
    """
    cfg = get_thresholds()
    section = cfg.get(analyzer, {})
    # 支持点号分隔的嵌套 key，如 "thresholds.high_similarity"
    for part in key.split("."):
        if isinstance(section, dict):
            section = section.get(part)
        else:
            return default
    return section if section is not None else default


def get_threshold_list(analyzer: str, key: str, default: list | None = None) -> list:
    """获取列表类型的阈值配置"""
    result = get_threshold(analyzer, key, default)
    return result if isinstance(result, list) else (default or [])


def get_delta(analyzer: str, signal: str, default: int = 0) -> int:
    """获取指定分析器的评分权重（快捷方法）

    用法:
        get_delta("trusted_domain", "well_known", -20)
    """
    deltas = get_threshold(analyzer, "deltas", {})
    return deltas.get(signal, default) if isinstance(deltas, dict) else default
