"""配置加载 — 统一管理阈值配置和凭证配置"""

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
_thresholds_cache: dict | None = None


def get_thresholds() -> dict:
    """加载统一阈值配置"""
    global _thresholds_cache
    if _thresholds_cache is None:
        _thresholds_cache = _load_json("thresholds.json")
    return _thresholds_cache


def get_threshold(analyzer: str, key: str, default: Any = None) -> Any:
    """获取指定分析器的阈值配置项

    用法:
        get_threshold("virustotal", "detection_thresholds.high", 0.5)
    """
    cfg = get_thresholds()
    section = cfg.get(analyzer, {})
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
        get_delta("virustotal", "high_detection", 20)
    """
    deltas = get_threshold(analyzer, "deltas", {})
    return deltas.get(signal, default) if isinstance(deltas, dict) else default


# ===== 凭证配置 =====
_VT_CFG = Path.home() / ".process-risk" / "virustotal.json"
_ABUSECH_CFG = Path.home() / ".process-risk" / "abusech.json"


def load_vt_config() -> dict:
    """加载 VirusTotal API Key 配置"""
    if _VT_CFG.exists():
        try:
            return json.loads(_VT_CFG.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def load_abusech_config() -> dict:
    """加载 abuse.ch Auth-Key 配置（MalwareBazaar）"""
    if _ABUSECH_CFG.exists():
        try:
            return json.loads(_ABUSECH_CFG.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}
