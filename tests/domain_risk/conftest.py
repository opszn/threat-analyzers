"""domain-risk 测试共用配置 — 修复 tldextract 缓存目录沙箱权限问题"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "domain-risk"))

# Monkeypatch tldextract 使用可写的临时目录 + 不联网更新
try:
    import tldextract
    _cache_dir = os.path.join(tempfile.gettempdir(), "tldextract-test-cache")
    os.makedirs(_cache_dir, exist_ok=True)
    # suffix_list_urls=() = 不联网下载，fallback_to_snapshot=True = 用内置快照
    _custom_extractor = tldextract.TLDExtract(
        cache_dir=_cache_dir,
        suffix_list_urls=(),
        fallback_to_snapshot=True,
    )
    tldextract.extract = _custom_extractor
except ImportError:
    pass
