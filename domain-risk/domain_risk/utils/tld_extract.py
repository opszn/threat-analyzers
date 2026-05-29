"""eTLD+1 域名提取，正确处理复合 ccTLD（.co.uk, .com.cn 等）"""

try:
    import tldextract
    _HAS_TLDEXTRACT = True
except ImportError:
    _HAS_TLDEXTRACT = False

# 常见复合 ccTLD 后缀（当 tldextract 不可用时的降级方案）
COMPOUND_TLDS = {
    "co.uk", "com.au", "com.cn", "com.hk", "com.tw", "com.br",
    "com.sg", "com.my", "com.ar", "com.mx", "com.tr", "com.ru",
    "co.jp", "co.kr", "co.in", "co.id", "co.nz", "co.za",
    "org.uk", "org.au", "org.cn", "net.au", "net.cn",
    "ac.uk", "ac.jp", "ac.kr", "edu.cn", "edu.au",
    "gov.uk", "gov.cn", "gov.au", "go.jp", "go.kr",
}


def extract_registered_domain(domain: str) -> str:
    """提取注册域名（eTLD+1），例如 sub.example.co.uk → example.co.uk"""
    domain = domain.strip().rstrip(".")
    if not domain:
        return domain

    if _HAS_TLDEXTRACT:
        ext = tldextract.extract(domain)
        if ext.top_domain_under_public_suffix:
            return ext.top_domain_under_public_suffix
        return domain

    # 降级方案：手动处理
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain

    # 检查复合 ccTLD
    for i in range(len(parts) - 1, 0, -1):
        suffix = ".".join(parts[i:])
        if suffix in COMPOUND_TLDS and i >= 1:
            return ".".join(parts[i - 1:])

    return ".".join(parts[-2:])


def extract_tld(domain: str) -> str:
    """提取顶级域，例如 example.com → com, example.co.uk → co.uk"""
    domain = domain.strip().rstrip(".")
    if _HAS_TLDEXTRACT:
        ext = tldextract.extract(domain)
        return ext.suffix or domain.split(".")[-1]

    parts = domain.split(".")
    for i in range(len(parts) - 1, 0, -1):
        suffix = ".".join(parts[i:])
        if suffix in COMPOUND_TLDS:
            return suffix
    return parts[-1] if parts else ""
