"""Brand impersonation detection — Edit distance + Homoglyph + Punycode/IDN + Keyboard proximity
   Thresholds and weights read from thresholds.json

Performance optimizations:
  - homoglyph reverse mapping and set lookup table cached at module level
  - Official domain set cached
  - Short brand names (<4 chars) skip pure Levenshtein comparison to reduce false positives
"""

from __future__ import annotations

from ..config import get_brand_config, get_delta, get_threshold
from ..utils.tld_extract import extract_registered_domain
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal


def _levenshtein(s1: str, s2: str) -> int:
    """Levenshtein edit distance (optimized: two rows only)"""
    if len(s1) < len(s2):
        return _levenshtein(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(
                prev[j + 1] + 1,
                curr[j] + 1,
                prev[j] + (0 if c1 == c2 else 1)))
        prev = curr
    return prev[-1]


def _similarity(s1: str, s2: str) -> float:
    """String similarity (0~1)"""
    if not s1 or not s2:
        return 0.0
    dist = _levenshtein(s1, s2)
    max_len = max(len(s1), len(s2))
    return 1.0 - dist / max_len


# ===== Homoglyph cache =====
_homoglyph_set_cache: set | None = None
_homoglyph_reverse_cache: dict[str, str] | None = None


def _get_homoglyph_set(homoglyphs: dict) -> set:
    """Get set of all confusable characters (O(1) lookup)"""
    global _homoglyph_set_cache
    if _homoglyph_set_cache is None:
        _homoglyph_set_cache = set()
        for confusables in homoglyphs.values():
            _homoglyph_set_cache.update(confusables)
    return _homoglyph_set_cache


def _get_reverse_map(homoglyphs: dict) -> dict[str, str]:
    """Get reverse mapping: confusable char → original Latin letter (cached)"""
    global _homoglyph_reverse_cache
    if _homoglyph_reverse_cache is None:
        _homoglyph_reverse_cache = {}
        for latin, confusables in homoglyphs.items():
            for c in confusables:
                _homoglyph_reverse_cache[c] = latin
    return _homoglyph_reverse_cache


def _contains_homoglyph(domain: str, homoglyphs: dict) -> list[str]:
    """Check if domain contains Unicode confusable characters (O(n) set lookup)"""
    homo_set = _get_homoglyph_set(homoglyphs)
    reverse_map = _get_reverse_map(homoglyphs)
    found = []
    for char in domain:
        if char in homo_set:
            latin = reverse_map.get(char, "?")
            found.append(f"{char}→{latin}")
    return found


def _homoglyph_normalize(label: str, homoglyphs: dict) -> str:
    """Normalize homoglyph/leet characters in domain label back to Latin letters"""
    reverse_map = _get_reverse_map(homoglyphs)
    return "".join(reverse_map.get(ch, ch) for ch in label)


def _is_punycode(domain: str) -> str | None:
    """Detect and decode punycode domains (xn-- prefix)"""
    parts = domain.split(".")
    for part in parts:
        if part.startswith("xn--"):
            try:
                decoded = part.encode("ascii").decode("idna")
                return decoded
            except (UnicodeError, UnicodeDecodeError):
                return part
    return None


# Keyboard neighbor mapping (QWERTY layout)
_KEYBOARD_NEIGHBORS = {
    "a": "qwsz", "b": "vghn", "c": "xdfv", "d": "erfcxs",
    "e": "rdsw", "f": "rtgvcd", "g": "tyhbvf", "h": "yujnbg",
    "i": "uojk", "j": "uikmnh", "k": "iolmj", "l": "opk",
    "m": "njk", "n": "bhjm", "o": "iplk", "p": "ol",
    "q": "wa", "r": "etdf", "s": "wedxza", "t": "ryfg",
    "u": "yihj", "v": "cfgb", "w": "qeas", "x": "zsdc",
    "y": "tugh", "z": "asx",
}


def _keyboard_typosquat_check(domain_label: str, brand: str) -> bool:
    """Detect keyboard-adjacent typosquatting"""
    if len(domain_label) != len(brand):
        return False
    diffs = 0
    for a, b in zip(domain_label, brand):
        if a != b:
            diffs += 1
            if diffs > 2:
                return False
            neighbors = _KEYBOARD_NEIGHBORS.get(b, "")
            if a not in neighbors:
                return False
    return diffs > 0


# ===== Official domain set cache =====
_official_domains_cache: set | None = None


def _get_official_domains(brands: list[dict]) -> set:
    """Get set of all brand official domains"""
    global _official_domains_cache
    if _official_domains_cache is None:
        _official_domains_cache = set()
        for b in brands:
            for d in b.get("domains", []):
                _official_domains_cache.add(d)
    return _official_domains_cache


class BrandDetector(BaseAnalyzer):
    name = "brand"
    requires_network = False
    priority = 30

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        context = context or {}

        # Skip brand impersonation check for already-trusted domains
        if context.get("_trusted_match"):
            result.raw_data = {"skipped": True, "reason": "trusted_domain_matched"}
            return result

        cfg = get_brand_config()
        brands = cfg.get("brands", [])
        homoglyphs = cfg.get("homoglyphs", {})

        # Read thresholds from config
        thresh_high = get_threshold("brand_detector", "thresholds.high_similarity", 0.85)
        thresh_medium = get_threshold("brand_detector", "thresholds.medium_similarity", 0.7)
        thresh_punycode_boost = get_threshold("brand_detector", "thresholds.punycode_boost_threshold", 0.6)
        min_brand_len = get_threshold("brand_detector", "thresholds.min_brand_name_len", 4)

        reg_domain = extract_registered_domain(domain)
        domain_label = reg_domain.split(".")[0] if "." in reg_domain else reg_domain

        # Skip: domain is already an official brand domain
        if reg_domain in _get_official_domains(brands):
            result.raw_data = {"is_official": True}
            return result

        best_match = None
        best_sim = 0.0
        best_type = ""

        for brand in brands:
            brand_name = brand["name"]
            weight = brand.get("weight", 1.0)

            # 1. Levenshtein similarity (skip short brand names to reduce false positives)
            if len(brand_name) >= min_brand_len:
                sim = _similarity(domain_label, brand_name) * weight
                if sim > best_sim:
                    best_sim = sim
                    best_match = brand_name
                    best_type = "levenshtein"

            # 1b. Check aliases (same short-name filter)
            for alias in brand.get("aliases", []):
                if isinstance(alias, str) and len(alias) >= min_brand_len:
                    sim = _similarity(domain_label, alias.lower()) * weight
                    if sim > best_sim:
                        best_sim = sim
                        best_match = brand_name
                        best_type = "levenshtein"

            # 2. Keyboard-adjacent typosquatting (no short-name restriction, requires same length)
            if _keyboard_typosquat_check(domain_label, brand_name):
                if 0.8 * weight > best_sim:
                    best_sim = 0.8 * weight
                    best_match = brand_name
                    best_type = "keyboard_typo"

        # 3. Homoglyph detection — normalize then re-check similarity to avoid false positives
        homo_found = _contains_homoglyph(domain, homoglyphs)
        if homo_found:
            normalized_label = _homoglyph_normalize(domain_label, homoglyphs)
            if normalized_label != domain_label:
                for brand in brands:
                    brand_name = brand["name"]
                    sim = _similarity(normalized_label, brand_name) * brand.get("weight", 1.0)
                    if sim >= thresh_high:
                        best_sim = max(best_sim, 0.95)
                        best_match = brand_name
                        best_type = "homoglyph"
                        break
                    for alias in brand.get("aliases", []):
                        if isinstance(alias, str) and len(alias) > 2:
                            sim = _similarity(normalized_label, alias.lower()) * brand.get("weight", 1.0)
                            if sim >= thresh_high:
                                best_sim = max(best_sim, 0.95)
                                best_match = brand_name
                                best_type = "homoglyph"
                                break
                    if best_type == "homoglyph":
                        break

        # 4. Punycode/IDN detection
        puny_decoded = _is_punycode(domain)
        if puny_decoded:
            result.raw_data["punycode_decoded"] = puny_decoded
            ascii_stripped = "".join(c for c in puny_decoded if ord(c) < 128)
            candidates = [puny_decoded, ascii_stripped] if ascii_stripped != puny_decoded else [puny_decoded]
            for brand in brands:
                for candidate in candidates:
                    sim = _similarity(candidate, brand["name"])
                    if sim > best_sim:
                        best_sim = sim
                        best_match = brand["name"]
                        best_type = "punycode_idn"
            if best_match and best_sim >= thresh_punycode_boost:
                best_sim = max(best_sim, 0.95)

        result.raw_data.update({
            "best_match": best_match,
            "similarity": round(best_sim, 3),
            "match_type": best_type,
            "homoglyphs_found": homo_found,
        })

        # Scoring — read delta from config
        if best_sim >= 0.95 and best_type in ("homoglyph", "punycode_idn"):
            delta = get_delta("brand_detector", "punycode_idn_match", 25)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal=f"{best_type}_match",
                value=f"{best_match}(similarity {best_sim:.0%})",
                delta=delta,
                description=f"Suspected {best_type} impersonation: {best_match}"))
        elif best_sim >= thresh_high:
            delta = get_delta("brand_detector", "high_similarity", 20)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="high_similarity",
                value=f"{best_match}(similarity {best_sim:.0%})",
                delta=delta,
                description=f"High brand similarity: {best_match}"))
        elif best_sim >= thresh_medium:
            delta = get_delta("brand_detector", "brand_substring", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="moderate_similarity",
                value=f"{best_match}(similarity {best_sim:.0%})",
                delta=delta,
                description=f"Moderate brand similarity: {best_match}"))

        return result
