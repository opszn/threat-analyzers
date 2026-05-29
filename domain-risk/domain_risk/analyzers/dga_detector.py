"""DGA (Domain Generation Algorithm) detection — based on Shannon entropy + linguistic features
   Thresholds and weights read from thresholds.json

Optimizations:
  - Add pinyin high-frequency bigrams to reduce false positives on Chinese brand pinyin domains
  - Skip DGA detection for pure numeric domains (common in China: QQ numbers, phone numbers, etc.)
  - All thresholds configurable, no hardcoding
  - frozenset micro-optimization
"""

from __future__ import annotations

import math
from collections import Counter

from ..config import get_delta, get_threshold
from ..utils.tld_extract import extract_registered_domain
from .base import AnalyzerResult, BaseAnalyzer, RiskSignal

VOWELS = frozenset("aeiou")
CONSONANTS = frozenset("bcdfghjklmnpqrstvwxyz")

# English + pinyin high-frequency bigrams
COMMON_BIGRAMS = frozenset({
    # English high-frequency
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
    "ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
    "st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
    "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne", "ea",
    # Pinyin high-frequency (covers common Chinese brand domains)
    "zh", "ch", "sh", "ai", "ao", "ei", "ia", "ie", "iu", "ua",
    "ue", "ui", "uo", "an", "en", "un", "ang", "ba", "da", "fa",
    "ga", "ka", "la", "ma", "na", "pa", "ta", "wa", "ya", "za",
    "bi", "di", "ji", "li", "mi", "ni", "pi", "qi", "xi", "yi",
    "zi", "bu", "du", "fu", "gu", "hu", "ku", "lu", "mu", "nu",
    "pu", "ru", "su", "tu", "wu", "yu", "zu",
})


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _consonant_ratio(s: str) -> float:
    if not s:
        return 0.0
    consonant_count = sum(1 for c in s.lower() if c in CONSONANTS)
    alpha_count = sum(1 for c in s.lower() if c.isalpha())
    return consonant_count / alpha_count if alpha_count > 0 else 0.0


def _bigram_score(s: str) -> float:
    if len(s) < 2:
        return 1.0
    bigrams = [s[i:i+2].lower() for i in range(len(s) - 1)]
    if not bigrams:
        return 1.0
    common = sum(1 for b in bigrams if b in COMMON_BIGRAMS)
    return common / len(bigrams)


def _digit_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for c in s if c.isdigit()) / len(s)


class DGADetector(BaseAnalyzer):
    name = "dga"
    requires_network = False
    priority = 35

    def analyze(self, domain: str, context: dict | None = None) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name)
        context = context or {}

        # Skip DGA check for already-trusted domains (avoid false positives like short brand names)
        if context.get("_trusted_match"):
            result.raw_data = {"skipped": True, "reason": "trusted_domain_matched"}
            return result

        reg_domain = extract_registered_domain(domain)
        label = reg_domain.split(".")[0] if "." in reg_domain else reg_domain

        if len(label) < 6:
            result.raw_data = {"skipped": True, "reason": "label_too_short"}
            return result

        # Skip DGA detection for pure numeric domains (common in China: QQ numbers, phone numbers, digital IDs)
        if label.isdigit():
            result.raw_data = {"skipped": True, "reason": "pure_numeric"}
            return result

        entropy = _shannon_entropy(label)
        cons_ratio = _consonant_ratio(label)
        bigram = _bigram_score(label)
        digit_r = _digit_ratio(label)

        result.raw_data = {
            "label": label,
            "entropy": round(entropy, 3),
            "consonant_ratio": round(cons_ratio, 3),
            "bigram_score": round(bigram, 3),
            "digit_ratio": round(digit_r, 3),
        }

        # Read thresholds from config
        entropy_high = get_threshold("dga_detector", "thresholds.entropy_high", 3.5)
        entropy_medium = get_threshold("dga_detector", "thresholds.entropy_medium", 3.0)
        cons_thresh = get_threshold("dga_detector", "thresholds.consonant_ratio_high", 0.7)
        digit_thresh = get_threshold("dga_detector", "thresholds.digit_ratio_high", 0.3)
        digit_min_len = get_threshold("dga_detector", "thresholds.digit_ratio_min_len", 8)
        bigram_thresh = get_threshold("dga_detector", "thresholds.bigram_low_threshold", 0.15)
        composite_likely = get_threshold("dga_detector", "thresholds.composite_likely", 60)
        composite_possible = get_threshold("dga_detector", "thresholds.composite_possible", 30)

        # Read composite weights from config
        weights = get_threshold("dga_detector", "composite_weights", {})
        w_entropy_high = weights.get("entropy_high", 40)
        w_entropy_medium = weights.get("entropy_medium", 20)
        w_consonant = weights.get("consonant_high", 20)
        w_digit = weights.get("digit_high", 20)
        w_bigram = weights.get("bigram_low", 20)

        # DGA composite scoring
        dga_score = 0
        if entropy > entropy_high:
            dga_score += w_entropy_high
        elif entropy > entropy_medium:
            dga_score += w_entropy_medium

        if cons_ratio > cons_thresh:
            dga_score += w_consonant

        if bigram < bigram_thresh:
            dga_score += w_bigram

        if digit_r > digit_thresh and len(label) > digit_min_len:
            dga_score += w_digit

        result.raw_data["dga_score"] = dga_score

        if dga_score >= composite_likely:
            delta = get_delta("dga_detector", "likely_dga", 20)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="likely_dga",
                value=f"entropy={entropy:.2f},consonant={cons_ratio:.0%}",
                delta=delta,
                description="High-confidence DGA-generated domain"))
        elif dga_score >= composite_possible:
            delta = get_delta("dga_detector", "possible_dga", 10)
            result.risk_signals.append(RiskSignal(
                analyzer=self.name, signal="possible_dga",
                value=f"entropy={entropy:.2f},bigram={bigram:.0%}",
                delta=delta,
                description="Possible DGA-generated domain"))

        return result
