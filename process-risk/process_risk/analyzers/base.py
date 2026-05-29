"""Analyzer base class and data structures"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class RiskSignal:
    """A single risk/trust signal"""
    analyzer: str
    signal: str
    value: str
    delta: int
    description: str = ""


@dataclass
class AnalyzerResult:
    """Output of a single analyzer"""
    analyzer_name: str
    risk_signals: list[RiskSignal] = field(default_factory=list)
    trust_signals: list[RiskSignal] = field(default_factory=list)
    raw_data: dict = field(default_factory=dict)
    error: str | None = None
    skipped: bool = False

    @property
    def total_delta(self) -> int:
        risk = sum(s.delta for s in self.risk_signals)
        trust = sum(s.delta for s in self.trust_signals)
        return risk + trust


class BaseAnalyzer(ABC):
    """Analyzer abstract base class"""
    name: str = "base"
    requires_network: bool = False
    priority: int = 50  # lower = runs first

    @abstractmethod
    def analyze(self, hash_value: str, context: dict | None = None) -> AnalyzerResult:
        ...
