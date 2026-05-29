"""Analyzer registration

Default analyzers exclude VT (500/day quota, requires --vt to enable)
"""

from .hash_format import HashFormatAnalyzer
from .malware_bazaar import MalwareBazaarAnalyzer
from .virustotal import VirusTotalAnalyzer

OFFLINE_ANALYZERS = [HashFormatAnalyzer]
NETWORK_ANALYZERS = [VirusTotalAnalyzer, MalwareBazaarAnalyzer]
ALL_ANALYZERS = OFFLINE_ANALYZERS + NETWORK_ANALYZERS

# Default analyzers: excludes VT (500/day quota, requires --vt to enable)
DEFAULT_ANALYZERS = OFFLINE_ANALYZERS + [MalwareBazaarAnalyzer]
