from .brand_detector import BrandDetector
from .cert_analyzer import CertAnalyzer
from .dga_detector import DGADetector
from .dns_analyzer import DNSAnalyzer
from .format_validator import FormatValidator
from .trusted_domain import TrustedDomainAnalyzer
from .vt_domain import VTDomainAnalyzer
from .whois_analyzer import WhoisAnalyzer

OFFLINE_ANALYZERS = [FormatValidator, TrustedDomainAnalyzer, BrandDetector, DGADetector]
NETWORK_ANALYZERS = [WhoisAnalyzer, DNSAnalyzer, CertAnalyzer, VTDomainAnalyzer]
ALL_ANALYZERS = OFFLINE_ANALYZERS + NETWORK_ANALYZERS

# Default analyzers: excludes VT (500/day quota, requires --vt to enable)
DEFAULT_ANALYZERS = OFFLINE_ANALYZERS + [WhoisAnalyzer, DNSAnalyzer, CertAnalyzer]
