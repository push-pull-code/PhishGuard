"""Compatibility imports for the research and training tools."""

from phishguard_triage._features import (
    FEATURE_COUNT, FEATURE_NAMES, _BRANDS, _PUNCT_NAMES, _SHORTENERS,
    _SUSPICIOUS_KEYWORDS, _SUSPICIOUS_TLDS, canonicalize, decode_obfuscation,
    extract_feature_vector, extract_features, had_explicit_scheme, registered_domain,
    validate_scan_url,
)
