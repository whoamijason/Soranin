"""Domain enumerations for Soranin OSINT Framework."""

from __future__ import annotations

from enum import StrEnum


class TargetType(StrEnum):
    """Supported OSINT investigation target types."""

    EMAIL = "email"
    PHONE = "phone"


class ProviderTier(StrEnum):
    """Dependency and cost classification for an OSINT provider."""

    OFFLINE = "offline"
    FREE = "free"
    SESSION = "session"
    FREEMIUM = "freemium"
    PAID = "paid"


class ProviderStatus(StrEnum):
    """Explicit outcome state for every provider execution."""

    FOUND = "found"
    NOT_FOUND = "not_found"
    RATE_LIMITED = "rate_limited"
    SKIPPED_NO_CONFIG = "skipped_no_config"
    MANUAL_CHECK = "manual_check"
    ERROR = "error"


class ConfidenceLevel(StrEnum):
    """Confidence rating distinguishing verified facts from heuristics."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(StrEnum):
    """Normalized entity categories produced by OSINT providers."""

    IDENTITY = "identity"
    ACCOUNT = "account"
    BREACH = "breach"
    INFOSTEALER = "infostealer"
    RECOVERY_HINT = "recovery_hint"
    AVATAR = "avatar"
    LOCATION = "location"
    TELECOM = "telecom"
    CRYPTO_KEY = "crypto_key"
    DNS_INFRA = "dns_infra"
    WEB_MENTION = "web_mention"
    REPUTATION = "reputation"
    MANUAL_LINK = "manual_link"
    CALENDAR = "calendar"
    USERNAME_PIVOT = "username_pivot"


__all__ = [
    "ConfidenceLevel",
    "FindingCategory",
    "ProviderStatus",
    "ProviderTier",
    "TargetType",
]
