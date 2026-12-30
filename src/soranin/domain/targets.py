"""Immutable target value objects for Email and Phone investigations."""

from __future__ import annotations

from dataclasses import dataclass

from soranin.domain.enums import TargetType
from soranin.domain.rules import (
    build_phone_search_variants,
    canonicalize_email,
    is_disposable_domain,
    is_generic_local_part,
    normalize_phone_raw,
    validate_email_syntax,
    validate_phone_e164,
)


@dataclass(frozen=True)
class EmailTarget:
    """Validated, canonicalized email target."""

    raw: str
    normalized: str
    local_part: str
    domain: str
    canonical_email: str
    is_gmail_family: bool
    is_disposable: bool
    search_variants: tuple[str, ...]
    pivot_username: str | None
    is_google_workspace: bool = False

    def __post_init__(self) -> None:
        if not validate_email_syntax(self.normalized):
            raise ValueError(f"Invalid email address: {self.raw!r}")

    @property
    def target_type(self) -> TargetType:
        return TargetType.EMAIL

    @property
    def display_value(self) -> str:
        return self.normalized

    @classmethod
    def from_raw(cls, raw_email: str) -> EmailTarget:
        """Validate and construct an EmailTarget from raw user input."""
        if not validate_email_syntax(raw_email):
            raise ValueError(f"Invalid email address: {raw_email!r}")
        normalized = raw_email.strip().lower()
        local_part, _, domain = normalized.partition("@")
        canonical, is_gmail, variants = canonicalize_email(normalized)
        disposable = is_disposable_domain(domain)
        base_local = local_part.split("+", 1)[0]
        pivot_user: str | None = None
        if not is_generic_local_part(base_local):
            pivot_user = base_local.replace(".", "") if is_gmail else base_local

        return cls(
            raw=raw_email,
            normalized=normalized,
            local_part=local_part,
            domain=domain,
            canonical_email=canonical,
            is_gmail_family=is_gmail,
            is_disposable=disposable,
            search_variants=variants,
            pivot_username=pivot_user,
        )

    def with_google_workspace(self, is_workspace: bool) -> EmailTarget:
        """Return a copy annotated with Google Workspace MX detection."""
        if self.is_google_workspace == is_workspace:
            return self
        return EmailTarget(
            raw=self.raw,
            normalized=self.normalized,
            local_part=self.local_part,
            domain=self.domain,
            canonical_email=self.canonical_email,
            is_gmail_family=self.is_gmail_family,
            is_disposable=self.is_disposable,
            search_variants=self.search_variants,
            pivot_username=self.pivot_username,
            is_google_workspace=is_workspace,
        )


@dataclass(frozen=True)
class PhoneTarget:
    """Validated E.164 phone target with parsed telecom metadata and search variants."""

    raw: str
    e164: str
    country_iso: str = "UNKNOWN"
    calling_code: str = ""
    national_number: str = ""
    formatted_international: str = ""
    formatted_national: str = ""
    region_description: str = ""
    original_carrier: str = ""
    line_type: str = "UNKNOWN"
    timezones: tuple[str, ...] = ()
    is_valid_number: bool = True
    is_possible_number: bool = True
    search_variants: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not validate_phone_e164(self.e164):
            raise ValueError(f"Invalid E.164 phone number: {self.raw!r}")

    @property
    def target_type(self) -> TargetType:
        return TargetType.PHONE

    @property
    def display_value(self) -> str:
        return self.e164

    @property
    def digits_only(self) -> str:
        return self.e164.lstrip("+")

    @classmethod
    def from_raw(cls, raw_phone: str) -> PhoneTarget:
        """Construct a baseline PhoneTarget using pure E.164 normalization."""
        e164 = normalize_phone_raw(raw_phone)
        if not e164:
            raise ValueError(f"Invalid phone number (expected E.164): {raw_phone!r}")
        return cls(
            raw=raw_phone,
            e164=e164,
            search_variants=(e164,),
        )

    def with_parsed_metadata(
        self,
        *,
        country_iso: str,
        calling_code: str,
        national_number: str,
        formatted_international: str,
        formatted_national: str,
        region_description: str,
        original_carrier: str,
        line_type: str,
        timezones: tuple[str, ...],
        is_valid_number: bool,
        is_possible_number: bool,
    ) -> PhoneTarget:
        """Return a new PhoneTarget enriched with offline numbering plan metadata."""
        variants = build_phone_search_variants(
            e164=self.e164,
            calling_code=calling_code,
            national_number=national_number,
            formatted_international=formatted_international,
            formatted_national=formatted_national,
        )
        return PhoneTarget(
            raw=self.raw,
            e164=self.e164,
            country_iso=country_iso or "UNKNOWN",
            calling_code=calling_code,
            national_number=national_number,
            formatted_international=formatted_international,
            formatted_national=formatted_national,
            region_description=region_description,
            original_carrier=original_carrier,
            line_type=line_type or "UNKNOWN",
            timezones=timezones,
            is_valid_number=is_valid_number,
            is_possible_number=is_possible_number,
            search_variants=variants,
        )


Target = EmailTarget | PhoneTarget

__all__ = ["EmailTarget", "PhoneTarget", "Target"]
