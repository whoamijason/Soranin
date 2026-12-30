"""Offline phone numbering plan parser and provider powered by Google libphonenumber.

Audit summary:
- Tier: OFFLINE (100% local via `phonenumbers`, zero API keys, zero network calls).
- Signals: Authoritative numbering plan validation, ISO country, calling code, national number,
  region, timezones, line type, and original allocated carrier.
- Confidence: HIGH for numbering/geography; caveats documented for carrier portability.
"""

from __future__ import annotations

import time

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, PhoneParseResult, SettingsPort
from soranin.domain.rules import normalize_phone_raw
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import make_result

LINE_TYPE_LABELS: dict[int, str] = {
    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
    PhoneNumberType.MOBILE: "MOBILE",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
    PhoneNumberType.PREMIUM_RATE: "PREMIUM_RATE",
    PhoneNumberType.SHARED_COST: "SHARED_COST",
    PhoneNumberType.VOIP: "VOIP",
    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
    PhoneNumberType.PAGER: "PAGER",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "VOICEMAIL",
    PhoneNumberType.UNKNOWN: "UNKNOWN",
}


class LibPhoneNumberParser:
    """Implements PhoneParserPort completely offline using phonenumbers."""

    def parse(self, raw_phone: str) -> PhoneParseResult | None:
        normalized = normalize_phone_raw(raw_phone)
        if not normalized:
            return None
        try:
            parsed = phonenumbers.parse(normalized, None)
        except phonenumbers.NumberParseException:
            return None

        e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
        country_iso = phonenumbers.region_code_for_number(parsed) or "UNKNOWN"
        calling_code = str(parsed.country_code or "")
        national_number = str(parsed.national_number or "")
        formatted_intl = phonenumbers.format_number(parsed, PhoneNumberFormat.INTERNATIONAL)
        formatted_nat = phonenumbers.format_number(parsed, PhoneNumberFormat.NATIONAL)
        region_desc = geocoder.description_for_number(parsed, "en") or ""
        orig_carrier = carrier.name_for_number(parsed, "en") or ""
        num_type = phonenumbers.number_type(parsed)
        line_type = LINE_TYPE_LABELS.get(num_type, "UNKNOWN")
        tzs = tuple(timezone.time_zones_for_number(parsed) or ())
        is_valid = bool(phonenumbers.is_valid_number(parsed))
        is_possible = bool(phonenumbers.is_possible_number(parsed))

        return PhoneParseResult(
            e164=e164,
            country_iso=country_iso,
            calling_code=calling_code,
            national_number=national_number,
            formatted_international=formatted_intl,
            formatted_national=formatted_nat,
            region_description=region_desc,
            original_carrier=orig_carrier,
            line_type=line_type,
            timezones=tzs,
            is_valid_number=is_valid,
            is_possible_number=is_possible,
        )


class LibPhoneNumberProvider:
    """Offline telecom metadata provider eliminating mandatory NumVerify dependency."""

    metadata = ProviderMetadata(
        provider_id="phone_libphonenumber",
        display_name="Offline Telecom Analysis (libphonenumber)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.OFFLINE,
        description="Extracts country, line type, region, timezones, variants, and original carrier offline.",
    )

    def __init__(self, parser: LibPhoneNumberParser | None = None) -> None:
        self._parser = parser or LibPhoneNumberParser()

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        del context
        start = time.perf_counter()
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )

        parsed = self._parser.parse(target.e164)
        if parsed is None:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Unable to parse phone number with libphonenumber",
            )

        findings: list[Finding] = [
            Finding(
                category=FindingCategory.TELECOM,
                label="Number Validation",
                value=f"valid={parsed.is_valid_number}, possible={parsed.is_possible_number}",
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={
                    "e164": parsed.e164,
                    "country_iso": parsed.country_iso,
                    "calling_code": parsed.calling_code,
                    "national_number": parsed.national_number,
                    "formatted_international": parsed.formatted_international,
                    "formatted_national": parsed.formatted_national,
                    "is_valid": parsed.is_valid_number,
                    "is_possible": parsed.is_possible_number,
                },
            ),
            Finding(
                category=FindingCategory.TELECOM,
                label="Line Type",
                value=parsed.line_type,
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
            ),
        ]

        if parsed.region_description or parsed.country_iso != "UNKNOWN":
            loc_val = (
                f"{parsed.region_description} ({parsed.country_iso})"
                if parsed.region_description
                else parsed.country_iso
            )
            findings.append(
                Finding(
                    category=FindingCategory.LOCATION,
                    label="Telecom Region / Country",
                    value=loc_val,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={
                        "country_iso": parsed.country_iso,
                        "region": parsed.region_description,
                        "timezones": list(parsed.timezones),
                    },
                )
            )

        if parsed.original_carrier:
            findings.append(
                Finding(
                    category=FindingCategory.TELECOM,
                    label="Original Allocated Carrier",
                    value=parsed.original_carrier,
                    confidence=ConfidenceLevel.MEDIUM,
                    source=self.metadata.provider_id,
                    caveat="Reflects original carrier prefix allocation; does not reflect live number portability (HLR).",
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            notes=(
                "Carrier data reflects offline numbering plan allocation (not live portability).",
            ),
            raw_data={
                "country_iso": parsed.country_iso,
                "calling_code": parsed.calling_code,
                "national_number": parsed.national_number,
                "line_type": parsed.line_type,
                "original_carrier": parsed.original_carrier,
                "timezones": list(parsed.timezones),
                "search_variants": list(target.search_variants),
            },
        )


__all__ = ["LibPhoneNumberParser", "LibPhoneNumberProvider"]
