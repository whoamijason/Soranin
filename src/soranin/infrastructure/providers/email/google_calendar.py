"""Public Google Calendar ICS exposure check (zero API keys, zero burner cookies).

Audit summary:
- Tier: FREE (public ICS endpoint for Gmail / Google Workspace accounts).
- Signals: HTTP 200 containing `BEGIN:VCALENDAR` -> FOUND; HTTP 404/403 -> NOT_FOUND.
- Confidence: HIGH (verified public calendar feed).
"""

from __future__ import annotations

import re
import time
from urllib.parse import quote

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, SettingsPort
from soranin.domain.rules import sanitize_text
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result

TZ_REGEX = re.compile(r"X-WR-TIMEZONE:([^\r\n]+)")
CALNAME_REGEX = re.compile(r"X-WR-CALNAME:([^\r\n]+)")
EVENT_REGEX = re.compile(r"BEGIN:VEVENT")


class GoogleCalendarPublicProvider:
    """Checks whether a Gmail or Google Workspace email exposes a public Google Calendar ICS feed."""

    ICS_TPL = "https://calendar.google.com/calendar/ical/{email}/public/basic.ics"

    metadata = ProviderMetadata(
        provider_id="email_google_calendar",
        display_name="Google Calendar (Public ICS)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Detects publicly exposed Google Calendar ICS feeds, timezone, and event count.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        if not (target.is_gmail_family or target.is_google_workspace):
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                notes=("Skipped: domain is neither Gmail nor detected Google Workspace",),
            )

        email = target.canonical_email if target.is_gmail_family else target.normalized
        encoded = quote(email, safe="")
        url = self.ICS_TPL.format(email=encoded)

        response = await context.http_client.request(
            "GET",
            url,
            use_cache=context.use_cache,
            cache_key=f"gcal_ics:{email}",
            timeout_seconds=10.0,
        )

        if response.status in {403, 404}:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )
        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="Google Calendar rate limit reached (429)",
            )
        if not response.ok:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=response.error or f"HTTP {response.status}",
            )

        if "BEGIN:VCALENDAR" not in response.text:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
            )

        tz_match = TZ_REGEX.search(response.text)
        name_match = CALNAME_REGEX.search(response.text)
        event_count = len(EVENT_REGEX.findall(response.text))

        cal_name = sanitize_text(name_match.group(1), 120) if name_match else email
        tz_value = sanitize_text(tz_match.group(1), 80) if tz_match else ""

        findings: list[Finding] = [
            Finding(
                category=FindingCategory.CALENDAR,
                label="Public Google Calendar",
                value=url,
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={
                    "calendar_name": cal_name,
                    "timezone": tz_value,
                    "public_events_count": event_count,
                },
            )
        ]
        if tz_value:
            findings.append(
                Finding(
                    category=FindingCategory.LOCATION,
                    label="Google Calendar Timezone",
                    value=tz_value,
                    confidence=ConfidenceLevel.MEDIUM,
                    source=self.metadata.provider_id,
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            from_cache=response.from_cache,
            raw_data={"calendar_name": cal_name, "timezone": tz_value, "events": event_count},
        )


__all__ = ["GoogleCalendarPublicProvider"]
