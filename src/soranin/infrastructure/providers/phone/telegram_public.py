"""Strict public Telegram phone profile lookup (zero API keys, zero false positives).

Audit summary:
- Tier: FREE (public `https://t.me/+<digits>` HTML profile card check).
- Signals: Requires explicit `.tgme_page_title` differing from generic Telegram contact/phone page
  or `.tgme_page_photo_image` / `.tgme_page_extra` username handle. Generic landing page -> NOT_FOUND.
- Confidence: HIGH when a real profile title/avatar/handle is parsed.
- Caveats: Only resolves accounts whose Telegram privacy settings allow lookup by phone number.
"""

from __future__ import annotations

import re
import time

from bs4 import BeautifulSoup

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
from soranin.domain.targets import PhoneTarget, Target
from soranin.infrastructure.providers.base import make_result

GENERIC_TITLES = frozenset(
    {
        "telegram: contact",
        "telegram messenger",
        "telegram",
    }
)
GENERIC_TITLE_PREFIXES: tuple[str, ...] = (
    "telegram: contact",
    "chat with ",
    "send message to ",
)
GENERIC_TITLE_WORDS = frozenset({"chat", "with", "contact", "telegram", "send", "message", "to"})


class TelegramPublicProvider:
    """Checks `https://t.me/+<E164>` using strict DOM parsing to avoid false positives."""

    metadata = ProviderMetadata(
        provider_id="phone_telegram_public",
        display_name="Telegram (Public Profile Check)",
        target_type=TargetType.PHONE,
        tier=ProviderTier.FREE,
        description="Strictly parses t.me/+<E164> public profile metadata without false positives.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, PhoneTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected PhoneTarget",
            )

        url = f"https://t.me/+{target.digits_only}"
        response = await context.http_client.request(
            "GET",
            url,
            headers={"Accept": "text/html"},
            use_cache=context.use_cache,
            cache_key=f"telegram_pub:v2:{target.e164}",
            timeout_seconds=10.0,
        )

        if response.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="Telegram public endpoint rate limited (429)",
            )
        if not response.ok:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=response.error or f"HTTP {response.status}",
            )

        soup = BeautifulSoup(response.text, "html.parser")
        title_el = soup.select_one(".tgme_page_title")
        extra_el = soup.select_one(".tgme_page_extra")
        desc_el = soup.select_one(".tgme_page_description")
        photo_el = soup.select_one("img.tgme_page_photo_image")

        title_text = sanitize_text(title_el.get_text(" ", strip=True), 120) if title_el else ""
        extra_text = sanitize_text(extra_el.get_text(" ", strip=True), 120) if extra_el else ""
        desc_text = sanitize_text(desc_el.get_text(" ", strip=True), 200) if desc_el else ""
        photo_src = str(photo_el.get("src") or "").strip() if photo_el else ""

        normalized_title = title_text.lower()
        title_digits = re.sub(r"\D", "", title_text)
        title_words = {w for w in re.findall(r"[a-z]+", normalized_title) if w}
        is_number_only_generic = bool(title_digits) and (
            title_digits in {target.digits_only, target.national_number}
            and title_words.issubset(GENERIC_TITLE_WORDS)
        )
        is_generic = (
            not title_text
            or normalized_title in GENERIC_TITLES
            or any(normalized_title.startswith(prefix) for prefix in GENERIC_TITLE_PREFIXES)
            or normalized_title == target.e164.lower()
            or normalized_title == f"+{target.digits_only}"
            or is_number_only_generic
        )

        has_real_profile = (not is_generic) or bool(photo_src) or extra_text.startswith("@")
        if not has_real_profile:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
                from_cache=response.from_cache,
                notes=(
                    "No publicly discoverable Telegram profile (account absent or phone lookup restricted).",
                ),
            )

        findings: list[Finding] = [
            Finding(
                category=FindingCategory.ACCOUNT,
                label="Telegram Public Profile",
                value=url,
                confidence=ConfidenceLevel.HIGH,
                source=self.metadata.provider_id,
                details={"display_name": title_text, "handle": extra_text, "bio": desc_text},
            )
        ]
        pivots: list[str] = []
        if not is_generic:
            findings.append(
                Finding(
                    category=FindingCategory.IDENTITY,
                    label="Telegram Display Name",
                    value=title_text,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        if extra_text.startswith("@"):
            pivots.append(extra_text.lstrip("@"))
        if photo_src:
            findings.append(
                Finding(
                    category=FindingCategory.AVATAR,
                    label="Telegram Avatar",
                    value=photo_src,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            pivot_candidates=pivots,
            from_cache=response.from_cache,
            raw_data={"title": title_text, "extra": extra_text, "photo": photo_src},
        )


__all__ = ["TelegramPublicProvider"]
