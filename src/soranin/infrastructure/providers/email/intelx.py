"""Intelligence X (IntelX) optional freemium leak/pastebin lookup provider.

Audit summary:
- Tier: FREEMIUM (automatically falls back from paid 2.intelx.io to free.intelx.io).
- Signals: Valid search ID + non-empty `records` list -> FOUND; empty/204 -> NOT_FOUND.
- Confidence: MEDIUM/HIGH.
"""

from __future__ import annotations

import asyncio
import json
import time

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
from soranin.infrastructure.providers.base import has_required_env, make_result


class IntelXProvider:
    """Queries IntelX API with automatic fallback to free.intelx.io."""

    PAID_SEARCH_URL = "https://2.intelx.io/phonebook/search"
    PAID_RESULT_TPL = "https://2.intelx.io/phonebook/search/result?id={sid}&offset=0&limit=20"
    FREE_SEARCH_URL = "https://free.intelx.io/intelligent/search"
    FREE_RESULT_TPL = "https://free.intelx.io/intelligent/search/result?id={sid}&limit=20"

    metadata = ProviderMetadata(
        provider_id="email_intelx",
        display_name="IntelX (Leaks & Pastes)",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREEMIUM,
        description="Optional Intelligence X search across leaks and pastebins (supports free tier).",
        required_env_vars=("INTELX_API_KEY",),
    )

    def is_available(self, settings: SettingsPort) -> bool:
        return has_required_env(self.metadata, settings)

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )
        api_key = context.settings.get_secret("INTELX_API_KEY")
        if not api_key:
            return make_result(
                self.metadata,
                status=ProviderStatus.SKIPPED_NO_CONFIG,
                start_perf=start,
            )

        headers = {
            "User-Agent": "Soranin-OSINT/2.0",
            "x-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        payload = {
            "term": target.canonical_email,
            "buckets": [],
            "lookuplevel": 0,
            "maxresults": 50,
            "timeout": 5,
            "datefrom": "",
            "dateto": "",
            "sort": 4,
            "media": 0,
            "terminate": [],
            "target": 2,
        }

        is_paid = True
        search_resp = await context.http_client.request(
            "POST",
            self.PAID_SEARCH_URL,
            headers=headers,
            json_body=payload,
            use_cache=False,
            contains_secrets=True,
        )
        if search_resp.status in {401, 402, 403}:
            is_paid = False
            search_resp = await context.http_client.request(
                "POST",
                self.FREE_SEARCH_URL,
                headers=headers,
                json_body=payload,
                use_cache=False,
                contains_secrets=True,
            )

        if search_resp.status == 429:
            return make_result(
                self.metadata,
                status=ProviderStatus.RATE_LIMITED,
                start_perf=start,
                error="IntelX rate limit reached (429)",
            )
        if search_resp.status not in {200, 201}:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=search_resp.error or f"HTTP {search_resp.status}",
            )

        try:
            search_data = json.loads(search_resp.text)
            search_id = search_data.get("id") if isinstance(search_data, dict) else None
        except json.JSONDecodeError as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Invalid IntelX search JSON: {exc}",
            )

        if not search_id:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="IntelX did not return a search ID",
            )

        await asyncio.sleep(1.5)
        result_url = (
            self.PAID_RESULT_TPL.format(sid=search_id)
            if is_paid
            else self.FREE_RESULT_TPL.format(sid=search_id)
        )
        res_resp = await context.http_client.request(
            "GET",
            result_url,
            headers=headers,
            use_cache=False,
            contains_secrets=True,
        )
        if res_resp.status == 204:
            return make_result(
                self.metadata,
                status=ProviderStatus.NOT_FOUND,
                start_perf=start,
            )
        if not res_resp.ok:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=res_resp.error or f"HTTP {res_resp.status}",
            )

        try:
            res_data = json.loads(res_resp.text)
            records = res_data.get("records", []) if isinstance(res_data, dict) else []
        except json.JSONDecodeError as exc:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error=f"Invalid IntelX result JSON: {exc}",
            )

        findings = [
            Finding(
                category=FindingCategory.BREACH,
                label="IntelX Record",
                value=sanitize_text(str(rec.get("name") or "Unnamed Record"), 140),
                confidence=ConfidenceLevel.MEDIUM,
                source=self.metadata.provider_id,
                details={
                    "bucket": rec.get("bucket", ""),
                    "type": rec.get("type", ""),
                    "size": rec.get("size", 0),
                },
            )
            for rec in records[:20]
            if isinstance(rec, dict)
        ]

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.MEDIUM,
            findings=findings,
            raw_data={"records_count": len(records), "endpoint": "paid" if is_paid else "free"},
        )


__all__ = ["IntelXProvider"]
