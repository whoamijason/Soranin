"""Cross-provider correlation and deduplication engine."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from soranin.domain.enums import ConfidenceLevel, FindingCategory, ProviderStatus
from soranin.domain.models import CorrelatedProfile, ProviderResult

CONFIDENCE_RANK: dict[str, int] = {
    ConfidenceLevel.LOW.value: 1,
    ConfidenceLevel.MEDIUM.value: 2,
    ConfidenceLevel.HIGH.value: 3,
}


class CorrelationEngine:
    """Consolidates normalized findings across all providers into one CorrelatedProfile."""

    def correlate(self, results: Sequence[ProviderResult]) -> CorrelatedProfile:
        identities: list[str] = []
        usernames: list[str] = []
        accounts: list[dict[str, Any]] = []
        breaches: list[dict[str, Any]] = []
        infostealers: list[dict[str, Any]] = []
        recovery_hints: list[dict[str, Any]] = []
        avatars: list[str] = []
        locations: list[str] = []
        telecom: dict[str, Any] = {}
        dns_infra: dict[str, Any] = {}
        crypto_keys: list[dict[str, Any]] = []
        reputation_signals: list[dict[str, Any]] = []
        web_mentions: list[dict[str, Any]] = []
        manual_links: list[dict[str, Any]] = []
        pivot_candidates: list[str] = []

        status_summary: dict[str, int] = {status.value: 0 for status in ProviderStatus}

        seen_identities: set[str] = set()
        seen_usernames: set[str] = set()
        account_idx_by_value: dict[str, int] = {}
        seen_breaches: set[str] = set()
        seen_avatars: set[str] = set()
        seen_locations: set[str] = set()
        seen_urls: set[str] = set()
        seen_pivots: set[str] = set()

        for res in results:
            status_summary[res.status.value] = status_summary.get(res.status.value, 0) + 1

            for candidate in res.pivot_candidates:
                key = candidate.strip().lower()
                if key and key not in seen_pivots:
                    seen_pivots.add(key)
                    pivot_candidates.append(candidate.strip())
                if key and key not in seen_usernames:
                    seen_usernames.add(key)
                    usernames.append(candidate.strip())

            for finding in res.findings:
                cat = finding.category
                val = finding.value.strip()
                if not val:
                    continue

                if cat == FindingCategory.IDENTITY:
                    norm = val.lower()
                    if norm not in seen_identities:
                        seen_identities.add(norm)
                        identities.append(val)

                elif cat in {FindingCategory.ACCOUNT, FindingCategory.USERNAME_PIVOT}:
                    acct_key = val.lower().rstrip("/")
                    new_entry = {
                        "label": finding.label,
                        "value": val,
                        "confidence": finding.confidence.value,
                        "source": finding.source,
                        "details": finding.details,
                        "caveat": finding.caveat,
                    }
                    existing_idx = account_idx_by_value.get(acct_key)
                    if existing_idx is None:
                        account_idx_by_value[acct_key] = len(accounts)
                        accounts.append(new_entry)
                    else:
                        existing_rank = CONFIDENCE_RANK.get(
                            str(accounts[existing_idx].get("confidence", "")), 0
                        )
                        new_rank = CONFIDENCE_RANK.get(finding.confidence.value, 0)
                        if new_rank > existing_rank:
                            accounts[existing_idx] = new_entry
                    uname = str(finding.details.get("username") or "").strip()
                    if uname and uname.lower() not in seen_usernames:
                        seen_usernames.add(uname.lower())
                        usernames.append(uname)

                elif cat == FindingCategory.BREACH:
                    b_key = str(finding.details.get("breach_name") or val).strip().lower()
                    if b_key not in seen_breaches:
                        seen_breaches.add(b_key)
                        breaches.append(
                            {
                                "label": finding.label,
                                "value": val,
                                "source": finding.source,
                                "confidence": finding.confidence.value,
                                "details": finding.details,
                            }
                        )

                elif cat == FindingCategory.INFOSTEALER:
                    infostealers.append(
                        {
                            "label": finding.label,
                            "value": val,
                            "source": finding.source,
                            "details": finding.details,
                        }
                    )

                elif cat == FindingCategory.RECOVERY_HINT:
                    recovery_hints.append(
                        {
                            "label": finding.label,
                            "value": val,
                            "source": finding.source,
                            "details": finding.details,
                        }
                    )

                elif cat == FindingCategory.AVATAR:
                    if val not in seen_avatars:
                        seen_avatars.add(val)
                        avatars.append(val)

                elif cat == FindingCategory.LOCATION:
                    loc_key = val.lower()
                    if loc_key not in seen_locations:
                        seen_locations.add(loc_key)
                        locations.append(val)

                elif cat == FindingCategory.TELECOM:
                    telecom[finding.label] = {
                        "value": val,
                        "source": finding.source,
                        "confidence": finding.confidence.value,
                        "caveat": finding.caveat,
                        "details": finding.details,
                    }

                elif cat == FindingCategory.DNS_INFRA:
                    dns_infra[finding.label] = {
                        "value": val,
                        "details": finding.details,
                    }

                elif cat == FindingCategory.CRYPTO_KEY:
                    crypto_keys.append(
                        {
                            "label": finding.label,
                            "value": val,
                            "source": finding.source,
                            "details": finding.details,
                        }
                    )

                elif cat == FindingCategory.REPUTATION:
                    reputation_signals.append(
                        {
                            "label": finding.label,
                            "value": val,
                            "source": finding.source,
                            "confidence": finding.confidence.value,
                            "caveat": finding.caveat,
                            "details": finding.details,
                        }
                    )

                elif cat in {FindingCategory.WEB_MENTION, FindingCategory.CALENDAR}:
                    if val not in seen_urls:
                        seen_urls.add(val)
                        web_mentions.append(
                            {
                                "category": cat.value,
                                "label": finding.label,
                                "value": val,
                                "source": finding.source,
                                "confidence": finding.confidence.value,
                                "details": finding.details,
                            }
                        )

                elif cat == FindingCategory.MANUAL_LINK:
                    manual_links.append(
                        {
                            "label": finding.label,
                            "value": val,
                            "source": finding.source,
                            "caveat": finding.caveat,
                        }
                    )

        return CorrelatedProfile(
            identities=tuple(identities),
            usernames=tuple(usernames),
            accounts=tuple(accounts),
            breaches=tuple(breaches),
            infostealers=tuple(infostealers),
            recovery_hints=tuple(recovery_hints),
            avatars=tuple(avatars),
            locations=tuple(locations),
            telecom=telecom,
            dns_infra=dns_infra,
            crypto_keys=tuple(crypto_keys),
            reputation_signals=tuple(reputation_signals),
            web_mentions=tuple(web_mentions),
            manual_links=tuple(manual_links),
            pivot_candidates=tuple(pivot_candidates),
            status_summary=status_summary,
        )


__all__ = ["CorrelationEngine"]
