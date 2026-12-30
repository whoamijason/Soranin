"""DNS/MX/SPF/DMARC email infrastructure provider (zero API keys).

Audit summary:
- Tier: FREE (standard public DNS protocol).
- Signals: Authoritative MX records, TXT SPF/DMARC policies, Google Workspace detection.
- Confidence: HIGH.
- Caveats: Validates domain mail infrastructure, not individual mailbox existence.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import dns.exception
import dns.resolver

from soranin.domain.enums import (
    ConfidenceLevel,
    FindingCategory,
    ProviderStatus,
    ProviderTier,
    TargetType,
)
from soranin.domain.models import Finding, ProviderMetadata, ProviderResult
from soranin.domain.ports import ExecutionContext, SettingsPort
from soranin.domain.targets import EmailTarget, Target
from soranin.infrastructure.providers.base import make_result

GOOGLE_MX_MARKERS = (
    "aspmx.l.google.com",
    "googlemail.com",
    "smtp.google.com",
    "gmr-smtp-in.l.google.com",
)


class DnsMxProvider:
    """Checks domain MX, SPF, DMARC, and detects Google Workspace mail routing."""

    metadata = ProviderMetadata(
        provider_id="email_dns_mx",
        display_name="DNS / MX / SPF / DMARC",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Inspects MX, SPF, DMARC records and detects Google Workspace hosting.",
    )

    def is_available(self, settings: SettingsPort) -> bool:
        del settings
        return True

    @staticmethod
    def _resolve_sync(domain: str) -> dict[str, Any]:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 4.0
        resolver.lifetime = 6.0

        mx_hosts: list[str] = []
        spf_records: list[str] = []
        dmarc_records: list[str] = []
        errors: list[str] = []

        try:
            mx_answers = resolver.resolve(domain, "MX")
            mx_hosts = sorted(str(rdata.exchange).rstrip(".").lower() for rdata in mx_answers)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.DNSException as exc:
            errors.append(f"MX lookup failed: {exc}")

        try:
            txt_answers = resolver.resolve(domain, "TXT")
            for rdata in txt_answers:
                txt = "".join(
                    part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                if txt.lower().startswith("v=spf1"):
                    spf_records.append(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.DNSException as exc:
            errors.append(f"SPF lookup failed: {exc}")

        try:
            dmarc_answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
            for rdata in dmarc_answers:
                txt = "".join(
                    part.decode("utf-8", errors="ignore") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                if txt.lower().startswith("v=dmarc1"):
                    dmarc_records.append(txt)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            pass
        except dns.exception.DNSException as exc:
            errors.append(f"DMARC lookup failed: {exc}")

        uses_google = any(any(marker in host for marker in GOOGLE_MX_MARKERS) for host in mx_hosts)
        return {
            "domain": domain,
            "mx_hosts": mx_hosts,
            "spf_records": spf_records,
            "dmarc_records": dmarc_records,
            "uses_google_workspace": uses_google,
            "errors": errors,
        }

    async def collect(self, target: Target, context: ExecutionContext) -> ProviderResult:
        del context
        start = time.perf_counter()
        if not isinstance(target, EmailTarget):
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="Expected EmailTarget",
            )

        data = await asyncio.to_thread(self._resolve_sync, target.domain)
        mx_hosts: list[str] = data["mx_hosts"]
        spf_records: list[str] = data["spf_records"]
        dmarc_records: list[str] = data["dmarc_records"]
        uses_google: bool = bool(data["uses_google_workspace"])

        findings: list[Finding] = []
        if mx_hosts:
            findings.append(
                Finding(
                    category=FindingCategory.DNS_INFRA,
                    label="MX Records",
                    value=", ".join(mx_hosts[:5]),
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"mx_hosts": mx_hosts, "uses_google_workspace": uses_google},
                )
            )
        if uses_google and not target.is_gmail_family:
            findings.append(
                Finding(
                    category=FindingCategory.DNS_INFRA,
                    label="Mail Provider",
                    value="Google Workspace (Custom Domain)",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"google_workspace": True},
                )
            )
        if spf_records:
            findings.append(
                Finding(
                    category=FindingCategory.DNS_INFRA,
                    label="SPF Policy",
                    value=spf_records[0],
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )
        if dmarc_records:
            findings.append(
                Finding(
                    category=FindingCategory.DNS_INFRA,
                    label="DMARC Policy",
                    value=dmarc_records[0],
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                )
            )

        if target.is_disposable:
            findings.append(
                Finding(
                    category=FindingCategory.REPUTATION,
                    label="Disposable Email Domain",
                    value=target.domain,
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"disposable": True},
                )
            )

        if not findings and data["errors"]:
            return make_result(
                self.metadata,
                status=ProviderStatus.ERROR,
                start_perf=start,
                error="; ".join(data["errors"]),
                raw_data=data,
            )

        status = ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND
        return make_result(
            self.metadata,
            status=status,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            raw_data=data,
        )


__all__ = ["DnsMxProvider"]
