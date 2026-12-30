"""PGP Keyservers and Web Key Directory (WKD) provider (zero API keys).

Audit summary:
- Tier: FREE (public cryptographic key directories: keys.openpgp.org, Ubuntu HKP, domain WKD).
- Signals: HTTP 200 with PGP public key block / HKP machine-readable index -> FOUND; HTTP 404 -> NOT_FOUND.
- Confidence: HIGH (explicitly published key material bound to email address).
"""

from __future__ import annotations

import hashlib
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

ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769"
UID_REGEX = re.compile(r"^uid:([^:]+):", re.MULTILINE)
PUB_REGEX = re.compile(r"^pub:([A-Fa-f0-9]+):", re.MULTILINE)


def zbase32_encode(data: bytes) -> str:
    """Encode bytes using Z-Base-32 as specified by OpenPGP Web Key Directory (WKD)."""
    bits = "".join(f"{byte:08b}" for byte in data)
    chunks = [bits[i : i + 5] for i in range(0, len(bits), 5)]
    encoded = []
    for chunk in chunks:
        padded = chunk.ljust(5, "0")
        encoded.append(ZBASE32_ALPHABET[int(padded, 2)])
    return "".join(encoded)


class PgpWkdProvider:
    """Checks public OpenPGP keyservers and domain WKD for published keys and UIDs."""

    metadata = ProviderMetadata(
        provider_id="email_pgp_wkd",
        display_name="PGP Keyservers & WKD",
        target_type=TargetType.EMAIL,
        tier=ProviderTier.FREE,
        description="Queries keys.openpgp.org, Ubuntu keyserver, and domain WKD for PGP identities.",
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

        email = target.normalized
        encoded_email = quote(email, safe="")
        findings: list[Finding] = []
        raw_sources: dict[str, object] = {}

        # 1. keys.openpgp.org
        openpgp_resp = await context.http_client.request(
            "GET",
            f"https://keys.openpgp.org/vks/v1/by-email/{encoded_email}",
            use_cache=context.use_cache,
            cache_key=f"openpgp:{email}",
            timeout_seconds=10.0,
        )
        if openpgp_resp.status == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in openpgp_resp.text:
            raw_sources["openpgp_org"] = True
            findings.append(
                Finding(
                    category=FindingCategory.CRYPTO_KEY,
                    label="OpenPGP Public Key (keys.openpgp.org)",
                    value=f"https://keys.openpgp.org/vks/v1/by-email/{encoded_email}",
                    confidence=ConfidenceLevel.HIGH,
                    source=self.metadata.provider_id,
                    details={"keyserver": "keys.openpgp.org"},
                )
            )

        # 2. Ubuntu HKP machine-readable index (often exposes full names & linked UIDs)
        hkp_resp = await context.http_client.request(
            "GET",
            "https://keyserver.ubuntu.com/pks/lookup",
            params={"op": "index", "options": "mr", "search": email},
            use_cache=context.use_cache,
            cache_key=f"ubuntu_hkp:{email}",
            timeout_seconds=10.0,
        )
        if hkp_resp.status == 200 and "pub:" in hkp_resp.text:
            key_ids = list(dict.fromkeys(PUB_REGEX.findall(hkp_resp.text)))
            uids = [
                sanitize_text(uid.replace("%20", " ").replace("%3C", "<").replace("%3E", ">"), 160)
                for uid in UID_REGEX.findall(hkp_resp.text)
            ]
            unique_uids = list(dict.fromkeys(u for u in uids if u))
            raw_sources["ubuntu_hkp"] = {"key_ids": key_ids[:5], "uids": unique_uids[:10]}
            for key_id in key_ids[:5]:
                findings.append(
                    Finding(
                        category=FindingCategory.CRYPTO_KEY,
                        label="PGP Key ID (Ubuntu HKP)",
                        value=key_id,
                        confidence=ConfidenceLevel.HIGH,
                        source=self.metadata.provider_id,
                        details={"keyserver": "keyserver.ubuntu.com", "uids": unique_uids[:5]},
                    )
                )
            for uid in unique_uids[:5]:
                name_part = uid.split("<", 1)[0].strip()
                if name_part and "@" not in name_part:
                    findings.append(
                        Finding(
                            category=FindingCategory.IDENTITY,
                            label="PGP Key Identity (UID)",
                            value=name_part,
                            confidence=ConfidenceLevel.HIGH,
                            source=self.metadata.provider_id,
                            details={"raw_uid": uid},
                        )
                    )

        # 3. Direct WKD check (useful mainly for custom / Google Workspace domains)
        if not target.is_gmail_family:
            wkd_hash = zbase32_encode(
                hashlib.sha1(
                    target.local_part.lower().encode("utf-8"), usedforsecurity=False
                ).digest()
            )
            wkd_url = f"https://{target.domain}/.well-known/openpgpkey/hu/{wkd_hash}"
            wkd_resp = await context.http_client.request(
                "GET",
                wkd_url,
                params={"l": target.local_part},
                use_cache=context.use_cache,
                cache_key=f"wkd:{email}",
                timeout_seconds=8.0,
            )
            if wkd_resp.status == 200 and len(wkd_resp.text) > 32:
                raw_sources["wkd"] = wkd_url
                findings.append(
                    Finding(
                        category=FindingCategory.CRYPTO_KEY,
                        label="OpenPGP Web Key Directory (WKD)",
                        value=wkd_url,
                        confidence=ConfidenceLevel.HIGH,
                        source=self.metadata.provider_id,
                    )
                )

        return make_result(
            self.metadata,
            status=ProviderStatus.FOUND if findings else ProviderStatus.NOT_FOUND,
            start_perf=start,
            confidence=ConfidenceLevel.HIGH,
            findings=findings,
            raw_data=raw_sources,
        )


__all__ = ["PgpWkdProvider", "zbase32_encode"]
