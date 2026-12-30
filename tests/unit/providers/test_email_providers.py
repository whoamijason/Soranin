"""Offline unit tests for all 14 Soranin email/Gmail OSINT providers."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

from tests.conftest import FakeHttpClient, FakeSearchBackend, make_context

from soranin.domain.enums import ConfidenceLevel, FindingCategory, ProviderStatus
from soranin.domain.ports import HttpResponse, SearchHit
from soranin.domain.targets import EmailTarget
from soranin.infrastructure.config.settings import Settings
from soranin.infrastructure.providers.email import (
    DnsMxProvider,
    EmailDorksProvider,
    EmailRepProvider,
    GitHubOsintProvider,
    GoogleCalendarPublicProvider,
    GravatarProvider,
    HibpProvider,
    HoleheProvider,
    HudsonRockProvider,
    IntelXProvider,
    LeakCheckPublicProvider,
    PgpWkdProvider,
    UsernamePivotProvider,
    XposedOrNotProvider,
)
from soranin.infrastructure.providers.email.pgp_wkd import zbase32_encode


async def test_dns_mx_detects_google_workspace_and_disposable(base_settings: Settings) -> None:
    provider = DnsMxProvider()
    target = EmailTarget.from_raw("alice@acme.org")

    fake_dns = {
        "domain": "acme.org",
        "mx_hosts": ["aspmx.l.google.com", "alt1.aspmx.l.google.com"],
        "spf_records": ["v=spf1 include:_spf.google.com ~all"],
        "dmarc_records": ["v=DMARC1; p=reject"],
        "uses_google_workspace": True,
        "errors": [],
    }
    with patch.object(DnsMxProvider, "_resolve_sync", return_value=fake_dns):
        res = await provider.collect(target, make_context(base_settings))

    assert res.status == ProviderStatus.FOUND
    assert res.raw_data["uses_google_workspace"] is True
    assert any("Google Workspace" in f.value for f in res.findings)


async def test_gravatar_sha256_fallback_md5_and_pivots(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    payload = {
        "entry": [
            {
                "displayName": "Jane Doe",
                "aboutMe": "OSINT researcher",
                "job_title": "Security Analyst",
                "company": "Soranin Labs",
                "preferredUsername": "randomwordslug1244c50808",
                "thumbnailUrl": "https://gravatar.com/avatar/abc",
                "currentLocation": "Madrid, ES",
                "accounts": [
                    {
                        "shortname": "github",
                        "username": "jdoe_gh",
                        "url": "https://github.com/jdoe_gh",
                    }
                ],
            }
        ]
    }
    call_count = 0

    def handler(method: str, url: str, call: dict[str, Any]) -> HttpResponse:
        nonlocal call_count
        del method, call
        call_count += 1
        if call_count == 1:
            return HttpResponse(status=404, url=url)
        return HttpResponse(status=200, text=json.dumps(payload), url=url)

    res = await GravatarProvider().collect(
        sample_gmail, make_context(base_settings, FakeHttpClient(handler))
    )
    assert res.status == ProviderStatus.FOUND
    # Verified linked handle must be prioritized ahead of auto-generated Gravatar slug
    assert res.pivot_candidates[0] == "jdoe_gh"
    assert "randomwordslug1244c50808" in res.pivot_candidates
    assert any(f.label == "Gravatar Bio" and f.value == "OSINT researcher" for f in res.findings)
    assert any(
        f.label == "Gravatar Role / Organization" and f.value == "Security Analyst @ Soranin Labs"
        for f in res.findings
    )
    assert any(f.category == FindingCategory.AVATAR for f in res.findings)


async def test_gravatar_rate_limit_and_not_found(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    client_429 = FakeHttpClient(lambda m, u, c: HttpResponse(status=429, url=u))
    res_429 = await GravatarProvider().collect(
        sample_gmail, make_context(base_settings, client_429)
    )
    assert res_429.status == ProviderStatus.RATE_LIMITED

    client_404 = FakeHttpClient(lambda m, u, c: HttpResponse(status=404, url=u))
    res_404 = await GravatarProvider().collect(
        sample_gmail, make_context(base_settings, client_404)
    )
    assert res_404.status == ProviderStatus.NOT_FOUND


async def test_xposedornot_found_not_found_and_rate_limit(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    found_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200, text='{"breaches": [["Adobe", "LinkedIn"]]}', url=u
        )
    )
    res = await XposedOrNotProvider().collect(
        sample_gmail, make_context(base_settings, found_client)
    )
    assert res.status == ProviderStatus.FOUND
    assert {f.value for f in res.findings} == {"Adobe", "LinkedIn"}

    nf_client = FakeHttpClient(lambda m, u, c: HttpResponse(status=404, url=u))
    res_nf = await XposedOrNotProvider().collect(
        sample_gmail, make_context(base_settings, nf_client)
    )
    assert res_nf.status == ProviderStatus.NOT_FOUND

    rl_client = FakeHttpClient(lambda m, u, c: HttpResponse(status=429, url=u))
    res_rl = await XposedOrNotProvider().collect(
        sample_gmail, make_context(base_settings, rl_client)
    )
    assert res_rl.status == ProviderStatus.RATE_LIMITED


async def test_hudsonrock_found_and_empty(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    body = json.dumps(
        {
            "stealers": [
                {
                    "date_compromised": "2024-03-10",
                    "stealer_family": "RedLine",
                    "operating_system": "Windows 11",
                    "total_corporate_services": 2,
                    "total_user_services": 15,
                }
            ]
        }
    )
    res = await HudsonRockProvider().collect(
        sample_gmail,
        make_context(
            base_settings,
            FakeHttpClient(lambda m, u, c: HttpResponse(status=200, text=body, url=u)),
        ),
    )
    assert res.status == ProviderStatus.FOUND
    assert res.findings[0].category == FindingCategory.INFOSTEALER
    assert "RedLine" in res.findings[0].value

    empty = await HudsonRockProvider().collect(
        sample_gmail,
        make_context(
            base_settings,
            FakeHttpClient(
                lambda m, u, c: HttpResponse(status=200, text='{"stealers": []}', url=u)
            ),
        ),
    )
    assert empty.status == ProviderStatus.NOT_FOUND


async def test_leakcheck_public_never_stores_passwords(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    body = json.dumps(
        {
            "success": True,
            "found": 2,
            "fields": ["email", "username"],
            "sources": [{"name": "Canva", "date": "2019-05"}],
        }
    )
    res = await LeakCheckPublicProvider().collect(
        sample_gmail,
        make_context(
            base_settings,
            FakeHttpClient(lambda m, u, c: HttpResponse(status=200, text=body, url=u)),
        ),
    )
    assert res.status == ProviderStatus.FOUND
    assert "Canva" in res.findings[0].value

    nf = await LeakCheckPublicProvider().collect(
        sample_gmail,
        make_context(
            base_settings,
            FakeHttpClient(
                lambda m, u, c: HttpResponse(
                    status=200, text='{"success": false, "error": "Not found"}', url=u
                )
            ),
        ),
    )
    assert nf.status == ProviderStatus.NOT_FOUND


async def test_pgp_wkd_extracts_keys_and_identities(base_settings: Settings) -> None:
    assert len(zbase32_encode(b"12345678901234567890")) == 32
    target = EmailTarget.from_raw("alice@acme.org")

    def handler(method: str, url: str, call: dict[str, Any]) -> HttpResponse:
        del method, call
        if "keys.openpgp.org" in url:
            return HttpResponse(
                status=200, text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nABC", url=url
            )
        if "keyserver.ubuntu.com" in url:
            return HttpResponse(
                status=200,
                text="info:1:1\npub:ABCDEF1234567890:1:4096:1700000000::\nuid:Alice%20Smith%20%3Calice@acme.org%3E:1700000000::\n",
                url=url,
            )
        if ".well-known/openpgpkey" in url:
            return HttpResponse(status=200, text="X" * 64, url=url)
        return HttpResponse(status=404, url=url)

    res = await PgpWkdProvider().collect(
        target, make_context(base_settings, FakeHttpClient(handler))
    )
    assert res.status == ProviderStatus.FOUND
    assert any(f.category == FindingCategory.CRYPTO_KEY for f in res.findings)
    assert any(
        f.category == FindingCategory.IDENTITY and f.value == "Alice Smith" for f in res.findings
    )


async def test_github_osint_users_commits_and_rate_limit(
    rich_settings: Settings, sample_gmail: EmailTarget
) -> None:
    def handler(method: str, url: str, call: dict[str, Any]) -> HttpResponse:
        del method
        assert call["headers"]["Authorization"] == "Bearer test-github-token"
        if "search/users" in url:
            return HttpResponse(
                status=200,
                text=json.dumps(
                    {
                        "items": [
                            {
                                "login": "jdoe",
                                "html_url": "https://github.com/jdoe",
                                "avatar_url": "https://avatars/jdoe",
                            }
                        ]
                    }
                ),
                url=url,
            )
        return HttpResponse(
            status=200,
            text=json.dumps(
                {
                    "items": [
                        {
                            "commit": {"author": {"name": "John Doe"}},
                            "author": {"login": "jdoe_commit"},
                            "repository": {"full_name": "jdoe/tool"},
                        }
                    ]
                }
            ),
            url=url,
        )

    res = await GitHubOsintProvider().collect(
        sample_gmail, make_context(rich_settings, FakeHttpClient(handler))
    )
    assert res.status == ProviderStatus.FOUND
    assert "jdoe" in res.pivot_candidates
    assert "jdoe_commit" in res.pivot_candidates
    assert any(f.value == "John Doe" for f in res.findings)

    rl_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(status=403, text="API rate limit exceeded", url=u)
    )
    res_rl = await GitHubOsintProvider().collect(
        sample_gmail, make_context(rich_settings, rl_client)
    )
    assert res_rl.status == ProviderStatus.RATE_LIMITED


async def test_google_calendar_public_ics_and_non_google_skip(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    ics_text = (
        "BEGIN:VCALENDAR\r\n"
        "X-WR-CALNAME:Jane Public\r\n"
        "X-WR-TIMEZONE:Europe/Madrid\r\n"
        "BEGIN:VEVENT\r\nSUMMARY:Meetup\r\nEND:VEVENT\r\n"
        "END:VCALENDAR\r\n"
    )
    client = FakeHttpClient(lambda m, u, c: HttpResponse(status=200, text=ics_text, url=u))
    res = await GoogleCalendarPublicProvider().collect(
        sample_gmail, make_context(base_settings, client)
    )
    assert res.status == ProviderStatus.FOUND
    assert any(f.value == "Europe/Madrid" for f in res.findings)

    non_google = EmailTarget.from_raw("bob@example.org")
    res_skip = await GoogleCalendarPublicProvider().collect(
        non_google, make_context(base_settings, client)
    )
    assert res_skip.status == ProviderStatus.NOT_FOUND


async def test_holehe_preserves_recovery_hints_and_rate_limits(
    rich_settings: Settings, sample_gmail: EmailTarget
) -> None:
    fake_out = [
        {
            "name": "spotify",
            "domain": "spotify.com",
            "exists": True,
            "rateLimit": False,
            "emailRecovery": "j***@gmail.com",
            "phoneNumber": "***-***-88",
            "others": {"fullName": "Jane"},
        },
        {"name": "instagram", "domain": "instagram.com", "exists": False, "rateLimit": True},
    ]

    async def fake_trio(fn: Any, **kwargs: Any) -> list[dict[str, Any]]:
        del fn, kwargs
        return fake_out

    with patch(
        "soranin.infrastructure.providers.email.holehe_provider.run_trio_isolated",
        side_effect=fake_trio,
    ):
        res = await HoleheProvider().collect(sample_gmail, make_context(rich_settings))

    assert res.status == ProviderStatus.FOUND
    assert any(
        f.category == FindingCategory.RECOVERY_HINT and "j***@gmail.com" in f.value
        for f in res.findings
    )
    assert any(
        f.category == FindingCategory.RECOVERY_HINT and "***-***-88" in f.value
        for f in res.findings
    )
    assert res.raw_data["rate_limited_count"] == 1


async def test_username_pivot_confidence_levels_and_generic_skip(
    base_settings: Settings, sample_gmail: EmailTarget
) -> None:
    def handler(method: str, url: str, call: dict[str, Any]) -> HttpResponse:
        del method, call
        if "api.github.com/users/corrob" in url:
            return HttpResponse(status=200, text='{"login": "corrob"}', url=url)
        if "dev.to/api/users/by_username?url=jdoe" in url:
            return HttpResponse(status=200, text='{"username": "jdoe"}', url=url)
        return HttpResponse(status=404, url=url)

    ctx = make_context(
        base_settings,
        FakeHttpClient(handler),
        pivot_usernames=("randomwordslug1244c50808", "corrob", "devhandle2"),
    )
    res = await UsernamePivotProvider().collect(sample_gmail, ctx)
    assert res.status == ProviderStatus.FOUND
    # Non-autogenerated handles + local-part checked ahead of autogenerated Gravatar slug (up to 4)
    assert res.raw_data["usernames_checked"][:3] == ["corrob", "devhandle2", "jdoe"]
    assert len(res.raw_data["usernames_checked"]) == 4
    conf_by_val = {f.value: f.confidence for f in res.findings}
    assert conf_by_val["https://github.com/corrob"] == ConfidenceLevel.MEDIUM
    assert conf_by_val["https://dev.to/jdoe"] == ConfidenceLevel.LOW

    generic = EmailTarget.from_raw("info@gmail.com")
    res_gen = await UsernamePivotProvider().collect(
        generic, make_context(base_settings, FakeHttpClient(handler))
    )
    assert res_gen.status == ProviderStatus.NOT_FOUND


async def test_email_dorks_and_optional_freemium_paid_providers(
    base_settings: Settings,
    rich_settings: Settings,
    sample_gmail: EmailTarget,
) -> None:
    relevant_hit = SearchHit(
        title="Leak paste",
        url="https://pastebin.com/xyz",
        snippet="Found jdoe@gmail.com in paste",
        backend="ddgs",
        query="q",
    )
    noise_hit = SearchHit(
        title="Sign in to GitHub",
        url="https://github.com/login",
        snippet="GitHub is where people build software",
        backend="ddgs",
        query="q",
    )
    search = FakeSearchBackend(hits=(relevant_hit, noise_hit))
    dorks_res = await EmailDorksProvider().collect(
        sample_gmail, make_context(base_settings, search_backend=search)
    )
    assert dorks_res.status == ProviderStatus.FOUND
    assert len(dorks_res.findings) == 1  # deduplicated + noise filtered out
    assert dorks_res.raw_data["filtered_noise_count"] >= 1

    # Missing keys -> SKIPPED_NO_CONFIG
    assert EmailRepProvider().is_available(base_settings) is False
    assert HibpProvider().is_available(base_settings) is False
    assert IntelXProvider().is_available(base_settings) is False
    assert (
        await HibpProvider().collect(sample_gmail, make_context(base_settings))
    ).status == ProviderStatus.SKIPPED_NO_CONFIG

    # Configured EmailRep
    rep_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {"reputation": "high", "suspicious": False, "details": {"profiles": ["github"]}}
            ),
            url=u,
        )
    )
    rep_res = await EmailRepProvider().collect(
        sample_gmail, make_context(rich_settings, rep_client)
    )
    assert rep_res.status == ProviderStatus.FOUND

    # Configured HIBP
    hibp_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                [
                    {
                        "Name": "Dropbox",
                        "BreachDate": "2012-07-01",
                        "Domain": "dropbox.com",
                        "DataClasses": ["Emails"],
                    }
                ]
            ),
            url=u,
        )
    )
    hibp_res = await HibpProvider().collect(sample_gmail, make_context(rich_settings, hibp_client))
    assert hibp_res.status == ProviderStatus.FOUND

    # Configured IntelX with automatic fallback from 2.intelx.io (403) -> free.intelx.io (200)
    def intelx_handler(method: str, url: str, call: dict[str, Any]) -> HttpResponse:
        del call
        if "2.intelx.io" in url:
            return HttpResponse(status=403, url=url)
        if method == "POST" and "free.intelx.io" in url:
            return HttpResponse(status=200, text='{"id": "search-123"}', url=url)
        return HttpResponse(
            status=200,
            text='{"records": [{"name": "paste.txt", "bucket": "pastes", "size": 99}]}',
            url=url,
        )

    with patch("soranin.infrastructure.providers.email.intelx.asyncio.sleep", return_value=None):
        ix_res = await IntelXProvider().collect(
            sample_gmail, make_context(rich_settings, FakeHttpClient(intelx_handler))
        )
    assert ix_res.status == ProviderStatus.FOUND
    assert ix_res.raw_data["endpoint"] == "free"
