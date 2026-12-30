"""Offline unit tests for all 9 phone providers and the 4-backend search cascade."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import patch

from tests.conftest import FakeHttpClient, FakeSearchBackend, make_context

from soranin.domain.enums import ConfidenceLevel, FindingCategory, ProviderStatus
from soranin.domain.ports import HttpResponse, SearchHit
from soranin.domain.targets import PhoneTarget
from soranin.infrastructure.config.settings import Settings
from soranin.infrastructure.providers.phone import (
    IgnorantProvider,
    LibPhoneNumberParser,
    LibPhoneNumberProvider,
    NumLookupProvider,
    NumVerifyProvider,
    PhoneDorksProvider,
    SpamReputationProvider,
    TelegramPublicProvider,
    VeriphoneProvider,
    WhatsAppAssistedProvider,
)
from soranin.infrastructure.search import (
    CascadeSearchBackend,
    DdgsSearchBackend,
    SearXNGSearchBackend,
    SerpApiSearchBackend,
    SerperSearchBackend,
)


async def test_libphonenumber_offline_replaces_numverify_dependency(
    base_settings: Settings,
) -> None:
    parser = LibPhoneNumberParser()
    parsed = parser.parse("+34 666 777 888")
    assert parsed is not None
    assert parsed.country_iso == "ES"
    assert parsed.calling_code == "34"
    assert parsed.national_number == "666777888"
    assert parsed.line_type == "MOBILE"

    phone = PhoneTarget.from_raw("+34666777888").with_parsed_metadata(
        country_iso=parsed.country_iso,
        calling_code=parsed.calling_code,
        national_number=parsed.national_number,
        formatted_international=parsed.formatted_international,
        formatted_national=parsed.formatted_national,
        region_description=parsed.region_description,
        original_carrier=parsed.original_carrier,
        line_type=parsed.line_type,
        timezones=parsed.timezones,
        is_valid_number=parsed.is_valid_number,
        is_possible_number=parsed.is_possible_number,
    )
    res = await LibPhoneNumberProvider(parser=parser).collect(phone, make_context(base_settings))
    assert res.status == ProviderStatus.FOUND
    assert any(f.category == FindingCategory.TELECOM for f in res.findings)
    assert any(f.category == FindingCategory.LOCATION for f in res.findings)


async def test_whatsapp_assisted_eliminates_false_positives(
    base_settings: Settings, sample_phone: PhoneTarget
) -> None:
    res = await WhatsAppAssistedProvider().collect(sample_phone, make_context(base_settings))
    assert res.status == ProviderStatus.MANUAL_CHECK
    assert res.confidence == ConfidenceLevel.LOW
    assert res.findings[0].category == FindingCategory.MANUAL_LINK
    assert res.findings[0].value == "https://wa.me/34666777888"
    assert res.findings[0].caveat is not None


async def test_telegram_public_strict_dom_parsing_prevents_false_positives(
    base_settings: Settings, sample_phone: PhoneTarget
) -> None:
    generic_html = """
    <html><body>
      <div class="tgme_page_title">Telegram: Contact +34666777888</div>
      <div class="tgme_page_description">If you have Telegram, you can contact right away.</div>
    </body></html>
    """
    nf_client = FakeHttpClient(lambda m, u, c: HttpResponse(status=200, text=generic_html, url=u))
    res_nf = await TelegramPublicProvider().collect(
        sample_phone, make_context(base_settings, nf_client)
    )
    assert res_nf.status == ProviderStatus.NOT_FOUND
    assert nf_client.calls[0]["url"] == "https://t.me/+34666777888"

    # Regression for real Telegram generic page: "Chat with +34 666 77 78 88"
    chat_with_html = """
    <html><body>
      <div class="tgme_page_title">Chat with +34 666 77 78 88</div>
      <div class="tgme_page_description">You can contact +34 666 77 78 88 right away.</div>
    </body></html>
    """
    cw_client = FakeHttpClient(lambda m, u, c: HttpResponse(status=200, text=chat_with_html, url=u))
    res_cw = await TelegramPublicProvider().collect(
        sample_phone, make_context(base_settings, cw_client)
    )
    assert res_cw.status == ProviderStatus.NOT_FOUND
    assert res_cw.findings == ()

    profile_html = """
    <html><body>
      <img class="tgme_page_photo_image" src="https://cdn.telegram.org/photo.jpg" />
      <div class="tgme_page_title">Carlos Ruiz</div>
      <div class="tgme_page_extra">@carlos_osint</div>
    </body></html>
    """
    found_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(status=200, text=profile_html, url=u)
    )
    res_found = await TelegramPublicProvider().collect(
        sample_phone, make_context(base_settings, found_client)
    )
    assert res_found.status == ProviderStatus.FOUND
    assert "carlos_osint" in res_found.pivot_candidates
    assert any(f.value == "Carlos Ruiz" for f in res_found.findings)


async def test_ignorant_passes_calling_code_national_number_and_proxies(
    rich_settings: Settings, sample_phone: PhoneTarget
) -> None:
    captured: dict[str, Any] = {}

    async def fake_execute(
        national: str, code: str, proxies: tuple[str, ...]
    ) -> list[dict[str, Any]]:
        captured["national"] = national
        captured["code"] = code
        captured["proxies"] = proxies
        return [
            {"name": "amazon", "domain": "amazon.com", "exists": True, "rateLimit": False},
            {"name": "instagram", "domain": "instagram.com", "exists": False, "rateLimit": True},
        ]

    with patch.object(IgnorantProvider, "_execute_ignorant_trio", side_effect=fake_execute):
        res = await IgnorantProvider().collect(sample_phone, make_context(rich_settings))

    assert res.status == ProviderStatus.FOUND
    assert captured["code"] == "34"
    assert captured["national"] == "666777888"
    assert len(captured["proxies"]) == 2
    assert res.raw_data["rate_limited_sites"] == ["instagram"]


async def test_phone_dorks_and_spam_reputation_use_variants_and_country(
    base_settings: Settings, sample_phone: PhoneTarget
) -> None:
    hit = SearchHit(
        title="Directory Listing",
        url="https://paginasblancas.es/123",
        snippet="Contacto +34 666 77 78 88",
        backend="ddgs",
        query="q",
    )
    noise_hit = SearchHit(
        title="Random Instagram Reel",
        url="https://www.instagram.com/reel/DhXRTIVyMM0/",
        snippet="118 likes unrelated",
        backend="ddgs",
        query="q",
    )
    search = FakeSearchBackend(hits=(hit, noise_hit))
    dorks_res = await PhoneDorksProvider().collect(
        sample_phone, make_context(base_settings, search_backend=search)
    )
    assert dorks_res.status == ProviderStatus.FOUND
    assert len(dorks_res.findings) == 1
    assert dorks_res.raw_data["filtered_noise_count"] >= 1
    assert any("paginasblancas.es" in q for q in search.queries)
    assert any("+34 666 77 78 88" in q for q in search.queries)

    spam_hit = SearchHit(
        title="Spam report 666777888",
        url="https://listaspam.com/666777888",
        snippet="telemarketing",
        backend="ddgs",
        query="q",
    )
    unrelated_spam = SearchHit(
        title="2069220880 calls! - tellows",
        url="https://www.tellows.com/num/2069220880",
        snippet="Phone number 2069220880 from Washington",
        backend="ddgs",
        query="q",
    )
    spam_res = await SpamReputationProvider().collect(
        sample_phone,
        make_context(
            base_settings,
            search_backend=FakeSearchBackend(hits=(spam_hit, unrelated_spam)),
        ),
    )
    assert spam_res.status == ProviderStatus.FOUND
    assert len(spam_res.findings) == 1
    assert spam_res.raw_data["filtered_noise_count"] == 1
    assert spam_res.confidence == ConfidenceLevel.LOW
    assert spam_res.findings[0].caveat is not None


async def test_freemium_phone_providers_and_numverify_https(
    base_settings: Settings,
    rich_settings: Settings,
    sample_phone: PhoneTarget,
) -> None:
    assert VeriphoneProvider().is_available(base_settings) is False
    assert NumLookupProvider().is_available(base_settings) is False
    assert NumVerifyProvider().is_available(base_settings) is False

    vp_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {
                    "phone_valid": True,
                    "carrier": "Tigo",
                    "phone_type": "mobile",
                    "country": "El Salvador",
                    "phone_region": "El Salvador",
                }
            ),
            url=u,
        )
    )
    vp_res = await VeriphoneProvider().collect(sample_phone, make_context(rich_settings, vp_client))
    assert vp_res.status == ProviderStatus.FOUND
    assert vp_client.calls[0]["url"].startswith("https://")
    assert any(
        f.category == FindingCategory.LOCATION and f.value == "El Salvador" for f in vp_res.findings
    )

    nl_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {
                    "valid": True,
                    "carrier": "Telemovil El Salvador SA de CV",
                    "line_type": "mobile",
                    "country_name": "El Salvador (Republic of)",
                    "location": "",
                }
            ),
            url=u,
        )
    )
    nl_res = await NumLookupProvider().collect(sample_phone, make_context(rich_settings, nl_client))
    assert nl_res.status == ProviderStatus.FOUND
    assert any(
        f.category == FindingCategory.LOCATION and f.value == "El Salvador (Republic of)"
        for f in nl_res.findings
    )

    nv_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {
                    "valid": True,
                    "carrier": "Orange",
                    "line_type": "mobile",
                    "country_name": "El Salvador (Republic of)",
                    "location": "",
                }
            ),
            url=u,
        )
    )
    nv_res = await NumVerifyProvider().collect(sample_phone, make_context(rich_settings, nv_client))
    assert nv_res.status == ProviderStatus.FOUND
    assert nv_client.calls[0]["url"].startswith("https://apilayer.net")
    assert any(
        f.category == FindingCategory.LOCATION and f.value == "El Salvador (Republic of)"
        for f in nv_res.findings
    )


async def test_search_cascade_falls_back_cleanly(rich_settings: Settings) -> None:
    # SearXNG rate-limited -> falls back to second backend
    rate_limited = FakeSearchBackend(
        status=ProviderStatus.RATE_LIMITED, backend_id="searxng", error="429"
    )
    working = FakeSearchBackend(
        hits=(
            SearchHit(
                title="Result", url="https://example.org", snippet="ok", backend="ddgs", query="q"
            ),
        ),
        status=ProviderStatus.FOUND,
        backend_id="ddgs",
    )
    cascade = CascadeSearchBackend(backends=(rate_limited, working))
    res = await cascade.search(
        '"test@gmail.com"', http_client=FakeHttpClient(), settings=rich_settings
    )
    assert res.status == ProviderStatus.FOUND
    assert res.backend_used == "ddgs"

    # Verify individual backends JSON parsing
    searx_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {"results": [{"title": "Hit", "url": "https://a.test", "content": "desc"}]}
            ),
            url=u,
        )
    )
    sx_res = await SearXNGSearchBackend().search(
        "q", http_client=searx_client, settings=rich_settings
    )
    assert sx_res.status == ProviderStatus.FOUND

    serper_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {"organic": [{"title": "G", "link": "https://b.test", "snippet": "s"}]}
            ),
            url=u,
        )
    )
    sp_res = await SerperSearchBackend().search(
        "q", http_client=serper_client, settings=rich_settings
    )
    assert sp_res.status == ProviderStatus.FOUND

    serpapi_client = FakeHttpClient(
        lambda m, u, c: HttpResponse(
            status=200,
            text=json.dumps(
                {"organic_results": [{"title": "S", "link": "https://c.test", "snippet": "s"}]}
            ),
            url=u,
        )
    )
    sa_res = await SerpApiSearchBackend().search(
        "q", http_client=serpapi_client, settings=rich_settings
    )
    assert sa_res.status == ProviderStatus.FOUND
    assert serpapi_client.calls[0]["params"]["q"] == "q"

    # ddgs sync mock + "No results found." -> NOT_FOUND (not ERROR)
    with patch.object(
        DdgsSearchBackend,
        "_run_sync_query",
        return_value=[{"title": "D", "href": "https://d.test", "body": "b"}],
    ):
        ddgs_res = await DdgsSearchBackend().search(
            "q", http_client=FakeHttpClient(), settings=rich_settings
        )
    assert ddgs_res.status == ProviderStatus.FOUND

    with patch.object(
        DdgsSearchBackend,
        "_run_sync_query",
        side_effect=RuntimeError("No results found."),
    ):
        ddgs_empty = await DdgsSearchBackend().search(
            "q", http_client=FakeHttpClient(), settings=rich_settings
        )
    assert ddgs_empty.status == ProviderStatus.NOT_FOUND
    assert ddgs_empty.error is None
