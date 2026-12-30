"""Pure domain rules for validation, normalization, sanitization, and pivoting."""

from __future__ import annotations

import functools
import importlib.resources
import re

EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
PHONE_E164_REGEX = re.compile(r"^\+[1-9]\d{6,14}$")
CONTROL_CHARS_REGEX = re.compile(r"[\x00-\x1F\x7F-\x9F]")
UNSAFE_FOLDER_CHARS_REGEX = re.compile(r"[^a-zA-Z0-9._-]")
SECRET_PARAM_REGEX = re.compile(
    r"((?:[?&]|\b)(?:api_key|apikey|access_key|key|token|password|pass|secret|auth)=)([^&\s]+)",
    re.IGNORECASE,
)
PROXY_CREDS_REGEX = re.compile(r"([a-zA-Z0-9+.-]+://)([^:@/\s]+):([^@/\s]+)@")
AUTOGEN_SLUG_REGEX = re.compile(r"^[a-z]{6,}[0-9a-f]{8,}$")

GMAIL_DOMAINS = frozenset({"gmail.com", "googlemail.com"})

GENERIC_LOCAL_PARTS = frozenset(
    {
        "abuse",
        "account",
        "accounts",
        "admin",
        "administracion",
        "administrator",
        "billing",
        "careers",
        "compliance",
        "contact",
        "contacto",
        "customer",
        "customerservice",
        "demo",
        "dev",
        "developer",
        "email",
        "feedback",
        "finance",
        "hello",
        "help",
        "helpdesk",
        "hola",
        "hostmaster",
        "hr",
        "info",
        "informacion",
        "inquiries",
        "jobs",
        "legal",
        "mail",
        "mailer",
        "marketing",
        "media",
        "news",
        "newsletter",
        "no-reply",
        "nobody",
        "noreply",
        "notification",
        "notifications",
        "office",
        "ops",
        "order",
        "orders",
        "postmaster",
        "press",
        "privacy",
        "root",
        "sales",
        "security",
        "service",
        "services",
        "shop",
        "soporte",
        "spam",
        "staff",
        "store",
        "support",
        "sysadmin",
        "system",
        "team",
        "tech",
        "test",
        "testing",
        "user",
        "usuario",
        "ventas",
        "webmaster",
        "welcome",
    }
)


@functools.lru_cache(maxsize=1)
def load_disposable_domains() -> frozenset[str]:
    """Load the curated disposable email domain set from packaged domain data."""
    try:
        data_file = importlib.resources.files("soranin.domain.data").joinpath(
            "disposable_domains.txt"
        )
        content = data_file.read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError):
        return frozenset(
            {
                "tempmail.com",
                "throwaway.email",
                "guerrillamail.com",
                "mailinator.com",
                "yopmail.com",
                "10minutemail.com",
            }
        )

    return frozenset(
        line.strip().lower()
        for line in content.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def validate_email_syntax(email: str) -> bool:
    """Return True if email matches strict simplified RFC 5322 syntax."""
    if not email or not isinstance(email, str):
        return False
    cleaned = email.strip().lower()
    if ".." in cleaned or len(cleaned) > 254:
        return False
    local, _, domain = cleaned.partition("@")
    if not local or not domain or len(local) > 64:
        return False
    return bool(EMAIL_REGEX.match(cleaned))


def is_disposable_domain(domain: str) -> bool:
    """Return True if the email domain is a known disposable mail provider."""
    normalized = domain.strip().lower()
    if not normalized:
        return False
    disposable = load_disposable_domains()
    if normalized in disposable:
        return True
    parts = normalized.split(".")
    if len(parts) > 2:
        parent = ".".join(parts[-2:])
        return parent in disposable
    return False


def canonicalize_email(email: str) -> tuple[str, bool, tuple[str, ...]]:
    """
    Canonicalize an email address with Gmail-aware rules.

    For Gmail / Googlemail accounts:
      - Strips dots from the local part (j.doe -> jdoe)
      - Strips +tag suffixes (jdoe+shop -> jdoe)
      - Normalizes @googlemail.com -> @gmail.com

    Returns:
      (canonical_email, is_gmail_family, search_variants)
    """
    normalized = email.strip().lower()
    local_part, _, domain = normalized.partition("@")

    if domain not in GMAIL_DOMAINS:
        return normalized, False, (normalized,)

    base_local = local_part.split("+", 1)[0].replace(".", "")
    canonical = f"{base_local}@gmail.com"

    variants: list[str] = [normalized]
    if canonical not in variants:
        variants.append(canonical)
    if domain == "googlemail.com":
        gmail_original = f"{local_part}@gmail.com"
        if gmail_original not in variants:
            variants.append(gmail_original)
    return canonical, True, tuple(variants)


def is_generic_local_part(local_part: str) -> bool:
    """Return True when an email local-part is too generic or short for username pivoting."""
    cleaned = local_part.strip().lower()
    if not cleaned:
        return True
    base = cleaned.split("+", 1)[0]
    collapsed = base.replace(".", "").replace("_", "").replace("-", "")
    if len(collapsed) < 4 or collapsed.isdigit():
        return True
    return base in GENERIC_LOCAL_PARTS or collapsed in GENERIC_LOCAL_PARTS


def validate_phone_e164(phone: str) -> bool:
    """Validate strict E.164 format (+[1-9][0-9]{6,14})."""
    if not phone or not isinstance(phone, str):
        return False
    return bool(PHONE_E164_REGEX.match(phone.strip()))


def normalize_phone_raw(phone: str) -> str:
    """Normalize a raw phone string into E.164 format or return empty string if invalid."""
    if not phone or not isinstance(phone, str):
        return ""
    cleaned = re.sub(r"[^\d+]", "", phone.strip())
    if not cleaned:
        return ""
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    elif not cleaned.startswith("+"):
        cleaned = "+" + cleaned
    # Collapse any stray '+' after index 0
    cleaned = "+" + cleaned[1:].replace("+", "")
    return cleaned if validate_phone_e164(cleaned) else ""


def build_phone_search_variants(
    e164: str,
    calling_code: str,
    national_number: str,
    formatted_international: str = "",
    formatted_national: str = "",
) -> tuple[str, ...]:
    """Generate deduplicated phone format variants to maximize search/dork recall."""
    candidates: list[str] = [e164]
    if formatted_international:
        candidates.append(formatted_international)
        candidates.append(formatted_international.replace(" ", "-"))
    if calling_code and national_number:
        candidates.append(f"00{calling_code}{national_number}")
        candidates.append(f"+{calling_code} {national_number}")
    if national_number:
        candidates.append(national_number)
    if formatted_national:
        candidates.append(formatted_national)
        candidates.append(formatted_national.replace(" ", "-"))

    deduped: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        trimmed = item.strip()
        if trimmed and trimmed not in seen:
            seen.add(trimmed)
            deduped.append(trimmed)
    return tuple(deduped)


def sanitize_text(text: str, max_length: int = 300) -> str:
    """Remove control characters and enforce a safe length cap."""
    if not text:
        return ""
    cleaned = CONTROL_CHARS_REGEX.sub(" ", str(text))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_length]


def sanitize_folder_name(target: str) -> str:
    """Convert an email or phone target into a safe, traversal-proof directory name."""
    safe = target.strip().replace("+", "plus").replace("@", "_at_")
    safe = UNSAFE_FOLDER_CHARS_REGEX.sub("_", safe)
    safe = safe.strip("._")
    return safe or "target"


def redact_secrets(text: str) -> str:
    """Redact API keys, tokens, and proxy passwords from URLs and error messages."""
    if not text:
        return ""
    redacted = SECRET_PARAM_REGEX.sub(r"\1***REDACTED***", text)
    redacted = PROXY_CREDS_REGEX.sub(r"\1\2:***REDACTED***@", redacted)
    return redacted


def format_location(region: str, country: str) -> str:
    """Safely format a 'Region (Country)' string without duplicating or clipping parentheses."""
    clean_region = sanitize_text(region, 100)
    clean_country = sanitize_text(country, 100)
    if clean_region and clean_country:
        region_low = clean_region.lower()
        country_low = clean_country.lower()
        if region_low == country_low or region_low in country_low:
            return clean_country
        if country_low in region_low:
            return clean_region
        return f"{clean_region} ({clean_country})"
    return clean_region or clean_country


def is_autogenerated_slug(username: str) -> bool:
    """Return True if a handle matches WordPress/Gravatar auto-generated hex-suffixed slugs."""
    cleaned = username.strip().lower()
    return len(cleaned) >= 18 and bool(AUTOGEN_SLUG_REGEX.match(cleaned))


def hit_matches_email(
    url: str,
    title: str,
    snippet: str,
    email_variants: tuple[str, ...],
    pivot_username: str | None = None,
    *,
    allow_username_match: bool = False,
) -> bool:
    """Verify a search hit actually references the target email (or exact non-generic username)."""
    haystack = f"{url} {title} {snippet}".lower()
    for variant in email_variants:
        v_low = variant.strip().lower()
        if not v_low:
            continue
        if v_low in haystack or v_low.replace("@", "%40") in haystack:
            return True

    if allow_username_match and pivot_username:
        clean_user = pivot_username.strip().lower()
        if len(clean_user) >= 6 and not is_generic_local_part(clean_user):
            pattern = re.compile(rf"(?<![a-z0-9_]){re.escape(clean_user)}(?![a-z0-9_])")
            if pattern.search(haystack):
                return True
    return False


def hit_matches_phone(
    url: str,
    title: str,
    snippet: str,
    *,
    calling_code: str,
    national_number: str,
) -> bool:
    """Verify a search hit actually contains the target phone number with digit boundaries."""
    nat_digits = re.sub(r"\D", "", national_number)
    cc_digits = re.sub(r"\D", "", calling_code)
    if len(nat_digits) < 6:
        return False

    sep = r"[\s.\-()]*"
    nat_pattern = sep.join(nat_digits)
    if cc_digits:
        cc_pattern = sep.join(cc_digits)
        full_pattern = rf"(?<!\d)(?:(?:\+|00)?\(?{cc_pattern}\)?{sep})?{nat_pattern}(?!\d)"
    else:
        full_pattern = rf"(?<!\d){nat_pattern}(?!\d)"

    haystack = f"{url} {title} {snippet}"
    return bool(re.search(full_pattern, haystack))


__all__ = [
    "GENERIC_LOCAL_PARTS",
    "GMAIL_DOMAINS",
    "build_phone_search_variants",
    "canonicalize_email",
    "format_location",
    "hit_matches_email",
    "hit_matches_phone",
    "is_autogenerated_slug",
    "is_disposable_domain",
    "is_generic_local_part",
    "load_disposable_domains",
    "normalize_phone_raw",
    "redact_secrets",
    "sanitize_folder_name",
    "sanitize_text",
    "validate_email_syntax",
    "validate_phone_e164",
]
