#

<div align="center">

<img src="img/logo.png" alt="logo" width="800" height="auto" />

<h1>Soranin v2.0</h1>

**Clean Architecture OSINT Framework** — Email (Gmail-focused) & Phone Number Intelligence

<br/>

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)

</div>
<br/>

Soranin is a modular Open-Source Intelligence (OSINT) framework built with **Clean Architecture (Ports & Adapters)** to automate, correlate, and export digital investigations for **email addresses (with specialized Gmail / Google Workspace intelligence)** and **phone numbers**.

Unlike v1, **Soranin v2.0 works completely out of the box with ZERO paid API keys** by combining offline numbering/canonicalization analysis, public protocols (DNS/MX/PGP/WKD), zero-key breach & infostealer intelligence, concurrent execution, local SQLite TTL caching, and a cascading search backend — while still supporting optional freemium/paid API enrichments when configured.

---

## Key Improvements in v2.0

- **Zero-Key First Design:** Full value on first run without `HIBP_API_KEY`, `SERPAPI_KEY`, or `NUMVERIFY_KEY`.
- **Gmail & Google Workspace Intelligence:** Gmail dot/`+tag`/`@googlemail.com` canonicalization, automatic Google Workspace MX detection, public Google Calendar ICS checks, and controlled username pivoting for non-generic local-parts.
- **Offline Phone Foundation (`phonenumbers`):** Replaces mandatory `NumVerify` dependency to validate E.164 numbers, detect country ISO, calling code, national number, line type, timezones, original allocated carrier, and multi-format search variants — unlocking `Ignorant` and regional dorks offline.
- **Zero False Positives:** Replaced broken `wa.me` HTTP 200 scraping with an explicit assisted manual check link (`MANUAL_CHECK`) and hardened `t.me/+<E164>` DOM parsing.
- **Parallel & Resilient Engine:** Concurrent `asyncio` execution with per-provider timeouts, `tenacity` retries with exponential backoff + jitter, unified `PROXIES_LIST` forwarding (including `Holehe` & `Ignorant`), TLS credential guard, and local SQLite TTL caching.
- **Explicit Status & Confidence:** Every provider reports `FOUND`, `NOT_FOUND`, `RATE_LIMITED`, `SKIPPED_NO_CONFIG`, `MANUAL_CHECK`, or `ERROR`, paired with `HIGH` / `MEDIUM` / `LOW` confidence ratings.
- **TUI + Headless CLI & 4 Report Formats:** Interactive `curses` TUI plus scriptable CLI exporting unified `report.json` (schema v2.0), `report.csv`, `report.txt`, and `report.md`.

---

## Sources Overview (By Dependency Tier)

### Email / Gmail Providers

| Tier | Provider | Capabilities |
| :--- | :--- | :--- |
| **Offline** | **Offline Email & Gmail Analysis** | Canonicalizes Gmail/Googlemail aliases (dots, `+tag`), checks 240+ disposable domains, derives variants & pivot candidates offline. |
| **Free (Protocol)** | **DNS / MX / SPF / DMARC** | Validates mail infrastructure, disposable domain check (240+ domains), detects Google Workspace custom domains. |
| **Free (Zero-Key)** | **XposedOrNot** | Public data breach lookup (default free alternative to HIBP). |
| **Free (Zero-Key)** | **Hudson Rock (Cavalier)** | Infostealer malware log detection (date, stealer family, affected services count). |
| **Free (Zero-Key)** | **LeakCheck Public** | Public breach sources and exposed field classes (never stores plaintext passwords). |
| **Free (Zero-Key)** | **Gravatar (SHA-256 + MD5)** | Profile display name, avatar, bio, location, linked accounts, and username pivots. |
| **Free (Zero-Key)** | **PGP Keyservers & WKD** | Queries `keys.openpgp.org`, Ubuntu HKP, and domain WKD for published keys and UIDs. |
| **Free (Zero-Key)** | **GitHub (Users & Commits)** | Profiles, avatars, commit author names, and repos (optional `GITHUB_TOKEN` lifts limit to 5,000 req/h). |
| **Free (Zero-Key)** | **Google Calendar (Public ICS)** | Checks public ICS feeds on Gmail & Google Workspace addresses for timezone and event counts. |
| **Free (Zero-Key)** | **Holehe (120+ Sites)** | Account registration checks preserving `emailRecovery`, partial `phoneNumber`, `others`, and rate-limit telemetry. |
| **Free (Zero-Key)** | **Username Pivot (Phase 2)** | Checks curated developer/public platforms on corroborated handles (`MEDIUM`) or non-generic Gmail local-parts (`LOW`). |
| **Free Cascade** | **Web Dorks (Email)** | Runs dorks across `SearXNG` → `ddgs` (zero-key) → `Serper` → `SerpApi`. |
| **Freemium (Optional)** | **EmailRep.io / IntelX** | Optional reputation and leak/paste search (`EMAILREP_API_KEY`, `INTELX_API_KEY`). |
| **Paid (Optional)** | **Have I Been Pwned** | Optional HIBP v3 breach catalog (`HIBP_API_KEY`). |

### Phone Number Providers

| Tier | Provider | Capabilities |
| :--- | :--- | :--- |
| **Offline** | **libphonenumber (`phonenumbers`)** | Country ISO, calling code, national number, line type, region, timezones, search variants, and original carrier (caveat: does not reflect live portability). |
| **Offline** | **WhatsApp (Assisted Link)** | Generates official `https://wa.me/<digits>` manual check link without HTTP 200 false positives. |
| **Free (Zero-Key)** | **Ignorant (Fixed + Proxies)** | Platform registration checks using offline calling code + national number + `PROXIES_LIST`. |
| **Free (Zero-Key)** | **Telegram (Public Strict)** | Strictly parses `https://t.me/+<E164>` profile cards (display name, `@handle`, avatar). |
| **Free Cascade** | **Web Dorks (Phone Variants)** | Searches multi-format phone variants across social sites, documents, and regional directories. |
| **Free Cascade** | **Spam & Caller Reputation** | Queries public crowdsourced spam directories (Tellows, Listaspam, WhoCalledMe, etc.) labeled `LOW` confidence. |
| **Freemium (Optional)** | **Veriphone / NumLookupAPI / NumVerify** | Optional carrier & VoIP APIs over HTTPS (`VERIPHONE_API_KEY`, `NUMLOOKUP_API_KEY`, `NUMVERIFY_KEY`). |

---

## Installation

```bash
python3 -m venv venv
venv/bin/pip install -e ".[dev]"
```

Optional `.env` configuration (copy `.env.example` to `.env` and fill in only the optional services you want):

```bash
cp .env.example .env
```

Proxies can be configured either via `SORANIN_PROXIES` in `.env` (comma-separated) or in `PROXIES_LIST` inside `config.py`.

---

## Usage

### Interactive TUI

```bash
venv/bin/python main.py
```

### Headless CLI

```bash
# Inspect registered providers and active search backends
venv/bin/python main.py providers

# Investigate an email / Gmail (zero-key free mode)
venv/bin/python main.py email "j.doe+shop@gmail.com" --free-only

# Investigate a phone number (offline numbering analysis only)
venv/bin/python main.py phone "+34666777888" --offline-only

# Output structured JSON to stdout without saving files
venv/bin/python main.py email "user@gmail.com" --free-only --no-dorks --json-stdout --no-save
```

Available CLI flags: `--offline-only`, `--free-only`, `--no-dorks`, `--no-pivot`, `--no-cache`, `--no-save`, `--json-stdout`, `--output-dir <path>`, `--timeout <sec>`.

---

## Reports

Each investigation creates `Results/<sanitized_target>_<YYYY-MM-DD_HH-MM-SS>/` containing:
- `report.json` — Normalized v2.0 schema with `target_metadata`, `correlated_profile`, and per-provider status/findings.
- `report.csv` — Flattened tabular export with provider, tier, status, category, confidence, value, details, and caveats.
- `report.txt` — Clean ANSI-free structured log.
- `report.md` — Executive Markdown report with provider status matrix and correlated findings.

---


