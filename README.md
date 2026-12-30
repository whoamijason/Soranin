# 

<div align="center">

<img src="img/logo.png" alt="logo" width="800" height="auto" />

<h1>Soranin</h1>

**OSINT-Framework** — Identity Tracking, Data Breach Hunting & OSINT

<br/>

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)


</div>
<br/>

Soranin is an advanced Open-Source Intelligence (OSINT) framework designed to automate and centralize digital investigations for email addresses and phone numbers.

The tool asynchronously runs multiple modules that query various databases and web platforms to uncover social media presence, telecom carrier information, public web mentions, and potential data leaks (security breaches). It also includes an automatic saving system that cleanly exports the results of each investigation into a local folder named `Results`.

<div align="center">



## Installation

</div>

To use Soranin, Python must be installed on your system.

Open your terminal and run the following exact command to install all required dependencies:

```bash
pip install python-dotenv aiohttp trio httpx holehe git+https://github.com/megadose/ignorant.git

```
<div align="center">


## Configuring the `.env` File (APIs)

</div>

Soranin enhances its searches using several external APIs that gather structured information from different sources. For these integrations to work, you must create a file named `.env` in the project root directory.

Copy and paste the following exact template into your `.env` file:

```text
# ============================================
# OSINT-Framework - API Configuration
# ============================================
# Get your API Keys from the corresponding services

# Have I Been Pwned (https://haveibeenpwned.com/API/Key)
HIBP_API_KEY=

# IntelX (https://intelx.io/signup)
INTELX_API_KEY=

# SerpApi - Google Dorks (https://serpapi.com/)
SERPAPI_KEY=

# NumVerify - Phone validation (https://numverify.com/)
NUMVERIFY_KEY=

# Social Searcher (https://www.social-searcher.com/)
SOCIAL_SEARCHER_KEY=

# Dehashed (https://www.dehashed.com/) - Optional
DEHASHED_KEY=
DEHASHED_EMAIL=

```

<div align="center">

## API Overview (Pricing and Purpose)

</div>

Below is a breakdown of each API used in Soranin, its purpose, and its pricing model:

- Have I Been Pwned: Searches the target email address across a broad catalog of data breaches and leaks. (Paid).

- IntelX: Searches for email address mentions on the Dark Web and Pastebins. (Has a free tier that the tool automatically detects and uses as a fallback if the API Key is not premium, in addition to the paid tier).

- SerpApi: Automates advanced Google searches (known as Google Dorks) for both email addresses and phone numbers, efficiently limiting and parsing organic results. (Has a free monthly tier).

- NumVerify: Validates phone numbers to retrieve essential details such as country, network carrier, and whether the number belongs to a virtual line (VoIP) or temporary line. (Has a free tier).

- Social Searcher: Scans social networks and the public web to locate specific mentions of the entered phone number. (Has a free tier).

- Dehashed: Alternative fallback engine to locate email addresses in compromised databases. (Paid / Optional).

> Important note: Soranin also integrates other powerful free modules that do not require an API Key.
> - These include Gravatar, public WhatsApp and Telegram contact checks, and the Holehe and Ignorant libraries.
> - Holehe checks for accounts linked to an email address across more than 120 websites, while Ignorant does the same on social platforms (such as Instagram, Amazon, etc.) using the phone number.

<div align="center">


## Proxy Configuration (`config.py`)

</div>

To maximize data collection effectiveness, Soranin supports using Proxies. This helps prevent rate-limiting blocks on queried platforms. It is especially useful and recommended when running the comprehensive Holehe (for emails) and Ignorant (for phone numbers) modules.

To configure them:

- Open `config.py` in your text editor.

- Locate the list named `PROXIES_LIST`.

- Add your proxies, one per line, strictly following this string format: `"protocol://user:password@host:port"`.

Valid configuration examples:

- `"http://proxy1.example.com:8080"`

- `"socks5://user:pass@proxy2.example.com:1080"`

> If the proxy list is empty, Soranin will use its default direct connection.

<div align="center">


## Usage

</div>

To start the program, navigate to the project root and run in your terminal:

```bash
python main.py
```

Upon startup, you will be greeted by the interactive main menu interface. To navigate between options (`Email Address OSINT` or `Phone Number OSINT`), use the arrow keys (up/down), press the `SPACE` key to select an option, or press `Q` to exit the application.

Input format rules for searches:

- Emails: Must follow valid email address syntax. The system applies strict validation and will also warn you if it detects a disposable or temporary email domain (such as tempmail or yopmail).

- Phone numbers: Must be entered using the international E.164 standard. This means the number must include its country code preceded by a plus sign (`+`). For example: `+34666777888` or `+15551234567`. If you omit the country code and `+` sign, Soranin will attempt to normalize it automatically.

<div align="center">


## Results

</div>

During execution, Soranin displays real-time investigation progress and findings directly in the terminal window.

To conveniently preserve collected information, the tool uses an internal system (Dual Logger). Alongside terminal output, it automatically generates and saves a complete plain-text report in `.txt` format inside the `Results` folder. This file is processed and cleaned to remove terminal color codes (ANSI escape sequences), leaving an organized, readable log with exact timestamps for later analysis.
