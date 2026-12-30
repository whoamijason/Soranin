import asyncio
import aiohttp
import hashlib
import json
import re
import urllib.parse
import os
import csv
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any

from engines.base_plugin import BasePlugin
from config import (
    HIBP_API_KEY, INTELX_API_KEY, SERPAPI_KEY,
    DEHASHED_KEY, DEHASHED_EMAIL, get_user_agent
)

SEMAPHORE_LIMIT = 15
semaphore = asyncio.Semaphore(SEMAPHORE_LIMIT)


SOCIAL_ENDPOINTS = [
    ("Instagram", "https://www.instagram.com/{email}/", "GET", None),
    ("Twitter/X", "https://twitter.com/search?q={email}&src=typed_query", "GET", None),
    ("LinkedIn", "https://www.linkedin.com/pub/dir/{email}", "GET", None),
    ("Facebook", "https://www.facebook.com/search/top/?q={email}", "GET", None),
    ("GitHub", "https://api.github.com/search/users?q={email}", "GET", lambda r: r.get("total_count", 0) > 0),
    ("Spotify", "https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&email={email}", "GET", lambda r: r.get("status") == 20),
    ("Adobe", "https://auth.services.adobe.com/signin/v2/users/accounts", "POST", lambda r: "account" in str(r)),
    ("Pinterest", "https://www.pinterest.com/resource/UserExistsResource/get/?source_url={email}", "GET", None),
    ("Duolingo", "https://www.duolingo.com/2017-06-30/users?email={email}", "GET", lambda r: r.get("users")),
    ("Strava", "https://www.strava.com/athletes/search?utf8=%E2%9C%93&search={email}", "GET", None),
    ("Amazon", "https://www.amazon.com/gp/signin/check-email-availability?email={email}", "GET", None),
    ("Microsoft", "https://login.microsoftonline.com/common/GetCredentialType", "POST", lambda r: r.get("IfExistsResult") == 0),
    ("Last.fm", "https://www.last.fm/user/{email}", "GET", None),
    ("Tumblr", "https://www.tumblr.com/api/v2/blog/{email}", "GET", None),
    ("Disqus", "https://disqus.com/api/3.0/users/details.json?user={email}", "GET", lambda r: r.get("response")),
    ("Keybase", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={email}", "GET", lambda r: r.get("them") and len(r["them"]) > 0),
    ("Telegram", "https://t.me/{email}", "GET", None),
    ("Slack", "https://slack.com/account/lookup", "POST", lambda r: "account" in str(r)),
    ("PayPal", "https://www.paypal.com/auth/validateEmail?email={email}", "GET", None),
    ("Imgur", "https://imgur.com/signin?email={email}", "GET", None),
    ("StackOverflow", "https://stackoverflow.com/users/login?email={email}", "GET", None),
    ("Codecademy", "https://www.codecademy.com/pricing", "GET", None),
    ("Evernote", "https://www.evernote.com/CheckEmailAvailability.action?email={email}", "GET", None),
    ("Flickr", "https://www.flickr.com/people/{email}", "GET", None),
    ("Vimeo", "https://vimeo.com/{email}", "GET", None),
]


async def _fetch(session, url, method="GET", headers=None, data=None, timeout=10):
    async with semaphore:
        try:
            async with session.request(
                method, url, headers=headers, data=data,
                timeout=aiohttp.ClientTimeout(total=timeout),
                allow_redirects=True
            ) as response:
                return {
                    "status": response.status,
                    "headers": dict(response.headers),
                    "text": await response.text(errors='ignore'),
                    "url": str(response.url)
                }
        except asyncio.TimeoutError:
            return {"status": 408, "error": "Timeout"}
        except aiohttp.ClientError as e:
            return {"status": 0, "error": str(e)}
        except Exception as e:
            return {"status": 0, "error": str(e)}


async def search_gravatar(email: str, session: aiohttp.ClientSession):
    print(f"\n[*] Querying Gravatar for: {email}")
    
    email_hash = hashlib.md5(email.strip().lower().encode()).hexdigest()
    url = f"https://en.gravatar.com/{email_hash}.json"
    headers = {"User-Agent": get_user_agent()}
    response = await _fetch(session, url, headers=headers)
    
    if response["status"] == 200:
        try:
            data = json.loads(response["text"])
            entry = data.get("entry", [{}])[0]
            print(f"  [+] Gravatar FOUND:")
            print(f"      Name: {entry.get('displayName', 'N/A')}")
            print(f"      Photo: {entry.get('thumbnailUrl', 'N/A')}")
            print(f"      Location: {entry.get('currentLocation', 'N/A')}")
            print(f"      Bio: {entry.get('aboutMe', 'N/A')}")
            
            accounts = entry.get("accounts", [])
            if accounts:
                print(f"      Linked accounts:")
                for acc in accounts:
                    print(f"        - {acc.get('shortname', 'N/A')}: {acc.get('url', 'N/A')}")
            return entry  # Return retrieved data
        except json.JSONDecodeError:
            print(f"  [-] Error parsing Gravatar JSON")
    elif response["status"] == 404:
        print(f"  [-] Gravatar not found (404)")
    else:
        print(f"  [!] Gravatar: Status {response.get('status', 'N/A')}")
    
    return {}


async def search_hibp(email: str, session: aiohttp.ClientSession):
    if not HIBP_API_KEY:
        print("\n[!] HIBP API Key not found, skipping module...")
        return []
    
    print(f"\n[*] Querying Have I Been Pwned for: {email}")
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false"
    headers = {
        "User-Agent": "OSINT-Framework/1.0",
        "hibp-api-key": HIBP_API_KEY
    }
    
    response = await _fetch(session, url, headers=headers)
    
    if response["status"] == 200:
        try:
            breaches = json.loads(response["text"])
            print(f"  [+] Breaches found: {len(breaches)}")
            for breach in breaches[:10]:
                print(f"      - {breach.get('Name', 'N/A')} ({breach.get('BreachDate', 'N/A')})")
                print(f"        Domain: {breach.get('Domain', 'N/A')}")
                print(f"        Leaked data: {', '.join(breach.get('DataClasses', []))}")
            if len(breaches) > 10:
                print(f"      ... and {len(breaches) - 10} more breaches")
            return breaches  # Return list of breaches
        except json.JSONDecodeError:
            print(f"  [-] Error parsing HIBP JSON")
    elif response["status"] == 404:
        print(f"  [-] Email NOT found in known breaches (HIBP)")
    elif response["status"] == 429:
        print(f"  [!] HIBP rate limit reached (429). Wait a few minutes.")
    elif response["status"] == 401:
        print(f"  [!] Invalid HIBP API Key")
    elif response["status"] == 403:
        print(f"  [!] HIBP blocked the request (403). Missing valid User-Agent or API key.")
    else:
        print(f"  [!] HIBP: Status {response.get('status', 'N/A')}")
    
    return []


async def search_intelx(email: str, session: aiohttp.ClientSession):
    if not INTELX_API_KEY:
        print("\n[!] IntelX API Key not found, skipping module...")
        return []

    print(f"\n[*] Querying IntelX for: {email}")
    headers = {
        "User-Agent": "OSINT-Framework/1.0",
        "x-key": INTELX_API_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json"
    }
    payload = {
        "term": email, "buckets": [], "lookuplevel": 0,
        "maxresults": 100, "timeout": 5, "datefrom": "",
        "dateto": "", "sort": 4, "media": 0, "terminate": [], "target": 2
    }

    search_url_paid = "https://2.intelx.io/phonebook/search"
    result_url_paid_tpl = "https://2.intelx.io/phonebook/search/result?id={}&offset=0&limit=20"
    search_url_free = "https://free.intelx.io/intelligent/search"
    result_url_free_tpl = "https://free.intelx.io/intelligent/search/result?id={}&limit=20"

    response = await _fetch(session, search_url_paid, method="POST", headers=headers, data=json.dumps(payload))
    is_paid_api = True

    if response["status"] in [401, 402, 403]:
        print(f"  [*] API Key has no phonebook access (Status: {response['status']}).")
        print(f"  [*] Switching to free endpoint (free.intelx.io)...")
        is_paid_api = False
        response = await _fetch(session, search_url_free, method="POST", headers=headers, data=json.dumps(payload))

    found_records = []
    if response["status"] in [200, 201]:
        try:
            data = json.loads(response["text"])
            search_id = data.get("id")
            if search_id:
                print(f"  [+] Search started with ID: {search_id}")
                result_url = result_url_paid_tpl.format(search_id) if is_paid_api else result_url_free_tpl.format(search_id)
                await asyncio.sleep(3)
                
                result_response = await _fetch(session, result_url, method="GET", headers=headers)
                if result_response["status"] == 200:
                    results = json.loads(result_response["text"])
                    records = results.get("records", [])
                    if records:
                        found_records = records
                        print(f"  [+] Records found in IntelX: {len(records)}")
                        for rec in records[:10]:
                            print(f"      - Name: {rec.get('name', 'N/A')}")
                            print(f"        Type: {rec.get('type', 'N/A')}")
                            print(f"        Size: {rec.get('size', 'N/A')} bytes")
                            if rec.get('bucket'):
                                print(f"        Bucket: {rec.get('bucket', 'N/A')}")
                    else:
                        print(f"  [-] No records found for this email")
                elif result_response["status"] == 204:
                    print(f"  [-] Search still in progress or no results (Status 204)")
                else:
                    print(f"  [!] IntelX: Error retrieving results (Status: {result_response['status']})")
            else:
                print(f"  [!] IntelX: No search ID received")
        except json.JSONDecodeError:
            print(f"  [-] Error parsing IntelX response")
            
    elif response["status"] == 401:
        print(f"  [!] IntelX: Unauthorized (401). Check your API Key.")
    elif response["status"] == 429:
        print(f"  [!] IntelX: Rate limit reached (429).")
    
    return found_records

async def search_serpapi_google_dorks(email: str, session: aiohttp.ClientSession):
    if not SERPAPI_KEY:
        print("\n[!] SerpApi API Key not found, skipping Google Dorks module...")
        return []
    
    print(f"\n[*] Running Google Dorks via SerpApi for: {email}")
    dorks = [
        f'"{email}"',
        f'"{email.split("@")[0]}" site:pastebin.com',
        f'"{email.split("@")[0]}" site:github.com',
        f'"{email}" OR "{email.split("@")[0]}"',
        f'inurl:profile "{email}"',
    ]
    
    base_url = "https://serpapi.com/search.json"
    total_results = 0
    collected_results = []
    
    for i, dork in enumerate(dorks[:5], 1):
        print(f"\n  [+] Dork #{i}: {dork}")
        params = {
            "q": dork, "api_key": SERPAPI_KEY, "engine": "google",
            "num": 10, "hl": "en", "gl": "us"
        }
        encoded_params = urllib.parse.urlencode(params)
        url = f"{base_url}?{encoded_params}"
        headers = {"User-Agent": get_user_agent(), "Accept": "application/json"}
        
        response = await _fetch(session, url, headers=headers, timeout=15)
        
        if response["status"] == 200:
            try:
                data = json.loads(response["text"])
                if "error" in data:
                    error_msg = data.get("error", "Unknown")
                    if "hasn't returned any results" in error_msg:
                        print(f"      [-] No results on Google")
                    else:
                        print(f"      [!] Error: {error_msg}")
                    continue
                
                organic_results = data.get("organic_results", [])
                if organic_results:
                    print(f"      [+] Results found: {len(organic_results)}")
                    total_results += len(organic_results)
                    for result in organic_results[:5]:
                        collected_results.append(result)
                        title = result.get("title", "No title")
                        link = result.get("link", "N/A")
                        snippet = result.get("snippet", "No description")[:150]
                        print(f"        - {title}")
                        print(f"          {link}")
                        print(f"          {snippet}...")
                else:
                    print(f"      [-] No direct organic results")
                        
            except json.JSONDecodeError:
                print(f"      [-] Error parsing SerpApi response")
        elif response["status"] == 429:
            print(f"      [!] SerpApi: Rate limit reached")
            break
        
        await asyncio.sleep(2.5)
    
    if total_results > 0:
        print(f"\n  [+] TOTAL: {total_results} results found in Google Dorks")
    return collected_results

async def search_holehe(email: str, session: aiohttp.ClientSession):
    print(f"\n[*] Running Holehe (official library) for: {email}")
    from config import PROXIES_LIST, USE_PROXIES
    
    if USE_PROXIES:
        print(f"    [✓] Proxy rotation ENABLED ({len(PROXIES_LIST)} proxies available)")
    else:
        print(f"    [!] No proxies configured - using direct connection")
    
    def _run_holehe_in_thread(target_email: str, proxies: list) -> list:
        import trio
        import httpx
        from holehe.core import import_submodules, get_functions, launch_module
        
        async def _holehe_runner():
            modules = import_submodules("holehe.modules")
            websites = get_functions(modules)
            clients = []
            if proxies:
                for proxy_url in proxies:
                    try:
                        clients.append(httpx.AsyncClient(timeout=15, proxy=proxy_url, follow_redirects=True))
                    except Exception: pass
                if not clients: clients.append(httpx.AsyncClient(timeout=15, follow_redirects=True))
            else:
                clients.append(httpx.AsyncClient(timeout=15, follow_redirects=True))
            
            out = []
            async def run_with_proxy(website, email, client, output_list):
                try: await launch_module(website, email, client, output_list)
                except Exception: pass
            
            async with trio.open_nursery() as nursery:
                for i, website in enumerate(websites):
                    client = clients[i % len(clients)]
                    nursery.start_soon(run_with_proxy, website, target_email, client, out)
            
            for client in clients: await client.aclose()
            return sorted(out, key=lambda i: i['name'])
        
        return trio.run(_holehe_runner)
    
    try:
        loop = asyncio.get_event_loop()
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="holehe") as executor:
            results = await loop.run_in_executor(executor, _run_holehe_in_thread, email, PROXIES_LIST if USE_PROXIES else [])
        
        linked_accounts = []
        for result in results:
            if result.get("exists"):
                name = result.get("name", "Unknown")
                domain = result.get("domain", "N/A")
                print(f"    [✓ LINKED] {name} ({domain})")
                linked_accounts.append(result)
        return linked_accounts
    except Exception as e:
        print(f"  [!] Critical error running Holehe: {e}")
        return []

async def investigate_email_async(email: str):
    """
    Main asynchronous function that coordinates and centralizes collected information into a dictionary.
    """
    print(f"\n{'='*60}")
    print(f"[+] STARTING EMAIL OSINT INVESTIGATION: {email}")
    print(f"[+] Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}")
    
    connector = aiohttp.TCPConnector(limit=SEMAPHORE_LIMIT, limit_per_host=5)
    timeout = aiohttp.ClientTimeout(total=120)
    
    report_data = {
        "target": email,
        "type": "email",
        "date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "results": {}
    }

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        report_data["results"]["gravatar"] = await search_gravatar(email, session) or {}
        report_data["results"]["hibp"] = await search_hibp(email, session) or []
        report_data["results"]["intelx"] = await search_intelx(email, session) or []
        report_data["results"]["google_dorks"] = await search_serpapi_google_dorks(email, session) or []
        report_data["results"]["holehe"] = await search_holehe(email, session) or []
    
    print(f"\n{'='*60}")
    print(f"[+] EMAIL INVESTIGATION COMPLETED")
    print(f"{'='*60}")
    
    return report_data

def save_email_csv(data: dict, folder_path: str):
    """
    Flattens the email results dictionary to export it as CSV.
    """
    csv_path = os.path.join(folder_path, 'report.csv')
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(["Module", "Primary Data", "Extra Details"])
        
        results = data.get("results", {})
        
        # Gravatar
        grav = results.get("gravatar", {})
        if grav:
            writer.writerow(["Gravatar", "Display Name", grav.get("displayName", "N/A")])
            writer.writerow(["Gravatar", "Profile URL", grav.get("profileUrl", "N/A")])
        
        # HIBP
        for b in results.get("hibp", []):
            writer.writerow(["Breach (HIBP)", b.get("Name", "N/A"), b.get("BreachDate", "N/A")])
            
        # IntelX
        for r in results.get("intelx", []):
            writer.writerow(["IntelX Leak", r.get("name", "N/A"), f"Bucket: {r.get('bucket', 'N/A')}"])
            
        # Google Dorks
        # for d in results.get("google_dorks", []):
        #     writer.writerow(["Google Search", d.get("title", "N/A"), d.get("link", "N/A")])
        # Google Dorks
        for d in results.get("google_dorks", []):
            link = d.get("link", "N/A")
            snippet = d.get("snippet", "No description").replace('\n', ' ')[:100]
            writer.writerow(["Google Search", d.get("title", "N/A"), f"{link} | Snippet: {snippet}..."])


        # Holehe
        for h in results.get("holehe", []):
            writer.writerow(["Linked Account", h.get("name", "N/A"), h.get("domain", "N/A")])


def investigate_email(email: str):
    from utils.validators import validate_email
    from utils.logger import setup_dual_logger
    
    print(f"[*] Validating email: {email}")
    if not validate_email(email):
        print(f"[!] The email is NOT valid. Aborting investigation.")
        return
    
    # Unpack logger instance and folder path
    logger, folder_path = setup_dual_logger(email)
    
    try:
        report_data = asyncio.run(investigate_email_async(email))
        
        # Save as JSON
        json_path = os.path.join(folder_path, 'report.json')
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)
            
        # Save as CSV (Flattening)
        save_email_csv(report_data, folder_path)
            
    except KeyboardInterrupt:
        print("\n[!] Investigation interrupted by user")
    except Exception as e:
        print(f"\n[!] Critical error during investigation: {e}")
    finally:
        logger.close()
        print(f"\n[+] Results successfully saved to: {folder_path}")
        print(f"    Generated files: report.txt, report.json, report.csv")

class EmailEnginePlugin(BasePlugin):
    
    @property
    def menu_name(self) -> str:
        return "Email Address OSINT"

    @property
    def input_prompt(self) -> str:
        return "Enter the email address to investigate (Ctrl+C to cancel)"

    def validate_input(self, target: str) -> bool:
        from utils.validators import validate_email
        print(f"[*] Validating email: {target}")
        return validate_email(target)

    async def run_async(self, target: str, session: aiohttp.ClientSession) -> Dict[str, Any]:
        print(f"\n{'='*60}")
        print(f"[+] STARTING EMAIL OSINT INVESTIGATION: {target}")
        print(f"[+] Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")
        
        report_data = {
            "target": target,
            "type": "email",
            "date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "results": {}
        }

        # These calls use the helper functions defined above in this file
        report_data["results"]["gravatar"] = await search_gravatar(target, session) or {}
        report_data["results"]["hibp"] = await search_hibp(target, session) or []
        report_data["results"]["intelx"] = await search_intelx(target, session) or []
        report_data["results"]["google_dorks"] = await search_serpapi_google_dorks(target, session) or []
        report_data["results"]["holehe"] = await search_holehe(target, session) or []
        
        print(f"\n{'='*60}")
        print(f"[+] EMAIL INVESTIGATION COMPLETED")
        print(f"{'='*60}")
        
        return report_data

    def export_to_csv(self, data: Dict[str, Any], folder_path: str) -> None:
        csv_path = os.path.join(folder_path, 'report.csv')
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Module", "Primary Data", "Extra Details"])
            
            results = data.get("results", {})
            
            grav = results.get("gravatar", {})
            if grav:
                writer.writerow(["Gravatar", "Display Name", grav.get("displayName", "N/A")])
                writer.writerow(["Gravatar", "Profile URL", grav.get("profileUrl", "N/A")])
            
            for b in results.get("hibp", []):
                writer.writerow(["Breach (HIBP)", b.get("Name", "N/A"), b.get("BreachDate", "N/A")])
                
            for r in results.get("intelx", []):
                writer.writerow(["IntelX Leak", r.get("name", "N/A"), f"Bucket: {r.get('bucket', 'N/A')}"])
                
            for d in results.get("google_dorks", []):
                link = d.get("link", "N/A")
                snippet = d.get("snippet", "No description").replace('\n', ' ')[:100]
                writer.writerow(["Google Search", d.get("title", "N/A"), f"{link} | Snippet: {snippet}..."])

            for h in results.get("holehe", []):
                writer.writerow(["Linked Account", h.get("name", "N/A"), h.get("domain", "N/A")])
