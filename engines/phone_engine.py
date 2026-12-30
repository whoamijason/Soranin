import asyncio
import aiohttp
import json
import re
import os
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Dict, Any

from engines.base_plugin import BasePlugin
from config import (
    NUMVERIFY_KEY, SERPAPI_KEY,
    SOCIAL_SEARCHER_KEY, get_user_agent
)

SEMAPHORE_LIMIT = 15
semaphore = asyncio.Semaphore(SEMAPHORE_LIMIT)



COUNTRY_SEARCH_DOMAINS = {
    "ES": "paginasblancas.es", "US": "whitepages.com", "MX": "paginasblancas.com.mx",
    "AR": "paginasdoradas.com", "BR": "listaonline.com.br", "UK": "yell.com",
    "FR": "pagesjaunes.fr", "DE": "dastelefonbuch.de", "IT": "paginebianche.it",
    "PT": "paginasbrancas.pt", "CO": "paginasamarillas.com.co", "CL": "paginasblancas.cl",
    "PE": "paginasblancas.com.pe",
}


async def _fetch(session, url, method="GET", headers=None, data=None, params=None, timeout=10):
    async with semaphore:
        try:
            async with session.request(
                method, url, headers=headers, data=data, params=params,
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
        except Exception as e:
            return {"status": 0, "error": str(e)}


async def validate_numverify(phone: str, session: aiohttp.ClientSession):
    if not NUMVERIFY_KEY:
        print("\n[!] NumVerify API Key not found, skipping module...")
        return {}
    
    print(f"\n[*] Validating with NumVerify: {phone}")
    url = "http://apilayer.net/api/validate"
    params = {"access_key": NUMVERIFY_KEY, "number": phone, "country_code": "", "format": 1}
    headers = {"User-Agent": get_user_agent()}
    
    response = await _fetch(session, url, headers=headers, params=params)
    
    if response["status"] == 200:
        try:
            data = json.loads(response["text"])
            if data.get("valid"):
                print(f"  [+] VALID Number")
                print(f"      Country: {data.get('country_name', 'N/A')} ({data.get('country_code', 'N/A')})")
                print(f"      Location: {data.get('location', 'N/A')}")
                print(f"      Carrier: {data.get('carrier', 'N/A')}")
                return data
            else:
                print(f"  [-] NumVerify indicates the number is NOT valid")
        except json.JSONDecodeError:
            print(f"  [-] Error parsing NumVerify JSON")
    return {}


async def search_social_searcher(phone: str, session: aiohttp.ClientSession):
    if not SOCIAL_SEARCHER_KEY:
        print("\n[!] Social Searcher API Key not found, skipping module...")
        return []
    
    print(f"\n[*] Searching social media mentions with Social Searcher: {phone}")
    url = "https://www.social-searcher.com/google-social-search/"
    params = {"q": phone, "lang": "en"}
    headers = {"User-Agent": get_user_agent(), "Accept": "text/html"}
    
    response = await _fetch(session, url, headers=headers, params=params)
    ss_results = []
    
    if response["status"] == 200:
        text = response["text"]
        mentions = re.findall(r'<a[^>]+class="[^"]*result-link[^"]*"[^>]*>([^<]+)</a>', text)
        
        if mentions:
            print(f"  [+] Mentions found: {len(mentions)}")
            for mention in mentions[:10]:
                print(f"      - {mention.strip()}")
                ss_results.append(mention.strip())
        else:
            if phone in text:
                print(f"  [+] The number appears in Social Searcher results")
                ss_results.append("Found in Social Searcher Raw Text")
    
    return ss_results


async def search_phoneinfoga_dorks(phone: str, country: str, session: aiohttp.ClientSession):
    if not SERPAPI_KEY:
        print("\n[!] SerpApi API Key not found, skipping Google Dorks module...")
        return []
    
    print(f"\n[*] Running PhoneInfoga-style Google Dorks for: {phone} (Country: {country})")
    search_domain = COUNTRY_SEARCH_DOMAINS.get(country, "google.com")
    dorks = [
        f'"{phone}"', f'site:{search_domain} "{phone}"',
        f'site:facebook.com "{phone}"', f'site:instagram.com "{phone}"'
    ]
    base_url = "https://serpapi.com/search.json"
    dork_results = []
    
    for i, dork in enumerate(dorks[:4], 1):
        print(f"\n  [+] Dork #{i}: {dork}")
        params = {"q": dork, "api_key": SERPAPI_KEY, "engine": "google", "num": 5}
        param_str = "&".join([f"{k}={v}" for k, v in params.items()])
        url = f"{base_url}?{param_str}"
        
        response = await _fetch(session, url, headers={"User-Agent": get_user_agent()})
        
        if response["status"] == 200:
            try:
                data = json.loads(response["text"])
                results = data.get("organic_results", [])
                if results:
                    print(f"      Results found: {len(results)}")
                    for result in results:
                        dork_results.append(result)
                        print(f"        - {result.get('title', 'No title')} | {result.get('link', 'N/A')}")
            except json.JSONDecodeError:
                pass
        await asyncio.sleep(1)
        
    return dork_results


async def validate_whatsapp_telegram(phone: str, session: aiohttp.ClientSession):
    print(f"\n[*] Validating WhatsApp and Telegram accounts for: {phone}")
    results = {"whatsapp": False, "telegram": False}
    
    # WhatsApp
    print(f"\n  [+] WhatsApp:")
    try:
        clean_number = re.sub(r'\D', '', phone)
        wa_url = f"https://wa.me/{clean_number}"
        response = await _fetch(session, wa_url, headers={"User-Agent": get_user_agent()}, timeout=8)
        if response["status"] == 200 and ("chat" in response["text"].lower() or "whatsapp" in response["text"].lower()):
            print(f"      [LINKED] WhatsApp has an account for this number")
            results["whatsapp"] = True
    except Exception: pass
    
    # Telegram
    print(f"\n  [+] Telegram:")
    try:
        tg_url = f"https://t.me/{clean_number}"
        response = await _fetch(session, tg_url, headers={"User-Agent": get_user_agent()}, timeout=8)
        if response["status"] == 200 and "if you have" in response["text"].lower() and "not found" not in response["text"].lower():
            print(f"      [LINKED] Possible linked Telegram account")
            results["telegram"] = True
    except Exception: pass
    
    return results

async def search_ignorant(phone: str, country: str, session: aiohttp.ClientSession):
    if not country or country.upper() == "UNKNOWN":
        return []

    print(f"\n[*] Running Ignorant (official library) for: {phone} (Country: {country.upper()})")
    from config import PROXIES_LIST, USE_PROXIES
    
    def _run_ignorant_in_thread(target_phone: str, country_code: str, proxies: list) -> list:
        import trio
        import httpx
        from ignorant.core import import_submodules, get_functions, launch_module
        
        async def _ignorant_runner():
            modules = import_submodules("ignorant.modules")
            websites = get_functions(modules)
            clients = [httpx.AsyncClient(timeout=15, follow_redirects=True)]
            out = []
            
            async def run_with_proxy(website, phone, c_code, client, output_list):
                try: await launch_module(website, phone, c_code, client, output_list)
                except Exception: pass
            
            async with trio.open_nursery() as nursery:
                for i, website in enumerate(websites):
                    nursery.start_soon(run_with_proxy, website, target_phone, country_code, clients[0], out)
            
            for client in clients: await client.aclose()
            return sorted(out, key=lambda i: i['name'])
        
        return trio.run(_ignorant_runner)
    
    try:
        clean_phone = phone.replace("+", "")
        loop = asyncio.get_event_loop()
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="ignorant") as executor:
            results = await loop.run_in_executor(
                executor, _run_ignorant_in_thread, clean_phone, country.lower(), []
            )
        
        linked_accounts = []
        for result in results:
            if result.get("exists"):
                print(f"    [✓ LINKED] {result.get('name', 'Unknown')}")
                linked_accounts.append(result)
        return linked_accounts
    except Exception as e:
        print(f"  [!] Critical error running Ignorant: {e}")
        return []


async def investigate_phone_async(phone: str):
    """
    Main asynchronous function that coordinates all phone investigations.
    Collects data from all async functions and structures the results.
    """
    print(f"\n{'='*60}")
    print(f"[+] STARTING PHONE OSINT INVESTIGATION: {phone}")
    print(f"[+] Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}")
    
    connector = aiohttp.TCPConnector(limit=SEMAPHORE_LIMIT, limit_per_host=5)
    timeout = aiohttp.ClientTimeout(total=120)
    
    report_data = {
        "target": phone,
        "type": "phone",
        "date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        "results": {}
    }
    
    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        numverify_data = await validate_numverify(phone, session)
        report_data["results"]["numverify"] = numverify_data or {}
        
        country = numverify_data.get("country_code", "UNKNOWN") if numverify_data else "UNKNOWN"
        
        report_data["results"]["social_searcher"] = await search_social_searcher(phone, session) or []
        report_data["results"]["google_dorks"] = await search_phoneinfoga_dorks(phone, country, session) or []
        report_data["results"]["whatsapp_telegram"] = await validate_whatsapp_telegram(phone, session) or {}
        report_data["results"]["ignorant"] = await search_ignorant(phone, country, session) or []

    print(f"\n{'='*60}")
    print(f"[+] PHONE INVESTIGATION COMPLETED")
    print(f"{'='*60}")
    
    return report_data


def save_phone_csv(data: dict, folder_path: str):
    """Flattens the phone results dictionary to export it as CSV."""
    csv_path = os.path.join(folder_path, 'report.csv')
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.writer(f)
        writer.writerow(["Module", "Primary Data", "Extra Details"])
        
        results = data.get("results", {})
        
        # NumVerify
        num = results.get("numverify", {})
        if num:
            writer.writerow(["NumVerify", "Country", num.get("country_name", "N/A")])
            writer.writerow(["NumVerify", "Carrier", num.get("carrier", "N/A")])
            writer.writerow(["NumVerify", "Line Type", num.get("line_type", "N/A")])
            
        # Messaging Platforms
        wa_tg = results.get("whatsapp_telegram", {})
        if wa_tg:
            writer.writerow(["Messaging", "WhatsApp Linked", str(wa_tg.get("whatsapp", False))])
            writer.writerow(["Messaging", "Telegram Linked", str(wa_tg.get("telegram", False))])
            
        # Ignorant
        for i in results.get("ignorant", []):
            writer.writerow(["Linked Account", i.get("name", "N/A"), i.get("domain", "N/A")])
            
        # Dorks
        for d in results.get("google_dorks", []):
            writer.writerow(["Google Search", d.get("title", "N/A"), d.get("link", "N/A")])


def investigate_phone(phone: str):
    from utils.validators import validate_phone_e164, normalize_phone
    from utils.logger import setup_dual_logger
    
    print(f"[*] Validating phone: {phone}")
    normalized_phone = normalize_phone(phone)
    
    if not normalized_phone or not validate_phone_e164(normalized_phone):
        print(f"[!] The phone number does NOT have a valid E.164 format. Aborting.")
        return
    
    # Unpack logger instance and folder path
    logger, folder_path = setup_dual_logger(normalized_phone)
    
    try:
        report_data = asyncio.run(investigate_phone_async(normalized_phone))
        
        # Save as JSON
        json_path = os.path.join(folder_path, 'report.json')
        with open(json_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=4, ensure_ascii=False)
            
        # Save as CSV (Flattening)
        save_phone_csv(report_data, folder_path)
            
    except KeyboardInterrupt:
        print("\n[!] Investigation interrupted by user")
    except Exception as e:
        print(f"\n[!] Critical error during investigation: {e}")
    finally:
        logger.close()
        print(f"\n[+] Results successfully saved to: {folder_path}")
        print(f"    Generated files: report.txt, report.json, report.csv")


class PhoneEnginePlugin(BasePlugin):
    
    @property
    def menu_name(self) -> str:
        return "Phone Number OSINT"

    @property
    def input_prompt(self) -> str:
        return "Enter the phone number in E.164 format\n   (e.g., +34666777888, +15551234567) (Ctrl+C to cancel)"

    def normalize_input(self, target: str) -> str:
        from utils.validators import normalize_phone
        return normalize_phone(target)

    def validate_input(self, target: str) -> bool:
        from utils.validators import validate_phone_e164
        print(f"[*] Validating phone: {target}")
        # If normalization failed, target will arrive empty.
        return bool(target and validate_phone_e164(target))

    async def run_async(self, target: str, session: aiohttp.ClientSession) -> Dict[str, Any]:
        print(f"\n{'='*60}")
        print(f"[+] STARTING PHONE OSINT INVESTIGATION: {target}")
        print(f"[+] Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*60}")
        
        report_data = {
            "target": target,
            "type": "phone",
            "date": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "results": {}
        }
        
        numverify_data = await validate_numverify(target, session)
        report_data["results"]["numverify"] = numverify_data or {}
        
        country = numverify_data.get("country_code", "UNKNOWN") if numverify_data else "UNKNOWN"
        
        report_data["results"]["social_searcher"] = await search_social_searcher(target, session) or []
        report_data["results"]["google_dorks"] = await search_phoneinfoga_dorks(target, country, session) or []
        report_data["results"]["whatsapp_telegram"] = await validate_whatsapp_telegram(target, session) or {}
        report_data["results"]["ignorant"] = await search_ignorant(target, country, session) or []

        print(f"\n{'='*60}")
        print(f"[+] PHONE INVESTIGATION COMPLETED")
        print(f"{'='*60}")
        
        return report_data

    def export_to_csv(self, data: Dict[str, Any], folder_path: str) -> None:
        csv_path = os.path.join(folder_path, 'report.csv')
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(["Module", "Primary Data", "Extra Details"])
            
            results = data.get("results", {})
            
            num = results.get("numverify", {})
            if num:
                writer.writerow(["NumVerify", "Country", num.get("country_name", "N/A")])
                writer.writerow(["NumVerify", "Carrier", num.get("carrier", "N/A")])
                writer.writerow(["NumVerify", "Line Type", num.get("line_type", "N/A")])
                
            wa_tg = results.get("whatsapp_telegram", {})
            if wa_tg:
                writer.writerow(["Messaging", "WhatsApp Linked", str(wa_tg.get("whatsapp", False))])
                writer.writerow(["Messaging", "Telegram Linked", str(wa_tg.get("telegram", False))])
                
            for i in results.get("ignorant", []):
                writer.writerow(["Linked Account", i.get("name", "N/A"), i.get("domain", "N/A")])
                
            for d in results.get("google_dorks", []):
                writer.writerow(["Google Search", d.get("title", "N/A"), d.get("link", "N/A")])
