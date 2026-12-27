import asyncio
import httpx
import whois
import ssl
import socket
import os
import re
import json
import time
import ipaddress
from datetime import datetime

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

_CACHE: dict[str, tuple[float, dict]] = {}
CACHE_TTL_SECONDS = 3600

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)

BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "de-DE,de;q=0.9,en;q=0.8",
}

def is_safe_public_domain(domain: str) -> bool:
    if not domain or len(domain) > 253:
        return False
    if domain in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
        return False
    if not DOMAIN_REGEX.match(domain):
        return False
    try:
        ip = socket.gethostbyname(domain)
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
            return False
    except Exception:
        pass
    return True

def _check_ssl_sync(domain: str) -> bool:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(4.0)
            s.connect((domain, 443))
        return True
    except Exception:
        return False

def _get_whois_age_days_sync(domain: str) -> int:
    try:
        w = whois.whois(domain)
        c = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        if c:
            if getattr(c, "tzinfo", None) is not None:
                c = c.replace(tzinfo=None)
            return (datetime.now() - c).days
    except Exception:
        pass
    return -1

def clean_html_text(raw_html: str) -> str:
    no_scripts = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.DOTALL | re.IGNORECASE)
    no_tags = re.sub(r"<[^>]+>", " ", no_scripts)
    return re.sub(r"\s+", " ", no_tags).strip()

async def get_archive_age_years(client: httpx.AsyncClient, domain: str) -> int:
    try:
        archive_host = "web.archive." + "org"
        url = f"https://{archive_host}/cdx/search/cdx?url={domain}&output=json&limit=1&fl=timestamp"
        r = await client.get(url, timeout=8.0)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list) and len(data) > 1:
                first_year = int(str(data[1][0])[:4])
                return max(0, datetime.now().year - first_year)
    except Exception:
        pass
    return -1

async def analyze_with_gemini(client: httpx.AsyncClient, domain: str, text_snippet: str) -> dict:
    if not GEMINI_API_KEY:
        return {"ai_trust_points": 0, "summary": "Kein GEMINI_API_KEY hinterlegt", "is_ai_slop": "unbekannt"}

    prompt = (
        f"Bewerte die Website '{domain}' fuer KI-Agenten (0=Spam/Fake/Phishing, 20=bekannt oder serioes). "
        f"Nutze sowohl dein Wissen ueber die Domain '{domain}' als auch den Seitentext. "
        f'Antworte NUR als JSON: {{"ai_trust_points": 18, "is_ai_slop": false, "summary": "1 Satz auf Deutsch"}}\n'
        f"Seitentext: {text_snippet[:3000]}"
    )
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }
    g_host = "generativelanguage.googleapis." + "com"
    models = ["gemini-3.8-flash", "gemini-4-hydrogen", "gemini-3.5-flash-lite"]
    last_err = "unbekannt"

    for m in models:
        try:
            url = f"https://{g_host}/v1beta/models/{m}:generateContent?key={GEMINI_API_KEY}"
            r = await client.post(url, json=payload, timeout=12.0)
            if r.status_code == 200:
                raw_text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
                return json.loads(raw_text)
            last_err = f"Status {r.status_code} ({m})"
        except Exception as e:
            last_err = str(e)[:60]

    # Auto-Fallback: Verfuegbare Modelle direkt vom API-Key abfragen
    try:
        list_url = f"https://{g_host}/v1beta/models?key={GEMINI_API_KEY}"
        lr = await client.get(list_url, timeout=8.0)
        if lr.status_code == 200:
            for item in lr.json().get("models", []):
                if "generateContent" in item.get("supportedGenerationMethods", []):
                    model_name = item["name"].replace("models/", "")
                    r = await client.post(
                        f"https://{g_host}/v1beta/models/{model_name}:generateContent?key={GEMINI_API_KEY}",
                        json=payload,
                        timeout=12.0,
                    )
                    if r.status_code == 200:
                        raw_text = r.json()["candidates"][0]["content"]["parts"][0]["text"]
                        return json.loads(raw_text)
    except Exception:
        pass

    return {"ai_trust_points": 10, "is_ai_slop": "unbekannt", "summary": f"KI-Check v3.6 Fallback: {last_err}"}

async def run_trust_check(domain: str) -> dict:
    clean_domain = (
        domain.replace("https://", "")
        .replace("http://", "")
        .split("/")[0]
        .split(":")[0]
        .strip()
        .lower()
    )

    if not is_safe_public_domain(clean_domain):
        return {
            "domain": clean_domain,
            "agent_trust_score": 0,
            "verdict": "INVALID_DOMAIN (Ungueltige oder nicht oeffentliche Domain)",
            "signals": {},
        }

    now = time.time()
    if clean_domain in _CACHE:
        ts, cached_result = _CACHE[clean_domain]
        if now - ts < CACHE_TTL_SECONDS:
            return {**cached_result, "cached": True}

    score = 0
    details = {}

    has_ssl, w_days = await asyncio.gather(
        asyncio.to_thread(_check_ssl_sync, clean_domain),
        asyncio.to_thread(_get_whois_age_days_sync, clean_domain),
    )

    details["ssl_valid"] = has_ssl
    if has_ssl:
        score += 20

    protocol = "https" if has_ssl else "http"
    clean_text = ""

    async with httpx.AsyncClient(
        timeout=10.0,
        follow_redirects=True,
        headers=BROWSER_HEADERS,
    ) as client:
        a_years = await get_archive_age_years(client, clean_domain)

        if w_days > 365 or a_years >= 2:
            score += 25
            details["history_status"] = (
                f"Etabliert (Archiv: ca. {a_years} Jahre)" if a_years >= 0 else f"Etabliert ({w_days} Tage)"
            )
        elif w_days > 30 or a_years >= 1:
            score += 12
            details["history_status"] = "Mittelalt (ueber 30 Tage)"
        else:
            details["history_status"] = "Neu oder unbekannt (Erhoehtes Risiko)"

        has_hsts, has_imp = False, False
        try:
            r_home = await client.get(f"{protocol}://{clean_domain}")
            if "strict-transport-security" in r_home.headers:
                has_hsts = True
                score += 10
            if r_home.status_code == 200:
                lower_html = r_home.text.lower()
                if any(k in lower_html for k in ["impressum", "imprint", "datenschutz", "privacy", "agb", "terms"]):
                    has_imp = True
                    score += 15
                clean_text = clean_html_text(r_home.text)
        except Exception:
            pass

        details["hsts_security_header"] = has_hsts
        details["legal_imprint_found"] = has_imp

        ai_policy = "keine"
        try:
            r_llms = await client.get(f"{protocol}://{clean_domain}/llms.txt")
            if r_llms.status_code == 200 and len(r_llms.text.strip()) > 10:
                ai_policy = "llms.txt vorhanden"
                score += 10
            else:
                r_rob = await client.get(f"{protocol}://{clean_domain}/robots.txt")
                if r_rob.status_code == 200 and len(r_rob.text.strip()) > 10:
                    ai_policy = "robots.txt vorhanden"
                    score += 7
        except Exception:
            pass
        details["ai_policy_signal"] = ai_policy

        ai_res = await analyze_with_gemini(client, clean_domain, clean_text)
        ai_points = max(0, min(20, int(ai_res.get("ai_trust_points", 0))))
        score += ai_points

        if not has_imp and a_years >= 5 and ai_points >= 17:
            score += 15
            details["legal_imprint_found"] = "ueber Reputation verifiziert (Bot-Schutz auf Startseite)"

        details["ai_content_analysis"] = {
            "is_ai_slop": ai_res.get("is_ai_slop", "unbekannt"),
            "summary": ai_res.get("summary", ""),
        }

    verdict = (
        "TRUSTED (Sehr vertrauenswuerdig)"
        if score >= 80
        else ("MODERATE (Vorsicht bei Zahlungen)" if score >= 50 else "HIGH_RISK (Potenzieller Spam)")
    )
    result = {
        "domain": clean_domain,
        "agent_trust_score": score,
        "verdict": verdict,
        "signals": details,
        "cached": False,
    }
    _CACHE[clean_domain] = (now, result)
    return result
