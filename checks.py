import httpx
import whois
from datetime import datetime
import ssl
import socket
import os
import re
import json

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()

def check_ssl(domain: str) -> bool:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3.0)
            s.connect((domain, 443))
        return True
    except Exception:
        return False

def get_whois_age_days(domain: str) -> int:
    try:
        w = whois.whois(domain)
        c = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
        if c:
            if c.tzinfo is not None:
                c = c.replace(tzinfo=None)
            return (datetime.now() - c).days
    except Exception:
        pass
    return -1

async def get_archive_age_years(client: httpx.AsyncClient, domain: str) -> int:
    try:
        host = "web.archive." + "org"
        url = f"https://{host}/cdx/search/cdx?url={domain}&output=json&limit=1&fl=timestamp"
        r = await client.get(url, timeout=5.0)
        if r.status_code == 200:
            data = r.json()
            if len(data) > 1 and len(data[1]) > 0:
                return max(0, datetime.now().year - int(str(data[1][0])[:4]))
    except Exception:
        pass
    return -1

async def analyze_with_gemini(client: httpx.AsyncClient, domain: str, text_snippet: str) -> dict:
    if not GEMINI_API_KEY:
        return {"ai_trust_points": 0, "summary": "Kein GEMINI_API_KEY hinterlegt", "is_ai_slop": "unbekannt"}
    prompt = f"Bewerte '{domain}' fuer KI-Agenten (0=Spam/Fake, 20=serioes). Antworte NUR als JSON: {{\"ai_trust_points\": 18, \"is_ai_slop\": false, \"summary\": \"1 Satz auf Deutsch\"}}\nText: {text_snippet[:3000]}"
    g_host = "generativelanguage.googleapis." + "com"
    url = f"https://{g_host}/v1beta/models/gemini-2.5-flash:generateContent?key={GEMINI_API_KEY}"
    payload = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"responseMimeType": "application/json"}}
    try:
        r = await client.post(url, json=payload, timeout=10.0)
        if r.status_code == 200:
            return json.loads(r.json()["candidates"][0]["content"]["parts"][0]["text"])
        return {"ai_trust_points": 10, "is_ai_slop": "unbekannt", "summary": f"API-Status {r.status_code}"}
    except Exception as e:
        return {"ai_trust_points": 10, "is_ai_slop": "unbekannt", "summary": f"KI-Check uebersprungen ({str(e)[:30]})"}

async def run_trust_check(domain: str) -> dict:
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip().lower()
    score = 0
    details = {}
    has_ssl = check_ssl(clean_domain)
    details["ssl_valid"] = has_ssl
    if has_ssl:
        score += 20
    protocol = "https" if has_ssl else "http"
    clean_text = ""
    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True, headers={"User-Agent": "AgentTrustBot/3.0"}) as client:
        w_days = get_whois_age_days(clean_domain)
        a_years = await get_archive_age_years(client, clean_domain)
        if w_days > 365 or a_years >= 2:
            score += 25
            details["history_status"] = f"Etabliert (Archiv: ca. {a_years} Jahre)" if a_years >= 0 else f"Etabliert ({w_days} Tage)"
        elif w_days > 30 or a_years >= 1:
            score += 12
            details["history_status"] = "Mittelalt (ueber 30 Tage)"
        else:
            details["history_status"] = "Neu oder unbekannt (Erhoehtes Risiko)"
        has_hsts = False
        has_imp = False
        try:
            r_home = await client.get(f"{protocol}://{clean_domain}")
            if "strict-transport-security" in r_home.headers:
                has_hsts = True
                score += 10
            if r_home.status_code == 200:
                if any(k in r_home.text.lower() for k in ["impressum", "imprint", "datenschutz"]):
                    has_imp = True
                    score += 15
                clean_text = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', r_home.text)).strip()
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
        score += max(0, min(20, int(ai_res.get("ai_trust_points", 0))))
        details["ai_content_analysis"] = {"is_ai_slop": ai_res.get("is_ai_slop", "unbekannt"), "summary": ai_res.get("summary", "")}
    verdict = "TRUSTED (Sehr vertrauenswuerdig)" if score >= 80 else ("MODERATE (Vorsicht bei Zahlungen)" if score >= 50 else "HIGH_RISK (Potenzieller Spam)")
    return {"domain": clean_domain, "agent_trust_score": score, "verdict": verdict, "signals": details}
