from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import httpx
import whois
from datetime import datetime
import ssl
import socket
import os
import re
import json

app = FastAPI(title="Agent-Trust-Filter API", version="2.0 AI")

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")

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
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            if creation_date.tzinfo is not None:
                creation_date = creation_date.replace(tzinfo=None)
            return (datetime.now() - creation_date).days
    except Exception:
        pass
    return -1

async def get_archive_age_years(client: httpx.AsyncClient, domain: str) -> int:
    try:
        url = f"https://archive.org{domain}&output=json&limit=1&fl=timestamp"
        r = await client.get(url, timeout=4.0)
        if r.status_code == 200:
            data = r.json()
            if len(data) > 1 and len(data[1]) > 0:
                first_year = int(str(data[1][0])[:4])
                return max(0, datetime.now().year - first_year)
    except Exception:
        pass
    return -1

async def analyze_with_gemini(client: httpx.AsyncClient, domain: str, text_snippet: str) -> dict:
    if not GEMINI_API_KEY:
        return {"ai_score": 0, "summary": "Kein GEMINI_API_KEY hinterlegt", "is_ai_slop": "unbekannt"}
    
    prompt = f"""Analysiere diesen Website-Auszug von '{domain}' für einen autonomen KI-Agenten.
Bewerte:
1. Handelt es sich um eine seriöse Website/Marke oder um KI-generierten Spam ('AI Slop'), Phishing oder eine leere Platzhalter-Seite?
2. Gib eine Bewertung 'ai_trust_points' zwischen 0 (Spam/Fake) und 20 (absolut seriös/echt).
3. Antworte AUSSCHLIESSLICH als valides JSON in diesem Format:
{{"ai_trust_points": 15, "is_ai_slop": false, "summary": "Kurze Beschreibung in 1 Satz auf Deutsch"}}

Website-Text:
{text_snippet[:3500]}"""

    url = f"https://googleapis.com{GEMINI_API_KEY}"
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"}
    }
    try:
        r = await client.post(url, json=payload, timeout=8.0)
        if r.status_code == 200:
            res_json = r.json()
            raw_text = res_json["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(raw_text)
    except Exception as e:
        return {"ai_trust_points": 10, "is_ai_slop": "unbekannt", "summary": f"KI-Check übersprungen ({str(e)[:40]})"}
    return {"ai_trust_points": 10, "is_ai_slop": "unbekannt", "summary": "KI-Check nicht verfügbar"}

@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html>
    <head>
        <title>Agent-Trust-Filter v2.0 AI</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body { font-family: sans-serif; max-width: 680px; margin: 50px auto; padding: 20px; background: #0f172a; color: #f8fafc; }
            input { padding: 12px; width: 70%; font-size: 16px; border-radius: 6px; border: none; }
            button { padding: 12px 20px; font-size: 16px; background: #3b82f6; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; }
            pre { background: #1e293b; padding: 15px; border-radius: 8px; overflow-x: auto; margin-top: 20px; font-size: 14px; line-height: 1.5; }
        </style>
    </head>
    <body>
        <h2>🛡️ Agent-Trust-Filter v2.0 (Tech + Gemini KI)</h2>
        <p>Echtzeit-Sicherheits- & Anti-AI-Slop-Prüfung für KI-Agenten:</p>
        <input type="text" id="domainInput" placeholder="z.B. bild.de" value="bild.de">
        <button onclick="check()">Prüfen</button>
        <pre id="result">Ergebnis erscheint hier...</pre>
        <script>
            async function check() {
                const d = document.getElementById('domainInput').value;
                document.getElementById('result').innerText = 'Analysiere ' + d + ' (Technik + Gemini KI-Inhaltsprüfung)...';
                const res = await fetch('/check?domain=' + encodeURIComponent(d));
                const data = await res.json();
                document.getElementById('result').innerText = JSON.stringify(data, null, 2);
            }
        </script>
    </body>
    </html>
    """

@app.get("/check")
async def check_domain(domain: str):
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip().lower()
    score = 0
    details = {}

    # 1. SSL-Prüfung (20 Punkte)
    has_ssl = check_ssl(clean_domain)
    details["ssl_valid"] = has_ssl
    if has_ssl:
        score += 20

    protocol = "https" if has_ssl else "http"
    headers = {"User-Agent": "AgentTrustFilterBot/2.0"}
    clean_text = ""

    async with httpx.AsyncClient(timeout=6.0, follow_redirects=True, headers=headers) as client:
        # 2. Domain-Alter via WHOIS oder Web-Archiv (25 Punkte)
        whois_days = get_whois_age_days(clean_domain)
        archive_years = await get_archive_age_years(client, clean_domain)

        if whois_days > 365 or archive_years >= 2:
            score += 25
            details["history_status"] = f"Etabliert (Archiv: ca. {archive_years} Jahre)" if archive_years >= 0 else f"Etabliert ({whois_days} Tage)"
        elif whois_days > 30 or archive_years >= 1:
            score += 12
            details["history_status"] = "Mittelalt (über 30 Tage)"
        else:
            details["history_status"] = "Neu oder unbekannt (Erhöhtes Risiko)"

        # 3. Website-Sicherheit (HSTS) & DACH-Impressum (25 Punkte)
        has_hsts = False
        has_impressum = False
        try:
            r_home = await client.get(f"{protocol}://{clean_domain}")
            if "strict-transport-security" in r_home.headers:
                has_hsts = True
                score += 10
            if r_home.status_code == 200:
                html_raw = r_home.text
                html_lower = html_raw.lower()
                if "impressum" in html_lower or "imprint" in html_lower or "datenschutz" in html_lower:
                    has_impressum = True
                    score += 15
                clean_text = re.sub(r'<[^>]+>', ' ', html_raw)
                clean_text = re.sub(r'\s+', ' ', clean_text).strip()
        except Exception:
            pass

        details["hsts_security_header"] = has_hsts
        details["legal_imprint_found"] = has_impressum

        # 4. KI-Bereitschaft (llms.txt oder robots.txt) (10 Punkte)
        ai_policy = "keine"
        try:
            r_llms = await client.get(f"{protocol}://{clean_domain}/llms.txt")
            if r_llms.status_code == 200 and len(r_llms.text.strip()) > 10:
                ai_policy = "llms.txt vorhanden"
                score += 10
            else:
                r_robots = await client.get(f"{protocol}://{clean_domain}/robots.txt")
                if r_robots.status_code == 200 and len(r_robots.text.strip()) > 10:
                    ai_policy = "robots.txt vorhanden"
                    score += 7
        except Exception:
            pass

        details["ai_policy_signal"] = ai_policy

        # 5. Gemini KI-Inhaltsanalyse (20 Punkte)
        ai_analysis = await analyze_with_gemini(client, clean_domain, clean_text)
        ai_pts = int(ai_analysis.get("ai_trust_points", 0))
        score += max(0, min(20, ai_pts))
        details["ai_content_analysis"] = {
            "is_ai_slop": ai_analysis.get("is_ai_slop", "unbekannt"),
            "summary": ai_analysis.get("summary", "")
        }

    if score >= 80:
        verdict = "TRUSTED (Sehr vertrauenswürdig für KI-Agenten)"
    elif score >= 50:
        verdict = "MODERATE (Eingeschränkt vertrauenswürdig, Vorsicht bei Zahlungen)"
    else:
        verdict = "HIGH_RISK (Potenzieller KI-Spam oder unsichere Quelle)"

    return {
        "domain": clean_domain,
        "agent_trust_score": score,
        "verdict": verdict,
        "signals": details
    }
