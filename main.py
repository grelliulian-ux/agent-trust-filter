from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import httpx
import whois
from datetime import datetime
import ssl
import socket

app = FastAPI(title="Agent-Trust-Filter API", version="1.0")

def check_ssl(domain: str) -> bool:
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3.0)
            s.connect((domain, 443))
        return True
    except Exception:
        return False

def get_domain_age_days(domain: str) -> int:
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

@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <html>
    <head>
        <title>Agent-Trust-Filter</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body { font-family: sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; background: #0f172a; color: #f8fafc; }
            input { padding: 12px; width: 70%; font-size: 16px; border-radius: 6px; border: none; }
            button { padding: 12px 20px; font-size: 16px; background: #3b82f6; color: white; border: none; border-radius: 6px; cursor: pointer; }
            pre { background: #1e293b; padding: 15px; border-radius: 8px; overflow-x: auto; margin-top: 20px; font-size: 14px; }
        </style>
    </head>
    <body>
        <h2>🛡️ Agent-Trust-Filter</h2>
        <p>Prüfe jede Domain auf Sicherheit & KI-Vertrauenswürdigkeit:</p>
        <input type="text" id="domainInput" placeholder="z.B. spiegel.de" value="spiegel.de">
        <button onclick="check()">Prüfen</button>
        <pre id="result">Ergebnis erscheint hier...</pre>
        <script>
            async function check() {
                const d = document.getElementById('domainInput').value;
                document.getElementById('result').innerText = 'Prüfe ' + d + '...';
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
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    score = 0
    details = {}

    has_ssl = check_ssl(clean_domain)
    details["ssl_valid"] = has_ssl
    if has_ssl:
        score += 30

    age_days = get_domain_age_days(clean_domain)
    details["domain_age_days"] = age_days if age_days >= 0 else "unbekannt"
    if age_days > 365:
        score += 30
    elif age_days > 30:
        score += 15

    has_llms_txt = False
    has_impressum = False
    protocol = "https" if has_ssl else "http"

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        try:
            r_llms = await client.get(f"{protocol}://{clean_domain}/llms.txt")
            if r_llms.status_code == 200 and len(r_llms.text.strip()) > 10:
                has_llms_txt = True
                score += 20
        except Exception:
            pass

        try:
            r_home = await client.get(f"{protocol}://{clean_domain}")
            if r_home.status_code == 200:
                html_lower = r_home.text.lower()
                if "impressum" in html_lower or "imprint" in html_lower:
                    has_impressum = True
                    score += 20
        except Exception:
            pass

    details["ai_ready_llms_txt"] = has_llms_txt
    details["legal_imprint_found"] = has_impressum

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
