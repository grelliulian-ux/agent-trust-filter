from fastapi import FastAPI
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

@app.get("/")
def home():
    return {"status": "online", "message": "Agent-Trust-Filter bereit. Nutze /check?domain=beispiel.de"}

@app.get("/check")
async def check_domain(domain: str):
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    score = 0
    details = {}

    # 1. SSL-Prüfung (Sicherheit)
    has_ssl = check_ssl(clean_domain)
    details["ssl_valid"] = has_ssl
    if has_ssl:
        score += 30

    # 2. Domain-Alter (Schutz vor frischen KI-Spam-Domains)
    age_days = get_domain_age_days(clean_domain)
    details["domain_age_days"] = age_days if age_days >= 0 else "unbekannt"
    if age_days > 365:
        score += 30
    elif age_days > 30:
        score += 15

    # 3. Web-Checks: KI-Dateien (llms.txt) & DACH-Impressum
    has_llms_txt = False
    has_impressum = False
    protocol = "https" if has_ssl else "http"

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=True) as client:
        # Check llms.txt (Maschinenlesbare KI-Regeln)
        try:
            r_llms = await client.get(f"{protocol}://{clean_domain}/llms.txt")
            if r_llms.status_code == 200 and len(r_llms.text.strip()) > 10:
                has_llms_txt = True
                score += 20
        except Exception:
            pass

        # Check Impressum (Rechtliche Verifizierung für DACH-Raum)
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

    # Bewertung zusammenfassen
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
