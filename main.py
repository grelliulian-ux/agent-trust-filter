from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
import os
import json
from checks import run_trust_check

app = FastAPI(title="Agent-Trust-Filter Pro", version="3.0 MCP & AI")

RAW_KEYS = os.getenv("ALLOWED_API_KEYS", "demo-key-2026")
ALLOWED_KEYS = [k.strip() for k in RAW_KEYS.split(",") if k.strip()]

@app.get("/", response_class=HTMLResponse)
def home():
    return """<html><head><title>Agent-Trust-Filter Pro v3.0</title><meta name="viewport" content="width=device-width, initial-scale=1"><style>body{font-family:sans-serif;max-width:720px;margin:40px auto;padding:20px;background:#0f172a;color:#f8fafc}.box{background:#1e293b;padding:20px;border-radius:10px;margin-bottom:20px}input{padding:12px;width:68%;font-size:16px;border-radius:6px;border:none}button{padding:12px 20px;font-size:16px;background:#3b82f6;color:#fff;border:none;border-radius:6px;cursor:pointer;font-weight:bold}pre{background:#020617;padding:15px;border-radius:8px;overflow-x:auto;font-size:13px;border:1px solid #334155}code{color:#38bdf8}</style></head><body><div class="box"><h2>Agent-Trust-Filter Pro v3.0</h2><p>Echtzeit-Sicherheits-, DACH-Impressums- & Anti-AI-Slop-Pruefung fuer KI-Agenten:</p><input type="text" id="d" value="bild.de"><button onclick="c()">Live testen</button><pre id="r">Ergebnis erscheint hier...</pre></div><div class="box"><h3>Fuer KI-Agenten & Entwickler (API & MCP)</h3><p><strong>1. REST-API:</strong> <code>GET /api/v1/check?domain=beispiel.de</code> (Header: <code>X-API-Key</code>)</p><p><strong>2. MCP-Server:</strong> <code>POST /mcp</code> (Tool: <code>verify_domain_trust</code>)</p></div><script>async function c(){const d=document.getElementById('d').value;document.getElementById('r').innerText='Analysiere '+d+'...';const res=await fetch('/demo-check?domain='+encodeURIComponent(d));document.getElementById('r').innerText=JSON.stringify(await res.json(),null,2)}</script></body></html>"""

@app.get("/demo-check")
async def demo_check(domain: str):
    return await run_trust_check(domain)

@app.get("/api/v1/check")
async def api_check(domain: str, x_api_key: str = Header(None)):
    if not x_api_key or x_api_key not in ALLOWED_KEYS:
        raise HTTPException(status_code=401, detail="Ungueltiger X-API-Key")
    return await run_trust_check(domain)

@app.post("/mcp")
async def mcp_endpoint(request: Request, x_api_key: str = Header(None)):
    if not x_api_key or x_api_key not in ALLOWED_KEYS:
        raise HTTPException(status_code=401, detail="Ungueltiger X-API-Key")
    body = await request.json()
    m = body.get("method", "")
    rid = body.get("id", 1)
    if m == "tools/call":
        res = await run_trust_check(body.get("params", {}).get("arguments", {}).get("domain", ""))
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": [{"name": "verify_domain_trust", "description": "Prueft Domain-Vertrauen (0-100).", "inputSchema": {"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]}}]}}
    return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "serverInfo": {"name": "Agent-Trust-Filter", "version": "3.0"}, "capabilities": {"tools": {}}}}
