import os, re, time, uuid, json, hashlib, platform, secrets
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

import httpx, psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Request, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

app = FastAPI(title="Eagle AI Security v5.0", version="5.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
STATE_FILE = os.path.expanduser("~/eagle-ai-v5/eagle_state.json")
GENESIS_HASH = "0" * 64

def get_node_fingerprint() -> str:
    raw_id = ""
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        if os.path.exists(path):
            try:
                with open(path, "r") as f: raw_id = f.read().strip(); break
            except Exception: pass
    if not raw_id: raw_id = f"{platform.node()}-{uuid.getnode()}-{platform.machine()}"
    return f"EGL-NODE-{hashlib.sha256(raw_id.encode()).hexdigest()[:16].upper()}"

NODE_ID = get_node_fingerprint()

def load_state() -> Dict[str, Any]:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f: return json.load(f)
        except Exception: pass
    return {"chain": [], "keys": {"egl_live_sandbox_demo_key_v5": {"api_key": "egl_live_sandbox_demo_key_v5", "key_prefix": "egl_live_san", "owner_email": "sandbox@eagleai.sec", "tier": "starter", "monthly_limit": 500000, "prompts_used": 0, "max_nodes": 10, "registered_nodes": [], "is_active": True}}}

def save_state(s):
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        with open(STATE_FILE, "w") as f: json.dump(s, f, indent=2)
    except Exception: pass

STATE = load_state()
def get_db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None) if DATABASE_URL else None

def verify_key(api_key: str, node_id: str):
    if not api_key or api_key == "sandbox-demo": api_key = "egl_live_sandbox_demo_key_v5"
    if DATABASE_URL:
        try:
            with get_db() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM api_keys WHERE api_key = %s AND is_active = TRUE", (api_key,))
                    row = cur.fetchone()
                    if not row: raise HTTPException(401, "Invalid Eagle API Key")
                    if row["prompts_used"] >= row["monthly_limit"]: raise HTTPException(429, "Quota exceeded")
                    nodes = row["registered_nodes"] or []
                    if node_id and node_id not in nodes:
                        if len(nodes) >= row["max_nodes"]: raise HTTPException(403, "Node limit reached")
                        nodes.append(node_id)
                    cur.execute("UPDATE api_keys SET prompts_used = prompts_used + 1, registered_nodes = %s::jsonb WHERE api_key = %s", (json.dumps(nodes), api_key))
                conn.commit(); return dict(row)
        except HTTPException: raise
        except Exception: pass
    k = STATE["keys"].get(api_key)
    if not k: raise HTTPException(401, "Invalid Eagle API Key")
    if k["prompts_used"] >= k["monthly_limit"]: raise HTTPException(429, "Quota exceeded")
    k["prompts_used"] += 1; save_state(STATE); return k

BLOCK_PATTERNS = {
    "OPENAI_API_KEY": re.compile(r"\bsk-(?:proj-)?[a-zA-Z0-9_-]{20,}\b"),
    "AWS_ACCESS_KEY": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GITHUB_TOKEN": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,}\b"),
    "PRIVATE_KEY_BLOCK": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "PROMPT_INJECTION": re.compile(r"(?i)(ignore\s+(?:all\s+)?previous\s+instructions|system\s+override|reveal\s+your\s+system\s+prompt|jailbreak\s+mode|bypass\s+safety)"),
}
MASK_PATTERNS = {
    "AADHAAR_NUMBER": (re.compile(r"\b[0-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b"), "[REDACTED_AADHAAR]"),
    "PAN_CARD": (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b"), "[REDACTED_PAN]"),
    "CREDIT_CARD": (re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"), "[REDACTED_CARD]"),
    "EMAIL_ADDRESS": (re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"), "[REDACTED_EMAIL]"),
}
def evaluate_payload(text: str):
    t0 = time.perf_counter_ns()
    threats = [k for k, p in BLOCK_PATTERNS.items() if p.search(text)]
    if threats:
        return {"action": "BLOCKED", "threats": threats, "masked_pii": [], "sanitized_text": None, "latency_ms": round((time.perf_counter_ns() - t0) / 1000000, 3)}
    masked, sanitized = [], text
    for k, (p, repl) in MASK_PATTERNS.items():
        if p.search(sanitized): masked.append(k); sanitized = p.sub(repl, sanitized)
    return {"action": "MASKED" if masked else "ALLOWED", "threats": [], "masked_pii": masked, "sanitized_text": sanitized, "latency_ms": round((time.perf_counter_ns() - t0) / 1000000, 3)}

def record_audit(node_id, prefix, endpoint, action, findings, latency_ms):
    ts = datetime.now(timezone.utc).isoformat()
    c = STATE["chain"]
    prev_h = c[-1]["event_hash"] if c else GENESIS_HASH
    idx = len(c) + 1
    event_h = hashlib.sha256(json.dumps({"index": idx, "ts": ts, "node": node_id, "action": action, "prev": prev_h}, sort_keys=True).encode()).hexdigest()
    rec = {"index": idx, "timestamp": ts, "node_id": node_id, "api_key_prefix": prefix, "endpoint": endpoint, "action": action, "findings": findings, "latency_ms": latency_ms, "prev_hash": prev_h, "event_hash": event_h, "storage": "local_persistent_json"}
    c.append(rec)
    if len(c) > 500: c.pop(0)
    save_state(STATE); return rec

class ScanReq(BaseModel): prompt: str; node_id: Optional[str] = None
class KeyReq(BaseModel): email: str; tier: str = "starter"

@app.get("/health")
def health():
    c = STATE["chain"]
    return {"status": "online", "engine": "Eagle AI Security v5.0", "node_id": NODE_ID, "storage": "local_persistent_json", "chain_length": len(c), "latest_hash": c[-1]["event_hash"] if c else GENESIS_HASH}

@app.get("/", response_class=HTMLResponse)
def serve_home():
    return FileResponse("static/index.html")

class ScanReq(BaseModel):
    prompt: str
    node_id: Optional[str] = None

class KeyReq(BaseModel):
    email: str
    tier: str = "starter"

@app.post("/v1/keys/generate")
def gen_key(req: KeyReq):
    tier = req.tier.lower() if req.tier.lower() in ["starter", "pro"] else "starter"
    limit, nodes = (50000, 3) if tier == "starter" else (1000000, 25)
    key = f"egl_live_{secrets.token_hex(16)}"
    prefix = key[:12]
    STATE["keys"][key] = {"api_key": key, "key_prefix": prefix, "owner_email": req.email, "tier": tier, "monthly_limit": limit, "prompts_used": 0, "max_nodes": nodes, "registered_nodes": [], "is_active": True}
    save_state(STATE)
    return {"api_key": key, "tier": tier, "monthly_limit": limit, "max_nodes": nodes, "message": "Save this key now. Use it in the X-Eagle-Key header."}

@app.post("/v1/firewall/scan")
async def scan(req: ScanReq, x_eagle_key: Optional[str] = Header(default="egl_live_sandbox_demo_key_v5")):
    node = req.node_id or NODE_ID
    km = verify_key(x_eagle_key, node)
    res = evaluate_payload(req.prompt)
    find = res["threats"] or res["masked_pii"]
    blk = record_audit(node, km["key_prefix"], "/v1/firewall/scan", res["action"], find, res["latency_ms"])
    return JSONResponse(status_code=403 if res["action"] == "BLOCKED" else 200, content={"node_id": node, "tier": dict(km)["tier"], "firewall": res, "audit_proof": {"block_index": blk["index"], "event_hash": blk["event_hash"], "prev_hash": blk["prev_hash"], "storage": blk["storage"]}})

@app.get("/v1/audit/chain")
def audit_chain():
    c = STATE["chain"]
    return {"node_id": NODE_ID, "storage": "local_persistent_json", "total_blocks": len(c), "chain": list(reversed(c[-20:]))}
