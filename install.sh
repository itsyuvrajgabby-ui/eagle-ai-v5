#!/usr/bin/env bash
set -e

EAGLE_DIR="$HOME/.eagle"
mkdir -p "$EAGLE_DIR/bin"

cat << 'PYEOF' > "$EAGLE_DIR/agent.py"
#!/usr/bin/env python3
import os, sys, json, uuid, hashlib, platform, urllib.request, urllib.error

API_URL = os.getenv("EAGLE_API_URL", "https://onrender.com")
API_KEY = os.getenv("EAGLE_API_KEY", "egl_live_sandbox_demo_key_v5")

def get_node_id():
    raw = ""
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        if os.path.exists(p):
            try:
                raw = open(p).read().strip()
                break
            except Exception:
                pass
    if not raw:
        raw = f"{platform.node()}-{uuid.getnode()}-{platform.machine()}"
    return f"EGL-NODE-{hashlib.sha256(raw.encode()).hexdigest()[:16].upper()}"

def scan_prompt(prompt_text):
    node_id = get_node_id()
    payload = json.dumps({"prompt": prompt_text, "node_id": node_id}).encode("utf-8")
    req = urllib.request.Request(
        f"{API_URL}/v1/firewall/scan",
        data=payload,
        headers={"Content-Type": "application/json", "X-Eagle-Key": API_KEY}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            print(json.dumps(data, indent=2))
            sys.exit(0)
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        print(body)
        sys.exit(2 if e.code == 403 else 1)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: eagle-scan '<prompt text>'")
        sys.exit(1)
    scan_prompt(" ".join(sys.argv[1:]))
PYEOF

chmod +x "$EAGLE_DIR/agent.py"
ln -sf "$EAGLE_DIR/agent.py" "$EAGLE_DIR/bin/eagle-scan"
echo "Installed Eagle AI user-space agent to $EAGLE_DIR/bin/eagle-scan"
echo "Add to PATH: export PATH=\"\$HOME/.eagle/bin:\$PATH\""
