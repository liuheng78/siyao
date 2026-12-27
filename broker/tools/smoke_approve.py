"""冒烟：种入 passkey → 批准验签 → 窗口开 → proxy 真实上游注入。

用法：BROKER_DATA=... .venv/bin/python tools/smoke_approve.py <cid>
"""
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

import cbor2
import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import broker.config as cfg

cid = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] != "--seed" else None
seed_only = len(sys.argv) > 1 and sys.argv[1] == "--seed"
if cid is None and not seed_only:
    sys.exit("用法: smoke_approve.py --seed | smoke_approve.py <cid>")

# 1) "手机"密钥对（持久化到 data-dev/smoke-device-key.pem，跨次运行稳定），种入 broker 凭证库
key_path = cfg.DATA / "smoke-device-key.pem"
from cryptography.hazmat.primitives import serialization
if key_path.exists():
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
else:
    key = ec.generate_private_key(ec.SECP256R1())
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    key_path.chmod(0o600)
nums = key.public_key().public_numbers()
cose = cbor2.dumps({1: 2, 3: -7, -1: 1,
                    -2: nums.x.to_bytes(32, "big"), -3: nums.y.to_bytes(32, "big")})
cred_id_bytes = b"smoke-cred-1"
cred_id_b64 = base64.urlsafe_b64encode(cred_id_bytes).rstrip(b"=").decode()
creds = cfg.load_json(cfg.WEBAUTHN_FILE, {})
prev_count = int(creds.get(cred_id_b64, {}).get("sign_count", 0))  # 保留计数（防重放单调性）
creds[cred_id_b64] = {
    "public_key": base64.b64encode(cose).decode(),
    "sign_count": prev_count, "label": "smoke-device",
    "created": "2026-12-19T00:00:00+00:00",
}
cfg.save_json_atomic(cfg.WEBAUTHN_FILE, creds)
print("passkey 已种入")
if seed_only:
    sys.exit(0)

# 2) 构造 assertion（挑战在 broker 内存里，浏览器拿不到——此处直接从批准页 options 取）
#    2026-12-20 UX 整合后页面内嵌 <script type="application/json" id="page-data">；提取 getOpts.challenge
r = httpx.get(f"{cfg.ORIGIN}/approve/{cid}", verify=False)
html = r.text
m = re.search(r'<script type="application/json" id="page-data">(.*?)</script>', html, re.S)
if not m:
    sys.exit("批准页缺少 page-data（页面结构已变？）")
page = json.loads(m.group(1))
challenge = page["getOpts"]["challenge"]

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

cdj = json.dumps({"type": "webauthn.get", "challenge": challenge,
                  "origin": cfg.ORIGIN, "crossOrigin": False},
                 separators=(",", ":")).encode()
# 签名计数：读当前存储值并递增（防重放要求单调递增）
_stored = creds.get(base64.urlsafe_b64encode(cred_id_bytes).rstrip(b"=").decode(), {})
new_count = int(_stored.get("sign_count", 0)) + 1
rp_hash = hashlib.sha256(cfg.RP_ID.encode()).digest()
auth_data = rp_hash + bytes([0x05]) + new_count.to_bytes(4, "big")
sig = key.sign(auth_data + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
credential = {
    "id": b64u(cred_id_bytes), "rawId": b64u(cred_id_bytes), "type": "public-key",
    "response": {"clientDataJSON": b64u(cdj),
                 "authenticatorData": b64u(auth_data),
                 "signature": b64u(sig)},
}

# 3) POST /verify → 应开窗口
r = httpx.post(f"{cfg.ORIGIN}/approve/{cid}/verify", json={"credential": credential}, verify=False)
print("verify:", r.status_code, r.text[:200])
assert r.status_code == 200 and r.json().get("ok"), "验签失败"

# 4) proxy → 真实上游（postman-echo）应收到注入的 Basic 认证
import ssl as _ssl
_ctx = _ssl.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
_ctx.load_cert_chain(certfile=str(cfg.DATA / "agent-certs/agent-smoke.pem"),
                     keyfile=str(cfg.DATA / "agent-certs/agent-smoke.key"))
with httpx.Client(verify=_ctx, timeout=30) as client:
    r = client.get("https://localhost:19443/proxy/demo/get")
print("proxy:", r.status_code)
obj = r.json()
expected = "Basic " + base64.b64encode(b"demo-user:demo-pass-123").decode()
hdrs = {k.lower(): v for k, v in obj.get("headers", {}).items()}
got_auth = hdrs.get("authorization")
print("上游收到的 Authorization:", got_auth)
assert got_auth == expected, "认证头注入错误"
print("SMOKE OK：批准→验签→窗口→proxy 注入 全链路通过")