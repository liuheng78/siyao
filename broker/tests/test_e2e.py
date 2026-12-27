"""端到端/单元集成测试。

覆盖：默认拒绝、mTLS whoami、批准流程（手工 ES256 assertion 验签）、
proxy 认证头注入、限速、审计不含密码值。
"""
import asyncio
import base64
import hashlib
import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import cbor2
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import broker.config as cfg
from broker import ca as ca_mod


# ---------- 手工 authenticator 辅助（模拟浏览器端 WebAuthn） ----------
class FakeAuthenticator:
    """持有 ES256 私钥，能产出合法 registration/assertion credential dict。"""

    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._sign_count = 0

    def _cose_public_key(self) -> bytes:
        nums = self._key.public_key().public_numbers()
        return cbor2.dumps({
            1: 2,    # kty: EC2
            3: -7,   # alg: ES256
            -1: 1,   # curve: P-256
            -2: nums.x.to_bytes(32, "big"),
            -3: nums.y.to_bytes(32, "big"),
        })

    def _auth_data(self, flags: int = 0x05) -> bytes:
        # rpIdHash + flags + signCount(4, big-endian)
        self._sign_count += 1
        rp_hash = hashlib.sha256(cfg.RP_ID.encode()).digest()
        return rp_hash + bytes([flags]) + self._sign_count.to_bytes(4, "big")

    def assertion(self, challenge: bytes) -> dict:
        """navigator.credentials.get() 的等价产物（type=webauthn.get）。"""
        cdj_bytes = json.dumps({
            "type": "webauthn.get",
            "challenge": _b64u(challenge),
            "origin": cfg.ORIGIN,
            "crossOrigin": False,
        }, separators=(",", ":")).encode()
        cdj = _b64u(cdj_bytes)
        auth_data = self._auth_data(flags=0x05)  # UP|UV
        signing_base = auth_data + hashlib.sha256(cdj_bytes).digest()
        sig = self._key.sign(signing_base, ec.ECDSA(hashes.SHA256()))
        return {
            "id": cdj,  # id 字段用 cdj 占位——真实场景是 credential id；下面测试直接用cred id
            "type": "public-key",
            "response": {
                "clientDataJSON": cdj,
                "authenticatorData": _b64u(auth_data),
                "signature": _b64u(sig),
                "userHandle": None,
            },
        }

    def public_key_b64(self) -> str:
        return base64.b64encode(self._cose_public_key()).decode()


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def ca_init():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture()
def core(ca_init):
    from broker.handlers import Core
    return Core()


def register_agent(core, name: str, allowed, fp_out: list, rate=30):
    """签发 agent 证书、登记进注册表，返回 (cert_pem, key_pem, fp)。"""
    cert_pem, key_pem = ca_mod.client_key_pem(name)
    cert = x509.load_pem_x509_certificate(cert_pem)
    fp = cert.fingerprint(hashes.SHA256()).hex()
    fp_out.append(fp)
    agents = cfg.load_json(cfg.AGENTS_FILE, {})
    agents[fp] = {"name": name, "allowed_targets": allowed, "rate_per_min": rate}
    cfg.save_json_atomic(cfg.AGENTS_FILE, agents)
    return cert_pem, key_pem, fp


# ---------- 1. 默认拒绝 + mTLS whoami ----------
def test_mtls_whoami_and_default_deny(core, ca_init, tmp_path):
    from broker.agent_server import AgentServer

    # 未注册 agent：签发证书但不登记 → 应用层 403
    unreg_cert, unreg_key = ca_mod.client_key_pem("ghost")
    (tmp_path / "g.pem").write_bytes(unreg_cert)
    (tmp_path / "g.key").write_bytes(unreg_key)

    fps = []
    reg_cert, reg_key, fp = register_agent(core, "tester", ["demo"], fps)
    (tmp_path / "t.pem").write_bytes(reg_cert)
    (tmp_path / "t.key").write_bytes(reg_key)

    srv = AgentServer(core)

    async def req(ssl_ctx, path="/api/v1/whoami"):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", cfg.AGENT_PORT, ssl=ssl_ctx)
        writer.write(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=10)
        writer.close()
        return data

    def client_ctx(cert, key):
        ctx = ssl.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        return ctx

    async def run():
        await srv.start()
        try:
            # 未注册 → 403（TLS 层过，应用层拒）
            data = await req(client_ctx(tmp_path / "g.pem", tmp_path / "g.key"))
            assert data.startswith(b"HTTP/1.1 403"), data[:60]
            # 已注册 → 200，whoami 返回名字与允许目标
            data = await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"))
            assert data.startswith(b"HTTP/1.1 200"), data[:60]
            body = data.split(b"\r\n\r\n", 1)[1]
            obj = json.loads(body)
            assert obj["name"] == "tester"
            assert obj["allowed_targets"] == ["demo"]
        finally:
            await srv.stop()

    asyncio.run(run())


# ---------- 2. 批准流程：手工 assertion 验签 → 内存窗口 ----------
def test_approval_assertion_opens_window(core, ca_init):
    from broker.approval import ApprovalError
    from broker.webauthn_svc import WebAuthnService

    fps = []
    _, _, fp = register_agent(core, "approver", ["demo"], fps)

    # 先注册一个 passkey（模拟已入库的凭证记录）
    authn = FakeAuthenticator()
    svc = core.webauthn
    cid = base64.urlsafe_b64encode(b"cred-1").rstrip(b"=").decode()
    svc._creds[cid] = {
        "public_key": authn.public_key_b64(),
        "sign_count": 0,
        "label": "test-device",
        "created": "2026-12-19T00:00:00+00:00",
    }

    # targets/mock vault
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": "demo-item"}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {"demo-item": {
        "username": "u-demo", "password": "p-demo"}})

    # agent 申请批准
    p = core.approval.request(fp, "demo", "需要取 demo 密码")
    assert p.status == "pending"

    # 手机侧：用 FakeAuthenticator 对 p.challenge 签 assertion → verify
    cred = authn.assertion(p.challenge)
    # id 字段须是 cred id（_extract_raw_id 取 id/rawId）
    cred["id"] = _b64u(b"cred-1")
    cred["rawId"] = cred["id"]
    res = core.verify_assertion_and_open(p.cid, cred)
    assert res["user_verified"] is True

    # 窗口已开：proxy_call 能取到凭证（上游故意不可达 → 502，但窗口命中）
    win = core.approval.window(fp.lower(), "demo")
    assert win == ("u-demo", "p-demo")

    # 篡改 signature → 验签失败
    p2 = core.approval.request(fp, "demo", "x")
    bad = authn.assertion(p2.challenge)
    bad["id"] = _b64u(b"cred-1")
    sig = base64.urlsafe_b64decode(bad["response"]["signature"] + "==")
    bad["response"]["signature"] = _b64u(sig[:-8] + b"\x00" * 8)
    with pytest.raises(ApprovalError):
        core.verify_assertion_and_open(p2.cid, bad)

    # 错误 challenge → 验签失败
    p3 = core.approval.request(fp, "demo", "x")
    wrong_chal_cred = authn.assertion(b"\x00" * 32)  # 签的是错误挑战
    wrong_chal_cred["id"] = _b64u(b"cred-1")
    with pytest.raises(Exception):
        svc.verify_assertion(p3.challenge, wrong_chal_cred)


# ---------- 3. proxy 注入：真实上游收到正确认证头 ----------
def test_proxy_injects_auth(core, ca_init):
    fps = []
    _, _, fp = register_agent(core, "proxier", ["echo"], fps)
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"echo": {
        "upstream": "http://127.0.0.1:18777", "auth": {"type": "basic"},
        "bw_item": "echo-item"}})
    cfg.save_json_atomic(cfg.MOCK_VAULT, {"echo-item": {
        "username": "user1", "password": "secret1"}})
    core.approval._window[(fp, "echo")] = ("user1", "secret1", time.time() + 300)

    received = {}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            received["auth"] = self.headers.get("Authorization")
            received["path"] = self.path
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    httpd = HTTPServer(("127.0.0.1", 18777), H)
    t = threading.Thread(target=httpd.handle_request)  # 处理一个请求即停
    t.daemon = True
    t.start()

    async def run():
        status, headers, body = await core.proxy_call(
            fp, "echo", "GET", "/api/things", "", [("X-Custom", "v")], b"")
        assert status == 200
        assert body == b'{"ok":true}'
        expected = "Basic " + base64.b64encode(b"user1:secret1").decode()
        assert received.get("auth") == expected
        assert received.get("path") == "/api/things"

    asyncio.run(run())


# ---------- 4. 限速 ----------
def test_rate_limit(core, ca_init):
    from broker.handlers import RateLimited

    fps = []
    _, _, fp = register_agent(core, "spammer", ["demo"], fps, rate=3)
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
        "bw_item": "x"}})
    core.approval._window[(fp, "demo")] = ("u", "p", time.time() + 300)

    async def run():
        # rate=3：前 3 次过限速层（上游不可达 → UpstreamError），第 4 次 RateLimited
        upstream_errors = 0
        for _ in range(3):
            try:
                await core.proxy_call(fp, "demo", "GET", "/", "", [], b"")
            except Exception as e:
                upstream_errors += 1
                assert not isinstance(e, RateLimited)
        assert upstream_errors == 3  # 全是上游错误而非限速
        with pytest.raises(RateLimited):
            await core.proxy_call(fp, "demo", "GET", "/", "", [], b"")

    asyncio.run(run())


# ---------- 5. 审计：记录事件、绝不出现密码值 ----------
def test_audit_no_password(core, ca_init):
    from broker.audit import Audit

    audit = Audit()
    audit.log("test_event", password="hunter2", agent_fp="abcd1234", target="demo")
    audit.log("clean_event", foo="bar")
    text = (cfg.AUDIT_DIR / "audit.log").read_text()
    assert "hunter2" not in text
    assert "<redacted>" in text
    assert '"event": "test_event"' in text or '"event":"test_event"' in text
    assert "clean_event" in text


# ---------- 6. 策略默认拒绝：未注册 target / 未授权 target ----------
def test_policy_default_deny(core, ca_init):
    from broker.policy import PolicyError

    fps = []
    _, _, fp = register_agent(core, "limited", ["only-this"], fps)
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"only-this": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}}})

    pol = core.policy
    # 未注册 agent
    with pytest.raises(PolicyError) as ei:
        pol.require_agent("f" * 64)
    assert ei.value.code == 403
    # 未授权 target
    with pytest.raises(PolicyError):
        pol.require_target_allowed(fp, "other-target")
    # 已授权
    assert pol.require_target_allowed(fp, "only-this") is not None