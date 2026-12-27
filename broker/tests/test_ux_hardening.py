"""批 A（agent 易用性加固，2026-12-21）测试。

覆盖：机器可读错误码、幂等 request、终态保留可查询、wait 长轮询、
diagnostics、审计查询自限定、PASS_COLD 分类。
e2e 语义（真实 mTLS/证书）部分见 test_e2e.py。
"""
import asyncio
import json
import time

import pytest

import broker.config as cfg
from broker import ca as ca_mod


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


def _register(core, name, allowed, rate=30):
    cert_pem, key_pem = ca_mod.client_key_pem(name)
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    cert = x509.load_pem_x509_certificate(cert_pem)
    fp = cert.fingerprint(hashes.SHA256()).hex()
    agents = cfg.load_json(cfg.AGENTS_FILE, {})
    agents[fp] = {"name": name, "allowed_targets": allowed, "rate_per_min": rate}
    cfg.save_json_atomic(cfg.AGENTS_FILE, agents)
    return cert_pem, key_pem, fp


# ---------- 1. 幂等 request：同 (fp,target) 复用 pending cid，不重置 TTL ----------
def test_idempotent_request(core):
    _, _, fp = _register(core, "idem", ["demo", "other"])
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "x"}})

    p1 = core.approval.request(fp, "demo", "first")
    assert not getattr(p1, "reused", False)
    p2 = core.approval.request(fp, "demo", "second")
    assert p2.cid == p1.cid  # 复用同一 pending
    assert p2.reused is True
    assert p2.expires == p1.expires  # TTL 不滚动——沿用原 expires

    # handlers 层透出 idempotent_reused 标记
    out = core.request_approval(fp, "demo", "third")
    assert out["idempotent_reused"] is True
    assert out["cid"] == p1.cid

    # 不同 target → 新建独立 cid（不跨 target 合并）
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {"upstream": "http://127.0.0.1:1",
                                                     "auth": {"type": "basic"}},
                                            "other": {"upstream": "http://127.0.0.1:1",
                                                     "auth": {"type": "basic"}}})
    p3 = core.approval.request(fp, "other", "x")
    assert p3.cid != p1.cid


# ---------- 2. 终态保留：approved/denied 后 status API 可查到真实终态 ----------
def test_terminal_state_queryable(core):
    from broker.approval import ApprovalError
    _, _, fp = _register(core, "term", ["demo"])
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "x"}})

    p = core.approval.request(fp, "demo", "x")
    core.approval.deny(p.cid, by="test")

    st = core.approval_status(fp, p.cid)
    assert st["status"] == "denied"  # 修复缺口：此前 approved/denied 后立即 not_found

    # 不属于该 agent 的 cid 仍防探测（统一 not_found）
    _, _, fp2 = _register(core, "other-agent", ["demo"])
    assert core.approval_status(fp2, p.cid)["status"] == "not_found"


# ---------- 3. wait 长轮询：终态即返回；未决则等到超时 ----------
def test_wait_long_poll(core):
    _, _, fp = _register(core, "waiter", ["demo"])
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}, "bw_item": "x"}})

    async def run():
        # 3a. 已终态 → 立即返回（waited_ms 小、timed_out=False）
        p = core.approval.request(fp, "demo", "x")
        core.approval.deny(p.cid)
        t0 = time.monotonic()
        res = await core.wait_approval(fp, p.cid, timeout=30)
        assert res["status"] == "denied"
        assert res["timed_out"] is False
        assert time.monotonic() - t0 < 2.0

        # 3b. pending 未决 → 等到超时（timeout 上限截断验证用短 timeout）
        p2 = core.approval.request(fp, "demo", "y")
        res2 = await core.wait_approval(fp, p2.cid, timeout=1.5)
        assert res2["status"] == "pending"
        assert res2["timed_out"] is True
        assert res2["waited_ms"] >= 1000  # 真等了（非立即返回）

        # 3c. 未注册 agent → PolicyError（不浪费等待）
        from broker.policy import PolicyError
        with pytest.raises(PolicyError):
            await core.wait_approval("f" * 64, p2.cid, timeout=1)

    asyncio.run(run())


# ---------- 4. PASS_COLD 分类：冷态语义可自愈 ----------
def test_classify_bw_error():
    from broker.errors import ErrorCode, classify_bw_error
    assert classify_bw_error("pass show 超时（GPG agent 未激活）") == ErrorCode.PASS_COLD
    assert classify_bw_error("口令不正确") == ErrorCode.PASS_COLD
    assert classify_bw_error("bw CLI 崩溃: unexpected token") == ErrorCode.ADAPTER_ERROR
    assert classify_bw_error("") == ErrorCode.ADAPTER_ERROR


# ---------- 5. diagnostics + audit 查询（Core 层语义） ----------
def test_diagnostics_and_audit_query(core):
    _, _, fp = _register(core, "diag", ["demo"])
    core.audit.log("demo_event", agent_fp=fp[:16], target="demo")

    d = core.diagnostics(fp)
    assert d["version"]
    assert d["boot_id"]
    assert "approvals" in d and "pending" in d["approvals"]
    assert isinstance(d["store_ready"], bool) or d["store_ready"] is None

    # 未注册 → 403
    from broker.policy import PolicyError
    with pytest.raises(PolicyError):
        core.diagnostics("f" * 64)

    # 审计自限定：只返回调用者自己的记录
    core.audit.log("foreign_event", agent_fp="ab" * 8, target="demo")
    q = core.audit_query(fp, limit=100)
    assert q["self_fp"] == fp[:16]
    fps = {e.get("agent_fp") for e in q["entries"]}
    assert fps == {fp[:16]}  # 无他人记录泄漏

    # limit 钳制：0/负数 → 1；>1000 → 1000
    assert core.audit_query(fp, limit=0)["count"] >= 1
    q2 = core.audit_query(fp, limit=99999)
    assert len(q2["entries"]) <= 1000


# ---------- 6. agent_server HTTP 层：error_code 出现在所有错误响应 ----------
def test_error_codes_in_http_responses(core, ca_init, tmp_path):
    from broker.agent_server import AgentServer

    unreg_cert, unreg_key = ca_mod.client_key_pem("ghost2")
    (tmp_path / "g.pem").write_bytes(unreg_cert)
    (tmp_path / "g.key").write_bytes(unreg_key)
    reg_cert, reg_key, fp = _register(core, "errcodes", ["demo"], rate=2)
    (tmp_path / "t.pem").write_bytes(reg_cert)
    (tmp_path / "t.key").write_bytes(reg_key)

    import ssl as ssl_mod
    srv = AgentServer(core)

    def client_ctx(cert, key):
        ctx = ssl_mod.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        return ctx

    async def req(ssl_ctx, method="GET", path="/api/v1/whoami", body=b""):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", cfg.AGENT_PORT, ssl=ssl_ctx)
        head = (f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
                f"Content-Length: {len(body)}\r\n\r\n").encode()
        writer.write(head + body)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=10)
        writer.close()
        raw_status = data.split(b" ", 2)
        code = int(raw_status[1])
        payload = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
        return code, (json.loads(payload) if payload else None)

    async def run():
        await srv.start()
        try:
            # 未注册 agent → 403 + AGENT_UNREGISTERED（带 action）
            code, obj = await req(client_ctx(tmp_path / "g.pem", tmp_path / "g.key"))
            assert code == 403 and obj["error_code"] == "AGENT_UNREGISTERED"
            assert obj.get("action")

            # 未授权 target（已注册但不在 allowed_targets）→ TARGET_FORBIDDEN
            cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
                "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}},
                "nope": {"upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}}})
            code, obj = await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"),
                                  method="POST", path="/api/v1/approval/request",
                                  body=json.dumps({"target": "nope"}).encode())
            assert code == 403 and obj["error_code"] == "TARGET_FORBIDDEN"

            # target 未注册 → TARGET_NOT_FOUND（404）
            cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
                "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}}})
            code, obj = await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"),
                                  method="POST", path="/api/v1/approval/request",
                                  body=json.dumps({"target": "missing"}).encode())
            assert code == 404 and obj["error_code"] == "TARGET_NOT_FOUND"

            # 非法 JSON → INVALID_JSON
            code, obj = await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"),
                                  method="POST", path="/api/v1/approval/request",
                                  body=b"{not json")
            assert code == 400 and obj["error_code"] == "INVALID_JSON"

            # 限速 → RATE_LIMITED + retry_after（rate=2，两次上游错误后第三次限速）
            for _ in range(2):
                await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"),
                         path="/proxy/demo/api")
            code, obj = await req(client_ctx(tmp_path / "t.pem", tmp_path / "t.key"),
                                  path="/proxy/demo/api")
            assert code == 429 and obj["error_code"] == "RATE_LIMITED"
            assert obj.get("retry_after")

            # openapi.json：未注册证书也可读（纯文档）
            code, obj = await req(client_ctx(tmp_path / "g.pem", tmp_path / "g.key"),
                                  path="/api/v1/openapi.json")
            assert code == 200 and obj["openapi"].startswith("3.1")
        finally:
            await srv.stop()

    asyncio.run(run())


# ---------- 7. wait HTTP 端点经真实 agent_server（长轮询替代盲轮询） ----------
def test_wait_http_endpoint(core, ca_init, tmp_path):
    from broker.agent_server import AgentServer
    import ssl as ssl_mod

    reg_cert, reg_key, fp = _register(core, "whttp", ["demo"])
    (tmp_path / "t.pem").write_bytes(reg_cert)
    (tmp_path / "t.key").write_bytes(reg_key)
    cfg.save_json_atomic(cfg.TARGETS_FILE, {"demo": {
        "upstream": "http://127.0.0.1:1", "auth": {"type": "basic"}}})

    srv = AgentServer(core)

    def client_ctx():
        ctx = ssl_mod.create_default_context(cafile=str(cfg.AGENT_CA_PEM))
        ctx.load_cert_chain(certfile=str(tmp_path / "t.pem"), keyfile=str(tmp_path / "t.key"))
        return ctx

    async def req(path):
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", cfg.AGENT_PORT, ssl=client_ctx())
        writer.write(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65536), timeout=30)
        writer.close()
        return json.loads(data.split(b"\r\n\r\n", 1)[1])

    async def run():
        await srv.start()
        try:
            p = core.approval.request(fp, "demo", "x")
            # 后台线程稍后拒绝 → wait 挂起直至终态（真长轮询，非客户端盲轮询）
            import threading

            def deny_later():
                time.sleep(1.2)
                core.approval.deny(p.cid, by="test")

            threading.Thread(target=deny_later, daemon=True).start()
            t0 = time.monotonic()
            obj = await req(f"/api/v1/approval/{p.cid}/wait?timeout=30")
            assert obj["status"] == "denied"
            assert obj["timed_out"] is False
            assert time.monotonic() - t0 >= 1.0  # 确实挂起了 ~1.2s
        finally:
            await srv.stop()

    asyncio.run(run())