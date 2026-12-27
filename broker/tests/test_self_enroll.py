"""Agent 自主入驻（self-enroll，2026-12-25）测试。

身份模型（所有者原则）：agent_id 由 broker 随机分配且唯一，
自报名不入契约。
覆盖：提交校验（码长/CSR/开关/限速/同公钥查重）、分配 id 格式与唯一性、
轮询语义（错码防探测、一次性交付、过期）、授权页渲染、passkey 批准→证书落
agents.json v2、拒绝路径、配对码明文不入审计。

复用 test_e2e 的 FakeAuthenticator（同目录 tests/ 可被 pytest prepend 导入）。
"""
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import broker.config as cfg
from broker import ca as ca_mod
from broker.enroll import EnrollmentError

from test_e2e import FakeAuthenticator, _b64u


@pytest.fixture(scope="module")
def ca_init():
    ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()
    cfg.ensure_dirs()
    return True


@pytest.fixture(scope="module", autouse=True)
def _isolate_agents_file(tmp_path_factory):
    """本模块期间把注册表与 owner 档案指到独立文件。

    入驻批准走 policy.set_agents → 写 v2 文档 {version:2, agents:{...}}；
    而后续测试文件（test_token_api_login/test_ux_hardening 等）沿用 v1 平铺追加
    （agents[fp]=...），v2 文档下这些顶层键会被 agents_doc_to_v2 忽略 → 注册不可见。
    隔离后本模块对会话级共享注册表零污染（test_identity_v2 同款做法）。"""
    p = tmp_path_factory.mktemp("enroll-agents") / "agents.json"
    old = cfg.AGENTS_FILE
    cfg.AGENTS_FILE = p
    old_owner = cfg.OWNER_FILE
    cfg.OWNER_FILE = tmp_path_factory.mktemp("enroll-owner") / "owner.json"
    yield
    cfg.AGENTS_FILE = old
    cfg.OWNER_FILE = old_owner


@pytest.fixture()
def core(ca_init):
    from broker.handlers import Core
    return Core()


@pytest.fixture()
def client(core):
    from fastapi.testclient import TestClient
    from broker.browser_app import create_app
    return TestClient(create_app(core), headers={"Host": "siyao.example.com:9443"})


def make_csr(agent_id: str = "test-agent") -> str:
    """测试用：EC 密钥对 + 自签 CSR（PEM）。"""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"agent-{agent_id}")])
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(subject)
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode()


PAIR_CODE = "abcd1234efgh5678"   # 测试统一配对码（submit 缺省值，断言查询同源）


def submit(client, agent_id=None, code=PAIR_CODE, csr=None):
    """提交入驻。agent_id 参数仅作 CSR CN 标签（服务端不采信）；身份 id 由 broker 分配。"""
    return client.post("/enroll", json={
        "csr_pem": csr if csr is not None else make_csr(agent_id or "test-agent"),
        "code": code})


def seed_passkey(core, raw_id=b"cred-enroll-1"):
    """种入一个 FakeAuthenticator 凭证（批准验签用），返回 (authn, cred_id)。"""
    authn = FakeAuthenticator()
    cid = _b64u(raw_id)
    core.webauthn._creds[cid] = {
        "public_key": authn.public_key_b64(), "sign_count": 0,
        "label": "test-device", "created": "2026-12-25T00:00:00+00:00"}
    return authn, cid


def assertion_for(core, eid, authn, cid):
    rec = core.enroll.get_for_page(eid)
    cred = authn.assertion(rec.challenge)
    cred["id"] = cid
    cred["rawId"] = cid
    return cred


# ---------- 提交校验 ----------
def test_enroll_submit_happy_path(client, core):
    r = submit(client)
    assert r.status_code == 200
    j = r.json()
    assert j["ok"] is True and j["status"] == "pending"
    assert j["eid"] and f"/enroll/{j['eid']}" in j["enroll_url"]
    # broker 分配 id：ag-+8 位小写 hex（所有者原则 2026-12-26）
    aid = j["agent_id"]
    assert aid.startswith("ag-") and len(aid) == 11
    assert all(c in "0123456789abcdef" for c in aid[3:])
    assert core.enroll.get_for_page(j["eid"]).agent_id == aid


def test_enroll_rejects_short_code(client):
    r = submit(client, code="short1")  # < ENROLL_MIN_CODE_LEN(8)
    assert r.status_code == 400
    assert r.json()["error_code"] == "BAD_REQUEST"


def test_enroll_self_declared_name_not_in_contract(client, core):
    """所有者原则：自报名不入契约——客户端即使发 agent_id 字段也被忽略，一律分配 ag-* id。"""
    r = client.post("/enroll", json={"agent_id": "impersonate-main",
                                      "csr_pem": make_csr("x"), "code": "abcd1234efgh"})
    assert r.status_code == 200
    j = r.json()
    assert j["agent_id"].startswith("ag-") and j["agent_id"] != "impersonate-main"


def test_enroll_rejects_bad_csr(client):
    r = submit(client, csr="not-a-csr")
    assert r.status_code == 400
    assert "CSR" in r.json()["error"]


def test_enroll_rejects_unsigned_csr(client):
    # builder API 无法产出「自签名无效」CSR（公钥字段随签名密钥派生，天然自洽）
    # → DER 尾部字节篡改制造真·坏签名（签名 BIT STRING 内容在末尾，长度前缀不动，结构仍可解析）
    import base64 as _b64
    der = bytearray(x509.load_pem_x509_csr(make_csr("unsigned-agent").encode())
                    .public_bytes(serialization.Encoding.DER))
    for i in range(len(der) - 20, len(der)):
        der[i] ^= 0xFF
    body = _b64.encodebytes(bytes(der)).decode()
    tampered = (f"-----BEGIN CERTIFICATE REQUEST-----\n{body}"
                f"-----END CERTIFICATE REQUEST-----\n")
    r = submit(client, agent_id="unsigned-agent", csr=tampered)
    assert r.status_code == 400


def test_enroll_disabled_switch(client, monkeypatch):
    monkeypatch.setattr(cfg, "ENROLL_DISABLED", True)
    r = submit(client)
    assert r.status_code == 503
    assert r.json()["error_code"] == "ENROLL_DISABLED"


def test_enroll_submit_rate_limited(client, monkeypatch):
    monkeypatch.setattr(cfg, "ENROLL_RATE_PER_MIN", 3)
    codes = []
    statuses = []
    for i in range(5):
        c = f"code{i:04d}aaaa"
        r = submit(client, agent_id=f"agent-{i}", code=c)
        statuses.append(r.status_code)
        codes.append(c)
    assert statuses[:3] == [200, 200, 200]
    assert statuses[3] == 429  # 超过 per-IP 限速


def test_enroll_duplicate_pubkey_rejected(client):
    """同一公钥重复提交 → 409（查重键=pub_fp，不再按自报名）。"""
    csr = make_csr("dup-agent")
    assert submit(client, csr=csr).status_code == 200
    r = submit(client, csr=csr, code="other1234zz")
    assert r.status_code == 409
    assert r.json()["error_code"] == "ENROLL_DUPLICATE"


def test_enroll_same_self_declared_name_gets_distinct_ids(client):
    """两笔提交各报同一名 → 各得不同分配 id（冒名搭车在结构上不可能）。"""
    j1 = submit(client, agent_id="same-name").json()
    j2 = submit(client, agent_id="same-name", code="other1234zz").json()
    assert j1["agent_id"] != j2["agent_id"]
    assert j1["agent_id"].startswith("ag-") and j2["agent_id"].startswith("ag-")


# ---------- 轮询语义 ----------
def test_enroll_status_wrong_code_is_indistinguishable(client):
    j = submit(client).json()
    eid = j["eid"]
    r = client.get(f"/enroll/{eid}/status", params={"code": "wrong-code-xxxx"})
    assert r.status_code == 404
    assert r.json()["error_code"] == "ENROLLMENT_NOT_FOUND"
    r2 = client.get("/enroll/no-such-eid/status", params={"code": "wrong-code-xxxx"})
    assert r2.status_code == 404  # 未知 eid 与错码同响应（防探测）
    assert r2.json()["error_code"] == "ENROLLMENT_NOT_FOUND"


def test_enroll_status_pending_then_expired(client, monkeypatch):
    monkeypatch.setattr(cfg, "ENROLL_TTL", 0)  # 立即过期
    j = submit(client).json()
    r = client.get(f"/enroll/{j['eid']}/status", params={"code": PAIR_CODE})
    assert r.status_code == 200
    assert r.json()["status"] == "expired"


# ---------- 授权页 ----------
def test_enroll_page_shows_code_and_alias(client):
    code = "paircode99xx"
    j = submit(client, agent_id="page-agent", code=code).json()
    html = client.get(f"/enroll/{j['eid']}").text
    assert code in html                  # 配对码大字展示（所有者比对用）
    assert j["agent_id"] in html         # broker 分配 id 展示
    assert "标识符由 broker 分配" in html  # 身份模型说明 chip
    assert "doEnrollApprove" in html
    # 所有者填写的两个代号输入框（2026-12-26）+ JS 收集逻辑
    assert 'id="owner-inp"' in html
    assert 'id="agent-name-inp"' in html
    assert "owner_codename" in html and "agent_codename" in html


def test_enroll_page_assigned_id_neutral(client, core):
    """注册表已有同名档案也不影响：页面展示分配 ag-* id，自报名不作身份呈现。"""
    from test_e2e import register_agent
    fps = []
    register_agent(core, "known-agent", [], fps)   # 已有注册档案（旧自报制残留形态）
    j = submit(client, agent_id="known-agent").json()
    html = client.get(f"/enroll/{j['eid']}").text
    assert j["agent_id"].startswith("ag-") and j["agent_id"] in html
    assert "known-agent" not in html               # 自报名不入身份呈现


def test_enroll_page_invalid_eid(client):
    r = client.get("/enroll/deadbeef")
    assert r.status_code == 200
    assert "无此入驻记录" in r.text


# ---------- 批准 → 证书交付 ----------
def test_enroll_approve_delivers_cert_once(client, core):
    authn, cid = seed_passkey(core)
    j = submit(client, agent_id="enrolled-one").json()
    eid = j["eid"]
    cred = assertion_for(core, eid, authn, cid)
    r = client.post(f"/enroll/{eid}/verify", json={"credential": cred})
    assert r.status_code == 200 and r.json()["ok"] is True

    # agents.json v2：新档案（键=broker 分配 id），enrolled_via=self-enroll，fp 在册
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    assert doc["version"] == 2
    aid = j["agent_id"]
    rec = doc["agents"][aid]
    assert rec["enrolled_via"] == "self-enroll"
    assert len(rec["fps"]) == 1
    fp = rec["fps"][0]
    assert core.policy.agent(fp) is not None  # 默认拒绝索引已更新

    # 一次性交付：第一次轮询拿到 cert+ca，第二次 delivered
    r1 = client.get(f"/enroll/{eid}/status", params={"code": PAIR_CODE})
    assert r1.status_code == 200
    v1 = r1.json()
    assert v1["status"] == "approved" and v1["cert_pem"] and v1["ca_pem"]
    assert v1["agent_id"] == aid               # 交付回传=提交时分配值
    cert = x509.load_pem_x509_certificate(v1["cert_pem"].encode())
    assert ca_mod.cert_fingerprint_hex(cert) == fp  # 交付证书即注册指纹
    assert f"CN={aid}" in cert.subject.rfc4514_string()  # CN=分配 id（服务端重建）
    assert cert.extensions  # 已签发（非 CSR）
    r2 = client.get(f"/enroll/{eid}/status", params={"code": PAIR_CODE})
    assert r2.json()["status"] == "delivered"  # 不再重复交付秘密


def test_enroll_fresh_entry_unaffected_by_revoked(client, core):
    """分配制结构保证：批准必落新档案（唯一 ag-* 键）——既有 revoked 档案
    不影响新入驻，新入驻也不复活旧档案（无需入驻侧 revoked 检查）。"""
    from test_e2e import register_agent
    from broker.policy import agents_doc_to_v2
    fps = []
    register_agent(core, "revived-agent", [], fps)
    # 合并写入（勿整文件覆盖——共享数据目录，覆盖会清掉前面测试文件的档案）
    doc = agents_doc_to_v2(cfg.load_json(cfg.AGENTS_FILE, {}))
    doc["agents"]["revived-agent"] = {"name": "revived-agent", "fps": fps,
                                       "allowed_targets": [], "revoked": True}
    cfg.save_json_atomic(cfg.AGENTS_FILE, doc)
    j = submit(client, agent_id="revived-agent").json()   # 自报同名也无济于事
    authn, cid = seed_passkey(core)
    cred = assertion_for(core, j["eid"], authn, cid)
    r = client.post(f"/enroll/{j['eid']}/verify", json={"credential": cred})
    assert r.status_code == 200 and r.json()["ok"] is True
    # 新档案以分配 id 入册且活跃；旧 revoked 档案原样保持吊销
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    aid = j["agent_id"]
    assert aid.startswith("ag-") and aid in doc["agents"]
    assert doc["agents"][aid].get("revoked") is not True
    assert doc["agents"]["revived-agent"]["revoked"] is True


def test_enroll_approve_bad_passkey_fails(client, core):
    seed_passkey(core)
    j = submit(client).json()
    bogus = {"id": _b64u(b"cred-enroll-1"), "rawId": _b64u(b"cred-enroll-1"),
             "type": "public-key",
             "response": {"clientDataJSON": _b64u(b'{"type":"webauthn.get"}'),
                          "authenticatorData": _b64u(b"\x00" * 37),
                          "signature": _b64u(b"\x00" * 70)}}
    r = client.post(f"/enroll/{j['eid']}/verify", json={"credential": bogus})
    assert r.status_code == 403  # 验签失败


# ---------- 拒绝路径 ----------
def test_enroll_deny(client, core):
    j = submit(client).json()
    print("SUBMIT:", j)
    r = client.post(f"/enroll/{j['eid']}/deny")
    print("DENY:", r.status_code, r.text)
    print("PENDING:", list(core.enroll._pending), "TERMINAL:", list(core.enroll._terminal))
    r2 = client.get(f"/enroll/{j['eid']}/status", params={"code": PAIR_CODE})
    print("STATUS:", r2.status_code, r2.text)
    assert r.status_code == 200 and r.json()["ok"] is True
    assert r2.json()["status"] == "denied"
    # 拒绝后同代号可重新提交（pending 已清）
    assert submit(client).status_code == 200


def test_enroll_deny_unknown_eid(client):
    r = client.post("/enroll/no-such/deny")
    assert r.status_code == 404


# ---------- 审计不变量 ----------
def test_pairing_code_never_in_audit(client, core):
    code = "secretpaircode-xyz"
    j = submit(client, code=code).json()
    with open(core.audit._path, "r", encoding="utf-8") as f:  # noqa: SLF001
        lines = f.read().splitlines()
    assert lines, "审计应有 enroll_submit 记录"
    for line in lines:
        assert code not in line  # 配对码明文永不入审计
    evs = [json.loads(l).get("event") for l in lines if l.strip()]
    assert "enroll_submit" in evs


# ---------- 所有者填写代号（2026-12-26：展示/审计元数据，非加密身份）----------
def test_enroll_approve_with_codenames(client, core):
    """填两个代号 → 批准：注册表 codename、owner.json、审计、交付回传四处齐。"""
    authn, cid = seed_passkey(core)
    j = submit(client, agent_id="codename-agent").json()
    eid = j["eid"]
    cred = assertion_for(core, eid, authn, cid)
    r = client.post(f"/enroll/{eid}/verify", json={
        "credential": cred, "owner_codename": "所有者", "agent_codename": "主控 OpenCode"})
    assert r.status_code == 200 and r.json()["ok"] is True

    # 注册表条目带 codename（加密身份字段不受影响；键=broker 分配 id）
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    rec = doc["agents"][j["agent_id"]]
    assert rec["codename"] == "主控 OpenCode"
    assert rec["name"] == j["agent_id"]          # 加密身份=分配 id（ag-*）
    assert len(rec["fps"]) == 1

    # owner 档案落盘
    owner = cfg.load_json(cfg.OWNER_FILE, {})
    assert owner.get("codename") == "所有者"

    # 审计含两个代号（且配对码仍不入审计）
    with open(core.audit._path, "r", encoding="utf-8") as f:  # noqa: SLF001
        lines = f.read().splitlines()
    approved = [json.loads(l) for l in lines if l.strip()
                and json.loads(l).get("event") == "enroll_approved"]
    assert approved and approved[-1].get("owner_codename") == "所有者"
    assert approved[-1].get("agent_codename") == "主控 OpenCode"
    assert PAIR_CODE not in "\n".join(lines)

    # 交付回传两代号（告知 agent）
    r1 = client.get(f"/enroll/{eid}/status", params={"code": PAIR_CODE})
    v1 = r1.json()
    assert v1["status"] == "approved"
    assert v1["owner_codename"] == "所有者"
    assert v1["agent_codename"] == "主控 OpenCode"


def test_enroll_approve_without_codenames_backward_compat(client, core):
    """不填代号 = 原行为：注册表无 codename 键、owner.json 不被写。"""
    before = cfg.OWNER_FILE.read_bytes() if cfg.OWNER_FILE.exists() else None
    authn, cid = seed_passkey(core)
    j = submit(client, agent_id="no-codename").json()
    cred = assertion_for(core, j["eid"], authn, cid)
    r = client.post(f"/enroll/{j['eid']}/verify", json={"credential": cred})
    assert r.status_code == 200
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    assert "codename" not in doc["agents"][j["agent_id"]]
    after = cfg.OWNER_FILE.read_bytes() if cfg.OWNER_FILE.exists() else None
    assert after == before  # 空 owner 代号不触发档案写入


def test_enroll_codename_truncated_and_stripped(client, core):
    """代号归一：strip + 截断到 CODENAME_MAX_LEN；纯空白 = 不记录。"""
    before = cfg.OWNER_FILE.read_bytes() if cfg.OWNER_FILE.exists() else None
    authn, cid = seed_passkey(core)
    j = submit(client, agent_id="long-codename").json()
    cred = assertion_for(core, j["eid"], authn, cid)
    long_cn = "x" * (cfg.CODENAME_MAX_LEN + 50)
    r = client.post(f"/enroll/{j['eid']}/verify", json={
        "credential": cred, "agent_codename": f"  {long_cn}  ",
        "owner_codename": "   "})                    # 纯空白 → 归一为空
    assert r.status_code == 200
    doc = cfg.load_json(cfg.AGENTS_FILE, {})
    rec = doc["agents"][j["agent_id"]]
    assert rec["codename"] == long_cn[:cfg.CODENAME_MAX_LEN]
    after = cfg.OWNER_FILE.read_bytes() if cfg.OWNER_FILE.exists() else None
    assert after == before  # 空 owner 代号不触发档案写入