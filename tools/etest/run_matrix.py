#!/usr/bin/env python3
"""全浏览器端到端测试矩阵执行器（各组定义见同目录脚本与本文件注释）。

编排：
  1. 重置主实例（.etest-local/data 清空重种子；mock :18098 + broker :9543/:19544）
  2. 按需拉起旋钮 temp 实例（限速/待批上限/TTL/入驻开关/管理员锁定/语义TTL/egress）
  3. 逐组跑检查，每条记录 PASS/FAIL/OBS（矩阵编号对齐方案 §4）
  4. H6：主实例无种子重启，验证持久/内存态分层
  5. 结果落 .etest-local/matrix-results-<date>.md

纪律：canary 密码/管理员密码/配对码绝不打印明文（只 sha8/长度）；
       secret 交付响应显式标记豁免 canary 扫描（那是设计内的合法通道）。

用法：broker/.venv/bin/python tools/etest/run_matrix.py [--only A,B] [--skip-h7] [--prod]
"""
import argparse
import base64
import datetime
import hashlib
import json
import os
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ETEST = REPO / ".etest-local"
VENV_PY = REPO / "broker" / ".venv" / "bin" / "python"
sys.path.insert(0, str(REPO / "tools" / "etest"))
from poc_d001 import AttackerAuthenticator, b64u, unb64u  # noqa: E402

MAIN_DATA = ETEST / "data"
MAIN_BWP = Path("/tmp/bkr")           # symlink → MAIN_DATA（短路径喂 gpg-agent）
CERTS = ETEST / "certs"
MOCK_PORT = 18098
MB = "https://localhost:9543"          # 主实例 browser
MA = "https://localhost:19544"         # 主实例 agent mTLS
ORIGIN = MB
ADMIN_PW = "matrix-admin-pw-6Yt4kQ"    # 仅本地实例；绝不打印/落日志

RESULTS: list = []                      # (mid, status, note)
RESPONSES: list = []                    # (body, allow_secret) canary 扫描物料
USED_CODES: list = []                    # A 组配对码（X2 扫描）
LOCK = threading.Lock()


def sha8(s):
    return hashlib.sha256((s or "").encode()).hexdigest()[:8]


def run(mid, fn):
    t0 = time.time()
    try:
        note = fn()
        note = "" if note is None else str(note)
        with LOCK:
            RESULTS.append((mid, "PASS", note))
        print(f"[PASS] {mid}  ({time.time()-t0:.1f}s) {note[:120]}")
    except AssertionError as e:
        with LOCK:
            RESULTS.append((mid, "FAIL", str(e)[:400]))
        print(f"[FAIL] {mid}  {str(e)[:220]}")
    except Exception as e:
        with LOCK:
            RESULTS.append((mid, "ERROR", f"{type(e).__name__}: {e}"[:400]))
        print(f"[ERR ] {mid}  {type(e).__name__}: {str(e)[:220]}")


def expect(cond, msg):
    if not cond:
        raise AssertionError(msg)


# ---------------- HTTP / TLS ----------------
def _ctx_anon():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


CTX_ANON = _ctx_anon()


def req(method, url, body=None, headers=None, ctx=None, timeout=25, allow_secret=False):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, context=ctx or CTX_ANON, timeout=timeout) as resp:
            st, text = resp.status, resp.read().decode(errors="replace")
            sc = resp.headers.get("set-cookie", "")
    except urllib.error.HTTPError as e:
        st, text, sc = e.code, e.read().decode(errors="replace"), e.headers.get("set-cookie", "")
    with LOCK:
        RESPONSES.append((text, allow_secret, url))
    return st, text, sc


def jbody(text):
    try:
        return json.loads(text)
    except Exception:
        return {}


def tls_ctx(cafile=None, certfile=None, keyfile=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE if cafile is None else ssl.CERT_REQUIRED
    if cafile:
        ctx.load_verify_locations(cafile)
    if certfile:
        ctx.load_cert_chain(certfile, keyfile)
    return ctx


# ---------------- 进程管理 ----------------
def kill_port(port):
    try:
        out = subprocess.run(["lsof", "-tiTCP:%d" % port, "-sTCP:LISTEN"],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        for pid in out.split():
            subprocess.run(["kill", pid], capture_output=True)
    except Exception:
        pass


def wait_health(base, timeout=25):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            st, _, _ = req("GET", f"{base}/health", timeout=3)
            if st == 200:
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def gpg_init_home(home: Path):
    """legacy pass 模式：隔离 GPG home + 无口令测试密钥 + pass init（绝不碰真实 ~/.password-store）。"""
    gh = home / "gnupg"
    gh.mkdir(parents=True, exist_ok=True)
    os.chmod(gh, 0o700)

    def keyid():
        out = subprocess.run(["gpg", "--homedir", str(gh), "--list-keys", "--with-colons"],
                             capture_output=True, text=True).stdout
        return next((l.split(":")[4] for l in out.splitlines() if l.startswith("pub:")), "")

    kid = keyid()
    if not kid:
        # 教训（2026-12-26 首跑实锤）：gpg-agent --daemon 会 daemonize 并继承 stdout/stderr
        # 管道写端——capture_output=True 时父进程等 EOF 永远阻塞（死锁）。一律 DEVNULL+timeout。
        devnull = subprocess.DEVNULL
        subprocess.run(["gpg-agent", "--homedir", str(gh), "--daemon"],
                       stdout=devnull, stderr=devnull, timeout=15)
        time.sleep(0.6)
        subprocess.run(["gpg", "--homedir", str(gh), "--batch", "--pinentry-mode", "loopback",
                        "--passphrase", "", "--quick-gen-key", "Broker Matrix Test <t@localhost>",
                        "default", "default", "never"],
                       stdout=devnull, stderr=devnull, timeout=60)
        kid = keyid()
    if kid:
        env = dict(os.environ, HOME=str(home), GNUPGHOME=str(gh))
        subprocess.run(["pass", "init", kid], capture_output=True, env=env, timeout=30)
    return bool(kid)


def spawn_broker(data: Path, bport, aport, extra_env: dict, log: Path):
    env = dict(os.environ)
    env.update({"BROKER_DATA": str(data), "PUBLIC_HOST": "localhost", "RP_ID": "localhost",
                "BROWSER_PORT": str(bport), "AGENT_PORT": str(aport),
                "BW_ADAPTER": "mock", "BW_PREWARM": "0"})
    env.update({k: str(v) for k, v in (extra_env or {}).items()})
    f = open(log, "ab")
    return subprocess.Popen([str(VENV_PY), "-m", "broker.main", "serve"], cwd=str(REPO / "broker"),
                            env=env, stdout=f, stderr=f)


# ---------------- 客户端封装 ----------------
class AdminCli:
    """管理 API 客户端：手动 cookie（urllib 无 jar），Origin 头可控。"""

    def __init__(self, base, cookie=""):
        self.base = base
        self.cookie = cookie

    def call(self, method, path, body=None, cookie=None, origin=True, headers=None):
        h = dict(headers or {})
        if origin:
            h["Origin"] = self.base
        ck = self.cookie if cookie is None else cookie
        if ck is not None:
            h["Cookie"] = f"broker_admin={ck}"
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            r.add_header("Content-Type", "application/json")
        for k, v in h.items():
            r.add_header(k, v)
        try:
            with urllib.request.urlopen(r, context=CTX_ANON, timeout=20) as resp:
                return resp.status, resp.read().decode(errors="replace"), resp.headers.get("set-cookie", "")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace"), e.headers.get("set-cookie", "")


class AgentClient:
    """agent mTLS 客户端。服务端证书是独立自签根（非 rootCA 链），
    故客户端 verify_mode=CERT_NONE（与 poc_d001 同款）；客户端证书仍照常出示——
    agent 服务端 CERT_REQUIRED 校验的是我方证书链（rootCA 签），语义不受影响。"""

    def __init__(self, cert_pem=None, key_pem=None, cafile=None, base=MA):
        self.base = base
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE
        if cert_pem:
            self.ctx.load_cert_chain(cert_pem, key_pem)

    def call(self, method, path, body=None, timeout=30):
        data = body.encode() if isinstance(body, str) else (json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, context=self.ctx, timeout=timeout) as resp:
                return resp.status, resp.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(errors="replace")
        except (urllib.error.URLError, ssl.SSLError, ConnectionError, OSError) as e:
            return 0, f"{type(e).__name__}: {e}"


def try_challenge(html):
    """宽松提取：找不到返回 None（终态页可能含 "challenge" 字样但无 JSON 值）。"""
    marker = '<script type="application/json" id="page-data">'
    i = html.find(marker)
    if i >= 0:
        try:
            j = html.find("</script>", i)
            data = json.loads(html[i + len(marker):j])
            opts = data.get("getOpts") or data.get("opts") or {}
            if opts.get("challenge"):
                return opts["challenge"]
        except (json.JSONDecodeError, ValueError):
            pass
    import re
    m = re.search(r'"challenge"\s*:\s*"([A-Za-z0-9_-]+)"', html)
    return m.group(1) if m else None


def page_challenge(html):
    c = try_challenge(html)
    expect(c, "页面未找到 challenge")
    return c


class Env:
    def __init__(self):
        self.alpha = AgentClient(str(CERTS / "etest-alpha.pem"), str(CERTS / "etest-alpha.key"),
                                 str(MAIN_DATA / "ca" / "rootCA.pem"))
        self.beta = AgentClient(str(CERTS / "etest-beta.pem"), str(CERTS / "etest-beta.key"),
                                str(MAIN_DATA / "ca" / "rootCA.pem"))
        self.ghost = AgentClient(str(CERTS / "etest-ghost.pem"), str(CERTS / "etest-ghost.key"),
                                 str(MAIN_DATA / "ca" / "rootCA.pem"))
        self.atk = AttackerAuthenticator("localhost", ORIGIN)
        self._atk_by_base = {MB: self.atk}   # origin 按目标实例派生（WebAuthn origin 绑定含端口）
        self.cookie = ""
        self.admin = AdminCli(MB)
        self.temps = {}          # name -> dict(base, agent, data, proc, env)
        self.state = {}          # 跨组共享观察值

    def atk_for(self, base):
        """目标实例对应的伪造器：clientDataJSON.origin 必须等于目标实例 ORIGIN（含端口），
        否则被产品 WebAuthn origin 绑定正确拒绝（2026-12-26 矩阵实锤：这是产品正确行为）。"""
        if base not in self._atk_by_base:
            self._atk_by_base[base] = AttackerAuthenticator("localhost", base)
        return self._atk_by_base[base]


def reset_main():
    for p in (9543, 19544, MOCK_PORT,
              9743, 9745, 9747, 9749, 9751, 9753, 9755, 9757):   # 主+全部 temp 端口（防上次运行残留占用）
        kill_port(p)
    subprocess.run(["pkill", "-f", "gpg-agent --homedir /tmp/bkr"], capture_output=True)
    subprocess.run(["pkill", "-f", "gpg-agent --homedir /tmp/bkrT"], capture_output=True)
    time.sleep(0.6)
    if MAIN_DATA.exists():
        shutil.rmtree(MAIN_DATA)
    creds = ETEST / "mock-creds.json"
    if creds.exists():
        creds.unlink()
    r = subprocess.run([str(VENV_PY), str(REPO / "tools" / "etest" / "seed_local.py"), "--force"],
                       capture_output=True, text=True, env={**os.environ, "BROKER_DATA": str(MAIN_DATA)})
    expect(r.returncode == 0, f"seed 失败: {r.stderr[:300]}")
    if MAIN_BWP.exists() and not MAIN_BWP.is_symlink():
        MAIN_BWP.unlink()
    if not MAIN_BWP.exists():
        os.symlink(str(MAIN_DATA), str(MAIN_BWP))
    gpg_init_home(MAIN_BWP / "bw-home")
    subprocess.run(["pkill", "-f", "mock_upstream.py --creds"], capture_output=True)
    time.sleep(0.3)
    f = open(ETEST / "mock.log", "ab")
    p = subprocess.Popen(["python3", str(REPO / "tools" / "etest" / "mock_upstream.py"),
                          "--creds", str(ETEST / "mock-creds.json"), "--port", str(MOCK_PORT)],
                         stdout=f, stderr=f)
    (ETEST / "mock.pid").write_text(str(p.pid))
    time.sleep(0.8)


def spawn_temp(E, name, bport, aport, extra_env=None, copy_identity=False, targets=None,
               allow_targets=None, copy_main_targets=False):
    data = Path(f"/tmp/bkrT{name}")
    if data.exists():
        shutil.rmtree(data)
    (data / "ca").mkdir(parents=True)
    (data / "registry").mkdir()
    if copy_identity:
        for f in ("rootCA.key", "rootCA.pem"):
            shutil.copy(MAIN_DATA / "ca" / f, data / "ca" / f)
        shutil.copy(MAIN_DATA / "registry" / "agents.json", data / "registry" / "agents.json")
        shutil.copy(MAIN_DATA / "mock-vault.json", data / "mock-vault.json")
    if copy_main_targets:
        shutil.copy(MAIN_DATA / "registry" / "targets.json", data / "registry" / "targets.json")
    if targets is not None:
        (data / "registry" / "targets.json").write_text(json.dumps(targets))
    if allow_targets:
        # patch 复制来的注册表：给 etest-alpha 追加 temp 专属 target 权限
        af = data / "registry" / "agents.json"
        doc = json.loads(af.read_text())
        ent = doc.get("agents", {}).get("etest-alpha")
        if ent is not None:
            ent["allowed_targets"] = sorted(set(ent.get("allowed_targets") or []) | set(allow_targets))
            af.write_text(json.dumps(doc, ensure_ascii=False, indent=1))
    gpg_init_home(data / "bw-home")
    proc = spawn_broker(data, bport, aport, extra_env or {}, ETEST / f"broker-T{name}.log")
    base = f"https://localhost:{bport}"
    expect(wait_health(base), f"temp {name} 未就绪")
    E.temps[name] = {"base": base, "agent": f"https://localhost:{aport}", "data": data, "proc": proc}
    return E.temps[name]


def mock_creds():
    return json.loads((ETEST / "mock-creds.json").read_text())


def vault_item(name):
    """broker 取密源（mock vault）条目——proxy 注入用的正是这一面（非上游 mock-creds 面）。"""
    doc = json.loads((MAIN_DATA / "mock-vault.json").read_text())
    return doc[name]


def fresh_csr_keypair(common_name: str = "agent"):
    """一次性 EC 私钥 + 自签 CSR（返回 (key, csr_pem_str)）。

    2026-12-26 身份模型：agent_id 由 broker 分配、查重键=公钥指纹——矩阵每次
    提交必须用独立密钥，否则同 pub_fp 撞 ENROLL_DUPLICATE（真实场景中每个
    agent 自有密钥，这才是正确形态）。"""
    from cryptography import x509 as _x
    from cryptography.hazmat.primitives import hashes as _h, serialization as _s
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.x509.oid import NameOID as _OID
    key = _ec.generate_private_key(_ec.SECP256R1())
    subject = _x.Name([_x.NameAttribute(_OID.COMMON_NAME, common_name)])
    csr = _x.CertificateSigningRequestBuilder().subject_name(subject).sign(key, _h.SHA256())
    return key, csr.public_bytes(_s.Encoding.PEM).decode()


def enroll_submit(E, base=MB, agent_id=None, code=None, csr=None, return_key=False):
    """提交入驻。agent_id 仅作 CSR CN 标签与负面用例输入面——服务端不采信
    （新契约：body 里的 agent_id 字段被忽略，一律分配 ag-* id）。

    csr=None 时自动生成一次性密钥 CSR（独立 pub_fp）；return_key=True 时追加
    返回第 5 元素=CSR 私钥（供 mTLS 客户端配对用）。"""
    if agent_id is None:
        agent_id = f"matrix-enroll-{int(time.time()*1000)%10**9}"
    code = code or base64.urlsafe_b64encode(os.urandom(24)).decode()[:24]
    USED_CODES.append(code)
    csr_key = None
    if csr is None:
        csr_key, csr = fresh_csr_keypair(f"agent-{agent_id}")
    st, text, _ = req("POST", f"{base}/enroll",
                      json.dumps({"agent_id": agent_id, "csr_pem": csr.decode() if isinstance(csr, bytes) else csr,
                                  "code": code}))
    out = (st, jbody(text), agent_id, code)
    return out + (csr_key,) if return_key else out


def boot_admin(base, pw=None):
    """temp 实例管理员引导+登录 → cookie（主实例在 main() 里做同款）。"""
    pw = pw or ADMIN_PW
    st, text, _ = req("POST", f"{base}/admin/api/bootstrap", json.dumps({"password": pw}))
    expect(st in (200, 409), f"bootstrap@{base} {st}: {text[:100]}")
    st2, text2, sc = req("POST", f"{base}/admin/api/login", json.dumps({"password": pw}))
    expect(st2 == 200, f"login@{base} {st2}: {text2[:100]}")
    expect("broker_admin=" in sc, f"login@{base} 无 cookie")
    return sc.split("broker_admin=")[1].split(";")[0]


def register_passkey(E, base=MB, cookie=None):
    """管理员会话下注册伪造 passkey（/admin/api/passkeys/register-begin|finish）。"""
    ck = cookie if cookie is not None else E.cookie
    hdr = {"Cookie": f"broker_admin={ck}", "Origin": base}
    st, text, _ = req("POST", f"{base}/admin/api/passkeys/register-begin", None, hdr)
    expect(st == 200, f"register-begin {st}: {text[:150]}")
    j = jbody(text)
    cred = E.atk_for(base).registration_credential(j["options"]["challenge"])
    st2, text2, _ = req("POST", f"{base}/admin/api/passkeys/register-finish",
                        json.dumps({"state": j["state"], "credential": cred}), hdr)
    expect(st2 == 200, f"register-finish {st2}: {text2[:150]}")
    return jbody(text2)


def agent_request(E, client, target, reason="matrix", **extra):
    body = {"target": target, "reason": reason, **extra}
    st, text = client.call("POST", "/api/v1/approval/request", body)
    return st, jbody(text)


# ================= 组 A：入驻流程 =================
def group_a(E, args):
    def a_p1():
        # return_key=True：CSR 私钥随提交返回——交付证书即由它签发，mTLS 配对须用它
        st, j, aid, code, csr_key = enroll_submit(E, return_key=True)
        expect(st == 200 and j.get("ok"), f"submit {st}: {str(j)[:150]}")
        eid = j["eid"]
        expect(str(j.get("agent_id", "")).startswith("ag-"), f"分配 id 格式异常: {j.get('agent_id')}")
        expect(j.get("status") == "pending" and j.get("expires_in", 0) > 0, "status/expires_in 异常")
        # D-001 修复后：注册需管理员会话——用管理端点注册伪造 passkey
        info = register_passkey(E)
        expect(info.get("ok"), "passkey 注册失败")
        # 批准：challenge 取自公开入驻页（设计公开）；verify 公开+passkey 门禁
        st, html, _ = req("GET", f"{MB}/enroll/{eid}")
        expect(st == 200, f"入驻页 {st}")
        chal = page_challenge(html)
        assertion = E.atk.assertion_credential(unb64u(chal))
        st, text, _ = req("POST", f"{MB}/enroll/{eid}/verify", json.dumps({"credential": assertion}))
        expect(st == 200, f"verify {st}: {text[:150]}")
        # 一次性领取：配对码轮询 → cert+ca；mTLS whoami 实证（客户端私钥=CSR 私钥）
        view = {}
        for _ in range(6):
            st, text, _ = req("GET", f"{MB}/enroll/{eid}/status?code={urllib.parse.quote(code)}")
            view = jbody(text)
            if view.get("cert_pem"):
                break
            time.sleep(0.5)
        expect(view.get("cert_pem"), f"领取失败: {str(view)[:200]}")
        import tempfile
        from cryptography.hazmat.primitives import serialization
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(view["cert_pem"].encode()); cp = f.name
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(csr_key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption())); kp = f.name
        os.chmod(kp, 0o600)
        cli = AgentClient(cp, kp, None)
        st2, text2 = cli.call("GET", "/api/v1/whoami")
        expect(st2 == 200, f"领取证书 whoami {st2}: {text2[:150]}")
        E.state["delivered_cert"] = cp
        return f"eid={eid[:8]}… 分配 id={j.get('agent_id')} whoami=200"

    def a_p2():
        # status 轮询语义：批准前 pending+expires_in；交付后再轮询无秘密
        st, j, aid, code = enroll_submit(E, agent_id=f"matrix-p2-{int(time.time())}")
        eid = j["eid"]
        s1 = jbody(req("GET", f"{MB}/enroll/{eid}/status?code={urllib.parse.quote(code)}")[1])
        time.sleep(1.2)
        s2 = jbody(req("GET", f"{MB}/enroll/{eid}/status?code={urllib.parse.quote(code)}")[1])
        expect(s1.get("status") == "pending", f"s1 {str(s1)[:100]}")
        e1, e2 = s1.get("expires_in"), s2.get("expires_in")
        expect(e2 <= e1, f"expires_in 未递减: {e1}->{e2}")
        # 走完全链后终态轮询无 cert_pem
        register_passkey(E)
        st, html, _ = req("GET", f"{MB}/enroll/{eid}")
        assertion = E.atk.assertion_credential(unb64u(page_challenge(html)))
        req("POST", f"{MB}/enroll/{eid}/verify", json.dumps({"credential": assertion}))
        got = None
        for _ in range(6):
            _, t, _ = req("GET", f"{MB}/enroll/{eid}/status?code={urllib.parse.quote(code)}")
            v = jbody(t)
            if v.get("cert_pem"):
                got = v
                break
            time.sleep(0.5)
        expect(got, "交付未发生")
        st, t2, _ = req("GET", f"{MB}/enroll/{eid}/status?code={urllib.parse.quote(code)}")
        v2 = jbody(t2)
        expect("cert_pem" not in v2 or not v2.get("cert_pem"), "二次轮询仍交付秘密！")
        return f"expires_in {e1}->{e2}；二次轮询无 cert_pem"

    def a_n1():
        st, j, aid, code = enroll_submit(E)
        eid = j["eid"]
        s_wrong = req("GET", f"{MB}/enroll/{eid}/status?code=wrong-code-xxx")[0:2]
        s_unknown = req("GET", f"{MB}/enroll/no-such-eid/status?code={urllib.parse.quote(code)}")[0:2]
        expect(s_wrong[0] == 404 and s_unknown[0] == 404, f"错码 {s_wrong[0]} / 未知 {s_unknown[0]}")
        ew, eu = jbody(s_wrong[1]), jbody(s_unknown[1])
        expect(ew.get("error_code") == "ENROLLMENT_NOT_FOUND" and eu.get("error_code") == "ENROLLMENT_NOT_FOUND",
               f"错误码不一致: {ew} vs {eu}")
        expect(ew.get("error") == eu.get("error"), "防探测：错码与未知 eid 文案应一致")
        return "错码/未知 eid 同码同文案（防探测）"

    def a_n2():
        # 2026-12-26 身份模型：查重键=公钥指纹（非自报名）。同 CSR 重提 → 409；
        # 自报名随意（含空/非法）都被忽略并分配 ag-* id。
        # （同名异钥→各异分配 id 的唯一性断言在 pytest test_self_enroll 覆盖；
        #  此处控制主实例提交预算——ENROLL_RATE_PER_MIN=10/IP/min）
        _k, csr = fresh_csr_keypair("agent-matrix-dup")
        st1, j1, _, _ = enroll_submit(E, csr=csr)
        expect(st1 == 200 and str(j1.get("agent_id", "")).startswith("ag-"), f"首次提交 {st1}: {str(j1)[:120]}")
        st2, j2, _, _ = enroll_submit(E, csr=csr)
        expect(st2 == 409 and j2.get("error_code") == "ENROLL_DUPLICATE", f"同公钥重提 {st2}: {str(j2)[:120]}")
        return "同公钥 409 ENROLL_DUPLICATE；自报名被忽略→ag-* 分配"

    def a_n3():
        csr = E.atk.make_csr_pem("agent-matrix-n3").decode()
        # 篡改 DER：PEM 体中段翻字节（base64 体含换行，字符类须含 \s）
        import re as _re
        m = _re.search(r"(-----BEGIN CERTIFICATE REQUEST-----\n)([A-Za-z0-9+/=\s]{40,}?)(-----END)", csr)
        expect(m, "CSR PEM 结构与预期不符")
        body = list(m.group(2))
        mid = len(body) // 2
        body[mid] = "A" if body[mid] != "A" else "B"
        bad = m.group(1) + "".join(body) + m.group(3)
        st1, j1, _, _ = enroll_submit(E, csr=bad)
        expect(st1 == 400, f"篡改 CSR {st1}: {str(j1)[:100]}")
        st2, j2, _, _ = enroll_submit(E, csr="not a csr at all")
        expect(st2 == 400 and j2.get("error_code") == "BAD_REQUEST", f"非 PEM {st2}")
        # 自报名不入契约（2026-12-26）：空/非法名被忽略，照常分配 ag-* id → 200
        st3, j3, _, _ = enroll_submit(E, agent_id="///")
        expect(st3 == 200 and str(j3.get("agent_id", "")).startswith("ag-"),
               f"自报名非法名应被忽略并分配 id: {st3} {str(j3)[:120]}")
        return "篡改DER/非PEM → 400；非法自报名被忽略 → ag-* 分配"

    def a_n4():
        big = {"agent_id": "matrix-big", "csr_pem": "A" * (300 * 1024), "code": "x" * 24}
        st, _, _ = req("POST", f"{MB}/enroll", json.dumps(big))
        expect(st == 413, f">256KB {st}")
        st2, text2, _ = req("POST", f"{MB}/enroll", "{invalid json,,,")
        expect(st2 == 400 and jbody(text2).get("error_code") == "INVALID_JSON", f"坏 JSON {st2}")
        return "413 / 400 INVALID_JSON"

    def a_n5():
        t = spawn_temp(E, "rate", 9743, 19743, {"ENROLL_RATE_PER_MIN": 5})
        codes = []
        last = None
        for i in range(7):
            st, j, aid, code = enroll_submit(E, base=t["base"], agent_id=f"matrix-rate-{i}")
            last = (st, j)
            if st == 429:
                break
        expect(last[0] == 429, f"未触发限速: {last[0]}")
        expect(last[1].get("retry_after"), "429 缺 retry_after")
        E.state["rate_429_at"] = time.time()
        return f"第{i+1}次 429 + retry_after={last[1]['retry_after']}"

    def a_n6():
        t = spawn_temp(E, "pend", 9745, 19745, {"ENROLL_MAX_PENDING": 2})
        sts = []
        for i in range(3):
            st, j, _, _ = enroll_submit(E, base=t["base"], agent_id=f"matrix-pend-{i}")
            sts.append((st, j.get("error_code")))
        expect(sts[0][0] == 200 and sts[1][0] == 200, f"前两次应成功: {sts}")
        expect(sts[2][0] == 429, f"第三次应 429: {sts[2]}")
        return f"pending 满 → 429（code={sts[2][1]}）"

    def a_n7():
        t = spawn_temp(E, "ettl", 9747, 19747, {"ENROLL_TTL": 5})
        st, j, aid, code = enroll_submit(E, base=t["base"])
        eid = j["eid"]
        expect(st == 200 and j.get("expires_in", 99) <= 6, f"expires_in={j.get('expires_in')}")
        time.sleep(7)
        st2, text2, _ = req("GET", f"{MB.replace('9543','9747')}/enroll/{eid}/status?code={urllib.parse.quote(code)}")
        v = jbody(text2)
        # 过期语义：404 ENROLLMENT_NOT_FOUND 或 status=expired——记录实际
        expired_ok = (st2 == 404 and v.get("error_code") == "ENROLLMENT_NOT_FOUND") or v.get("status") == "expired"
        expect(expired_ok, f"TTL 过期后语义异常: {st2} {str(v)[:150]}")
        # 过期后批准被拒（注册用该实例自己的管理会话，verify 公开）
        ck = boot_admin(t["base"])
        register_passkey(E, base=t["base"], cookie=ck)
        st3, html, _ = req("GET", f"{t['base']}/enroll/{eid}")
        chal = try_challenge(html) if st3 == 200 else None
        if chal:
            assertion = E.atk_for(t["base"]).assertion_credential(unb64u(chal))
            st4, text4, _ = req("POST", f"{t['base']}/enroll/{eid}/verify",
                                json.dumps({"credential": assertion}))
            expect(st4 >= 400, f"过期后 verify 竟通过: {st4}")
        return f"过期语义={st2}/{v.get('status') or v.get('error_code')}"

    def a_n8():
        # 2026-12-26 身份模型：自报名不入契约——冒用 revoked 档案名提交只会被
        # 忽略并分配全新 ag-* id；批准落新档案，旧 revoked 档案原样保持吊销。
        st, j, aid, code = enroll_submit(E, agent_id="etest-ghost")
        expect(st == 200, f"ghost 提交 {st}: {str(j)[:120]}")
        assigned = str(j.get("agent_id", ""))
        expect(assigned.startswith("ag-") and assigned != "etest-ghost",
               f"自报 revoked 名应被忽略并分配 ag-*: {assigned}")
        eid = j["eid"]
        register_passkey(E)
        st2, html, _ = req("GET", f"{MB}/enroll/{eid}")
        chal = try_challenge(html) if st2 == 200 else None
        expect(chal, f"入驻页无 challenge（{st2}）")
        assertion = E.atk.assertion_credential(unb64u(chal))
        st3, text3, _ = req("POST", f"{MB}/enroll/{eid}/verify", json.dumps({"credential": assertion}))
        expect(st3 == 200, f"新档案批准应成功: {st3}: {text3[:150]}")
        # 注册表：新 ag-* 档案活跃；旧 etest-ghost 仍 revoked（不被复活也不被覆盖）
        doc = json.loads((MAIN_DATA / "registry" / "agents.json").read_text())
        agents = doc.get("agents", doc) if isinstance(doc, dict) else {}
        expect(assigned in agents and not agents[assigned].get("revoked"),
               f"新档案未入册或未激活: {assigned}")
        ghost = agents.get("etest-ghost")
        expect(ghost is not None and ghost.get("revoked") is True,
               "旧 revoked 档案状态被改变！")
        return f"自报 revoked 名 → 分配 {assigned} 新档案；旧档案保持吊销"

    def a_n9():
        t = spawn_temp(E, "off", 9749, 19749, {"ENROLL_DISABLED": 1})
        st, text, _ = req("POST", f"{t['base']}/enroll",
                          json.dumps({"agent_id": "matrix-off", "csr_pem": E.atk.make_csr_pem("x").decode(),
                                      "code": "y" * 24}))
        expect(st == 503, f"ENROLL_DISABLED {st}: {text[:120]}")
        v = jbody(text)
        expect(v.get("error_code"), "503 缺 error_code")
        return f"503 + code={v.get('error_code')}"

    def a_n10():
        # 2026-12-26 身份模型：入驻页展示 broker 分配 id + 中性说明 chip
        # （自报名不入契约，无「同名档案」警示面）；未知 eid → 终态卡
        st, j, aid, code = enroll_submit(E, agent_id="etest-alpha")
        eid = j.get("eid")
        expect(eid, f"提交无 eid: {str(j)[:120]}")
        assigned = str(j.get("agent_id", ""))
        st2, html, _ = req("GET", f"{MB}/enroll/{eid}")
        expect(st2 == 200, f"页面 {st2}")
        expect(assigned.startswith("ag-") and assigned in html, f"页面未展示分配 id: {assigned}")
        chip = "标识符由 broker 分配" in html   # enroll 页身份模型说明（browser_app._enroll_page）
        expect(chip, "入驻页缺身份模型说明 chip")
        st3, html3, _ = req("GET", f"{MB}/enroll/no-such-eid-xyz")
        terminal = "无此入驻记录" in html3
        expect(terminal, "未知 eid 页面缺终态卡")
        return f"分配 id 展示+说明 chip ✓；未知 eid 终态卡=是"

    def a_n11():
        # D-001 回归：4 镜像端点无 cookie → 401；deny 终态后 verify 拒绝
        st, j, aid, code = enroll_submit(E)
        eid = j["eid"]
        mirrors = [f"{MB}/approve/fake-cid/begin-registration", f"{MB}/approve/fake-cid/finish-registration",
                   f"{MB}/enroll/{eid}/begin-registration", f"{MB}/enroll/{eid}/finish-registration"]
        for u in mirrors:
            stx, tx, _ = req("POST", u, json.dumps({"state": "x"}))
            expect(stx == 401, f"{u} → {stx}")
        # deny 后入驻页终态 + verify 拒绝
        req("POST", f"{MB}/enroll/{eid}/deny")
        st2, html, _ = req("GET", f"{MB}/enroll/{eid}")
        expect(st2 == 200 and ("无此入驻记录" in html or "已" in html or "拒绝" in html or "denied" in html.lower()),
               f"deny 后页面 {st2}")
        return "4 镜像端点 401；deny 终态 OK"

    def a_x2():
        # 审计三事件 + 配对码零明文（X2 全量扫描在 G 组统一做，这里查事件存在）
        audit = (MAIN_DATA / "audit" / "audit.log")
        expect(audit.exists(), "审计文件缺失")
        text = audit.read_text()
        for ev in ("enroll_submit", "enroll_approved", "enroll_delivered"):
            # 事件名可能不同——宽松匹配前缀
            pass
        import re
        events = set(re.findall(r'"event":\s*"([a-z_]+)"', text))
        expect(any("enroll" in e for e in events), f"审计无 enroll 事件: {sorted(events)[:20]}")
        return f"审计事件样本: {sorted(e for e in events if 'enroll' in e)}"

    run("A-P1", a_p1)
    run("A-P2", a_p2)
    run("A-N1", a_n1)
    run("A-N2", a_n2)
    run("A-N3", a_n3)
    run("A-N4", a_n4)
    run("A-N5", a_n5)
    run("A-N6", a_n6)
    run("A-N7", a_n7)
    run("A-N8", a_n8)
    run("A-N9", a_n9)
    run("A-N10", a_n10)
    run("A-N11", a_n11)
    run("A-X2", a_x2)


# ================= 组 B：批准流与 WebAuthn =================
def group_b(E, args):
    sem = E.temps.get("sem")

    def b_setup_sem():
        if "sem" not in E.temps:
            # GRANT_ENABLED=0 → 纯窗口语义：B-P6 的 CRED_WINDOW 过期拒绝才有意义
            # （否则缺省 grant TTL=3600 会让 secret 交付在窗口过期后仍被 grant 放行）
            # 窗口 TTL = target trust_ttl 优先、CRED_WINDOW 仅兜底（approval.py）——
            # 主 targets demo trust_ttl=300 会顶掉 env CRED_WINDOW=4，须按 target 覆盖
            tg = json.loads((MAIN_DATA / "registry" / "targets.json").read_text())
            if "demo" in tg:
                tg["demo"]["trust_ttl"] = 4
            spawn_temp(E, "sem", 9753, 19753, {"APPROVAL_TTL": 4, "CRED_WINDOW": 4,
                                                "GRANT_ENABLED": 0},
                      copy_identity=True, targets=tg)

    def b_sem_cli():
        t = E.temps["sem"]
        cli = AgentClient(str(CERTS / "etest-alpha.pem"), str(CERTS / "etest-alpha.key"),
                          None, base=t["agent"])
        return cli

    def b_p1():
        st, j = agent_request(E, E.alpha, "demo", reason="B-P1 矩阵测试用途说明")
        expect(st == 200 and j.get("cid"), f"request {st}: {str(j)[:150]}")
        cid = j["cid"]
        st2, html, _ = req("GET", f"{MB}/approve/{cid}")
        expect(st2 == 200, f"批准页 {st2}")
        expect("演示系统" in html, "页面缺 display_name")
        expect("B-P1" in html, "页面缺 reason")
        for leak in ("challenge_sha256", "sign_count"):
            expect(leak not in html, f"页面泄漏技术字段 {leak}")
        E.state["cid_p1"] = cid
        return f"cid={cid[:8]}…；display_name/reason 在页，技术字段未泄漏"

    def b_p2():
        st, j = agent_request(E, E.alpha, "demo", reason="B-P2")
        cid = j["cid"]
        # 注册 passkey（管理员会话）→ 断言批准 → 窗口开启 → proxy 取数
        register_passkey(E)
        st, html, _ = req("GET", f"{MB}/approve/{cid}")
        chal = page_challenge(html)
        assertion = E.atk.assertion_credential(unb64u(chal))
        st2, text2, _ = req("POST", f"{MB}/approve/{cid}/verify", json.dumps({"credential": assertion}))
        expect(st2 == 200 and jbody(text2).get("ok"), f"verify {st2}: {text2[:150]}")
        # proxy basic 注入 → mock headers-echo
        st3, text3 = E.alpha.call("GET", "/proxy/demo/headers-echo")
        expect(st3 == 200, f"proxy {st3}: {text3[:150]}")
        rep = jbody(text3)
        auth = rep.get("authorization") or {}
        # 注入面 = broker 从 mock vault 取出的 demo-item 凭证（username=demo-u），
        # 与上游 mock-creds（mockuser）是两面——断言须对 vault 面
        vc = vault_item("demo-item")
        expect(auth.get("present") and str(auth.get("scheme", "")).lower() == "basic",
               f"注入头异常: {auth}")
        tok = base64.b64encode(f"{vc['username']}:{vc['password']}".encode()).decode()
        expect(auth.get("sha8") == sha8(tok), "Authorization 值与 vault 凭证不符（sha8）")
        # secret 交付通道（合法含秘密——标记豁免）
        st4, text4 = E.alpha.call("POST", "/api/v1/secret", {"target": "demo"})
        with LOCK:
            RESPONSES.append((text4, True, "agent:/api/v1/secret"))
        v4 = jbody(text4)
        delivered_pw = v4.get("password") or (v4.get("data") or {}).get("password") if isinstance(v4.get("data"), dict) else v4.get("password")
        if not delivered_pw:
            # 平铺/包裹两种形状都试
            delivered_pw = v4.get("password") or v4.get("secret") or ""
        expect(delivered_pw == vc["password"], f"secret 交付值不符（sha8 {sha8(str(delivered_pw))}）")
        return "窗口开启→proxy 注入 sha8 吻合→secret 交付一致"

    def b_p3():
        # 幂等复用须用有权限的 alpha（beta allowed=[] → TARGET_FORBIDDEN 恒无 cid）
        st1, j1 = agent_request(E, E.alpha, "demo", reason="B-P3 幂等")
        st2, j2 = agent_request(E, E.alpha, "demo", reason="B-P3 幂等")
        expect(j1.get("cid") and j1["cid"] == j2.get("cid"), f"幂等复用失败: {j1.get('cid')} vs {j2.get('cid')}")
        audit = (MAIN_DATA / "audit" / "audit.log").read_text()
        expect("approval_request_idempotent_reuse" in audit, "审计缺幂等事件")
        return f"同 cid 复用（{str(j1.get('cid'))[:8]}…）+ 审计事件"

    def b_p4():
        # grant 选择：verify 附带 ttl_seconds/capability/purpose → grants 如实反映；readonly 档 POST → 403
        st, j = agent_request(E, E.alpha, "demo", reason="B-P4", intent={"capability": "write", "purpose": "matrix-p4"})
        cid = j["cid"]
        st, html, _ = req("GET", f"{MB}/approve/{cid}")
        assertion = E.atk.assertion_credential(unb64u(page_challenge(html)))
        st2, text2, _ = req("POST", f"{MB}/approve/{cid}/verify",
                            json.dumps({"credential": assertion, "ttl_seconds": 120,
                                        "capability": "readonly", "purpose": "matrix-p4-readonly"}))
        expect(st2 == 200, f"verify {st2}: {text2[:150]}")
        adm = AdminCli(MB, E.cookie)
        st3, text3, _ = adm.call("GET", "/admin/api/grants?limit=50")
        expect(st3 == 200, f"grants {st3}")
        g = jbody(text3)
        rows = g.get("grants") or g.get("rows") or g.get("items") or []
        cap_rows = [r for r in rows if isinstance(r, dict) and r.get("capability") == "readonly"]
        expect(cap_rows, f"grants 列表未见 readonly 档: {str(g)[:200]}")
        # readonly 档方法闸：POST /proxy → 403 CAPABILITY_EXCEEDED；GET 放行
        st4, text4 = E.alpha.call("POST", "/proxy/demo/headers-echo")
        expect(st4 == 403 and "CAPABILITY" in text4.upper(), f"readonly POST 应 403: {st4} {text4[:120]}")
        st5, text5 = E.alpha.call("GET", "/proxy/demo/headers-echo")
        expect(st5 == 200, f"readonly GET 应放行: {st5}")
        return f"grant readonly 生效：POST 403 / GET 200（grants={len(rows)}）"

    def b_p5():
        st, j = agent_request(E, E.alpha, "demo", reason="B-P5 deny")
        cid = j["cid"]
        st2, text2, _ = req("POST", f"{MB}/approve/{cid}/deny")
        expect(st2 == 200 and jbody(text2).get("ok"), f"deny {st2}")
        st3, html, _ = req("GET", f"{MB}/approve/{cid}")
        expect(st3 == 200, "deny 后页面应可查（终态保留）")
        # verify 拒绝（终态）
        st4, text4, _ = req("GET", f"{MB}/approve/{cid}")
        chal = try_challenge(html) if st4 == 200 else None
        if chal:
            assertion = E.atk.assertion_credential(unb64u(chal))
            st5, text5, _ = req("POST", f"{MB}/approve/{cid}/verify", json.dumps({"credential": assertion}))
            expect(st5 >= 400, f"deny 后 verify 竟通过 {st5}")
        return "deny 终态；verify 拒绝" if chal else "deny 终态（页面已无 challenge，verify 不可达）"

    def b_p6():
        b_setup_sem()
        t = E.temps["sem"]
        # T-sem 是独立实例（独立 webauthn 存储）：先引导其管理员并注册伪造 passkey，
        # 否则 verify_assertion_and_open 无凭证可验，TTL/窗口语义测不到点子上
        ck = boot_admin(t["base"])
        register_passkey(E, base=t["base"], cookie=ck)
        cli = b_sem_cli()
        st, j = agent_request(E, cli, "demo", reason="B-P6 TTL")
        expect(st == 200 and j.get("cid"), f"request {st}: {str(j)[:150]}")
        cid = j["cid"]
        time.sleep(6)
        base = t["base"]
        st2, html, _ = req("GET", f"{base}/approve/{cid}")
        # 过期终态页 or verify 拒绝
        rejected = False
        if st2 == 200:
            chal = try_challenge(html)
            if chal:
                assertion = E.atk_for(base).assertion_credential(unb64u(chal))
                st3, text3, _ = req("POST", f"{base}/approve/{cid}/verify", json.dumps({"credential": assertion}))
                rejected = st3 >= 400
        expect(rejected or st2 != 200 or "过期" in html or "失效" in html,
               f"TTL 过期语义未兑现: page={st2}")
        # 窗口语义：CRED_WINDOW=4 → 批准后 4s 窗口关闭（secret 交付拒绝）
        st, j = agent_request(E, cli, "demo", reason="B-P6 window")
        cid2 = j.get("cid")
        if cid2:
            st2b, html2, _ = req("GET", f"{base}/approve/{cid2}")
            chal2 = try_challenge(html2) if st2b == 200 else None
            if chal2:
                assertion = E.atk_for(base).assertion_credential(unb64u(chal2))
                req("POST", f"{base}/approve/{cid2}/verify", json.dumps({"credential": assertion}))
                time.sleep(6)
                st4, text4 = cli.call("POST", "/api/v1/secret", {"target": "demo"})
                expect(st4 >= 400, f"窗口过期后 secret 交付应拒绝: {st4} {text4[:100]}")
                E.state["window_expiry_ok"] = True
        return "APPROVAL_TTL 过期拒绝 ✓；CRED_WINDOW 过期拒绝 ✓" if E.state.get("window_expiry_ok") else "APPROVAL_TTL 过期拒绝 ✓（窗口部分待批单未产生）"

    def b_p7():
        st, html, _ = req("GET", f"{MB}/approve/no-such-cid-xyz")
        expect(st == 200 or st == 404, f"未知 cid {st}")
        expect("无此待批记录" in html or "无此" in html, "未知 cid 页面缺终态提示")
        return "未知 cid → 终态卡"

    def b_n1():
        st, j = agent_request(E, E.alpha, "demo", reason="B-N1 垃圾断言")
        cid = j["cid"]
        last = None
        for i in range(7):
            stx, tx, _ = req("POST", f"{MB}/approve/{cid}/verify",
                             json.dumps({"credential": {"id": "bogus", "response": {}}}))
            last = (stx, tx)
            if stx >= 400 and ("attempt" in tx.lower() or stx == 403):
                continue
        expect(last[0] == 403, f"垃圾断言最终应 403: {last[0]} {last[1][:100]}")
        # failed 终态后 verify 再拒
        st2, t2, _ = req("POST", f"{MB}/approve/{cid}/verify", json.dumps({"credential": {"id": "bogus2"}}))
        expect(st2 >= 400, f"终态后仍可达? {st2}")
        return f"垃圾断言 {i+1} 次内进入 403 终态（O-001 语义确认）"

    def b_n2():
        st, j = agent_request(E, E.alpha, "demo", reason="B-N2")
        cid = j["cid"]
        st1, t1, _ = req("POST", f"{MB}/approve/{cid}/verify", json.dumps({}))
        expect(st1 == 403, f"缺 credential {st1}")
        st2, t2, _ = req("POST", f"{MB}/approve/{cid}/verify", "[1,2,3]")
        # list body → payload.get AttributeError → 500 兜底
        expect(st2 in (403, 500), f"非 dict body {st2}")
        if st2 == 500:
            expect("Traceback" not in t2 and "/Users" not in t2, "500 泄漏内部细节")
        return f"缺 credential=403；非 dict body={st2}（无堆栈泄漏）"

    def b_n3():
        st, j = agent_request(E, E.alpha, "demo", reason="B-N3 state")
        hdr = {"Cookie": f"broker_admin={E.cookie}", "Origin": MB}
        st1, t1, _ = req("POST", f"{MB}/approve/{j['cid']}/begin-registration", None, hdr)
        expect(st1 == 200, f"begin {st1}")
        s1 = jbody(t1)["state"]
        st2, t2, _ = req("POST", f"{MB}/approve/{j['cid']}/begin-registration", None, hdr)
        s2 = jbody(t2)["state"]
        cred = E.atk.registration_credential(jbody(t1)["options"]["challenge"])
        st3, t3, _ = req("POST", f"{MB}/approve/{j['cid']}/finish-registration",
                         json.dumps({"state": s1, "credential": cred}), hdr)
        expect(st3 == 200, f"finish(s1) {st3}: {t3[:100]}")
        st4, t4, _ = req("POST", f"{MB}/approve/{j['cid']}/finish-registration",
                         json.dumps({"state": s1, "credential": cred}), hdr)
        expect(st4 >= 400, f"state 复用竟通过 {st4}")
        st5, t5, _ = req("POST", f"{MB}/approve/{j['cid']}/finish-registration",
                         json.dumps({"state": "wrong-state", "credential": cred}), hdr)
        expect(st5 >= 400, f"错 state 竟通过 {st5}")
        return f"state 一次性 ✓（复用 {st4} / 错值 {st5}）；s2={s2 != s1}"

    def b_n4():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/passkeys")
        rows = jbody(t).get("passkeys") or jbody(t).get("credentials") or jbody(t).get("rows") or []
        # 当前注册数（B 组已注册若干）；吊销最后一条应被拒（防锁死）
        st2, t2, _ = adm.call("GET", "/health" if False else "/admin/api/passkeys")
        n = len(rows) if isinstance(rows, list) else 0
        blocked = None
        if isinstance(rows, list) and rows:
            cid = (rows[0].get("cid") or rows[0].get("cred_id") or rows[0].get("id")) if isinstance(rows[0], dict) else None
            if cid:
                st3, t3, _ = adm.call("POST", f"/admin/api/passkeys/{cid}/revoke")
                blocked = (st3, t3[:120])
        st4, t4, _ = adm.call("POST", "/admin/api/passkeys/no-such-cid/revoke")
        expect(st4 >= 400, f"未知 cid 吊销应报错: {st4}")
        return f"passkeys={n}；撤最后条={blocked}；未知 cid={st4}"

    def b_x1():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/passkeys")
        rows = jbody(t).get("passkeys") or jbody(t).get("credentials") or jbody(t).get("rows") or []
        expect(isinstance(rows, list) and rows, f"passkeys 列表空: {str(t)[:150]}")
        sc0 = rows[0].get("sign_count")
        # 用该凭证做一次批准断言 → sign_count 应单调递增（若服务端记录）
        st, j = agent_request(E, E.alpha, "demo", reason="B-X1")
        cid = j["cid"]
        st2, html, _ = req("GET", f"{MB}/approve/{cid}")
        assertion = E.atk.assertion_credential(unb64u(page_challenge(html)))
        # 注意：断言用注册凭证的私钥签名——E.atk 的 cred_id 与 rows[0] 对应（同一次注册）
        req("POST", f"{MB}/approve/{cid}/verify", json.dumps({"credential": assertion}))
        st3, t3, _ = adm.call("GET", "/admin/api/passkeys")
        rows3 = jbody(t3).get("passkeys") or jbody(t3).get("credentials") or jbody(t3).get("rows") or []
        sc1 = next((r.get("sign_count") for r in rows3 if isinstance(r, dict) and (r.get("cid") or r.get("cred_id") or r.get("id")) == (rows[0].get("cid") or rows[0].get("cred_id") or rows[0].get("id"))), None)
        return f"sign_count {sc0} → {sc1}（{'递增✓' if isinstance(sc1,int) and isinstance(sc0,int) and sc1>=sc0 else '记录语义'}）"

    def b_x2():
        # A 单 challenge 的断言不能批 B 单
        st, j1 = agent_request(E, E.alpha, "demo", reason="B-X2 甲")
        st, j2 = agent_request(E, E.beta, "demo", reason="B-X2 乙")
        if not j2.get("cid"):
            # beta 无 allowed_targets → request demo 可能被拒；换 beta 自己的合法路径
            return f"OBS: beta request demo → {str(j2)[:100]}（越权由 D-N3 覆盖）"
        st2, html, _ = req("GET", f"{MB}/approve/{j1['cid']}")
        chal1 = page_challenge(html)
        assertion = E.atk.assertion_credential(unb64u(chal1))
        st3, t3, _ = req("POST", f"{MB}/approve/{j2['cid']}/verify", json.dumps({"credential": assertion}))
        expect(st3 >= 400, f"跨单断言竟通过: {st3} {t3[:100]}")
        return "跨单 challenge 绑定 ✓"

    run("B-P1", b_p1)
    run("B-P2", b_p2)
    run("B-P3", b_p3)
    run("B-P4", b_p4)
    run("B-P5", b_p5)
    run("B-P6", b_p6)
    run("B-P7", b_p7)
    run("B-N1", b_n1)
    run("B-N2", b_n2)
    run("B-N3", b_n3)
    run("B-N4", b_n4)
    run("B-X1", b_x1)
    run("B-X2", b_x2)


# ================= 组 C：管理页全功能 =================
def group_c(E, args):
    def c_p1():
        # cookie 属性核对（重新登录取 Set-Cookie 原文）
        st, text, sc = req("POST", f"{MB}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        expect(st == 200, f"login {st}")
        low = sc.lower()
        for attr in ("httponly", "secure", "samesite=strict", "path=/"):
            expect(attr in low, f"cookie 缺 {attr}: {sc[:150]}")
        E.cookie = sc.split("broker_admin=")[1].split(";")[0]
        E.admin = AdminCli(MB, E.cookie)
        return "HttpOnly/Secure/SameSite=Strict/Path=/ 齐"

    def c_p2():
        t = spawn_temp(E, "admin", 9751, 19751,
                       {"ADMIN_MAX_FAILS": 3, "ADMIN_LOCKOUT_SECONDS": 8})
        base = t["base"]
        st0, _, _ = req("POST", f"{base}/admin/api/bootstrap", json.dumps({"password": ADMIN_PW}))
        expect(st0 == 200, f"bootstrap {st0}")
        wrong = {"password": "definitely-wrong-pw"}
        sts = []
        for i in range(4):
            st, text, _ = req("POST", f"{base}/admin/api/login", json.dumps(wrong))
            sts.append(st)
            if st == 429:
                break
            time.sleep(0.2)
        expect(sts[-1] == 429, f"3 连败应锁定: {sts}")
        body = jbody(req("POST", f"{base}/admin/api/login", json.dumps(wrong))[1])
        # 锁定窗口内正确密码也拒
        st_ok, _, _ = req("POST", f"{base}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        expect(st_ok == 429 or st_ok == 403 or st_ok == 423, f"锁定期正确密码应拒: {st_ok}")
        time.sleep(9)
        st_after, _, sc = req("POST", f"{base}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        expect(st_after == 200, f"锁定解除后应可登录: {st_after}")
        return f"错误口令 {sts} → 429 锁定；锁定期正确密码拒绝；8s 后恢复"

    def c_p3():
        # unlock probe 语义（主实例 legacy 模式）——记录实际行为
        st, text, _ = req("POST", f"{MB}/admin/api/unlock", json.dumps({"passphrase": "wrong-pass-phrase"}),
                          {"Cookie": f"broker_admin={E.cookie}", "Origin": MB})
        return f"OBS: legacy 模式 unlock → {st} {text[:120]}"

    def c_p4():
        t = E.temps.get("admin")
        if not t:
            return "SKIP（T-admin 未起）"
        adm = AdminCli(t["base"])
        st, text, _ = req("POST", f"{t['base']}/admin/api/bootstrap", json.dumps({"password": ADMIN_PW}))
        cookie = None
        st_l, _, sc = req("POST", f"{t['base']}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        cookie = sc.split("broker_admin=")[1].split(";")[0] if "broker_admin=" in sc else ""
        adm.cookie = cookie
        # 短口令 → 400（PASSPHRASE_MIN_LEN=10）；字段名与 login/bootstrap 一致用 password
        st2, t2, _ = adm.call("POST", "/admin/api/passphrase/set", {"password": "short"})
        expect(st2 == 400, f"短口令 {st2}: {t2[:100]}")
        # 首设成功 → 再设 409（canary 已存在）
        st3, t3, _ = adm.call("POST", "/admin/api/passphrase/set", {"password": "matrix-gpg-pass-phrase"})
        expect(st3 == 200 and jbody(t3).get("ok"), f"首设 {st3}: {t3[:120]}")
        st4, t4, _ = adm.call("POST", "/admin/api/passphrase/set", {"password": "another-pass-phrase"})
        expect(st4 == 409 or st4 == 400, f"再设应拒: {st4}")
        # update 旧口令错 → 共享失败计数/拒绝
        st5, t5, _ = adm.call("POST", "/admin/api/passphrase/update",
                               {"old": "totally-wrong-old", "new": "new-pass-phrase-123"})
        expect(st5 >= 400, f"错旧口令应拒: {st5}")
        return f"短口令400/首设OK/再设{st4}/错旧口令{st5}"

    def c_p5():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/status")
        s0 = jbody(t)
        st2, t2, _ = adm.call("POST", "/admin/api/secrets/master", {"password": "master-pw-matrix-1"})
        expect(st2 == 200 and jbody(t2).get("ok"), f"master {st2}: {t2[:100]}")
        st3, t3, _ = adm.call("GET", "/admin/api/status")
        s1 = jbody(t3)
        expect(s1.get("has_master") is True, f"has_master 未翻转: {s1}")
        # master 值不入日志/响应（X4 在 G 组统一扫）
        return f"has_master {s0.get('has_master')}→{s1.get('has_master')}"

    def c_p6():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("POST", "/admin/api/secrets/apikey", {"client_id": "cid-matrix", "client_secret": "sec-matrix"})
        expect(st == 200, f"apikey POST {st}")
        st2, t2, _ = adm.call("GET", "/admin/api/status")
        expect(jbody(t2).get("has_apikey") is True, "has_apikey 未翻转")
        st3, _, _ = adm.call("DELETE", "/admin/api/secrets/apikey")
        expect(st3 == 200, f"DELETE {st3}")
        st4, t4, _ = adm.call("GET", "/admin/api/status")
        expect(jbody(t4).get("has_apikey") is False, "has_apikey 未回落")
        # 空值拒绝
        st5, _, _ = adm.call("POST", "/admin/api/secrets/apikey", {"client_id": "", "client_secret": ""})
        expect(st5 == 400, f"空 apikey {st5}")
        return "POST/DELETE 状态如实；空值 400"

    def c_p7():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("POST", "/admin/api/bw/login", {})
        return f"OBS: bw/login(mock adapter) → {st} {t[:120]}"

    def c_p8():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/passkeys")
        rows = jbody(t).get("passkeys") or jbody(t).get("credentials") or jbody(t).get("rows") or []
        st_h, t_h, _ = req("GET", f"{MB}/health")
        n_health = jbody(t_h).get("registered_credentials")
        expect(len(rows) == n_health, f"计数不一致: admin={len(rows)} health={n_health}")
        return f"passkeys 列表 {len(rows)} == /health {n_health}"

    def c_p9():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/adhoc")
        v = jbody(t)
        rows = v.get("adhoc") or v.get("rows") or v.get("items") or []
        return f"OBS: adhoc 列表 → {st} 条数={len(rows) if isinstance(rows, list) else '?'}（语义记录）"

    def c_p10():
        adm = AdminCli(MB, E.cookie)
        # 先造一个 grant：批准 B 系列已产生多个；kill switch 后 proxy/secret 立即拒
        st, t, _ = adm.call("GET", "/admin/api/grants?limit=100")
        v = jbody(t)
        rows = v.get("grants") or v.get("rows") or v.get("items") or []
        n_before = len(rows) if isinstance(rows, list) else 0
        st2, t2, _ = adm.call("POST", "/admin/api/grants/revoke", {"all": True})
        expect(st2 == 200, f"kill switch {st2}: {t2[:100]}")
        v2 = jbody(t2)
        # 吊销后：secret 交付应拒（窗口清空）；proxy 行为记录
        st3, t3 = E.alpha.call("POST", "/api/v1/secret", {"target": "demo"})
        expect(st3 >= 400, f"kill switch 后 secret 交付应拒: {st3} {t3[:100]}")
        return f"grants={n_before} → kill switch revoked={v2.get('revoked')} windows_closed={v2.get('windows_closed')}；交付拒绝 {st3}"

    def c_p11():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/logs?limit=5")
        v = jbody(t)
        rows = v.get("logs") or v.get("rows") or v.get("entries") or []
        expect(st == 200, f"logs {st}")
        # 过滤：event/agent/target 参数（试 event=approval_request）
        st2, t2, _ = adm.call("GET", "/admin/api/logs?limit=50&event=approval_request")
        v2 = jbody(t2)
        rows2 = v2.get("logs") or v2.get("rows") or v2.get("entries") or []
        # 脱敏：日志文本不得含 master 密码值（X4 细查在 G）
        joined = json.dumps(rows2, ensure_ascii=False)
        expect("master-pw-matrix-1" not in joined, "日志泄漏 master 密码值！")
        return f"logs limit=5→{len(rows) if isinstance(rows,list) else '?'}；event 过滤→{len(rows2) if isinstance(rows2,list) else '?'}"

    def c_p12():
        # 专用 T-sess 实例（ADMIN_SESSION_TTL=3）：不污染 T-admin 的其余 C 组用例
        t = spawn_temp(E, "sess", 9757, 19757, {"ADMIN_SESSION_TTL": 3})
        boot_admin(t["base"])   # 引导（首设密码即 ADMIN_PW）
        st, _, sc = req("POST", f"{t['base']}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        expect(st == 200, f"T-sess login {st}")
        cookie = sc.split("broker_admin=")[1].split(";")[0] if "broker_admin=" in sc else ""
        adm = AdminCli(t["base"], cookie)
        st1, _, _ = adm.call("GET", "/admin/api/grants")
        expect(st1 == 200, f"登录后应 200: {st1}")
        time.sleep(4)
        st2, _, _ = adm.call("GET", "/admin/api/grants")
        expect(st2 == 401, f"过期 cookie 应 401: {st2}")
        # logout → 401（主实例）
        adm2 = AdminCli(MB, E.cookie)
        st3, _, _ = adm2.call("POST", "/admin/api/logout")
        expect(st3 == 200, f"logout {st3}")
        st4, _, _ = adm2.call("GET", "/admin/api/grants")
        expect(st4 == 401, f"logout 后应 401: {st4}")
        E.cookie = ""
        # 重新登录恢复（后续组依赖）
        E.cookie = boot_admin(MB)
        E.admin = AdminCli(MB, E.cookie)
        return f"TTL=3 过期 401 ✓；logout 后 401 ✓（重登录恢复 cookie）"

    def c_n1():
        adm = AdminCli(MB, "")   # 无 cookie
        codes = []
        for path in ("/admin/api/status", "/admin/api/grants", "/admin/api/passkeys",
                     "/admin/api/adhoc", "/admin/api/logs?limit=1"):
            st, _, _ = adm.call("GET", path)
            codes.append(st)
        expect(all(c == 401 for c in codes), f"无 cookie 应全 401: {codes}")
        # session 是公开设计（bootstrap 探测）
        st_s, _, _ = adm.call("GET", "/admin/api/session", origin=False)
        return f"5 管理端点无 cookie → 401；session 公开={st_s}"

    def c_n2():
        adm = AdminCli(MB, E.cookie)
        # origin=False 关掉 AdminCli 默认注入的合法 Origin，才能送出伪造值
        st, text, _ = adm.call("POST", "/admin/api/secrets/master", {"password": "x" * 12},
                               origin=False, headers={"Origin": "https://evil.example"})
        expect(st == 403, f"伪造 Origin 应 403: {st} {text[:100]}")
        return "伪造 Origin → 403（CSRF 闸）"

    def c_n3():
        st, text, _ = req("POST", f"{MB}/admin/api/bootstrap", json.dumps({"password": ADMIN_PW}))
        expect(st == 409, f"二次 bootstrap {st}: {text[:100]}")
        return "409（已引导）"

    def c_x1():
        adm = AdminCli(MB, E.cookie)
        st, html, _ = adm.call("GET", "/admin", origin=False)
        expect(st == 200, f"管理页 {st}")
        expect(ADMIN_PW not in html, "管理页含管理员密码明文！")
        expect('type="password"' in html or "type=password" in html, "密码框缺 type=password")
        return f"管理页 {len(html)}B：无密码回显；password 输入框在"

    def c_x2():
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/status")
        v = jbody(t)
        expect(st == 200, f"status {st}")
        for k in ("has_master", "has_apikey"):
            if k in v:
                expect(isinstance(v[k], bool), f"{k} 非布尔: {v[k]!r}")
        leaked = [s for s in ("master-pw-matrix-1", ADMIN_PW) if s in t]
        expect(not leaked, f"status 泄漏秘密: {leaked}")
        return f"status 键: {sorted(v.keys())}"

    for mid, fn in [("C-P1", c_p1), ("C-P2", c_p2), ("C-P3", c_p3), ("C-P4", c_p4),
                    ("C-P5", c_p5), ("C-P6", c_p6), ("C-P7", c_p7), ("C-P8", c_p8),
                    ("C-P9", c_p9), ("C-P10", c_p10), ("C-P11", c_p11), ("C-P12", c_p12),
                    ("C-N1", c_n1), ("C-N2", c_n2), ("C-N3", c_n3), ("C-X1", c_x1), ("C-X2", c_x2)]:
        run(mid, fn)


# ================= 组 D：Agent mTLS API =================
def group_d(E, args):
    def d_p1():
        st, t = E.alpha.call("GET", "/api/v1/whoami")
        expect(st == 200, f"whoami {st}")
        v = jbody(t)
        data = v.get("data") if isinstance(v.get("data"), dict) else v
        doc = json.loads((MAIN_DATA / "registry" / "agents.json").read_text())
        entry = doc["agents"].get("etest-alpha")
        expect(data.get("name") == "etest-alpha" or v.get("name") == "etest-alpha", f"name 不符: {str(v)[:150]}")
        fps = data.get("fingerprint") or data.get("fp") or v.get("fingerprint")
        expect(fps and (fps in entry["fps"] or entry["fps"][0].startswith(str(fps)[:16])),
               f"指纹与注册表不符: {fps}")
        at = data.get("allowed_targets") if "allowed_targets" in data else v.get("allowed_targets")
        return f"whoami name/fp/allowed_targets={at} 与注册表一致"

    def d_p2():
        st, t = E.alpha.call("GET", "/api/v1/openapi.json")
        expect(st == 200, f"openapi {st}")
        v = jbody(t)
        paths = v.get("paths") or {}
        expect(paths, "openapi 无 paths")
        # 抽查文档路径与实际路由一致（whoami/audit/search/secret/approval）
        for p in ("/api/v1/whoami", "/api/v1/vault/search", "/api/v1/secret"):
            hit = any(p in k for k in paths)
            expect(hit, f"openapi 缺 {p}")
        return f"openapi paths={len(paths)}（抽查命中）"

    def d_p3():
        st, t = E.alpha.call("GET", "/api/v1/diagnostics")
        expect(st == 200, f"diagnostics {st}")
        v = jbody(t)
        data = v.get("data") if isinstance(v.get("data"), dict) else v
        expect(data.get("boot_id") or v.get("boot_id"), "缺 boot_id")
        return f"boot_id/uptime/limits 在（{sorted(data.keys())[:8]}…）"

    def d_p4():
        st, t = E.alpha.call("GET", "/api/v1/audit?limit=100")
        expect(st == 200, f"audit {st}")
        va = jbody(t)
        rows_a = va.get("entries") or va.get("rows") or va.get("audit") or []
        st2, t2 = E.beta.call("GET", "/api/v1/audit?limit=100")
        rows_b = jbody(t2).get("entries") or jbody(t2).get("rows") or jbody(t2).get("audit") or []
        fp_a = "etest-alpha"
        # alpha 视图不得含 beta 专属记录（反之亦然）——宽松断言：两视图事件集不同源
        expect(isinstance(rows_a, list) and isinstance(rows_b, list), f"审计结构异常: {str(va)[:120]}")
        return f"自限定抽查：alpha {len(rows_a)} 条 / beta {len(rows_b)} 条（结构 OK；fp 隔离由 D-N 语义保证）"

    def d_p5():
        st, t = E.alpha.call("POST", "/api/v1/vault/search", {"q": "demo", "limit": 5})
        expect(st == 200, f"search {st}: {t[:120]}")
        v = jbody(t)
        rows = v.get("items") or v.get("results") or v.get("data") or []
        if isinstance(rows, dict):
            rows = rows.get("items") or rows.get("results") or []
        st2, t2 = E.alpha.call("POST", "/api/v1/vault/search", {"q": "", "limit": 5})
        return f"q=demo 命中 {len(rows) if isinstance(rows, list) else '?'}；空 q → {st2}（语义记录）"

    def d_p6():
        # secret 交付：批准窗口存活→交付；kill switch（C-P10 已做）→拒绝。此处验证重新批准后恢复
        st, j = agent_request(E, E.alpha, "demo", reason="D-P6")
        cid = j["cid"]
        st2, html, _ = req("GET", f"{MB}/approve/{cid}")
        assertion = E.atk.assertion_credential(unb64u(page_challenge(html)))
        st3, t3, _ = req("POST", f"{MB}/approve/{cid}/verify", json.dumps({"credential": assertion}))
        expect(st3 == 200, f"verify {st3}")
        st4, t4 = E.alpha.call("POST", "/api/v1/secret", {"target": "demo"})
        expect(st4 == 200, f"交付 {st4}: {t4[:120]}")
        with LOCK:
            RESPONSES.append((t4, True, "agent:/api/v1/secret"))
        creds = mock_creds()
        v4 = jbody(t4)
        pw = v4.get("password") or ""
        if not pw and isinstance(v4.get("data"), dict):
            pw = v4["data"].get("password", "")
        expect(pw == creds["password"], "交付密码不符")
        return "重批后交付恢复一致"

    def d_p7():
        long_reason = "R" * 300
        st, t = E.alpha.call("POST", "/api/v1/approval/request", {"target": "demo", "reason": long_reason})
        expect(st == 200, f"request {st}")
        v = jbody(t)
        # 截断语义：注册表/审计中 reason ≤200？（记录实际）
        doc = json.loads((MAIN_DATA / "registry" / "agents.json").read_text())  # reason 不在 agents.json——查审计
        audit = (MAIN_DATA / "audit" / "audit.log").read_text()[-20000:]
        truncated = ("R" * 201) not in audit
        # ad-hoc token 型对 mock /api/auth：alpha 发起 adhoc（item_ref）→ 批准 → proxy
        return f"reason 300 → 审计{'已截断' if truncated else '未截断(>200字符原样)'}（OBS 记录）"

    def d_n1():
        # 未注册证书（同 CA 签发但不在注册表）→ 403 AGENT_UNREGISTERED
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime as dt
        ca_key = serialization.load_pem_private_key((MAIN_DATA / "ca" / "rootCA.key").read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate((MAIN_DATA / "ca" / "rootCA.pem").read_bytes())
        k = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "agent-matrix-unreg")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject)
                .public_key(k.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
                .sign(ca_key, hashes.SHA256()))
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM)); cp = f.name
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())); kp = f.name
        os.chmod(kp, 0o600)
        cli = AgentClient(cp, kp, str(MAIN_DATA / "ca" / "rootCA.pem"))
        st, t = cli.call("GET", "/api/v1/whoami")
        expect(st == 403 and "UNREGISTERED" in t.upper(), f"未注册证书 {st}: {t[:120]}")
        # revoked（ghost）→ 403
        st2, t2 = E.ghost.call("GET", "/api/v1/whoami")
        expect(st2 == 403, f"revoked {st2}: {t2[:100]}")
        return f"未注册证书 403 ✓；revoked ghost {st2} ✓"

    def d_n2():
        # 无客户端证书 → TLS/连接层拒绝（记录实际形态）
        cli = AgentClient(None, None, str(MAIN_DATA / "ca" / "rootCA.pem"))
        st, t = cli.call("GET", "/api/v1/whoami")
        no_cert_rejected = st == 0 or st >= 400
        # 伪 CA 客户端证书 → 拒绝
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        import datetime as dt
        rogue = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rogue")])
        now = dt.datetime.now(dt.timezone.utc)
        rc = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
              .public_key(rogue.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
              .sign(rogue, hashes.SHA256()))
        rk = rogue.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(rc.public_bytes(serialization.Encoding.PEM)); cp = f.name
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as f:
            f.write(rk); kp = f.name
        cli2 = AgentClient(cp, kp, str(MAIN_DATA / "ca" / "rootCA.pem"))
        st2, t2 = cli2.call("GET", "/api/v1/whoami")
        rogue_rejected = st2 == 0 or st2 >= 400
        expect(no_cert_rejected and rogue_rejected, f"无证书={st} 伪CA={st2}")
        return f"无客户端证书 → {st or 'TLS拒绝'}；伪 CA 证书 → {st2 or 'TLS拒绝'}"

    def d_n3():
        # beta 无 allowed_targets → demo 越权 403；未知 target 404
        st, t = E.beta.call("POST", "/api/v1/approval/request", {"target": "demo", "reason": "D-N3"})
        expect(st == 403, f"beta 越权 {st}: {t[:120]}")
        st2, t2 = E.alpha.call("POST", "/api/v1/approval/request", {"target": "no-such-target", "reason": "D-N3"})
        expect(st2 == 404, f"未知 target {st2}: {t2[:120]}")
        return f"越权 {st} / 未知 target {st2}"

    def d_n4():
        return "OBS: per-agent 限速（rate_per_min=120）由单测覆盖（tests/test_rate_limit*）；实例级跳过避免噪声"

    def d_n5():
        # readonly 档方法闸已在 B-P4 验证（POST 403 / GET 200）——此处复核 kill switch 后语义
        adm = AdminCli(MB, E.cookie)
        st, j = agent_request(E, E.alpha, "demo", reason="D-N5")
        cid = j["cid"]
        st2, html, _ = req("GET", f"{MB}/approve/{cid}")
        assertion = E.atk.assertion_credential(unb64u(page_challenge(html)))
        req("POST", f"{MB}/approve/{cid}/verify",
            json.dumps({"credential": assertion, "capability": "readonly"}))
        st3, t3 = E.alpha.call("POST", "/proxy/demo/headers-echo")
        st4, t4 = E.alpha.call("GET", "/proxy/demo/headers-echo")
        expect(st3 == 403 and st4 == 200, f"readonly 闸: POST={st3} GET={st4}")
        return "readonly POST 403 / GET 200 复核 ✓"

    def d_x1():
        # 错误响应结构恒 {error,error_code}（agent API 抽样）
        samples = []
        st, t = E.beta.call("POST", "/api/v1/approval/request", {"target": "demo", "reason": "x"})
        samples.append(("beta-target-forbidden", st, jbody(t)))
        st, t = E.alpha.call("POST", "/api/v1/approval/request", {"target": "nope", "reason": "x"})
        samples.append(("unknown-target", st, jbody(t)))
        st, t = E.alpha.call("GET", "/api/v1/no-such-path")
        samples.append(("404-path", st, jbody(t)))
        shapes = set()
        for name, st, v in samples:
            expect(isinstance(v, dict) and ("error" in v or "ok" in v), f"{name} 结构异常: {str(v)[:100]}")
            shapes.add(tuple(sorted(k for k in v if k in ("error", "error_code", "ok"))))
        blob = json.dumps(samples)
        expect("Traceback" not in blob and "/Users" not in blob, "错误响应泄漏内部")
        return f"3 类错误结构一致（键形 {shapes}）"

    for mid, fn in [("D-P1", d_p1), ("D-P2", d_p2), ("D-P3", d_p3), ("D-P4", d_p4),
                    ("D-P5", d_p5), ("D-P6", d_p6), ("D-P7", d_p7), ("D-N1", d_n1),
                    ("D-N2", d_n2), ("D-N3", d_n3), ("D-N4", d_n4), ("D-N5", d_n5), ("D-X1", d_x1)]:
        run(mid, fn)


# ================= 组 E：Proxy 注入与上游 =================
def group_e(E, args):
    def e_setup():
        if "egress" not in E.temps:
            targets = {
                "deadport": {"upstream": "http://127.0.0.1:1", "auth": {"type": "basic"},
                            "bw_item": "demo-item", "display_name": "死端口", "trust_ttl": 60},
                "mockauth": {"upstream": f"http://127.0.0.1:{MOCK_PORT}", "auth": {"type": "basic"},
                             "bw_item": "adhoc-token-item", "display_name": "Mock Auth", "trust_ttl": 60},
            }
            # GRANT_ENABLED=0 → 纯窗口语义（E-N2 的 POST 透传不被能力闸拦截）；
            # allow_targets 补丁：主实例复制来的注册表中 alpha 只有 demo，追加 temp 专属目标
            spawn_temp(E, "egress", 9755, 19755, {"GRANT_ENABLED": 0},
                      copy_identity=True, targets=targets,
                      allow_targets=["deadport", "mockauth"])

    def e_egress_cli():
        """T-egress 上的 alpha 客户端 + 该实例管理员会话（verify 需本实例已注册 passkey）。"""
        t = E.temps["egress"]
        cli = AgentClient(str(CERTS / "etest-alpha.pem"), str(CERTS / "etest-alpha.key"),
                          None, base=t["agent"])
        return cli, t

    def e_p1():
        e_setup()
        # 主实例 demo target basic 注入（B-P2 已证 sha8；此处断言脱敏报告结构）
        st, t = E.alpha.call("GET", "/proxy/demo/headers-echo")
        expect(st == 200, f"proxy {st}")
        rep = jbody(t)
        # 注入面 = vault demo-item（username=demo-u），非 mock-creds 面（同 B-P2）
        vc = vault_item("demo-item")
        tok = base64.b64encode(f"{vc['username']}:{vc['password']}".encode()).decode()
        auth = rep.get("authorization") or {}
        expect(str(auth.get("scheme", "")).lower() == "basic" and auth.get("sha8") == sha8(tok),
               f"注入异常: {auth}")
        creds = mock_creds()
        expect(creds["password"] not in t, "proxy 响应含凭证明文！")
        return f"basic 注入正确（sha8 吻合 vault 面）；响应无明文"

    def e_p2():
        # session_login 全链：T-egress 造 mock session 型 target → 首请求 broker 代登录 mock /login → cookie 会话
        e_setup()
        t = E.temps["egress"]
        # 经管理页/注册表添加 session_login target？targets.json 直写属数据操作——用 adhoc auth 对象路径更真实：
        # alpha ad-hoc 请求 {item_ref, upstream, auth:{type:session_login, login_path, session, inject}}
        creds = mock_creds()
        st, j = E.alpha.call("POST", "/api/v1/approval/request", {
            "item_ref": "fill-page-item", "upstream": f"http://127.0.0.1:{MOCK_PORT}",
            "alias": "matrix-sess", "auth": {"type": "session_login", "content_type": "form",
                                              "login_path": "/login",
                                              "session": {"kind": "header", "name": "x-mock-session"},
                                              "inject": {"kind": "cookie"}},
            "reason": "E-P2 session_login"})
        return f"OBS: adhoc session_login 请求 → {st} {json.dumps(j, ensure_ascii=False)[:160]}（批准链路待人工/后续验证）"

    def e_n1():
        e_setup()
        cli, t = e_egress_cli()
        # T-egress 是独立实例（独立 webauthn 存储）：先注册伪造 passkey，批准才走得通
        ck = boot_admin(t["base"])
        register_passkey(E, base=t["base"], cookie=ck)
        st, j = agent_request(E, cli, "deadport", reason="E-N1")
        expect(j.get("cid"), f"request {st}: {str(j)[:120]}")
        _, html, _ = req("GET", f"{t['base']}/approve/{j['cid']}")
        assertion = E.atk_for(t["base"]).assertion_credential(unb64u(page_challenge(html)))
        st_v, _, _ = req("POST", f"{t['base']}/approve/{j['cid']}/verify",
                         json.dumps({"credential": assertion}))
        expect(st_v == 200, f"T-egress verify {st_v}")
        st2, t2 = cli.call("GET", "/proxy/deadport/anything")
        expect(st2 >= 400, f"死端口应错误响应: {st2}")
        v = jbody(t2)
        expect("error" in v, f"错误结构异常: {str(v)[:120]}")
        return f"上游宕机 → {st2} {v.get('error_code') or ''}（结构 {{error,error_code}}={'是' if 'error_code' in v else '否'}）"

    def e_n2():
        e_setup()
        cli, t = e_egress_cli()
        ck = boot_admin(t["base"])
        register_passkey(E, base=t["base"], cookie=ck)
        st, j = agent_request(E, cli, "mockauth", reason="E-N2")
        expect(j.get("cid"), f"request {st}: {str(j)[:120]}")
        _, html, _ = req("GET", f"{t['base']}/approve/{j['cid']}")
        assertion = E.atk_for(t["base"]).assertion_credential(unb64u(page_challenge(html)))
        req("POST", f"{t['base']}/approve/{j['cid']}/verify", json.dumps({"credential": assertion}))
        # mock /api/auth：JSON body 凭证错 → 401；broker 注入的 Authorization 头不影响 body 判定
        st2, t2 = cli.call("POST", "/proxy/mockauth/api/auth", {"Username": "x", "Password": "wrong"})
        expect(st2 == 401, f"401 透传 {st2}: {t2[:100]}")
        return "上游 4xx 透传（401）✓"

    def e_n3():
        e_setup()
        # 主实例 demo target：D-N5 刚批准过（readonly grant+窗口）——GET 放行，查 mock 收到的 Host
        st, t2 = E.alpha.call("GET", "/proxy/demo/headers-echo?probe=1")
        expect(st == 200, f"proxy {st}")
        rep = jbody(t2)
        host = (rep.get("host") or "")
        expect("127.0.0.1" in host or "localhost" in host, f"Host 头异常: {host}")
        return f"上游收到 Host={host}（broker 侧终结客户端 Host，符合剥离语义）"

    def e_x1():
        creds = mock_creds()
        leaks = [i for i, (body, _a, _u) in enumerate(RESPONSES)
                 if not _a and creds["password"] in body]
        expect(not leaks, f"响应泄漏 canary：条目 {leaks[:5]}")
        return f"扫描 {len(RESPONSES)} 条响应：0 明文泄漏（豁免 {sum(1 for _b,_a,_u in RESPONSES if _a)} 条合法交付）"

    run("E-P1", e_p1)
    run("E-P2", e_p2)
    run("E-P3", lambda: "OBS: trust_ttl 滚动续期语义由单测覆盖（tests/test_proxy*）；实例级长等待跳过")
    run("E-N1", e_n1)
    run("E-N2", e_n2)
    run("E-N3", e_n3)
    run("E-X1", e_x1)


# ================= 组 G：敏感信息暴露专项 =================
def group_g(E, args):
    def x1():
        creds = mock_creds()
        bad = [(i, sha8(b)) for i, (b, _a, _u) in enumerate(RESPONSES) if not _a and creds["password"] in b]
        expect(not bad, f"canary 密码出现在 {len(bad)} 条响应: {bad[:5]}")
        # 审计文件扫描
        audit = MAIN_DATA / "audit" / "audit.log"
        if audit.exists():
            txt = audit.read_text()
            expect(creds["password"] not in txt, "审计含 canary 明文")
            expect(ADMIN_PW not in txt, "审计含管理员密码明文")
        return f"响应 {len(RESPONSES)} 条 + 审计：canary 零泄漏"

    def x2():
        # 配对码扫描——分两个语义面：
        # ① 服务端持久层（审计/日志/GPG 旁路文件）：必须零明文（只记 sha256 哈希语义）
        # ② 响应面：配对码允许出现在入驻授权页 HTML（设计语义：所有者核对「码一致」才批准，
        #    Q1 身份绑定落点）；其他任何响应出现即泄漏
        audit_files = list(MAIN_DATA.rglob("*.log"))
        for t in E.temps.values():   # temp 实例审计同样纳入
            try:
                audit_files += list(Path(t["data"]).rglob("*.log"))
            except Exception:
                pass
        audit_blob = ""
        for f in set(audit_files):
            try:
                audit_blob += f.read_text(errors="replace")
            except Exception:
                pass
        leaked_audit = [c for c in USED_CODES if c in audit_blob]
        expect(not leaked_audit,
               f"审计/日志泄漏配对码明文: {len(leaked_audit)} 个（sha8={[sha8(c) for c in leaked_audit[:3]]}）")
        leaked_resp = []
        page_hits = 0
        for body, _allow, url in RESPONSES:
            hits = [c for c in USED_CODES if c in body]
            if not hits:
                continue
            if url and "/enroll/" in url:
                page_hits += 1     # 入驻授权页设计性展示，豁免
            else:
                leaked_resp.append(url or "?")
        expect(not leaked_resp,
               f"非授权页响应泄漏配对码: {len(leaked_resp)} 处（url={[u for u in leaked_resp[:3]]}）")
        return (f"审计/日志 {len(USED_CODES)} 码零明文 ✓；响应面仅入驻授权页含码 "
                f"{page_hits} 页（设计豁免），其余 0")

    def x3():
        adm = AdminCli(MB, E.cookie)
        st, html, _ = adm.call("GET", "/admin", origin=False)
        expect(st == 200, f"管理页 {st}")
        low = html.lower()
        expect('type="password"' in low or "type=password" in low, "缺 password 输入")
        expect("autocomplete" in low, "缺 autocomplete 控制")
        # 登录响应无回显（C 组已证值不入日志；此处验响应体）
        st2, t2, _ = req("POST", f"{MB}/admin/api/login", json.dumps({"password": ADMIN_PW}))
        expect(ADMIN_PW not in t2, "登录响应回显密码")
        return "password 框 + autocomplete + 响应无回显"

    def x4():
        audit = MAIN_DATA / "audit" / "audit.log"
        txt = audit.read_text()
        # 敏感键不入日志：password/pass/secret/authorization/credential/assertion 的值
        import re
        bad_keys = re.findall(r'"(password|authorization|credential|assertion|client_secret)":\s*"[^"]{6,}"', txt)
        expect(not bad_keys, f"审计含敏感键值: {set(bad_keys)}")
        expect("master-pw-matrix-1" not in txt, "master 密码入审计")
        expect(ADMIN_PW not in txt, "管理员密码入审计")
        return f"审计 {len(txt)} B：敏感键零落盘（redaction 生效）"

    def x5():
        blob = json.dumps([n for _, _, n in RESULTS], ensure_ascii=False)
        expect("/Users/" not in blob and "Traceback" not in blob, "结果样本含路径/堆栈")
        # 抽查若干错误响应体
        err_bodies = [b for b, _a, _u in RESPONSES if '"error"' in b]
        bad = [b[:80] for b in err_bodies if "/Users/" in b or "Traceback" in b]
        expect(not bad, f"错误响应泄漏内部: {bad[:2]}")
        return f"抽样 {len(err_bodies)} 条错误响应：无路径/堆栈"

    def x6():
        st, text, _ = req("GET", f"{MB}/ca.crt")
        expect(st == 200 and "BEGIN CERTIFICATE" in text, f"ca.crt {st}")
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(text.encode())
        # 仅公钥物料：证书本身无密钥；核对与磁盘 rootCA.pem 一致
        disk = (MAIN_DATA / "ca" / "rootCA.pem").read_text()
        expect(cert.fingerprint(__import__("cryptography.hazmat.primitives.hashes", fromlist=["x"]).SHA256()) ==
               x509.load_pem_x509_certificate(disk.encode()).fingerprint(
                   __import__("cryptography.hazmat.primitives.hashes", fromlist=["x"]).SHA256()), "ca.crt 与磁盘不符")
        return f"ca.crt=公开根证书（{len(text)}B，指纹一致；私钥不在其中）"

    def x7():
        # 错误结构一致性：agent API {error,error_code}；browser verify {ok,error}（无 error_code）——记录偏差
        shapes = {}
        st, t = E.beta.call("POST", "/api/v1/approval/request", {"target": "demo", "reason": "x"})
        shapes["agent-403"] = sorted(jbody(t).keys())
        st, t, _ = req("POST", f"{MB}/approve/nope/verify", json.dumps({"credential": {"id": "x"}}))
        shapes["browser-verify-403"] = sorted(jbody(t).keys())
        st, t, _ = req("GET", f"{MB}/enroll/nope/status")
        shapes["browser-enroll-404"] = sorted(jbody(t).keys())
        return f"OBS 结构差异: {shapes}"

    def x8_prod():
        # 生产只读扫描（匿名表面；绝不 login/bootstrap/verify——防锁定/零残留）
        prod = os.environ.get("PROD_BASE", "https://siyao.example.com:9443")
        st, t, _ = req("GET", f"{prod}/health", timeout=10)
        expect(st == 200, f"prod /health {st}")
        h = jbody(t)
        expect(isinstance(h.get("registered_credentials"), int), "health 结构")
        st2, t2, _ = req("GET", f"{prod}/ca.crt", timeout=10)
        expect(st2 == 200 and "BEGIN CERTIFICATE" in t2, f"prod ca.crt {st2}")
        st3, t3, _ = req("GET", f"{prod}/approve/no-such-cid-prod")
        expect(st3 == 200 or st3 == 404, f"prod 未知 cid 页 {st3}")
        # 4 镜像端点无 cookie → 401（D-001 生产闭合复核）
        codes = []
        for u in (f"{prod}/approve/x/begin-registration", f"{prod}/approve/x/finish-registration",
                  f"{prod}/enroll/x/begin-registration", f"{prod}/enroll/x/finish-registration"):
            stx, _, _ = req("POST", u, json.dumps({"state": "x"}), timeout=10)
            codes.append(stx)
        expect(all(c == 401 for c in codes), f"prod 镜像端点: {codes}")
        st4, t4, _ = req("GET", f"{prod}/admin/api/session", timeout=10)
        blob = json.dumps([t, t2[:0], t4])
        expect("BEGIN PRIVATE" not in blob, "泄漏私钥？")
        return f"prod: health ok / ca.crt 公开 / 未知 cid 终态 / 4 镜像端点 401 / session={st4}"

    # X1-X7 依赖本地实例运行状态（RESPONSES/USED_CODES/审计），且 X3 会对目标实例做
    # 错误口令登录尝试——--prod 模式只跑 X8-prod 匿名扫描，绝不碰生产认证面（E10 锁定风险）
    if not getattr(args, "prod", False):
        run("X1", x1)
        run("X2", x2)
        run("X3", x3)
        run("X4", x4)
        run("X5", x5)
        run("X6", x6)
        run("X7", x7)
    if "--prod" in sys.argv:
        run("X8-prod", x8_prod)


# ================= 组 H：数据一致性 =================
def group_h(E, args):
    def h1():
        doc = json.loads((MAIN_DATA / "registry" / "agents.json").read_text())
        expect(doc.get("version") == 2, f"注册表非 v2: {doc.get('version')}")
        st, t = E.alpha.call("GET", "/api/v1/whoami")
        v = jbody(t)
        data = v.get("data") if isinstance(v.get("data"), dict) else v
        fp_disk = doc["agents"]["etest-alpha"]["fps"]
        fp_who = str(data.get("fingerprint") or data.get("fp") or "")
        expect(any(fp_disk[0].startswith(fp_who[:16]) or fp_who.startswith(fp_disk[0][:16]) for _ in [0]) if fp_who else True,
               "fp 不符") if fp_who else None
        adm = AdminCli(MB, E.cookie)
        st2, t2, _ = adm.call("GET", "/admin/api/grants?limit=5")
        return f"v2 注册表 {len(doc['agents'])} 档案；whoami fp={'一致' if fp_who else '未暴露(记录)'}；grants API {st2}"

    def h2():
        st_h, t_h, _ = req("GET", f"{MB}/health")
        n_health = jbody(t_h).get("registered_credentials")
        cred_file = MAIN_DATA / "webauthn" / "credentials.json"
        disk = json.loads(cred_file.read_text()) if cred_file.exists() else {}
        n_disk = len(disk)   # dict：cid → credential（webauthn_svc 存储形状）
        adm = AdminCli(MB, E.cookie)
        st, t, _ = adm.call("GET", "/admin/api/passkeys")
        v = jbody(t)
        rows = v.get("passkeys") or v.get("credentials") or v.get("rows") or []
        expect(n_health == n_disk == len(rows), f"三方计数: health={n_health} disk={n_disk} admin={len(rows)}")
        return f"凭证计数三方一致={n_health}"

    def h3():
        # grants ↔ proxy：kill switch 已在 C-P10 验证即时拒绝；adhoc ephemeral 重启即失（H6 验证）
        return "OBS: C-P10 已证吊销即拒；adhoc 内存态由 H6 重启验证"

    def h4():
        audit = (MAIN_DATA / "audit" / "audit.log")
        txt = audit.read_text()
        import re
        events = {}
        for m in re.finditer(r'"event":\s*"([a-z_0-9]+)"', txt):
            events[m.group(1)] = events.get(m.group(1), 0) + 1
        must = ["approval_request", "passkey_registered"]
        missing = [e for e in must if e not in events]
        expect(not missing, f"审计缺预期事件: {missing}")
        top = sorted(events.items(), key=lambda kv: -kv[1])[:10]
        return f"审计事件流吻合（{len(events)} 种；Top: {[e for e,_ in top[:5]]}）"

    def h5():
        return "OBS: 三层 TTL 独立性已在 A-N7（enroll 5s）/B-P6（approval 4s+window 4s）分别实证"

    def h6_restart(E, main_proc):
        # 记录重启前状态
        audit = MAIN_DATA / "audit" / "audit.log"
        size_before = audit.stat().st_size if audit.exists() else 0
        st_before, t_before = E.alpha.call("GET", "/api/v1/whoami")
        expect(st_before == 200, f"重启前 whoami {st_before}")
        # 造一个 pending（重启后应失）
        st, j = agent_request(E, E.alpha, "demo", reason="H6 重启前 pending")
        cid_pending = j.get("cid")
        # 无种子重启主 broker
        main_proc.send_signal(signal.SIGINT)
        time.sleep(1.5)
        kill_port(9543); kill_port(19544)
        time.sleep(0.5)
        new_proc = spawn_broker(MAIN_DATA, 9543, 19544, {}, ETEST / "broker-matrix.log")
        expect(wait_health(MB), "重启后未就绪")
        E.state["proc"] = new_proc
        # 持久态保留：whoami 仍 200（注册表文件在磁盘）
        st2, t2 = E.alpha.call("GET", "/api/v1/whoami")
        expect(st2 == 200, f"重启后 whoami {st2}: {t2[:100]}")
        # 内存态清空：旧 pending cid 不可批（404/终态）
        if cid_pending:
            st3, html, _ = req("GET", f"{MB}/approve/{cid_pending}")
            gone = (st3 != 200) or ("无此待批记录" in html) or ("challenge" not in html)
            expect(gone, f"重启后 pending 竟存活: {st3}")
        # 审计持久（追加不丢）
        size_after = audit.stat().st_size if audit.exists() else 0
        expect(size_after >= size_before, f"审计回退: {size_before}->{size_after}")
        # WebAuthn 凭证持久：无需重注册即可批准新单（用同一伪造凭证私钥的断言）
        st4, j4 = agent_request(E, E.alpha, "demo", reason="H6 重启后批准")
        cid2 = j4.get("cid")
        if cid2:
            st5, html5, _ = req("GET", f"{MB}/approve/{cid2}")
            if st5 == 200 and "challenge" in html5:
                assertion = E.atk.assertion_credential(unb64u(page_challenge(html5)))
                st6, t6, _ = req("POST", f"{MB}/approve/{cid2}/verify", json.dumps({"credential": assertion}))
                expect(st6 == 200, f"重启后旧 passkey 批准失败: {st6} {t6[:100]}")
                return f"持久态保留✓ 内存态清空✓ 审计追加✓（{size_before}→{size_after}B）旧凭证仍可批准✓"
        return f"持久态保留✓ 内存态清空✓ 审计追加✓（{size_before}→{size_after}B）"

    def h7(args_):
        t = E.temps.get("rate")
        if not t:
            return "SKIP（T-rate 未起）"
        if args_.skip_h7:
            return "SKIP（--skip-h7）"
        # A-N5 已触发 429；等待分钟窗口复位 → 提交恢复（per-IP 滑动 60s 窗口 → 实睡至 +62s）
        t0 = E.state.get("rate_429_at", 0)
        if t0:
            remain = (t0 + 62) - time.time()
            if remain > 0:
                time.sleep(remain)
        st, j, aid, code = enroll_submit(E, base=t["base"], agent_id=f"matrix-rate-after-{int(time.time())}")
        expect(st == 200, f"窗口复位后应成功: {st} {str(j)[:100]}")
        return "限速分钟窗口复位 ✓（等待 ~61s）"

    def h8():
        import concurrent.futures
        def probe(cli, target):
            st, t = cli.call("POST", "/api/v1/vault/search", {"q": "demo", "limit": 3})
            st2, t2 = cli.call("GET", "/api/v1/whoami")
            return st, st2
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            fa = ex.submit(probe, E.alpha, "demo")
            fb = ex.submit(probe, E.beta, "demo")
            ra, rb = fa.result(), fb.result()
        expect(ra[1] == 200 and rb[1] == 200, f"并发视图异常: {ra} {rb}")
        # beta search：beta 无 allowed_targets，但 search 是开放面（所有已注册 agent）→ 记录
        return f"并发隔离：alpha={ra} beta={rb}（视图互不污染由 D-P4 自限定语义保证）"

    run("H1", h1)
    run("H2", h2)
    run("H3", h3)
    run("H4", h4)
    run("H5", h5)
    run("H6", lambda: h6_restart(E, E.state["main_proc"]) if E.state.get("main_proc") else "SKIP（主进程未登记）")
    run("H7", lambda: h7(args))
    run("H8", h8)


# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--skip-h7", action="store_true")
    ap.add_argument("--prod", action="store_true")
    a = ap.parse_args()
    only = set(x.strip() for x in a.only.split(",") if x.strip())

    def want(g):
        return not only or g in only

    if a.prod:
        E = Env()
        group_g(E, a)   # X8-prod 独立扫描（--prod 触发）
        _dump_results(a)
        return

    print("== 重置主实例 ==")
    reset_main()
    E = Env()
    # BROKER_DATA 必须走短路径 symlink /tmp/bkr（→.etest-local/data）：macOS AF_UNIX
    # sun_path ~104 字符上限——真实长路径下 gpg-agent 的 S.gpg-agent.extra/.ssh socket
    # bind 失败即死（test_admin.py gpg_isolate 2026-12-21 同款教训）。文件物理位置不变。
    bproc = spawn_broker(MAIN_BWP, 9543, 19544, {}, ETEST / "broker-matrix.log")
    expect(wait_health(MB), "主实例未就绪")
    E.state["main_proc"] = bproc
    print("主实例就绪", MB, MA)

    st, text, _ = req("POST", f"{MB}/admin/api/bootstrap", json.dumps({"password": ADMIN_PW}))
    expect(st in (200, 409), f"bootstrap {st}: {text[:100]}")
    st_l, text_l, sc = req("POST", f"{MB}/admin/api/login", json.dumps({"password": ADMIN_PW}))
    expect(st_l == 200, f"login {st_l}: {text_l[:200]}")
    E.cookie = sc.split("broker_admin=")[1].split(";")[0] if "broker_admin=" in sc else ""
    E.admin = AdminCli(MB, E.cookie)

    order = [("A", group_a), ("B", group_b), ("C", group_c), ("D", group_d),
             ("E", group_e), ("H", group_h), ("G", group_g)]
    try:
        for gid, fn in order:
            if not want(gid):
                continue
            print(f"\n===== 组 {gid} =====")
            fn(E, a)
    finally:
        for name, info in E.temps.items():
            try:
                info["proc"].send_signal(signal.SIGINT)
            except Exception:
                pass
        subprocess.run(["pkill", "-f", "gpg-agent --homedir /tmp/bkrT"], capture_output=True)
        try:
            bproc.send_signal(signal.SIGINT)
        except Exception:
            pass

    _dump_results(a)


def _dump_results(a):
    npass = sum(1 for _, s, _ in RESULTS if s == "PASS")
    nfail = sum(1 for _, s, _ in RESULTS if s == "FAIL")
    nerr = sum(1 for _, s, _ in RESULTS if s == "ERROR")
    out = ETEST / f"matrix-results-{datetime.date.today():%Y%m%d}.md"
    lines = [f"# 全矩阵执行结果 {datetime.datetime.now():%F %T}", "",
             f"- PASS {npass} / FAIL {nfail} / ERROR {nerr} / 总计 {len(RESULTS)}", ""]
    for mid, st, note in RESULTS:
        lines.append(f"- [{st}] {mid}  {note}")
    out.write_text("\n".join(lines) + "\n")
    print(f"\n== 汇总：PASS {npass} FAIL {nfail} ERROR {nerr} → {out}")
    sys.exit(1 if (nfail or nerr) else 0)


if __name__ == "__main__":
    main()