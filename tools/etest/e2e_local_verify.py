#!/usr/bin/env python3
"""本地验证实例（:19446 浏览器 / :19545 agent mTLS）端到端冒烟。

流程：bootstrap 管理员（随机密码，绝不打印）→ 注册伪造 passkey →
批准积压 smoke pending → 两笔并发新入驻（各自新鲜密钥）→
逐笔批准 → 配对码领取证书 → mTLS whoami 实证 → 注册表核对。

只打印非敏感结果；管理员密码/私钥不出脚本边界。
"""
import base64, json, os, ssl, subprocess, sys, tempfile, time, urllib.request, urllib.error, concurrent.futures
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poc_d001 import AttackerAuthenticator  # noqa: E402

BASE = "https://localhost:19446"          # browser 口（实例 ORIGIN 由此派生）
AGENT_BASE = "https://localhost:19545"   # agent mTLS 口
ORIGIN = "https://siyao.example.com:19446"  # config.ORIGIN（WebAuthn clientDataJSON 绑定）
HDR_ORIGIN = "https://localhost:19446"     # 管理 API Origin 头须 == https://<Host>
CTX = ssl.create_default_context(); CTX.check_hostname = False; CTX.verify_mode = ssl.CERT_NONE

def req(method, url, body=None, headers=None, timeout=20):
    data = body.encode() if isinstance(body, str) else body
    r = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=timeout) as resp:
            return resp.status, resp.read().decode(errors="replace"), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), e.headers

def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def fresh_csr():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "e2e-local")])).sign(key, hashes.SHA256())
    return key, csr.public_bytes(serialization.Encoding.PEM).decode()

results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  {detail}" if detail else ""))

# 1) 管理员会话：先试 bootstrap；409=已初始化 → 从实例 pass store 读现有密码登录（绝不打印）
admin_pw = subprocess.run(["openssl", "rand", "-hex", "16"], capture_output=True, text=True).stdout.strip()
st, text, hdrs = req("POST", f"{BASE}/admin/api/bootstrap",
                     json.dumps({"password": admin_pw}), {"Origin": HDR_ORIGIN})
cookie = ""
sc = hdrs.get("set-cookie", "") if hasattr(hdrs, "get") else ""
for part in sc.split(","):
    if "broker_admin=" in part:
        cookie = part.split("broker_admin=")[1].split(";")[0]
if st == 409:   # 密码已初始化（实例 GPG home 的 pass store）——读出登录，值不出脚本
    env = {"HOME": "/tmp/broker-adm-DV5w/bw-home", "PATH": os.environ.get("PATH", ""),
           "GNUPGHOME": "/tmp/broker-adm-DV5w/bw-home/gnupg"}
    p = subprocess.run(["pass", "show", "admin/page"], capture_output=True, text=True, env=env)
    if p.returncode == 0 and p.stdout.strip():
        st, text, hdrs = req("POST", f"{BASE}/admin/api/login",
                             json.dumps({"password": p.stdout.splitlines()[0]}), {"Origin": HDR_ORIGIN})
        sc = hdrs.get("set-cookie", "") if hasattr(hdrs, "get") else ""
        for part in sc.split(","):
            if "broker_admin=" in part:
                cookie = part.split("broker_admin=")[1].split(";")[0]
check("admin 会话（bootstrap/login）", st == 200 and cookie, f"http={st}")
hdr = {"Cookie": f"broker_admin={cookie}", "Origin": HDR_ORIGIN}

# 2) 注册伪造 passkey（管理员会话）
atk = AttackerAuthenticator("siyao.example.com", ORIGIN)
st, text, _ = req("POST", f"{BASE}/admin/api/passkeys/register-begin", None, hdr)
j = json.loads(text) if st == 200 else {}
check("passkey register-begin", st == 200 and j.get("options"), f"http={st}")
cred = atk.registration_credential(j["options"]["challenge"])
st, text, _ = req("POST", f"{BASE}/admin/api/passkeys/register-finish",
                   json.dumps({"state": j["state"], "credential": cred}), hdr)
check("passkey register-finish", st == 200, f"http={st}")

def approve_eid(eid):
    """公开入驻页取 challenge → 伪造断言 → verify → 200。"""
    st, html, _ = req("GET", f"{BASE}/enroll/{eid}")
    if st != 200:
        return False, f"页面 {st}"
    marker = '<script type="application/json" id="page-data">'
    i = html.find(marker)
    if i < 0:
        return False, "页面缺 page-data"
    data = json.loads(html[i + len(marker):html.find("</script>", i)])
    opts = data.get("getOpts") or data.get("opts") or {}
    chal = opts.get("challenge")
    if not chal:
        return False, "无 challenge（可能已终态）"
    assertion = atk.assertion_credential(unb64u(chal))
    st, text, _ = req("POST", f"{BASE}/enroll/{eid}/verify", json.dumps({"credential": assertion}))
    return st == 200, f"verify {st}"

# 3) 批准积压的 smoke pending（此前 self_enroll 客户端冒烟遗留）
ok, detail = approve_eid("f4zmxXwQRp0F1KjBuK1wig")
check("批准积压 smoke pending", ok, detail)

# 4) 两笔并发新入驻 → 批准 → 领取证书 → mTLS whoami
def enroll_e2e(idx):
    key, csr = fresh_csr()
    code = base64.urlsafe_b64encode(os.urandom(24)).decode()[:24]
    st, text, _ = req("POST", f"{BASE}/enroll",
                      json.dumps({"agent_id": f"should-be-ignored-{idx}", "csr_pem": csr, "code": code}))
    if st != 200:
        return {"idx": idx, "submit": st, "body": text[:150]}
    j = json.loads(text)
    eid, assigned = j["eid"], j.get("agent_id", "")
    ok_appr, d_appr = approve_eid(eid)
    cert_pem = None
    for _ in range(6):
        st, text, _ = req("GET", f"{BASE}/enroll/{eid}/status?code={code}")
        try:
            v = json.loads(text)
        except json.JSONDecodeError:
            v = {}
        if v.get("cert_pem"):
            cert_pem = v["cert_pem"]
            break
        time.sleep(0.5)
    whoami = ("no-cert", "")
    cn_ok = None
    if cert_pem:
        from cryptography.hazmat.primitives import serialization as _s
        td = tempfile.mkdtemp()
        cp, kp = os.path.join(td, "c.pem"), os.path.join(td, "k.pem")
        Path(cp).write_text(cert_pem); os.chmod(cp, 0o600)
        Path(kp).write_bytes(key.private_bytes(_s.Encoding.PEM, _s.PrivateFormat.PKCS8, _s.NoEncryption()))
        os.chmod(kp, 0o600)
        import ssl as _ssl
        ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False; ctx.verify_mode = _ssl.CERT_NONE
        ctx.load_cert_chain(cp, kp)
        r = urllib.request.Request(AGENT_BASE + "/api/v1/whoami")
        try:
            with urllib.request.urlopen(r, context=ctx, timeout=15) as resp:
                whoami = (resp.status, resp.read().decode()[:200])
        except urllib.error.HTTPError as e:
            whoami = (e.code, e.read().decode()[:200])
        except Exception as e:
            whoami = (0, f"{type(e).__name__}: {e}")
        from cryptography import x509 as _x
        cn_ok = _x.load_pem_x509_certificates(cert_pem.encode())[0].subject.rfc4514_string()
    return {"idx": idx, "submit": st, "assigned": assigned, "approve": ok_appr,
            "approve_detail": d_appr, "got_cert": bool(cert_pem), "whoami": whoami, "cn": cn_ok}

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
    outs = list(ex.map(enroll_e2e, range(2)))
for o in outs:
    check(f"入驻#{o['idx']} 提交→批准→交付→mTLS",
          o.get("submit") == 200 and o.get("approve") and o.get("got_cert") and o["whoami"][0] == 200,
          f"assigned={o.get('assigned')} approve={o.get('approve_detail')} whoami={o['whoami'][0]} cn={o.get('cn')}")
ids = [o.get("assigned", "") for o in outs]
check("两笔分配 id 唯一且 ag-* 前缀", len(set(ids)) == 2 and all(i.startswith("ag-") for i in ids), str(ids))

# 5) 注册表核对：新档案活跃、CN=分配 id
reg = Path("/tmp/broker-adm-DV5w/registry/agents.json")
if reg.exists():
    doc = json.loads(reg.read_text())
    agents = doc.get("agents", doc) if isinstance(doc, dict) else {}
    found = [i for i in ids if i in agents and not agents[i].get("revoked")]
    check("注册表含两新档案且活跃", len(found) == 2, f"found={found}")
else:
    check("注册表存在", False, str(reg))

fails = [r for r in results if not r[1]]
print(f"\n== E2E 结果：{len(results) - len(fails)} PASS / {len(fails)} FAIL ==")
sys.exit(1 if fails else 0)
