"""管理页后端（2026-12-21）：代替终端/docker exec 管理凭证与 broker 状态。

功能（所有者指定）：bw 登录状态查看、登录/登出、保存主密码、保存/清除 personal API key、
GPG 凭证库口令设置/更新（方案三）、passkey 查看/撤销（最后一条硬规则禁撤）、
passkey 使用记录、系统审计日志查看。

登录双模式（2026-12-21 方案三）：
- canary（DATA/admin/store_canary.gpg）存在 → GPG 口令模式：登录 ≡ GPG 解锁验证
  （probe 内部先杀 gpg-agent，E10）；主密码登录方式已移除，此为唯一正式模式
- canary 缺失 → legacy 模式（admin/page pass 条目 HMAC 比较），仅迁移过渡期存在；
  /admin/api/passphrase/set 成功后 best-effort 删除该条目，永久切入 GPG 模式

安全边界：
- 管理员密码存 pass（admin/page，GPG 加密）；主密码/client_secret/GPG 口令值绝不进日志/审计/响应，只记长度
- 认证：HMAC-SHA256 签名 cookie（broker_admin，HttpOnly/Secure/SameSite=Strict/path=/admin），
  密钥 /data/admin/session_secret（600，首启生成）；默认 12h 过期
- 失败限速：连续 ADMIN_MAX_FAILS 次 → 锁 ADMIN_LOCKOUT_SECONDS（内存计数，重启即清——LAN 单用户模型可接受）
- CSRF：SameSite=Strict + 变更操作一律 POST/DELETE + Origin 校验（存在时须与 Host 一致）
- bootstrap：pass 中无管理员密码条目时开放首次设置（LAN 内先到先得；部署后所有者应立即设置，
  残余风险记录于 docs/operations.md）
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import time
from collections import defaultdict

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import config
from .gpg_pass import GpgError, GpgStore
from .webauthn_svc import WebAuthnError

_COOKIE = "broker_admin"


def _ua_label(ua: str) -> str:
    """UA → 设备标签（复用 browser_app 的实现；函数内导入避免潜在循环依赖）。"""
    from .browser_app import _label_from_ua
    return _label_from_ua(ua)


class PassError(Exception):
    pass


class PassClient:
    """pass 钥匙串最小操作面：show/insert/rm。env 按 D1 白名单构造（PATH/HOME/GNUPGHOME）。"""

    def __init__(self):
        home = config.BW_HOME
        (home / "gnupg").mkdir(parents=True, exist_ok=True)
        self._env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "HOME": str(home),
            "GNUPGHOME": str(home / "gnupg"),
        }

    def _run(self, args: list[str], stdin: str | None = None, timeout: int = 30) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(["pass", *args], capture_output=True, text=True,
                                  env=self._env, input=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise PassError("pass 操作超时（GPG home 未初始化?）")

    def get(self, entry: str) -> str | None:
        """条目首行值；不存在 → None。值只进调用方内存，绝不落日志。"""
        p = self._run(["show", entry])
        if p.returncode != 0:
            return None
        lines = [l for l in p.stdout.splitlines() if l.strip()]
        return lines[0] if lines else None

    def set(self, entry: str, value: str) -> None:
        p = self._run(["insert", "-f", "-m", entry], stdin=value + "\n")
        if p.returncode != 0:
            raise PassError(f"pass 写入失败: {(p.stderr or '').strip()[:120]}")

    def remove(self, entry: str) -> bool:
        return self._run(["rm", "-f", entry]).returncode == 0


class AdminGuard:
    """管理员密码校验 + 锁定 + 会话 cookie 签发/验证。"""

    def __init__(self, core):
        self.core = core
        self.passclient = PassClient()
        # GPG 口令操作面（方案三）：路径 init 期读取 config——测试可 monkeypatch 隔离
        self.gpg = GpgStore(config.BW_HOME / "gnupg", config.BW_HOME,
                            config.GPG_CANARY, config.GPG_BACKUP_DIR)
        # agent TTL≈1 年 conf（E7：写后杀 agent 重启才加载）——「重启后输一次口令，
        # 其后 headless 取密长期有效」的机制基础；幂等（内容一致时不动）
        self.gpg.ensure_conf()
        self._started = time.time()
        self._secret = self._load_session_secret()
        self._epoch_file = config.DATA / "admin" / "session_epoch"
        self._epoch = self._load_epoch()
        self._fails = 0
        self._locked_until = 0.0

    def _load_epoch(self) -> int:
        """会话纪元：logout 递增并持久化——旧 cookie（含被登出那张）立即失效。
        无状态 HMAC cookie 本身无法服务端撤销，epoch 是最小补全（重启不复活旧会话）。"""
        try:
            return int(self._epoch_file.read_text().strip() or 0)
        except (OSError, ValueError):
            return 0

    def bump_session_epoch(self) -> None:
        self._epoch += 1
        try:
            self._epoch_file.parent.mkdir(parents=True, exist_ok=True)
            self._epoch_file.write_text(str(self._epoch))
        except OSError:
            pass  # 持久化失败不致命：进程内 epoch 仍令本进程生命周期内旧 cookie 失效

    def _load_session_secret(self) -> bytes:
        f = config.DATA / "admin" / "session_secret"
        f.parent.mkdir(parents=True, exist_ok=True)
        if f.exists():
            return f.read_bytes()
        sec = secrets.token_bytes(32)
        f.write_bytes(sec)
        try:
            f.chmod(0o600)
        except OSError:
            pass
        return sec

    # --- 密码/锁定 ---
    def gpg_mode(self) -> bool:
        """canary 存在 → GPG 口令登录模式；否则 legacy pass 条目模式（仅迁移过渡期）。"""
        return config.GPG_CANARY.exists()

    def bootstrap_needed(self) -> bool:
        try:
            legacy_missing = self.passclient.get(config.ADMIN_PASS_ENTRY) is None
        except PassError:
            return False  # pass 不可用时不谎报"待初始化"；登录时会给出真实错误
        # 首次设置仅在 legacy 条目与 canary 双缺时开放（GPG 口令设置后 legacy 条目被删）
        return legacy_missing and not config.GPG_CANARY.exists()

    def locked_for(self) -> float:
        return max(0.0, self._locked_until - time.time())

    def _record_fail(self) -> None:
        """共享锁定计数：登录失败与 update 旧口令错误同一通道。"""
        self._fails += 1
        self.core.audit.log("admin_auth_fail", fails=self._fails)
        if self._fails >= config.ADMIN_MAX_FAILS:
            self._locked_until = time.time() + config.ADMIN_LOCKOUT_SECONDS
            self._fails = 0
            self.core.audit.log("admin_lockout", seconds=config.ADMIN_LOCKOUT_SECONDS)

    def check_password(self, pw: str) -> bool:
        """双模式：canary 存在 → GPG probe（登录 ≡ 解锁验证）；否则 legacy HMAC 比较。"""
        if self.locked_for() > 0:
            return False
        if self.gpg_mode():
            ok = self.gpg.probe(pw)  # E10：probe 内部先杀 agent；gpg 基础设施故障 → GpgError → 路由 503
        else:
            stored = self.passclient.get(config.ADMIN_PASS_ENTRY)
            if stored is None:
                raise PassError("管理员密码未初始化——请先走首次设置")
            ok = hmac.compare_digest(stored.encode(), pw.encode())  # 恒定时间比较
        if ok:
            self._fails = 0
            self.core.audit.log("admin_login")
            return True
        self._record_fail()
        return False

    @property
    def store_ready(self):
        """GPG 模式下=agent 缓存激活态（真实探测，不杀 agent）；legacy 模式=None（不适用）。

        不用进程内标志：错误口令 probe 会杀 agent（E10），标志会说谎；gpg.store_ready()
        是地面真相（HEADLESS_OK 语义同源），每查询一次 ~一次 gpg 解密子进程，代价可忽略。
        """
        return self.gpg.store_ready() if self.gpg_mode() else None

    # --- 会话 cookie：value = b64url(json{"exp","e"}).hmac[:32]；e=会话纪元（logout 失效用） ---
    def make_cookie(self) -> str:
        payload = json.dumps({"exp": time.time() + config.ADMIN_SESSION_TTL, "e": self._epoch})
        body = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
        sig = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        return f"{body}.{sig}"

    def cookie_valid(self, value: str | None) -> bool:
        if not value or "." not in value:
            return False
        body, _, sig = value.rpartition(".")
        expect = hmac.new(self._secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(sig, expect):
            return False
        try:
            pad = body + "=" * (-len(body) % 4)
            payload = json.loads(base64.urlsafe_b64decode(pad))
            if payload.get("e", 0) != self._epoch:
                return False   # logout 后旧会话作废
            return float(payload.get("exp", 0)) > time.time()
        except Exception:
            return False


# --- 审计聚合（passkey 使用记录：approval_verified 事件按 cred_id16 分组） ---
def _usage_from_audit() -> dict:
    agg: dict[str, dict] = defaultdict(lambda: {"count": 0, "last": ""})
    path = config.AUDIT_DIR / "audit.log"
    if not path.exists():
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if rec.get("event") != "approval_verified":
                    continue
                cid16 = str(rec.get("cred_id") or "")[:16]
                if not cid16:
                    continue
                agg[cid16]["count"] += 1
                ts = str(rec.get("ts") or "")
                if ts > agg[cid16]["last"]:
                    agg[cid16]["last"] = ts
    except OSError:
        return {}
    return dict(agg)


_ADMIN_EXTRA_CSS = """
.wrap{max-width:860px}
table.kv{width:100%;border-collapse:collapse;font-size:14px}
table.kv td{padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:middle}
table.kv td:first-child{color:var(--muted);white-space:nowrap;width:1%}
input.tf{width:100%;min-height:44px;padding:8px 12px;border:1px solid var(--line);border-radius:12px;
  background:var(--bg);color:var(--text);font-size:15px;font-family:inherit}
input.tf:focus{outline:2px solid var(--accent-soft);border-color:var(--accent)}
.btnrow{display:flex;gap:10px;margin-top:10px;flex-wrap:wrap}
.btnrow .btn{flex:1;min-width:140px;width:auto;margin-top:0}
.badge{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:999px;margin-left:6px}
.badge.on{background:var(--ok-soft);color:var(--ok)}
.badge.off{background:var(--err-soft);color:var(--err)}
.logline{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;padding:5px 8px;
  border-bottom:1px solid var(--line);white-space:pre-wrap;word-break:break-all}
.logline b{color:var(--accent)}
h2.sec{font-size:15px;margin:0 0 10px;color:var(--text)}
.hidden{display:none}
"""

_ADMIN_JS = r"""
const $=id=>document.getElementById(id);
async function api(url,opt){
  const r=await fetch(url,Object.assign({headers:{'Content-Type':'application/json'}},opt||{}));
  let d={};try{d=await r.json()}catch(e){}
  return {ok:r.ok,status:r.status,data:d};
}
function msg(t,good){const m=$('msg');m.textContent=t;m.className=good?'good':'bad'}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}

async function boot(){
  const s=await api('/admin/api/session');
  if(s.data.bootstrap){show('boot');return}
  if(s.data.passphrase_set)$('lp').placeholder='GPG 凭证库口令';
  const st=await api('/admin/api/status');
  if(st.status===401){show('login');return}
  show('dash');renderStatus(st.data);renderPassphrase(st.data);renderAgents();renderPasskeys();renderAdhoc();renderGrants();refreshLogs();
}
function show(which){
  $('boot').classList.toggle('hidden',which!=='boot');
  $('login').classList.toggle('hidden',which!=='login');
  for(const id of ['dash','dash-secrets','dash-passphrase','dash-passkeys','dash-adhoc','dash-grants','dash-logs','dash-agents'])
    $(id).classList.toggle('hidden',which!=='dash');
  $('msg').textContent='';
}

// --- bootstrap / login ---
async function doBootstrap(){
  const p=$('bp1').value;
  if(p.length<10)return msg('管理员密码至少 10 位',false);
  if(p!==$('bp2').value)return msg('两次输入不一致',false);
  const r=await api('/admin/api/bootstrap',{method:'POST',body:JSON.stringify({password:p})});
  if(r.ok){msg('初始化管理员密码成功',true);$('bp1').value=$('bp2').value='';boot()}
  else msg(r.data.error||'初始化失败',false);
}
async function doLogin(){
  const r=await api('/admin/api/login',{method:'POST',body:JSON.stringify({password:$('lp').value})});
  if(r.ok){$('lp').value='';boot()}
  else if(r.status===429)msg(`失败次数过多，锁定中（约 ${Math.ceil(r.data.retry_after||0)}s）`,false);
  else msg(r.data.error||'登录失败',false);
}
$('lp').addEventListener('keydown',e=>{if(e.key==='Enter')doLogin()});

// --- dashboard ---
function badge(on){return on?'<span class="badge on">已配置</span>':'<span class="badge off">未配置</span>'}
function renderStatus(d){
  const bw=d.bw||{};
  $('st-bw').innerHTML=`<table class="kv">
    <tr><td>bw 状态</td><td><b>${esc(bw.status??'—')}</b></td></tr>
    <tr><td>账号</td><td>${esc(bw.userEmail??'—')}</td></tr>
    <tr><td>服务地址</td><td>${esc(bw.serverUrl??'—')}</td></tr>
    <tr><td>最近同步</td><td>${esc(bw.lastSync??'—')}</td></tr>
    ${d.bw_error?`<tr><td>状态错误</td><td>${esc(d.bw_error)}</td></tr>`:''}
    <tr><td>主密码</td><td>${badge(d.has_master)}</td></tr>
    <tr><td>API key</td><td>${badge(d.has_apikey)}</td></tr>
    <tr><td>passkey</td><td>${d.passkeys} 条</td></tr>
    <tr><td>运行时长</td><td>${d.uptime_s}s</td></tr></table>`;
}
async function bwLogin(){msg('…',true);const r=await api('/admin/api/bw/login',{method:'POST'});
  msg(r.ok?'bw 已就绪':('失败: '+(r.data.error||r.status)),r.ok);if(r.ok)renderStatus((await api('/admin/api/status')).data)}
async function bwLogout(){if(!confirm('登出 bw？下次取密将自动重登（API key 模式下无头）'))return;
  const r=await api('/admin/api/bw/logout',{method:'POST'});msg(r.ok?'已登出':('失败: '+(r.data.error||r.status)),r.ok);
  if(r.ok)renderStatus((await api('/admin/api/status')).data)}
async function adminLogout(){await api('/admin/api/logout',{method:'POST'});boot()}

async function saveMaster(){
  const r=await api('/admin/api/secrets/master',{method:'POST',body:JSON.stringify({password:$('mp').value})});
  if(r.ok){msg('主密码已存入 pass',true);$('mp').value=''}else msg(r.data.error||'保存失败',false)}
async function saveApikey(){
  const r=await api('/admin/api/secrets/apikey',{method:'POST',
    body:JSON.stringify({client_id:$('cid').value,client_secret:$('csec').value})});
  if(r.ok){msg('API key 已存入 pass',true);$('cid').value=$('csec').value=''}else msg(r.data.error||'保存失败',false)}
async function clearApikey(){if(!confirm('清除 API key？清除后 bw 无可用登录凭证（登录只走 API key 路径），取密将失败'))return;
  const r=await api('/admin/api/secrets/apikey',{method:'DELETE'});
  msg(r.ok?'API key 已清除':('失败: '+(r.data.error||r.status)),r.ok)}

// --- GPG 凭证库口令（方案三：口令只存所有者脑中，broker 永不存储） ---
function renderPassphrase(d){
  $('pp-set').classList.toggle('hidden',!!d.passphrase_set);
  $('pp-update').classList.toggle('hidden',!d.passphrase_set);
  // 激活态（仅 GPG 模式有意义）：agent 缓存冷/热 → headless 取密可用性。
  // 会话 cookie 与 agent 缓存不同步（无状态 cookie 12h vs 容器重启即冷），此处显式呈现。
  const cold=!!d.passphrase_set&&!d.store_ready;
  $('pp-act').textContent=d.passphrase_set
    ?(cold?'激活状态：未激活——agent 缓存为空，headless 取密会失败（容器重启后/错误口令探测后）。在下方输入口令激活；不改会话、不轮换。'
           :'激活状态：已激活——agent 缓存热，headless 取密可用（TTL≈1年）。')
    :'';
  $('pp-activate').classList.toggle('hidden',!cold);
  $('pp-hint').textContent=d.passphrase_set
    ?'口令保护着容器内 pass 凭证库的 GPG 私钥。容器重启后在登录页输入一次即恢复取密；遗忘=库不可恢复，无找回通道。'
    :'凭证库当前为空口令 GPG 私钥（任何能读持久卷者可解密）。设置口令将轮换为新密钥保护，全部现有条目自动重加密；口令只存你脑中，broker 永不存储。';
}
async function doPpUnlock(){
  const p=$('pp-unlock-pw').value;
  if(!p)return msg('请输入口令',false);
  const r=await api('/admin/api/unlock',{method:'POST',body:JSON.stringify({password:p})});
  if(r.ok){msg('已激活：agent 缓存热，headless 取密恢复',true);$('pp-unlock-pw').value='';boot()}
  else if(r.status===429)msg(`失败次数过多，锁定中（约 ${Math.ceil(r.data.retry_after||0)}s）`,false);
  else msg(r.data.error||'激活失败',false);
}
async function doPpSet(){
  const p=$('pp1').value;
  if(p.length<10)return msg('口令至少 10 位',false);
  if(p!==$('pp2').value)return msg('两次输入不一致',false);
  msg('正在轮换密钥，请稍候…',true);
  const r=await api('/admin/api/passphrase/set',{method:'POST',body:JSON.stringify({password:p})});
  if(r.ok){msg('口令已设置：凭证库已轮换为新密钥保护',true);$('pp1').value=$('pp2').value='';boot()}
  else msg(r.data.error||'设置失败',false);
}
async function doPpUpdate(){
  const o=$('pp-old').value,n1=$('pp-new1').value,n2=$('pp-new2').value;
  if(!o)return msg('旧口令不能为空',false);
  if(n1.length<10)return msg('新口令至少 10 位',false);
  if(n1!==n2)return msg('两次新口令输入不一致',false);
  msg('正在轮换密钥，请稍候…',true);
  const r=await api('/admin/api/passphrase/update',{method:'POST',body:JSON.stringify({old:o,new:n1})});
  if(r.ok){msg('口令已更新：旧口令立即失效',true);$('pp-old').value=$('pp-new1').value=$('pp-new2').value='';boot()}
  else if(r.status===429)msg(`失败次数过多，锁定中（约 ${Math.ceil(r.data.retry_after||0)}s）`,false);
  else msg(r.data.error||'更新失败',false);
}

// --- passkey 注册（D-001 修复：注册须管理员会话，端点在 /admin/api/passkeys/*） ---
function b64uToBuf(s){s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
const bin=atob(s);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u.buffer;}
function bufToB64u(buf){const b=new Uint8Array(buf);let s='';const CH=0x8000;
for(let i=0;i<b.length;i+=CH)s+=String.fromCharCode.apply(null,b.subarray(i,i+CH));
return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function credToJson(c){const r=c.response||{};const out={id:c.id,rawId:c.id,type:c.type,response:{}};
for(const k of['clientDataJSON','authenticatorData','attestationObject','signature','userHandle'])
  if(r[k]!=null)out.response[k]=bufToB64u(r[k]);return out;}
async function doAddPasskey(){
  msg('正在准备注册…',null);
  try{
    const r=await api('/admin/api/passkeys/register-begin',{method:'POST'});
    if(!r.ok){msg('注册被拒: '+(r.data.error||r.status),false);return;}
    const O=r.data.options;
    msg('请在系统弹窗中完成生物识别验证…',null);
    const cred=await navigator.credentials.create({publicKey:{
      challenge:b64uToBuf(O.challenge),rp:O.rp,user:{id:b64uToBuf(O.user.id),name:O.user.name,displayName:O.user.displayName},
      pubKeyCredParams:O.pubKeyCredParams,timeout:O.timeout||60000,
      excludeCredentials:(O.excludeCredentials||[]).map(c=>({id:b64uToBuf(c.id),type:c.type||'public-key'})),
      authenticatorSelection:O.authenticatorSelection||undefined,attestation:O.attestation}});
    const r2=await api('/admin/api/passkeys/register-finish',{method:'POST',
      body:JSON.stringify({credential:credToJson(cred),state:r.data.state})});
    if(r2.ok){msg('本设备凭证注册成功（'+r2.data.label+'）。现在可用于批准。',true);renderPasskeys();}
    else msg('注册未通过: '+(r2.data.error||r2.status),false);
  }catch(e){msg('注册失败：'+((e&&e.message)||e),false);}
}

async function renderPasskeys(){
  const r=await api('/admin/api/passkeys');
  const box=$('pk-list');
  if(!r.ok){box.innerHTML=`<p class="sub">读取失败: ${esc(r.data.error||r.status)}</p>`;return}
  const creds=r.data.credentials||[];
  if(!creds.length){box.innerHTML='<p class="sub">还没有注册任何 passkey——点上方「＋ 注册本设备凭证」完成注册。</p>';return}
  box.innerHTML='<table class="kv">'+creds.map(c=>{
    const u=c.uses||{count:0,last:''};
    const lastOne=creds.length<=1;
    return `<tr><td>${esc(c.label)}</td><td>${esc(c.created||'')}</td><td>${c.sign_count??0}</td>
      <td>${u.count} 次${u.last?'（最近 '+esc(u.last.slice(0,19).replace('T',' '))+'）':''}</td>
      <td><button class="btn ghost small" style="min-height:36px;margin-top:0"
        ${lastOne?'disabled title="不能撤销最后一条凭证（防锁死）"':''}
        onclick="revokePk('${esc(c.cred_id)}')">撤销</button></td></tr>`;
  }).join('')+'</table>';
}
async function revokePk(cid){
  if(!confirm('撤销该 passkey？该设备将无法再用于批准，需重新注册。'))return;
  const r=await api(`/admin/api/passkeys/${encodeURIComponent(cid)}/revoke`,{method:'POST'});
  msg(r.ok?'已撤销':('撤销被拒: '+(r.data.error||r.status)),r.ok);renderPasskeys()}

async function renderAdhoc(){
  const r=await api('/admin/api/adhoc');
  const box=$('adhoc-list');
  if(!box)return;
  if(!r.ok){box.innerHTML=`<p class="sub">读取失败: ${esc(r.data.error||r.status)}</p>`;return}
  const bs=r.data.bindings||[];
  if(!bs.length){box.innerHTML='<p class="sub">暂无 ad-hoc 绑定（批准即门禁模式下，所有者每次 WebAuthn 批准生成一个内存绑定；容器重启即清空。可在此吊销或晋升为持久 target）。</p>';return}
  box.innerHTML='<table class="kv">'+bs.map(b=>{
    const ts=new Date((b.created||0)*1000).toLocaleString();
    return `<tr><td><b>${esc(b.alias)}</b></td><td>${esc(b.agent)} <span class="sub">${esc(b.fp16)}</span></td>
      <td>${esc(b.upstream||'—')}</td><td>${esc(b.auth)}</td><td class="sub">${esc(ts)}</td>
      <td><button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="adhocRevoke('${esc(b.alias)}')">吊销</button>
      <button class="btn small" style="min-height:32px;margin-top:0" onclick="adhocPromote('${esc(b.alias)}')">晋升持久</button></td></tr>`;
  }).join('')+'</table>';
}
async function adhocRevoke(alias){
  if(!confirm('吊销 ad-hoc 绑定 '+alias+'？对应凭证内存窗口将立即清除。'))return;
  const r=await api('/admin/api/adhoc/revoke',{method:'POST',body:JSON.stringify({alias})});
  msg(r.ok?('已吊销 '+alias):('吊销失败: '+(r.data.error||r.status)),r.ok);renderAdhoc()}
async function adhocPromote(alias){
  if(!confirm('把 '+alias+' 晋升为持久 target（写 targets.json，重启不丢）？\\n晋升后 agent 仍需被加入 allowed_targets 才能调用。'))return;
  const r=await api('/admin/api/adhoc/promote',{method:'POST',body:JSON.stringify({alias})});
  msg(r.ok?('已晋升: '+(r.data.note||'')):('晋升失败: '+(r.data.error||r.status)),r.ok);renderAdhoc()}

// --- Grant 持久授权治理（M1）---
async function renderGrants(){
  const r=await api('/admin/api/grants');
  const box=$('grant-list');
  if(!box)return;
  if(!r.ok){box.innerHTML=`<p class="sub">读取失败: ${esc(r.data.error||r.status)}</p>`;return}
  const gs=r.data.grants||[];
  if(!gs.length){box.innerHTML='<p class="sub">暂无活跃授权。</p>';return}
  box.innerHTML='<table class="kv">'+gs.map(g=>{
    const exp=new Date((g.expires_at||0)*1000).toLocaleString();
    return `<tr><td><b>${esc(g.agent_name)}</b> <span class="sub">${esc(g.agent_id)}</span></td>
      <td>${esc(g.target)}</td><td>${esc(g.capability||'—')}</td><td class="sub">${esc(g.purpose||'—')}</td>
      <td class="sub">${esc(exp)}</td><td class="sub">用 ${g.use_count|0} 次</td>
      <td><button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="grantRevoke('${esc(g.id)}')">吊销</button></td></tr>`;
  }).join('')+'</table>';
}
async function grantRevoke(gid){
  if(!confirm('吊销该持久授权？对应 agent 立即失去免重批通道（需重新批准）。'))return;
  const r=await api('/admin/api/grants/revoke',{method:'POST',body:JSON.stringify({id:gid})});
  msg(r.ok?'已吊销':('吊销失败: '+(r.data.error||r.status)),r.ok);renderGrants()}
async function grantKillAll(){
  if(!confirm('Kill switch：吊销全部持久授权并清空所有凭证内存窗口？\\n所有 agent 立即失去取密能力，需重新走批准流程。'))return;
  const r=await api('/admin/api/grants/revoke',{method:'POST',body:JSON.stringify({all:true})});
  msg(r.ok?('已全部吊销：'+r.data.revoked+' 条授权、'+r.data.windows_closed+' 个窗口'):('失败: '+(r.data.error||r.status)),r.ok);renderGrants()}

// --- agent 注册表治理（2026-12-26 P0）---
let _agentsCache=[];
async function renderAgents(){
  const r=await api('/admin/api/agents');
  const box=$('agents-list');
  if(!box)return;
  if(!r.ok){box.innerHTML=`<p class="sub">读取失败: ${esc(r.data.error||r.status)}</p>`;return}
  _agentsCache=r.data.agents||[];
  const cnt=$('ag-count');if(cnt)cnt.textContent=`共 ${_agentsCache.length} 个`;
  if(!_agentsCache.length){box.innerHTML='<p class="sub">暂无已注册 agent。</p>';return}
  box.innerHTML='<table class="kv">'+_agentsCache.map(a=>{
    const fps=a.fps||[],tgts=a.allowed_targets||[];
    return `<tr><td><b>${esc(a.name)}</b>${a.codename?` <span class="badge on">${esc(a.codename)}</span>`:''} ${a.revoked?'<span class="badge off">已吊销</span>':'<span class="badge on">活跃</span>'}</td>
      <td class="sub">${esc(a.agent_id)}${a.enrolled_via?`<br>${esc(a.enrolled_via)} · ${esc((a.enrolled_at||'').slice(0,16).replace('T',' '))}`:''}</td>
      <td title="${esc(fps.join('\n'))}">${fps.length} 枚${fps[0]?`<br><span class="sub">${esc(fps[0].slice(0,16))}…</span>`:''}</td>
      <td id="cell-tg-${a.agent_id}">${tgts.length?esc(tgts.join(', ')):'<span class="sub">（空=默认拒绝）</span>'}</td>
      <td id="cell-rate-${a.agent_id}"><span class="sub">${a.rate_per_min}/min</span></td>
      <td><div class="btnrow">
        <button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="editTargets('${a.agent_id}')">白名单</button>
        <button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="editRate('${a.agent_id}')">限速</button>
        <button class="btn ${a.revoked?'':'ghost'} small" style="min-height:32px;margin-top:0" onclick="setRevoked('${a.agent_id}',${a.revoked?'false':'true'})">${a.revoked?'解除吊销':'吊销'}</button>
      </div></td></tr>`;
  }).join('')+'</table>';
}
function _agentById(aid){return _agentsCache.find(x=>x.agent_id===aid)}
function editTargets(aid){
  const a=_agentById(aid);if(!a)return;
  document.getElementById('cell-tg-'+aid).innerHTML=
    `<input class="tf" id="inp-tg-${aid}" value="${esc((a.allowed_targets||[]).join(', '))}" style="width:100%" placeholder="逗号分隔，留空=默认拒绝">
     <div class="btnrow"><button class="btn small" style="min-height:32px;margin-top:0" onclick="saveTargets('${aid}')">保存</button>
     <button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="renderAgents()">取消</button></div>`;
  const inp=document.getElementById('inp-tg-'+aid);inp.focus();
  inp.addEventListener('keydown',e=>{if(e.key==='Enter')saveTargets(aid)});
}
async function saveTargets(aid){
  const v=document.getElementById('inp-tg-'+aid).value;
  const targets=v.split(/[,，]/).map(s=>s.trim()).filter(Boolean);
  const r=await api('/admin/api/agents/targets',{method:'POST',body:JSON.stringify({agent_id:aid,targets})});
  if(r.ok){
    let m='白名单已更新（'+targets.length+' 项）';
    const unk=r.data.unknown_targets||[];
    if(unk.length)m+=`；提示：${unk.join(', ')} 不在 targets 注册表（无效项默认拒绝，可后续晋升/注册）`;
    msg(m,true);
  }else msg('更新失败: '+(r.data.error||r.status),false);
  renderAgents()}
function editRate(aid){
  const a=_agentById(aid);if(!a)return;
  document.getElementById('cell-rate-'+aid).innerHTML=
    `<input class="tf" id="inp-rate-${aid}" type="number" min="0" value="${a.rate_per_min|0}" style="width:90px">
     <div class="btnrow"><button class="btn small" style="min-height:32px;margin-top:0" onclick="saveRate('${aid}')">保存</button>
     <button class="btn ghost small" style="min-height:32px;margin-top:0" onclick="renderAgents()">取消</button></div>
     <p class="sub">0=拒绝全部调用（软封锁）</p>`;
  const inp=document.getElementById('inp-rate-'+aid);inp.focus();inp.select();
  inp.addEventListener('keydown',e=>{if(e.key==='Enter')saveRate(aid)});
}
async function saveRate(aid){
  const v=parseInt(document.getElementById('inp-rate-'+aid).value,10);
  if(isNaN(v)||v<0)return msg('限速须为非负整数',false);
  const r=await api('/admin/api/agents/rate',{method:'POST',body:JSON.stringify({agent_id:aid,rate_per_min:v})});
  msg(r.ok?('限速已更新：'+r.data.rate_per_min+'/min'):('更新失败: '+(r.data.error||r.status)),r.ok);
  renderAgents()}
async function setRevoked(aid,revoked){
  if(revoked){if(!confirm('吊销 agent '+aid+'？\\n其全部 mTLS 调用立即默认拒绝（证书仍在注册表，可解除恢复）。'))return}
  else{if(!confirm('解除吊销 '+aid+'？该 agent 将恢复访问（按白名单与限速）。'))return}
  const r=await api('/admin/api/agents/revoke',{method:'POST',body:JSON.stringify({agent_id:aid,revoked})});
  msg(r.ok?(revoked?'已吊销':'已解除吊销'):('操作失败: '+(r.data.error||r.status)),r.ok);
  renderAgents()}

async function refreshLogs(){
  const q=new URLSearchParams({limit:$('lg-limit').value||'100'});
  if($('lg-event').value)q.set('event',$('lg-event').value);
  if($('lg-agent').value)q.set('agent',$('lg-agent').value);
  if($('lg-target').value)q.set('target',$('lg-target').value);
  const r=await api('/admin/api/logs?'+q.toString());
  const box=$('lg-list');
  if(!r.ok){box.innerHTML=`<p class="sub">读取失败: ${esc(r.data.error||r.status)}</p>`;return}
  const items=(r.data.items||[]).slice(0,300);
  box.innerHTML=items.length?items.map(x=>{
    const {ts,event,...rest}=x;
    return `<div class="logline"><b>${esc(ts||'')}</b> <b>${esc(event||'')}</b> ${esc(JSON.stringify(rest))}</div>`;
  }).join(''):'<p class="sub">无匹配日志</p>';
  $('lg-count').textContent=`共 ${r.data.total??0} 条`;
}
boot();
"""

_ADMIN_HTML = """<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow">
<title>Broker 管理</title>
<style>__CSS____EXTRA__</style></head>
<body><div class="wrap">
<h1>司钥管理 <span class="sub">siyao</span></h1>

<div class="card hidden" id="boot">
  <h2 class="sec">首次设置管理员密码</h2>
  <p class="sub">该密码仅存在容器内 pass（GPG 加密）。请设强密码并自行保管——broker 无找回通道。</p>
  <input class="tf" type="password" id="bp1" placeholder="新管理员密码（≥10 位）" autocomplete="new-password">
  <input class="tf" type="password" id="bp2" placeholder="再输入一次" autocomplete="new-password" style="margin-top:8px">
  <button class="btn primary" onclick="doBootstrap()">设置并进入</button>
</div>

<div class="card hidden" id="login">
  <h2 class="sec">管理员登录</h2>
  <input class="tf" type="password" id="lp" placeholder="管理员密码" autocomplete="current-password">
  <button class="btn primary" onclick="doLogin()">登录</button>
</div>

<div class="card hidden" id="dash">
  <h2 class="sec">状态 <button class="btn ghost small" style="float:right;width:auto;min-height:32px;margin-top:-4px" onclick="adminLogout()">退出管理</button></h2>
  <div id="st-bw"><p class="sub">加载中…</p></div>
  <div class="btnrow">
    <button class="btn small" onclick="bwLogin()">登录 bw（确保就绪）</button>
    <button class="btn ghost small" onclick="bwLogout()">登出 bw</button>
  </div>
</div>

<div class="card hidden" id="dash-agents">
  <h2 class="sec">Agent 注册表 <span class="sub" id="ag-count"></span></h2>
  <p class="sub">已注册 agent 治理：白名单=允许其调用的 target 精确集合（空=默认拒绝）；限速 0=拒绝全部调用（软封锁）；吊销=立即默认拒绝（可解除恢复）。改动即时生效（mtime 热加载），全部入审计。</p>
  <div class="btnrow" style="margin-bottom:8px">
    <button class="btn small" onclick="renderAgents()">刷新</button>
  </div>
  <div id="agents-list"><p class="sub">加载中…</p></div>
</div>

<div class="card hidden" id="dash-passphrase">
  <h2 class="sec">凭证库口令（GPG）</h2>
  <p class="sub" id="pp-hint"></p>
  <p class="sub" id="pp-act" style="font-weight:600"></p>
  <div id="pp-activate" class="hidden" style="margin-bottom:10px">
    <input class="tf" type="password" id="pp-unlock-pw" placeholder="GPG 口令（激活=暖 agent 缓存，不改会话不轮换）" autocomplete="current-password">
    <div class="btnrow"><button class="btn small" onclick="doPpUnlock()">激活取密</button></div>
  </div>
  <div id="pp-set">
    <input class="tf" type="password" id="pp1" placeholder="新口令（≥10 位，只有你知道）" autocomplete="new-password">
    <input class="tf" type="password" id="pp2" placeholder="再输入一次" autocomplete="new-password" style="margin-top:8px">
    <div class="btnrow"><button class="btn small" onclick="doPpSet()">设置口令</button></div>
  </div>
  <div id="pp-update" class="hidden">
    <input class="tf" type="password" id="pp-old" placeholder="旧口令" autocomplete="current-password">
    <input class="tf" type="password" id="pp-new1" placeholder="新口令（≥10 位）" autocomplete="new-password" style="margin-top:8px">
    <input class="tf" type="password" id="pp-new2" placeholder="再输入一次新口令" autocomplete="new-password" style="margin-top:8px">
    <div class="btnrow"><button class="btn small" onclick="doPpUpdate()">更新口令</button></div>
  </div>
</div>

<div class="card hidden" id="dash-secrets">
  <h2 class="sec">凭证存储（容器内 pass）</h2>
  <p class="sub">BW 主密码（读取 vault 条目解密必需；API key 不能替代它）：</p>
  <input class="tf" type="password" id="mp" placeholder="新主密码（留空不保存）" autocomplete="new-password">
  <div class="btnrow"><button class="btn small" onclick="saveMaster()">保存主密码</button></div>
  <p class="sub" style="margin-top:14px">Personal API key（BW 网页 → 设置 → 安全 → 密钥）：</p>
  <input class="tf" type="text" id="cid" placeholder="client_id（user.xxx）" autocomplete="off">
  <input class="tf" type="password" id="csec" placeholder="client_secret" autocomplete="new-password" style="margin-top:8px">
  <div class="btnrow">
    <button class="btn small" onclick="saveApikey()">保存 API key</button>
    <button class="btn ghost small" onclick="clearApikey()">清除 API key</button>
  </div>
</div>

<div class="card hidden" id="dash-passkeys">
  <h2 class="sec">Passkey（批准用 WebAuthn 凭证）</h2>
  <p class="sub">D-001 修复后：注册凭证须持管理员会话（本页已登录即可）。新设备首次使用前先在此注册。</p>
  <div class="btnrow"><button class="btn small" onclick="doAddPasskey()">＋ 注册本设备凭证</button></div>
  <div id="pk-list"><p class="sub">加载中…</p></div>
</div>

<div class="card hidden" id="dash-adhoc">
  <h2 class="sec">Ad-hoc 绑定（内存，重启即失）</h2>
  <p class="sub">ad-hoc 批准（批准即门禁）生成的临时 target 绑定。吊销=立即清除凭证窗口；晋升=写入 targets.json 持久化（之后按白名单体系管理）。</p>
  <div id="adhoc-list"><p class="sub">加载中…</p></div>
</div>

<div class="card hidden" id="dash-grants">
  <h2 class="sec">持久授权（Grant）</h2>
  <p class="sub">批准落地生成的持久授权（TTL 内使用免重批，容器重启不丢）。吊销即时生效；kill switch 吊销全部并清空凭证内存窗口（应急断网）。</p>
  <div class="btnrow" style="margin-bottom:8px">
    <button class="btn small" onclick="renderGrants()">刷新</button>
    <button class="btn ghost small" onclick="grantKillAll()">Kill switch：吊销全部</button>
  </div>
  <div id="grant-list"><p class="sub">加载中…</p></div>
</div>

<div class="card hidden" id="dash-logs">
  <h2 class="sec">系统日志（审计） <span class="sub" id="lg-count"></span></h2>
  <div class="btnrow" style="margin-bottom:8px">
    <input class="tf" id="lg-event" placeholder="事件名前缀，如 approval_" style="flex:2">
    <input class="tf" id="lg-agent" placeholder="agent" style="flex:1">
    <input class="tf" id="lg-target" placeholder="target" style="flex:1">
    <select class="tf" id="lg-limit" style="flex:0 0 90px"><option>100</option><option>300</option><option>1000</option></select>
    <button class="btn small" style="flex:0 0 110px" onclick="refreshLogs()">刷新</button>
  </div>
  <div id="lg-list"><p class="sub">—</p></div>
</div>
<p id="msg"></p>
</div>
<script>__JS__</script>
</body></html>"""


def register_admin_routes(app: FastAPI, core, base_css: str = "") -> AdminGuard:
    """把 /admin 页面与 /admin/api/* 挂到现有 FastAPI（browser_app）上。"""
    guard = AdminGuard(core)
    core.admin_guard = guard  # diagnostics 等跨模块读取激活态（批 A-5/8）

    def _auth_err(request: Request):
        if not guard.cookie_valid(request.cookies.get(_COOKIE)):
            return JSONResponse({"ok": False, "error": "unauthenticated"}, status_code=401)
        return None

    def _origin_err(request: Request):
        origin = request.headers.get("origin")
        if origin and origin != f"https://{request.headers.get('host', '')}":
            return JSONResponse({"ok": False, "error": "origin 校验失败"}, status_code=403)
        return None

    def _set_cookie(resp, clear: bool = False):
        # D-001 修复：path 必须是 "/"——批准页/入驻页的镜像注册端点（/approve/*、/enroll/*）
        # 也要凭此 cookie 过闸；path=/admin 时浏览器不会向这些路径回发 cookie。
        if clear:
            resp.set_cookie(_COOKIE, "", max_age=0, path="/",
                            httponly=True, secure=config.ADMIN_COOKIE_SECURE, samesite="strict")
        else:
            resp.set_cookie(_COOKIE, guard.make_cookie(), max_age=config.ADMIN_SESSION_TTL,
                            path="/", httponly=True, secure=config.ADMIN_COOKIE_SECURE,
                            samesite="strict")
        return resp

    async def _body(request: Request) -> dict:
        try:
            d = await request.json()
            return d if isinstance(d, dict) else {}
        except Exception:
            return {}

    # ---------- 公开：引导/登录 ----------
    @app.get("/admin/api/session")
    def admin_session():
        """登录页引导用（无需认证）：只暴露状态布尔，无任何秘密值。"""
        try:
            return {"bootstrap": guard.bootstrap_needed(), "passphrase_set": guard.gpg_mode(),
                    "store_ready": guard.store_ready}
        except Exception:
            return {"bootstrap": False, "passphrase_set": False}

    @app.post("/admin/api/bootstrap")
    async def admin_bootstrap(request: Request):
        if not guard.bootstrap_needed():
            return JSONResponse({"ok": False, "error": "管理员密码已初始化"}, status_code=409)
        pw = str((await _body(request)).get("password") or "")
        if len(pw) < 10:
            return JSONResponse({"ok": False, "error": "管理员密码至少 10 位"}, status_code=400)
        try:
            guard.passclient.set(config.ADMIN_PASS_ENTRY, pw)
        except PassError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        core.audit.log("admin_bootstrap")
        return _set_cookie(JSONResponse({"ok": True}))

    @app.post("/admin/api/login")
    async def admin_login(request: Request):
        locked = guard.locked_for()
        if locked > 0:
            return JSONResponse({"ok": False, "error": "locked", "retry_after": int(locked) + 1},
                                status_code=429)
        pw = str((await _body(request)).get("password") or "")
        try:
            ok = guard.check_password(pw)
        except (PassError, GpgError) as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        if not ok:
            locked = guard.locked_for()
            code = 429 if locked > 0 else 401
            return JSONResponse({"ok": False, "error": "locked" if locked > 0 else "wrong",
                                 "retry_after": int(locked) + 1}, status_code=code)
        return _set_cookie(JSONResponse({"ok": True}))

    @app.post("/admin/api/unlock")
    async def admin_unlock(request: Request):
        """激活取密（批 A-8）：probe 语义——只暖 gpg-agent 缓存（headless 取密恢复），
        不签发会话 cookie、不轮换口令、不改变登录态。失败计入共享锁定计数（=自带限速）。"""
        locked = guard.locked_for()
        if locked > 0:
            return JSONResponse({"ok": False, "error": "locked", "retry_after": int(locked) + 1},
                                status_code=429)
        pw = str((await _body(request)).get("password") or "")
        try:
            ok = guard.check_password(pw)
        except (PassError, GpgError) as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        if not ok:
            locked = guard.locked_for()
            code = 429 if locked > 0 else 401
            return JSONResponse({"ok": False, "error": "locked" if locked > 0 else "wrong",
                                 "retry_after": int(locked) + 1}, status_code=code)
        core.audit.log("admin_store_unlock")
        return JSONResponse({"ok": True, "store_ready": bool(guard.store_ready)})

    @app.post("/admin/api/logout")
    def admin_logout(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        guard.bump_session_epoch()   # 真失效：登出后所有旧 cookie（含本张）立即 401
        core.audit.log("admin_logout")
        return _set_cookie(JSONResponse({"ok": True}), clear=True)

    # ---------- 认证后：状态/bw ----------
    @app.get("/admin/api/status")
    def admin_status(request: Request):
        err = _auth_err(request)
        if err:
            return err
        out = {"uptime_s": int(time.time() - guard._started), "bw": None, "bw_error": None,
               "has_master": False, "has_apikey": False, "passkeys": 0,
               "passphrase_set": guard.gpg_mode(), "store_ready": guard.store_ready}
        try:
            out["has_master"] = guard.passclient.get(config.BW_PASS_ENTRY) is not None
        except PassError:
            pass
        try:  # 以 pass 存储为准（与适配器类型无关；mock 模式下也 truthful）
            out["has_apikey"] = (guard.passclient.get(config.BW_PASS_CLIENT_ID) is not None
                                 and guard.passclient.get(config.BW_PASS_CLIENT_SECRET) is not None)
        except PassError:
            out["has_apikey"] = False
        try:
            out["passkeys"] = len(core.webauthn.credentials())
        except Exception:
            out["passkeys"] = 0
        try:
            out["bw"] = core.adapter.status()
        except Exception as e:
            out["bw_error"] = str(e)[:200]
        return out

    @app.post("/admin/api/bw/login")
    def admin_bw_login(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            core.adapter.ensure_ready()
        except Exception as e:
            core.audit.log("admin_bw_login_fail", detail=str(e)[:200])
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=502)
        core.audit.log("admin_bw_login_ok")
        return {"ok": True}

    @app.post("/admin/api/bw/logout")
    def admin_bw_logout(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            core.adapter.logout()
        except Exception as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=502)
        core.audit.log("admin_bw_logout")
        return {"ok": True}

    # ---------- 认证后：密钥存储 ----------
    @app.post("/admin/api/secrets/master")
    async def admin_set_master(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        pw = str((await _body(request)).get("password") or "")
        if not pw:
            return JSONResponse({"ok": False, "error": "密码为空"}, status_code=400)
        try:
            guard.passclient.set(config.BW_PASS_ENTRY, pw)
        except PassError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        core.audit.log("admin_master_updated", master_len=len(pw))  # 只记长度，值绝不落日志
        return {"ok": True}

    @app.post("/admin/api/secrets/apikey")
    async def admin_set_apikey(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        b = await _body(request)
        cid, sec = str(b.get("client_id") or "").strip(), str(b.get("client_secret") or "").strip()
        if not cid or not sec:
            return JSONResponse({"ok": False, "error": "client_id 与 client_secret 均不能为空"}, status_code=400)
        try:
            guard.passclient.set(config.BW_PASS_CLIENT_ID, cid)
            guard.passclient.set(config.BW_PASS_CLIENT_SECRET, sec)
        except PassError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        core.audit.log("admin_apikey_updated", client_id_len=len(cid))  # secret 长度键会被审计脱敏，属预期
        return {"ok": True}

    @app.delete("/admin/api/secrets/apikey")
    def admin_clear_apikey(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            guard.passclient.remove(config.BW_PASS_CLIENT_ID)
            guard.passclient.remove(config.BW_PASS_CLIENT_SECRET)
        except PassError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        core.audit.log("admin_apikey_cleared")
        return {"ok": True}

    # ---------- GPG 凭证库口令（方案三：口令只存所有者脑中，broker 永不存储） ----------
    @app.post("/admin/api/passphrase/set")
    async def admin_passphrase_set(request: Request):
        """首设（State A）：仅 canary 缺失时开放——空口令密钥 → 口令保护新密钥轮换。

        与 bootstrap 同为 LAN 先到先得暴露面；设置成功即关闭（再调 409）。
        """
        if guard.gpg_mode():
            return JSONResponse({"ok": False, "error": "口令已设置"}, status_code=409)
        pw = str((await _body(request)).get("password") or "")
        if len(pw) < config.PASSPHRASE_MIN_LEN:
            return JSONResponse({"ok": False, "error": f"口令至少 {config.PASSPHRASE_MIN_LEN} 位"},
                                status_code=400)
        try:
            out = guard.gpg.set_passphrase(pw)
        except GpgError as e:
            core.audit.log("admin_passphrase_set_fail", detail=str(e)[:200])
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        # legacy 管理员密码条目 best-effort 删除：GPG 模式已接管登录（双模式判定以 canary 为准，
        # 删除失败不阻塞——残留条目在 GPG 模式下不参与认证）
        try:
            guard.passclient.remove(config.ADMIN_PASS_ENTRY)
        except Exception:
            pass
        core.audit.log("admin_passphrase_set", pw_len=len(pw), entries=out.get("entries", 0))
        return {"ok": True, **out}

    @app.post("/admin/api/passphrase/update")
    async def admin_passphrase_update(request: Request):
        """更新（State B，需会话）：先 probe(old) 验明正身（E10 冷启动语义）→ gen-key 轮换。

        错误旧口令计入与登录相同的锁定计数；轮换任一失败自动回滚（GpgStore._rotate）。
        """
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        if not guard.gpg_mode():
            return JSONResponse({"ok": False, "error": "口令尚未设置"}, status_code=409)
        b = await _body(request)
        old, new = str(b.get("old") or ""), str(b.get("new") or "")
        if not old:
            return JSONResponse({"ok": False, "error": "旧口令不能为空"}, status_code=400)
        if len(new) < config.PASSPHRASE_MIN_LEN:
            return JSONResponse({"ok": False, "error": f"新口令至少 {config.PASSPHRASE_MIN_LEN} 位"},
                                status_code=400)
        if old == new:
            return JSONResponse({"ok": False, "error": "新口令须与旧口令不同"}, status_code=400)
        try:
            ok = guard.gpg.probe(old)
        except GpgError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        if not ok:
            guard._record_fail()
            locked = guard.locked_for()
            if locked > 0:
                return JSONResponse({"ok": False, "error": "locked",
                                     "retry_after": int(locked) + 1}, status_code=429)
            return JSONResponse({"ok": False, "error": "旧口令错误"}, status_code=401)
        try:
            out = guard.gpg.update_passphrase(old, new)
        except GpgError as e:
            core.audit.log("admin_passphrase_update_fail", detail=str(e)[:200])
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=503)
        core.audit.log("admin_passphrase_updated", pw_len=len(new))  # 值绝不落日志
        return {"ok": True, **out}

    # ---------- 认证后：passkey ----------
    @app.get("/admin/api/passkeys")
    def admin_passkeys(request: Request):
        err = _auth_err(request)
        if err:
            return err
        creds = core.webauthn.credentials()
        usage = _usage_from_audit()
        for c in creds:
            c["uses"] = usage.get(str(c["cred_id"])[:16], {"count": 0, "last": ""})
        return {"credentials": creds}

    # D-001 修复（2026-12-26）：passkey 注册必须持有管理员会话。
    # 镜像端点（/approve/*、/enroll/* 的 begin/finish-registration）同样过此闸——
    # cookie path="/" 保证浏览器向镜像路径回发会话。无会话 → 401（不再有匿名注册入口）。
    @app.post("/admin/api/passkeys/register-begin")
    def admin_passkey_register_begin(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            state, opts = core.webauthn.begin_registration()
            return {"ok": True, "state": state, "options": opts}
        except WebAuthnError as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=403)
        except Exception as e:
            core.audit.log("admin_passkey_register_begin_error",
                          detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    @app.post("/admin/api/passkeys/register-finish")
    async def admin_passkey_register_finish(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            payload = await request.json()
            label = _ua_label(request.headers.get("user-agent", ""))
            info = core.webauthn.finish_registration(payload.get("state") or "",
                                                     payload.get("credential"), label)
            core.audit.log("passkey_registered", agent_fp="", label=info["label"],
                           cred_id=info["cid"][:16], sign_count=info["sign_count"],
                           via="admin")
            return {"ok": True, "label": info["label"], "cred_id16": info["cid"][:16]}
        except WebAuthnError as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=403)
        except Exception as e:
            core.audit.log("admin_passkey_register_finish_error",
                          detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    @app.post("/admin/api/passkeys/{cid}/revoke")
    def admin_revoke_passkey(cid: str, request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        try:
            out = core.webauthn.revoke(cid)
        except WebAuthnError as e:
            m = str(e)
            code = 409 if "最后一条" in m else 404
            core.audit.log("admin_passkey_revoke_blocked", cred_id=cid[:16], detail=m[:120])
            return JSONResponse({"ok": False, "error": m}, status_code=code)
        core.audit.log("admin_passkey_revoked", cred_id=cid[:16],
                        label=out["label"], remaining=out["remaining"])
        return {"ok": True, **out}

    # ---------- 认证后：ad-hoc 内存绑定（2026-12-21：批准即门禁的 ephemeral target） ----------
    @app.get("/admin/api/adhoc")
    def admin_adhoc_list(request: Request):
        err = _auth_err(request)
        if err:
            return err
        out = []
        for b in core.policy.list_adhoc():
            cfg = b["cfg"] or {}
            out.append({"alias": b["alias"], "fp16": (b["fp"] or "")[:16],
                        "agent": core.policy.agent_name(b["fp"]),
                        "upstream": cfg.get("upstream", ""),
                        "auth": (cfg.get("auth") or {}).get("type", "basic"),
                        "bw_item": cfg.get("bw_item", ""),
                        "created": b["created"]})
        return {"bindings": out}

    @app.post("/admin/api/adhoc/revoke")
    async def admin_adhoc_revoke(request: Request):
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        alias = str((await _body(request)).get("alias") or "")
        rec = core.policy.adhoc_binding(alias)
        if rec is None:
            return JSONResponse({"ok": False, "error": "无此 ad-hoc 绑定"}, status_code=404)
        core.approval.close_window(rec["fp"], alias)   # 内存窗口一并清除（吊销即断）
        core.policy.revoke_adhoc(alias)
        core.audit.log("adhoc_revoked", agent_fp=(rec["fp"] or "")[:16], alias=alias)
        return {"ok": True}

    @app.post("/admin/api/adhoc/promote")
    async def admin_adhoc_promote(request: Request):
        """晋升为持久 target（写 targets.json，重启不丢）。

        注意语义：晋升后该 target 走原白名单体系——agent 仍需在 registry/agents.json
        的 allowed_targets 里有它才能 /proxy（与手工注册 target 完全一致）。"""
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        alias = str((await _body(request)).get("alias") or "")
        rec = core.policy.adhoc_binding(alias)
        if rec is None:
            return JSONResponse({"ok": False, "error": "无此 ad-hoc 绑定"}, status_code=404)
        cfg = dict(rec["cfg"] or {})
        cfg.pop("_adhoc", None)
        cfg.setdefault("display_name", f"ad-hoc 晋升: {alias}")
        targets = core.policy.targets()
        if alias in targets:
            return JSONResponse({"ok": False, "error": "持久注册表已有同名 target"}, status_code=409)
        targets[alias] = cfg
        core.policy.set_targets(targets)
        core.approval.close_window(rec["fp"], alias)
        core.policy.revoke_adhoc(alias)
        core.audit.log("adhoc_promoted", agent_fp=(rec["fp"] or "")[:16], alias=alias)
        return {"ok": True, "alias": alias,
                "note": "已持久化；agent 需把该 target 加入 allowed_targets 后方可 /proxy"}

    # ---------- 认证后：Grant 持久授权治理（M1 W5：查看/吊销/kill switch） ----------
    @app.get("/admin/api/grants")
    def admin_grants_list(request: Request, include_revoked: int = 0, limit: int = 200):
        err = _auth_err(request)
        if err:
            return err
        rows = core.approval.grants.list_grants(include_revoked=bool(include_revoked),
                                                 limit=limit)
        for r in rows:
            rec = core.policy.agent_by_id(r["agent_id"])
            r["agent_name"] = rec["name"] if rec else "(未注册/已删档案)"
            r["revoked"] = bool(r["revoked"])
        return {"grants": rows}

    @app.post("/admin/api/grants/revoke")
    async def admin_grants_revoke(request: Request):
        """吊销通道：{id} 单条 / {agent_id} 整档案 / {all:true} kill switch（全库+清窗口）。"""
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        body = await _body(request)
        gid = str(body.get("id") or "")
        aid = str(body.get("agent_id") or "")
        if body.get("all"):
            n = core.approval.grants.revoke_all(reason="admin_kill_switch")
            closed = core.approval.close_all_windows()
            core.audit.log("admin_grant_kill_switch", revoked=n, windows_closed=closed)
            return {"ok": True, "revoked": n, "windows_closed": closed}
        if gid:
            ok = core.approval.grants.revoke(gid, reason="admin_revoke")
            core.audit.log("admin_grant_revoked", grant_id=gid[:16], revoked=bool(ok))
            if not ok:
                return JSONResponse({"ok": False, "error": "无此活跃 grant"}, status_code=404)
            return {"ok": True}
        if aid:
            n = core.approval.grants.revoke_all(agent_id=aid, reason="admin_revoke")
            rec = core.policy.agent_by_id(aid)
            fps = (rec or {}).get("fps") or [aid]  # v1 注册表：agent_id 即 fp
            closed = sum(core.approval.close_windows_for(fp) for fp in fps)
            core.audit.log("admin_grants_revoked_agent", agent_id=aid,
                          revoked=n, windows_closed=closed)
            return {"ok": True, "revoked": n, "windows_closed": closed}
        return JSONResponse({"ok": False, "error": "缺 id 或 agent_id 或 all"}, status_code=400)

    # ---------- 认证后：agent 注册表治理（2026-12-26 P0：清单/白名单/吊销/限速） ----------
    def _mutate_agent(agent_id: str, mutate):
        """合并写注册表：mutate(rec) 就地修改档案。返回 None=成功，否则错误响应。

        v1 遗留键控（agent_id 即 fp）与 v2（agent_id 主键）统一按文档键寻址；
        写盘后 Policy mtime 热加载即时生效（与 enroll/issue-agent 同机制）。"""
        from .policy import agents_doc_to_v2
        if not agent_id:
            return JSONResponse({"ok": False, "error": "缺 agent_id"}, status_code=400)
        doc = agents_doc_to_v2(config.load_json(config.AGENTS_FILE, {}))
        rec = doc["agents"].get(agent_id)
        if rec is None:
            return JSONResponse({"ok": False, "error": "无此 agent 档案"}, status_code=404)
        mutate(rec)
        core.policy.set_agents(doc)
        return None

    @app.get("/admin/api/agents")
    def admin_agents_list(request: Request):
        err = _auth_err(request)
        if err:
            return err
        out = []
        for rec in core.policy.list_agents():
            out.append({"agent_id": rec.get("agent_id", ""),
                        "name": rec.get("name", ""),
                        "codename": rec.get("codename", ""),
                        "fps": rec.get("fps") or [],
                        "allowed_targets": rec.get("allowed_targets") or [],
                        "rate_per_min": rec.get("rate_per_min", 0),
                        "revoked": bool(rec.get("revoked")),
                        "enrolled_via": rec.get("enrolled_via", ""),
                        "enrolled_at": rec.get("enrolled_at", ""),
                        "last_enroll_at": rec.get("last_enroll_at", "")})
        return {"agents": out}

    @app.post("/admin/api/agents/targets")
    async def admin_agent_targets(request: Request):
        """整表替换 allowed_targets（白名单=精确集合语义）。"""
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        body = await _body(request)
        aid = str(body.get("agent_id") or "")
        raw = body.get("targets")
        if not isinstance(raw, list):
            return JSONResponse({"ok": False, "error": "targets 须为数组"}, status_code=400)
        targets: list[str] = []
        for t in raw:
            t = str(t).strip()
            if t and t not in targets:
                targets.append(t)
        err = _mutate_agent(aid, lambda rec: rec.__setitem__("allowed_targets", targets))
        if err is not None:
            return err
        core.audit.log("admin_agent_targets_set", agent_id=aid, targets=targets)
        # 未注册 target 只提示不拦（默认拒绝语义不变；target 可后补注册）
        known = core.policy.targets()
        unknown = [t for t in targets if t not in known]
        return {"ok": True, "targets": targets, "unknown_targets": unknown}

    @app.post("/admin/api/agents/revoke")
    async def admin_agent_revoke(request: Request):
        """吊销/解除吊销：revoked 档案不入 fp 索引=全部 mTLS 调用默认拒绝（事实 CRL）。"""
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        body = await _body(request)
        aid = str(body.get("agent_id") or "")
        revoked = bool(body.get("revoked"))

        def mutate(rec):
            if revoked:
                rec["revoked"] = True
            else:
                rec.pop("revoked", None)

        err = _mutate_agent(aid, mutate)
        if err is not None:
            return err
        core.audit.log("admin_agent_revoked" if revoked else "admin_agent_unrevoked",
                       agent_id=aid)
        return {"ok": True, "revoked": revoked}

    @app.post("/admin/api/agents/rate")
    async def admin_agent_rate(request: Request):
        """限速调整；0=拒绝该 agent 全部调用（软封锁，证书仍有效）。"""
        err = _auth_err(request) or _origin_err(request)
        if err:
            return err
        body = await _body(request)
        aid = str(body.get("agent_id") or "")
        try:
            rate = int(body.get("rate_per_min"))
        except (TypeError, ValueError):
            return JSONResponse({"ok": False, "error": "rate_per_min 须为整数"}, status_code=400)
        rate = max(0, min(rate, 100000))
        err = _mutate_agent(aid, lambda rec: rec.__setitem__("rate_per_min", rate))
        if err is not None:
            return err
        core.audit.log("admin_agent_rate_set", agent_id=aid, rate_per_min=rate)
        return {"ok": True, "rate_per_min": rate}

    # ---------- 认证后：日志 ----------
    @app.get("/admin/api/logs")
    def admin_logs(request: Request, limit: int = 100, event: str = "", agent: str = "", target: str = ""):
        err = _auth_err(request)
        if err:
            return err
        limit = max(1, min(limit, 1000))
        recs = []
        path = config.AUDIT_DIR / "audit.log"
        if path.exists():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            rec = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if event and not str(rec.get("event", "")).startswith(event):
                            continue
                        if agent and agent not in str(rec.get("agent", "")):
                            continue
                        if target and target not in str(rec.get("target", "")):
                            continue
                        recs.append(rec)
            except OSError as e:
                return JSONResponse({"ok": False, "error": f"日志读取失败: {e}"}, status_code=500)
        recs.reverse()  # 倒序：最新在前
        return {"total": len(recs), "items": recs[:limit]}

    # ---------- 页面 ----------
    html = (_ADMIN_HTML.replace("__CSS__", base_css)
            .replace("__EXTRA__", _ADMIN_EXTRA_CSS)
            .replace("__JS__", _ADMIN_JS))

    @app.get("/admin", response_class=HTMLResponse, include_in_schema=False)
    def admin_page():
        return HTMLResponse(html)

    @app.get("/admin/", response_class=HTMLResponse, include_in_schema=False)
    def admin_page_slash():
        return RedirectResponse("/admin")

    return guard
