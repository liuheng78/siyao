"""浏览器侧 FastAPI：批准页（单页整合：证书指引 + passkey 注册 + 审批）、健康检查、CA 下载。

设计原则（2026-12-20 UX 整合）：
- 批准页是唯一用户入口；注册/证书指引内联嵌于同页，失败时引导恢复
- 用户可见信息只保留决策所需（谁在请求、请求什么、事由、倒计时）；技术参数一律不上页面
- agent 自述理由标注为不可信文本；安全不变量：明文凭证绝不回传浏览器
"""
import json
import re
import time

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from . import __version__, config
from .admin import _COOKIE
from .approval import ApprovalError
from .enroll import EnrollmentError
from .errors import ErrorCode
from .handlers import Core
from .webauthn_svc import WebAuthnError

_CSS = """
:root{
  --bg:#f4f5f7;--card:#ffffff;--text:#191c22;--muted:#697080;--line:#e6e8ec;
  --accent:#4f46e5;--accent-soft:#eef0fe;--ok:#157f3d;--ok-soft:#e9f7ef;
  --err:#c01f2e;--err-soft:#fdeeee;--warn-soft:#fdf6e3;--warn-line:#e8d9a8;
  --radius:18px;--shadow:0 1px 2px rgba(16,24,40,.05),0 8px 28px rgba(16,24,40,.07);
}
@media (prefers-color-scheme:dark){:root{
  --bg:#0e1013;--card:#171a1f;--text:#eceef2;--muted:#9aa1ae;--line:#262a31;
  --accent:#8b93f8;--accent-soft:#1d2033;--ok:#4cc07a;--ok-soft:#12261b;
  --err:#f27d88;--err-soft:#2b1518;--warn-soft:#26210f;--warn-line:#4a4022;
  --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 28px rgba(0,0,0,.35);
}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;min-height:100dvh;background:var(--bg);color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","HarmonyOS Sans SC","Microsoft YaHei",sans-serif;
  font-size:16px;line-height:1.6;display:flex;justify-content:center;padding:max(20px,env(safe-area-inset-top)) 16px max(32px,env(safe-area-inset-bottom))}
.wrap{width:100%;max-width:540px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);padding:22px;margin-bottom:14px}
h1{font-size:19px;margin:0 0 2px;letter-spacing:.2px}
.sub{color:var(--muted);font-size:13.5px;margin:0}
.chip{display:inline-block;font-size:12.5px;font-weight:600;padding:3px 11px;border-radius:999px;vertical-align:3px;margin-left:8px}
.chip.pending{background:var(--warn-soft);color:#8a6d1a;border:1px solid var(--warn-line)}
.chip.done{background:var(--ok-soft);color:var(--ok);border:1px solid transparent}
.chip.bad{background:var(--err-soft);color:var(--err);border:1px solid transparent}
@media (prefers-color-scheme:dark){.chip.pending{color:#d9b64e}}
.plain{font-size:15.5px;margin:10px 0 0;line-height:1.7}
.plain b{font-size:17px}
.riskline{margin-top:10px;display:flex;flex-wrap:wrap;gap:6px}
.riskline .chip{margin-left:0}
.kya{margin-top:12px;padding:10px 14px;border-radius:12px;background:var(--bg);border:1px solid var(--line);font-size:13.5px;color:var(--muted)}
.kya b{color:var(--text)}
.unverified{opacity:.85}
.unverified::before{content:"未经验证 ";font-weight:700;color:#8a6d1a}
@media (prefers-color-scheme:dark){.unverified::before{color:#d9b64e}}
.ttl-pick{display:block;margin-top:12px;font-size:14px;color:var(--muted)}
.ttl-pick select{margin-left:8px;font-family:inherit;font-size:14.5px;padding:8px 10px;border-radius:10px;
  border:1px solid var(--line);background:var(--card);color:var(--text)}
.ttl-pick input[type=text]{margin-left:8px;width:min(320px,70%);font-family:inherit;font-size:14.5px;padding:8px 10px;border-radius:10px;
  border:1px solid var(--line);background:var(--card);color:var(--text)}
.rows{margin:14px 0 0;display:grid;grid-template-columns:auto 1fr;gap:7px 16px;font-size:14.5px}
.rows dt{color:var(--muted);white-space:nowrap}
.rows dd{margin:0;word-break:break-all}
.note{font-size:12.5px;color:var(--muted);background:var(--bg);border:1px dashed var(--line);border-radius:10px;padding:8px 12px;margin-top:12px}
details.step{border:1px solid var(--line);border-radius:14px;margin-top:10px;overflow:hidden;background:var(--card)}
details.step[open]{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
details.step summary{cursor:pointer;padding:13px 16px;font-size:14.5px;font-weight:600;list-style:none;display:flex;align-items:center;gap:10px;user-select:none}
details.step summary::-webkit-details-marker{display:none}
details.step summary::after{content:"›";margin-left:auto;color:var(--muted);font-size:18px;transition:transform .15s}
details.step[open] summary::after{transform:rotate(90deg)}
.num{flex:none;width:22px;height:22px;border-radius:50%;background:var(--accent-soft);color:var(--accent);font-size:12.5px;font-weight:700;display:inline-flex;align-items:center;justify-content:center}
.step-body{padding:2px 16px 16px;font-size:14px;color:var(--text)}
.step-body ol{margin:6px 0;padding-left:20px}
.step-body li{margin:4px 0}
.step-body .done-tag{color:var(--ok);font-size:12.5px;font-weight:600}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.btn{display:block;width:100%;min-height:50px;margin-top:10px;border:0;border-radius:14px;font-size:16.5px;font-weight:600;cursor:pointer;
  font-family:inherit;transition:filter .15s,transform .05s;-webkit-tap-highlight-color:transparent}
.btn:active{transform:scale(.985)}
.btn:focus-visible{outline:3px solid var(--accent-soft);outline-offset:2px}
.btn.primary{background:var(--accent);color:#fff}
.btn.primary:hover{filter:brightness(1.08)}
.btn.primary:disabled{background:var(--line);color:var(--muted);cursor:not-allowed;transform:none}
.btn.ghost{background:transparent;color:var(--muted);border:1px solid var(--line);min-height:44px;font-size:14.5px}
.btn.ghost:hover{color:var(--err);border-color:var(--err)}
.btn.small{min-height:42px;font-size:14.5px;border-radius:12px}
#msg{margin:12px 0 0;font-size:14px;font-weight:600;min-height:1.4em}
#msg.good{color:var(--ok)}#msg.bad{color:var(--err)}
.raw{margin-top:8px;font-size:12px;color:var(--muted);white-space:pre-wrap;word-break:break-all;display:none}
.terminal{text-align:center;padding:34px 22px}
.terminal .big{font-size:17px;font-weight:600;margin-bottom:6px}
"""

_JS = """
const PAGE=JSON.parse(document.getElementById('page-data').textContent);
const $=id=>document.getElementById(id);
function b64uToBuf(s){s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
const bin=atob(s);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u.buffer;}
function bufToB64u(buf){const b=new Uint8Array(buf);let s='';const CH=0x8000;
for(let i=0;i<b.length;i+=CH)s+=String.fromCharCode.apply(null,b.subarray(i,i+CH));
return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
function credToJson(c){const r=c.response||{};const out={id:c.id,rawId:c.id,type:c.type,response:{}};
for(const k of['clientDataJSON','authenticatorData','attestationObject','signature','userHandle'])
  if(r[k]!=null)out.response[k]=bufToB64u(r[k]);return out;}
function msg(t,good){const el=$('msg');el.textContent=t||'';el.className=good===true?'good':(good===false?'bad':'');}
function openStep(id){const d=$(id);if(d&&!d.open){d.open=true;d.scrollIntoView({behavior:'smooth',block:'center'});}}
function friendly(e){const m=String((e&&e.message)||e||'');
  if(/TLS certificate|certificate error/i.test(m))return{step:'step-cert',t:'浏览器因证书未受信任而禁用了生物识别——请先完成第 1 步安装根证书，然后完全重启浏览器再试。'};
  if(e&&e.name==='NotAllowedError')return{step:'step-reg',t:'本设备还没有可用的凭证（或请求被取消）。请完成第 2 步注册本设备凭证后重试。'};
  if(e&&e.name==='NotFoundError')return{step:'step-reg',t:'本设备没有此站点的凭证。请完成第 2 步注册后重试。'};
  if(e&&e.name==='InvalidStateError')return{step:null,t:'本设备已有可用凭证，请直接点击「批准」。'};
  if(e&&e.name==='SecurityError')return{step:null,t:'当前浏览器环境不允许生物识别（需受信任的 HTTPS 证书）。请按第 1 步安装根证书。'};
  return{step:null,t:'操作未完成：'+(m||'未知错误')};}
function fail(e){const f=friendly(e);msg(f.t,false);if(f.step)openStep(f.step);
  const raw=$('raw');if(raw){raw.textContent=String((e&&e.stack)||e);raw.style.display='block';}}
let left=PAGE.expires_in|0;
function tick(){const el=$('ttl');if(!el)return;
  if(left<=0){el.textContent='已过期';setButtonsEnabled(false);return;}
  const m=Math.floor(left/60),s=left%60;
  el.textContent=m>0?m+' 分 '+s+' 秒':s+' 秒';left--;setTimeout(tick,1000);}
function setButtonsEnabled(on){for(const id of['approve-btn','deny-btn']){const b=$(id);if(b)b.disabled=!on;}}
async function doApprove(){
  if(!PAGE.getOpts){msg('请求已不在待批状态，请让发起方重新申请。',false);return;}
  const O=PAGE.getOpts;
  msg('请在系统弹窗中完成生物识别验证…',null);
  try{
    const cred=await navigator.credentials.get({publicKey:{
      challenge:b64uToBuf(O.challenge),rpId:O.rpId,timeout:O.timeout||120000,
      userVerification:O.userVerification||'required',
      allowCredentials:(O.allowCredentials||[]).map(c=>({id:b64uToBuf(c.id),type:c.type||'public-key'}))}});
    msg('验证通过，正在确认…',null);
    const ttlSel=$('ttl-sel');
    const payload={credential:credToJson(cred)};
    if(ttlSel)payload.ttl_seconds=+ttlSel.value;
    const purInp=$('purpose-inp');if(purInp&&purInp.value.trim())payload.purpose=purInp.value.trim();
    const r=await fetch(location.pathname+'/verify',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(payload)});
    const j=await r.json();
    if(j.ok){approvedUI(j);}else{msg(j.error||'验证未通过',false);}
  }catch(e){fail(e);}}
function approvedUI(j){
  const winSec=(j.window_seconds|0);
  if(j.grant){
    msg('已批准。持久授权：'+j.grant.capability+' 档 · '+Math.max(1,Math.round(j.grant.ttl_seconds/60))+' 分钟内使用免重批。',true);
  }else{
    msg('已批准。授权窗口 '+Math.max(1,Math.round(winSec/60))+' 分钟（期间使用自动续期）。',true);
  }
  setButtonsEnabled(false);
  const chip=$('chip');if(chip){chip.textContent='已批准';chip.className='chip done';}}
async function doRegister(){
  msg('正在准备注册…',null);
  try{
    const r=await fetch(location.pathname+'/begin-registration',{method:'POST'});
    const j=await r.json();
    if(!j.ok){msg(j.error||'无法开始注册',false);return;}
    const O=j.options;
    msg('请在系统弹窗中完成生物识别验证…',null);
    const cred=await navigator.credentials.create({publicKey:{
      challenge:b64uToBuf(O.challenge),rp:O.rp,user:{id:b64uToBuf(O.user.id),name:O.user.name,displayName:O.user.displayName},
      pubKeyCredParams:O.pubKeyCredParams,timeout:O.timeout||60000,
      excludeCredentials:(O.excludeCredentials||[]).map(c=>({id:b64uToBuf(c.id),type:c.type||'public-key'})),
      authenticatorSelection:O.authenticatorSelection||undefined,attestation:O.attestation}});
    const r2=await fetch(location.pathname+'/finish-registration',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({credential:credToJson(cred),state:j.state})});
    const j2=await r2.json();
    if(j2.ok){msg('本设备凭证注册成功（'+j2.label+'）。现在可以点击「批准」了。',true);
      const tag=$('reg-done');if(tag)tag.textContent='✓ 已完成';}
    else msg(j2.error||'注册未通过',false);
  }catch(e){fail(e);}}
async function doDeny(){
  if(!confirm('拒绝此次取密请求？发起方将收到拒绝结果。'))return;
  try{
    const r=await fetch(location.pathname+'/deny',{method:'POST'});
    const j=await r.json();
    if(j.ok){msg('已拒绝。',true);setButtonsEnabled(false);
      const chip=$('chip');if(chip){chip.textContent='已拒绝';chip.className='chip bad';}}
    else msg(j.error||'操作失败',false);
  }catch(e){msg('操作失败：'+e,false);}}
if(PAGE.status==='pending'&&PAGE.expires_in>0)tick();else setButtonsEnabled(false);
if(!window.isSecureContext)openStep('step-cert');
"""

# agent 自主入驻授权页专用 JS（2026-12-25）：与 _JS 同构但端点/载荷不同
# （无 TTL/用途选择——入驻只产生身份，不产生 grant）
_ENROLL_JS = """
const PAGE=JSON.parse(document.getElementById('page-data').textContent);
const $=id=>document.getElementById(id);
function b64uToBuf(s){s=String(s).replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
const bin=atob(s);const u=new Uint8Array(bin.length);for(let i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);return u.buffer;}
function bufToB64u(buf){const b=new Uint8Array(buf);let s='';const CH=0x8000;
for(let i=0;i<b.length;i+=CH)s+=String.fromCharCode.apply(null,b.subarray(i,i+CH));
return btoa(s).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}
function credToJson(c){const r=c.response||{};const out={id:c.id,rawId:c.id,type:c.type,response:{}};
for(const k of['clientDataJSON','authenticatorData','attestationObject','signature','userHandle'])
  if(r[k]!=null)out.response[k]=bufToB64u(r[k]);return out;}
function msg(t,good){const el=$('msg');el.textContent=t||'';el.className=good===true?'good':(good===false?'bad':'');}
function openStep(id){const d=$(id);if(d&&!d.open){d.open=true;d.scrollIntoView({behavior:'smooth',block:'center'});}}
function friendly(e){const m=String((e&&e.message)||e||'');
  if(/TLS certificate|certificate error/i.test(m))return{step:'step-cert',t:'浏览器因证书未受信任而禁用了生物识别——请先完成第 1 步安装根证书，然后完全重启浏览器再试。'};
  if(e&&e.name==='NotAllowedError')return{step:'step-reg',t:'本设备还没有可用的凭证（或请求被取消）。请完成第 2 步注册本设备凭证后重试。'};
  if(e&&e.name==='NotFoundError')return{step:'step-reg',t:'本设备没有此站点的凭证。请完成第 2 步注册后重试。'};
  if(e&&e.name==='InvalidStateError')return{step:null,t:'本设备已有可用凭证，请直接点击「批准」。'};
  if(e&&e.name==='SecurityError')return{step:null,t:'当前浏览器环境不允许生物识别（需受信任的 HTTPS 证书）。请按第 1 步安装根证书。'};
  return{step:null,t:'操作未完成：'+(m||'未知错误')};}
function fail(e){const f=friendly(e);msg(f.t,false);if(f.step)openStep(f.step);
  const raw=$('raw');if(raw){raw.textContent=String((e&&e.stack)||e);raw.style.display='block';}}
let left=PAGE.expires_in|0;
function tick(){const el=$('ttl');if(!el)return;
  if(left<=0){el.textContent='已过期';setButtonsEnabled(false);return;}
  const m=Math.floor(left/60),s=left%60;
  el.textContent=m>0?m+' 分 '+s+' 秒':s+' 秒';left--;setTimeout(tick,1000);}
function setButtonsEnabled(on){for(const id of['approve-btn','deny-btn']){const b=$(id);if(b)b.disabled=!on;}}
async function doEnrollApprove(){
  if(!PAGE.getOpts){msg('入驻请求已不在待批状态。',false);return;}
  const O=PAGE.getOpts;
  msg('请在系统弹窗中完成生物识别验证…',null);
  try{
    const cred=await navigator.credentials.get({publicKey:{
      challenge:b64uToBuf(O.challenge),rpId:O.rpId,timeout:O.timeout||120000,
      userVerification:O.userVerification||'required',
      allowCredentials:(O.allowCredentials||[]).map(c=>({id:b64uToBuf(c.id),type:c.type||'public-key'}))}});
    msg('验证通过，正在签发证书…',null);
    const bodyObj={credential:credToJson(cred)};
    const owInp=$('owner-inp'),agInp=$('agent-name-inp');
    if(owInp&&owInp.value.trim())bodyObj.owner_codename=owInp.value.trim();
    if(agInp&&agInp.value.trim())bodyObj.agent_codename=agInp.value.trim();
    const r=await fetch(location.pathname+'/verify',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(bodyObj)});
    const j=await r.json();
    if(j.ok){msg('已批准。发起方可领取证书了。',true);setButtonsEnabled(false);
      const chip=$('chip');if(chip){chip.textContent='已批准';chip.className='chip done';}}
    else msg(j.error||'验证未通过',false);
  }catch(e){fail(e);}}
async function doEnrollRegister(){
  msg('正在准备注册…',null);
  try{
    const r=await fetch(location.pathname+'/begin-registration',{method:'POST'});
    const j=await r.json();
    if(!j.ok){msg(j.error||'无法开始注册',false);return;}
    const O=j.options;
    msg('请在系统弹窗中完成生物识别验证…',null);
    const cred=await navigator.credentials.create({publicKey:{
      challenge:b64uToBuf(O.challenge),rp:O.rp,user:{id:b64uToBuf(O.user.id),name:O.user.name,displayName:O.user.displayName},
      pubKeyCredParams:O.pubKeyCredParams,timeout:O.timeout||60000,
      excludeCredentials:(O.excludeCredentials||[]).map(c=>({id:b64uToBuf(c.id),type:c.type||'public-key'})),
      authenticatorSelection:O.authenticatorSelection||undefined,attestation:O.attestation}});
    const r2=await fetch(location.pathname+'/finish-registration',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({credential:credToJson(cred),state:j.state})});
    const j2=await r2.json();
    if(j2.ok){msg('本设备凭证注册成功（'+j2.label+'）。现在可以点击「批准」了。',true);
      const tag=$('reg-done');if(tag)tag.textContent='✓ 已完成';}
    else msg(j2.error||'注册未通过',false);
  }catch(e){fail(e);}}
async function doEnrollDeny(){
  if(!confirm('拒绝此次入驻请求？发起方将收到拒绝结果。'))return;
  try{
    const r=await fetch(location.pathname+'/deny',{method:'POST'});
    const j=await r.json();
    if(j.ok){msg('已拒绝。',true);setButtonsEnabled(false);
      const chip=$('chip');if(chip){chip.textContent='已拒绝';chip.className='chip bad';}}
    else msg(j.error||'操作失败',false);
  }catch(e){msg('操作失败：'+e,false);}}
if(PAGE.status==='pending'&&PAGE.expires_in>0)tick();else setButtonsEnabled(false);
if(!window.isSecureContext)openStep('step-cert');
"""


def _esc(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


# --- W3 批准页信息架构（方向1：人话区 + 风险标注 + KYA 身份卡片）---
_TTL_PRESETS = (900, 3600, 28800, 86400, 604800)  # 15分/1时/8时/24时/7天（档位细分待所有者定稿）
_TTL_LABELS = {900: "15 分钟", 3600: "1 小时", 28800: "8 小时",
               86400: "24 小时", 604800: "7 天"}


def _ttl_options_html() -> str:
    """TTL 预设档位下拉：预选最接近服务端缺省的一档；上限由服务端硬钳制。"""
    default = int(getattr(config, "GRANT_DEFAULT_TTL", 3600))
    best = min(_TTL_PRESETS, key=lambda s: abs(s - default))
    return "".join(
        f'<option value="{s}"{" selected" if s == best else ""}>{_TTL_LABELS[s]}</option>'
        for s in _TTL_PRESETS)


def _host_of(upstream: str) -> str:
    from urllib.parse import urlparse
    try:
        return (urlparse(upstream or "").hostname or "").lower()
    except ValueError:
        return ""


def _mixed_script_host(host: str) -> bool:
    """同形字警示：主机名混用两种以上文字系统的字母（如拉丁+西里尔）——典型仿冒域名信号。"""
    if not host:
        return False
    ascii_a = any(c.isascii() and c.isalpha() for c in host)
    cyr = any("\u0400" <= c <= "\u04ff" for c in host)
    grk = any("\u0370" <= c <= "\u03ff" for c in host)
    return (ascii_a and (cyr or grk)) or (cyr and grk)


def _risk_chips(core, p) -> str:
    """风险标注（服务器计算，非 agent 自述）：首次请求/高频/混文域名。"""
    import datetime as _dt
    fp16 = (p.agent_fp or "")[:16]
    chips = []
    hist = core.audit.recent(fp16, events={"approval_verified"})
    if not hist:
        chips.append('<span class="chip pending">此身份首次请求</span>')
    cutoff = time.time() - 86400
    req24 = 0
    for rec in core.audit.recent(fp16, events={"approval_request", "adhoc_request"}):
        try:
            if _dt.datetime.fromisoformat(str(rec.get("ts", ""))).timestamp() >= cutoff:
                req24 += 1
        except ValueError:
            pass
    if req24 >= 10:
        chips.append(f'<span class="chip pending">高频请求（24h 内 {req24} 次）</span>')
    if _mixed_script_host(_host_of(getattr(p, "upstream", "") or "")):
        chips.append('<span class="chip bad">域名含混文同形字——警惕仿冒</span>')
    return f'<div class="riskline">{"".join(chips)}</div>' if chips else ""


def _kya_line(core, p) -> str:
    """KYA 身份卡片：注册名 + 历史画像（认识它吗）+ 完整指纹（可折叠）。
    认证信任根不变（mTLS 指纹）；此处仅语义层——让所有者认出"这是谁在要什么"。"""
    fp16 = (p.agent_fp or "")[:16]
    hist = core.audit.recent(fp16, events={"approval_verified"})
    targets = sorted({str(r.get("target")) for r in hist if r.get("target")})
    if hist:
        line = f"认识它：<b>{len(hist)}</b> 次历史批准"
        if targets:
            shown = "、".join(_esc(t) for t in targets[:5])
            line += f"，涉及 {len(targets)} 个目标（{shown}{'…' if len(targets) > 5 else ''}）"
    else:
        line = "<b>首次出现</b>——此身份没有历史批准记录"
    return (f'<div class="kya">{line}'
            f'<details style="margin-top:6px"><summary style="cursor:pointer;font-size:13px">'
            f'完整身份指纹（mTLS 证书，不可伪造）</summary>'
            f'<p style="margin:6px 0 0"><code class="cid">{_esc(p.agent_fp)}</code></p></details></div>')


def _plain_summary(p, display: str = "") -> str:
    """人话区：一眼看懂"谁在请求什么"。用途/事由为 agent 自述——强标注未经验证。"""
    name = _esc(p.agent_name)
    if getattr(p, "mode", "legacy") == "adhoc":
        item = f' vault 条目 <b>{_esc(p.item_name or p.target)}</b>' if (p.item_name or p.target) else ""
        host = _host_of(getattr(p, "upstream", "") or "")
        pin = (f'，批准后只能访问 <code>{_esc(host)}</code>（钉扎，无法改道）'
               if host else "")
        s = f'<p class="plain"><b>{name}</b> 想获取{item}{pin}。</p>'
    else:
        what = _esc(display or p.target)
        s = f'<p class="plain"><b>{name}</b> 请求访问 <b>{what}</b> 的凭证。</p>'
    if getattr(p, "purpose", ""):
        s += f'<p class="plain sub">声称用途：<span class="unverified">{_esc(p.purpose)}</span></p>'
    return s


def _auth_extra_rows(p) -> str:
    """token 型 API 登录扩展规格的只读展示（2026-12-22）。login_body 值含
    {user}/{pass} 占位符或字面量——均非凭证本体，展示供所有者核对结构。"""
    extra = getattr(p, "auth_extra", None) or {}
    if not extra:
        return ""
    bits = []
    if extra.get("login_path"):
        bits.append(f'<dt>登录路径</dt><dd><code>{_esc(extra["login_path"])}</code></dd>')
    lb = extra.get("login_body") or {}
    if lb:
        keys = ", ".join(_esc(k) for k in lb)
        bits.append(f'<dt>登录体字段</dt><dd><code>{keys}</code>'
                    f'<span class="sub">（{{user}}/{{pass}} 由 broker 凭证注入，不明文回显）</span></dd>')
    se = extra.get("session") or {}
    if se:
        d = _esc(se.get("kind") or "")
        if se.get("path"):
            d += f'（提取路径 <code>{_esc(se["path"])}</code>）'
        bits.append(f'<dt>会话提取</dt><dd>{d}</dd>')
    inj = extra.get("inject") or {}
    if inj:
        d = _esc(inj.get("kind") or "")
        if inj.get("name"):
            d += f'（名称 <code>{_esc(inj["name"])}</code>）'
        bits.append(f'<dt>会话注入</dt><dd>{d}</dd>')
    return "".join(bits)


def _shell(title: str, body_html: str, page_data: dict | None = None, js: str | None = None) -> str:
    data = json.dumps(page_data or {"status": "none", "expires_in": 0}, ensure_ascii=False)
    return f"""<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta http-equiv="Cache-Control" content="no-store">
<meta name="color-scheme" content="light dark">
<title>{_esc(title)}</title><style>{_CSS}</style></head>
<body><div class="wrap">{body_html}</div>
<script type="application/json" id="page-data">{data}</script>
<script>{js or _JS}</script></body></html>"""


_CERT_STEPS = """
<ol>
<li><b>Windows（Edge/Chrome）</b>：下载后双击 → 安装证书 → "本地计算机" → 将所有证书放入下列存储 → <b>受信任的根证书颁发机构</b> → 完全重启浏览器。</li>
<li><b>Android / 鸿蒙（华为等）</b>：下载后到 系统设置 → 安全 → 更多安全设置 → 从存储安装 → CA 证书（不同机型入口略有差异）。</li>
<li><b>iOS</b>：下载描述文件 → 已下载描述文件中安装 → 设置 → 通用 → 关于本机 → 证书信任设置 → 开启完全信任。</li>
</ol>
<p><a href="/ca.crt" download>下载根证书（broker-rootCA.pem）</a></p>
"""

_REG_STEPS = """
<p>注册后，本设备的生物识别（指纹 / 面容 / Windows Hello）即可用于批准取密请求。每台设备注册一次即可。</p>
<p class="sub">注册凭证须持管理员会话：若提示「需要管理员会话」，请先在新标签打开 <a href="/admin" target="_blank">/admin</a> 登录（首次使用会引导设置管理员密码），再回到本页。</p>
<button class="btn small" onclick="doRegister()" type="button">注册本设备凭证</button>
<p class="sub" id="reg-done" style="margin-top:8px"></p>
"""

_ENROLL_REG_STEPS = """
<p>注册后，本设备的生物识别（指纹 / 面容 / Windows Hello）即可用于批准入驻请求。每台设备注册一次即可（与取密批准页共用凭证库）。</p>
<p class="sub">注册凭证须持管理员会话：若提示「需要管理员会话」，请先在新标签打开 <a href="/admin" target="_blank">/admin</a> 登录（首次使用会引导设置管理员密码），再回到本页。</p>
<button class="btn small" onclick="doEnrollRegister()" type="button">注册本设备凭证</button>
<p class="sub" id="reg-done" style="margin-top:8px"></p>
"""


def _enroll_codename_html() -> str:
    """入驻授权页「所有者填写两个代号」输入区（2026-12-26）。

    语义：人类易识别的称呼（展示/审计元数据），非加密身份——机器身份仍由
    请求代号+公钥指纹+配对码+passkey 决定。镜像批准页 purpose-inp 模式：
    JS 读值入 verify payload → 后端归一落档（注册表 codename / owner.json）。"""
    mx = config.CODENAME_MAX_LEN
    return (f'<label class="ttl-pick">用户代号（您） '
            f'<input type="text" id="owner-inp" maxlength="{mx}" '
            f'placeholder="例：所有者（可留空）"></label>'
            f'<label class="ttl-pick">Agent 代号 '
            f'<input type="text" id="agent-name-inp" maxlength="{mx}" '
            f'placeholder="例：主控 OpenCode（可留空）"></label>'
            f'<p class="sub">两个代号是您给这次入驻起的人类易识别称呼，随批准记录存档'
            f'（注册表/审计）并回传给 agent；不参与加密身份核验。</p>')


def _enroll_page(core, rec) -> str:
    """agent 自主入驻授权页（2026-12-25）：配对码大字展示 + 代号 + 风险标注。
    所有者核对「码一致」才批准——Q1 身份绑定的落点。"""
    pending = rec.status == "pending" and not rec.expired
    chip_cls = "pending" if pending else ("done" if rec.status == "approved" else "bad")
    chip_txt = {"pending": "待批准", "approved": "已批准", "denied": "已拒绝",
                "expired": "已过期", "failed": "已失效"}.get(rec.status, rec.status)

    if pending:
        opts = core.webauthn.make_authentication_options_json(rec.challenge)
        page_data = {"status": "pending",
                     "expires_in": max(0, int(rec.expires - time.time())),
                     "getOpts": opts}
        # 2026-12-26 起 agent_id 由 broker 分配（ag-*，全局唯一）——自报名不入契约，
        # 「同名冒名」在结构上不可能；所有者的信任锚=配对码比对+CSR 公钥指纹。
        risk = ('<div class="riskline"><span class="chip pending">标识符由 broker 分配'
                '（全局唯一）；请比对配对码</span></div>')
        rows = (f'<dl class="rows">'
                f'<dt>分配标识</dt><dd><code class="cid">{_esc(rec.agent_id)}</code></dd>'
                f'<dt>CSR 公钥指纹</dt><dd><code class="cid">{_esc(rec.pub_fp)}</code></dd>'
                f'<dt>来源 IP</dt><dd>{_esc(rec.ip)}</dd>'
                f'<dt>剩余时间</dt><dd id="ttl"></dd>'
                f'<dt>请求 ID</dt><dd><code class="cid">{_esc(rec.eid)}</code> '
                f'<span class="sub">（向 agent 出示此 ID 可核对批准的是哪一笔请求）</span></dd>'
                f'</dl>')
        setup = (f'<div class="card"><h1>首次使用？完成设备设置</h1>'
                 f'<p class="sub">已完成可跳过；批准失败时页面会自动展开对应步骤。</p>'
                 f'<details class="step" id="step-cert"><summary><span class="num">1</span>安装根证书</summary>'
                 f'<div class="step-body">{_CERT_STEPS}</div></details>'
                 f'<details class="step" id="step-reg"><summary><span class="num">2</span>注册本设备凭证'
                 f'<span class="done-tag" id="reg-done"></span></summary>'
                 f'<div class="step-body">{_ENROLL_REG_STEPS}</div></details></div>')
        actions = ('<div class="card">' + _enroll_codename_html() +
                   '<button class="btn primary" id="approve-btn" onclick="doEnrollApprove()" type="button">批准（生物识别）</button>'
                   '<button class="btn ghost" id="deny-btn" onclick="doEnrollDeny()" type="button">拒绝</button>'
                   '<p id="msg"></p><pre class="raw" id="raw"></pre></div>')
        code_html = ('<div class="note" style="text-align:center;padding:14px">'
                     '<div class="sub">配对码——与 agent 在对话中告知您的那个比对；一致才可批准</div>'
                     '<div style="font-size:26px;font-weight:700;letter-spacing:3px;margin-top:6px;'
                     'font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all">'
                     f'{_esc(rec.code)}</div></div>')
        body = (f'<div class="card"><h1>Agent 入驻请求<span class="chip {chip_cls}" id="chip">{chip_txt}</span></h1>'
                f'<p class="plain"><b>{_esc(rec.agent_id)}</b> 请求身份入驻——获得 mTLS 客户端证书（工牌）。'
                f'入驻只产生身份；此后每次取密仍走逐次批准流程。</p>'
                f'{risk}{code_html}'
                f'<details class="step"><summary>技术详情（审计用）</summary>'
                f'<div class="step-body">{rows}</div></details></div>{setup}{actions}')
    else:
        page_data = {"status": rec.status, "expires_in": 0}
        term_msg = {"approved": "已批准——发起方可凭配对码一次性领取证书。",
                    "denied": "已拒绝——发起方将收到拒绝结果。",
                    "expired": "入驻请求已过期——如需入驻，请让发起方重新提交。",
                    "failed": "此请求已失效（验签失败超限）——请让发起方重新提交。"}.get(rec.status, "此请求已结束。")
        body = (f'<div class="card terminal"><div class="big">{_esc(chip_txt)}</div>'
                f'<p class="sub">{_esc(term_msg)}</p></div>')
    return _shell("Agent 入驻批准", body, page_data, js=_ENROLL_JS)


def create_app(core: Core) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, title="siyao")

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/health")
    def health():
        return {"ok": True, "version": __version__,
                "registered_credentials": len(core.webauthn.credentials())}

    @app.get("/ca.crt", response_class=Response)
    def ca_crt():
        if not config.AGENT_CA_PEM.exists():
            return PlainTextResponse("CA 未初始化", status_code=404)
        return Response(content=config.AGENT_CA_PEM.read_bytes(),
                        media_type="application/x-x509-ca-cert",
                        headers={"Content-Disposition": 'attachment; filename="broker-rootCA.pem"'})

    # ---------- 批准页（单页整合：请求信息 + 证书指引 + passkey 注册 + 审批） ----------
    @app.get("/approve/{cid}", response_class=HTMLResponse)
    def approve_page(cid: str):
        p = core.approval.get_for_page(cid)
        if p is None:
            return _shell("链接无效", '<div class="card terminal"><div class="big">无此待批记录</div>'
                         '<p class="sub">链接无效、已处理或已过期。如需取密，请让发起方重新申请。</p></div>',
                         {"status": "invalid", "expires_in": 0})

        pending = p.status == "pending"
        cfg_t = core.policy.target(p.target) or {}
        display = str(cfg_t.get("display_name") or p.target)
        chip_cls = "pending" if pending else ("done" if p.status == "approved" else "bad")
        chip_txt = {"pending": "待批准", "approved": "已批准",
                    "denied": "已拒绝", "expired": "已过期", "failed": "已失效"}.get(p.status, p.status)

        if getattr(p, "mode", "legacy") == "adhoc":
            # 2026-12-21 所有者流程修正：条目与目的地在请求时已钉扎（检索在 agent 侧、
            # 对话中确认），批准页只读展示确认信息，不承担探索。
            item_bits = _esc(p.item_name) if p.item_name else "—"
            if p.item_ref and p.item_name:
                item_bits += f' <span class="sub">({_esc(p.item_ref)})</span>'
            rows = (f'<dl class="rows">'
                    f'<dt>请求方</dt><dd>{_esc(p.agent_name)}</dd>'
                    f'<dt>请求模式</dt><dd>ad-hoc（批准即门禁）</dd>'
                    f'<dt>vault 条目</dt><dd>{item_bits}</dd>'
                    f'<dt>钉扎目的地</dt><dd><code>{_esc(p.upstream or "—")}</code></dd>'
                    f'<dt>注入方式</dt><dd>{_esc(p.auth_type + (f"（{p.content_type}）" if p.content_type else ""))}</dd>'
                    f'{_auth_extra_rows(p)}'
                    f'<dt>剩余时间</dt><dd id="ttl">{"—" if not pending else ""}</dd>'
                    f'<dt>请求 ID</dt><dd><code class="cid">{_esc(cid)}</code> '
                    f'<span class="sub">（向 agent 出示此 ID 可核对批准的是哪一笔请求）</span></dd>'
                    f'</dl>')
        else:
            rows = (f'<dl class="rows">'
                    f'<dt>请求方</dt><dd>{_esc(p.agent_name)}</dd>'
                    f'<dt>目标服务</dt><dd>{_esc(display)}</dd>'
                    f'<dt>剩余时间</dt><dd id="ttl">{"—" if not pending else ""}</dd>'
                    f'<dt>请求 ID</dt><dd><code class="cid">{_esc(cid)}</code> '
                    f'<span class="sub">（向 agent 出示此 ID 可核对批准的是哪一笔请求）</span></dd>'
                    f'</dl>')
        reason_html = ""
        if p.reason:
            reason_html = (f'<div class="note">申请事由（由请求方提供，未经验证）：{_esc(p.reason)}</div>')

        if pending:
            opts = core.webauthn.make_authentication_options_json(p.challenge)
            page_data = {"status": "pending", "expires_in": max(0, int(p.expires - time.time())),
                         "getOpts": opts}
            setup = (f'<div class="card"><h1>首次使用？完成设备设置</h1>'
                     f'<p class="sub">已完成可跳过；批准失败时页面会自动展开对应步骤。</p>'
                     f'<details class="step" id="step-cert"><summary><span class="num">1</span>安装根证书</summary>'
                     f'<div class="step-body">{_CERT_STEPS}</div></details>'
                     f'<details class="step" id="step-reg"><summary><span class="num">2</span>注册本设备凭证'
                     f'<span class="done-tag" id="reg-done"></span></summary>'
                     f'<div class="step-body">{_REG_STEPS}</div></details></div>')
            ttl_html = ""
            if config.GRANT_ENABLED:
                from .grants import PURPOSE_MAX_LEN
                ph = (_esc(p.purpose) if p.purpose
                      else "例：每日复盘 / 电子书入库（用途短语，可留空）")
                ttl_html = (f'<label class="ttl-pick">本次授权用途 '
                            f'<input type="text" id="purpose-inp" maxlength="{PURPOSE_MAX_LEN}" '
                            f'placeholder="{ph}"></label>'
                            f'<label class="ttl-pick">授权有效期 '
                            f'<select id="ttl-sel">{_ttl_options_html()}</select></label>'
                            f'<p class="sub">用途短语以您填写为准（留空则用请求方声称值）；有效期内使用免重批，超出服务端上限将被强制截短。</p>')
            actions = ('<div class="card">' + ttl_html +
                       '<button class="btn primary" id="approve-btn" onclick="doApprove()" type="button">批准（生物识别）</button>'
                       '<button class="btn ghost" id="deny-btn" onclick="doDeny()" type="button">拒绝</button>'
                       '<p id="msg"></p><pre class="raw" id="raw"></pre></div>')
            tech = (f'<details class="step"><summary>技术详情（审计用）</summary>'
                    f'<div class="step-body">{rows}</div></details>')
            body = (f'<div class="card"><h1>取密请求<span class="chip {chip_cls}" id="chip">{chip_txt}</span></h1>'
                    f'{_plain_summary(p, display)}{_risk_chips(core, p)}{_kya_line(core, p)}'
                    f'{tech}{reason_html}</div>{setup}{actions}')
        else:
            page_data = {"status": p.status, "expires_in": 0}
            term_msg = {"approved": "已批准——发起方已获得授权。",
                        "denied": "已拒绝——发起方将收到拒绝结果。",
                        "expired": "请求已过期——如需取密，请让发起方重新申请。",
                        "failed": "此请求已失效——如需取密，请让发起方重新申请。"}.get(p.status, "此请求已结束。")
            body = (f'<div class="card terminal"><div class="big">{_esc(chip_txt)}</div>'
                    f'<p class="sub">{_esc(term_msg)}</p></div>')
        return _shell("取密批准请求", body, page_data)

    @app.post("/approve/{cid}/verify")
    async def approve_verify(cid: str, request: Request):
        try:
            payload = await request.json()
            credential = payload.get("credential")
            if not credential:
                raise ApprovalError("缺少 credential")
            # Grant 选择（M1）：批准页可随断言附带 {ttl_seconds?, capability?, purpose?}
            # ——所有者的选择权威；缺省由 approval 层回落（agent 声明→保守缺省）
            grant_opts = {k: payload[k] for k in ("ttl_seconds", "capability", "purpose")
                          if k in payload}
            res = core.verify_assertion_and_open(cid, credential, grant_opts=grant_opts or None)
            out = {"ok": True, "window_seconds": res.get("window_seconds", config.CRED_WINDOW)}
            if res.get("grant"):
                out["grant"] = res["grant"]
            return out
        except (ApprovalError, WebAuthnError) as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=403)
        except Exception as e:
            core.audit.log("verify_endpoint_error", detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    @app.post("/approve/{cid}/deny")
    def approve_deny(cid: str):
        try:
            core.deny(cid, by="page")
            return {"ok": True}
        except ApprovalError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=404)

    # ---------- passkey 注册（绑定待批挑战，替代旧 reg_token 独立注册页） ----------
    def _pending_or_404(cid: str):
        p = core.approval.get_for_page(cid)
        if p is None or p.status != "pending":
            raise ApprovalError("无待批请求或已结束")
        return p

    @app.post("/approve/{cid}/begin-registration")
    def begin_registration(cid: str, request: Request):
        gate = _admin_gate(core, request)
        if gate:
            return gate
        try:
            _pending_or_404(cid)
            state, opts = core.webauthn.begin_registration()
            return {"ok": True, "state": state, "options": opts}
        except ApprovalError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=404)

    @app.post("/approve/{cid}/finish-registration")
    async def finish_registration(cid: str, request: Request):
        gate = _admin_gate(core, request)
        if gate:
            return gate
        try:
            _pending_or_404(cid)
            payload = await request.json()
            label = _label_from_ua(request.headers.get("user-agent", ""))
            info = core.webauthn.finish_registration(payload.get("state") or "",
                                                     payload.get("credential"), label)
            core.audit.log("passkey_registered", agent_fp="", label=info["label"],
                           cred_id=info["cid"][:16], sign_count=info["sign_count"])
            return {"ok": True, "label": info["label"], "cred_id16": info["cid"][:16]}
        except (ApprovalError, WebAuthnError) as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=403)
        except Exception as e:
            core.audit.log("register_endpoint_error", detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    # ---------- Agent 自主入驻（self-enroll） ----------
    def _client_ip(request: Request) -> str:
        try:
            return (request.client.host if request.client else "unknown") or "unknown"
        except Exception:
            return "unknown"

    @app.post("/enroll")
    async def enroll_submit(request: Request):
        try:
            length = int(request.headers.get("content-length") or 0)
        except ValueError:
            length = 0
        if length > 256 * 1024:   # CSR PEM 正常 1–3KB；256KB 已是天花板（防滥用）
            return JSONResponse({"ok": False, "error": "请求体过大",
                                 "error_code": ErrorCode.PAYLOAD_TOO_LARGE}, status_code=413)
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse({"ok": False, "error": "请求体非合法 JSON",
                                 "error_code": ErrorCode.INVALID_JSON}, status_code=400)
        if not isinstance(payload, dict):
            payload = {}
        csr_raw = payload.get("csr_pem")
        csr_pem = csr_raw.encode() if isinstance(csr_raw, str) else b""
        try:
            rec = core.enroll.submit(csr_pem, str(payload.get("code") or ""),
                                     _client_ip(request))
        except EnrollmentError as e:
            body = {"ok": False, "error": e.message, "error_code": e.error_code}
            if e.error_code == ErrorCode.RATE_LIMITED:
                body["retry_after"] = 60
            return JSONResponse(body, status_code=e.code)
        enroll_url = f"https://{config.PUBLIC_HOST}:{config.BROWSER_PORT}/enroll/{rec.eid}"
        return {"ok": True, "eid": rec.eid, "agent_id": rec.agent_id, "status": "pending",
                "enroll_url": enroll_url,
                "expires_in": max(0, int(rec.expires - time.time())),
                "note": "agent_id 由 broker 分配；请把配对码与入驻链接告知所有者，码一致才可批准"}

    @app.get("/enroll/{eid}/status")
    def enroll_status(request: Request, eid: str, code: str = ""):
        try:
            view = core.enroll.status_view(eid, code, _client_ip(request))
            return {"ok": True, **view}
        except EnrollmentError as e:
            body = {"ok": False, "error": e.message, "error_code": e.error_code}
            if e.error_code == ErrorCode.RATE_LIMITED:
                body["retry_after"] = 30
            return JSONResponse(body, status_code=e.code)

    @app.get("/enroll/{eid}", response_class=HTMLResponse)
    def enroll_page(eid: str):
        rec = core.enroll.get_for_page(eid)
        if rec is None:
            return HTMLResponse(_shell(
                "链接无效",
                '<div class="card terminal"><div class="big">无此入驻记录</div>'
                '<p class="sub">链接无效、已处理或已过期。如需入驻，请让发起方重新提交。</p></div>',
                {"status": "invalid", "expires_in": 0}, js=_ENROLL_JS))
        return HTMLResponse(_enroll_page(core, rec))

    @app.post("/enroll/{eid}/verify")
    async def enroll_verify(eid: str, request: Request):
        try:
            payload = await request.json()
            credential = payload.get("credential")
            if not credential:
                raise EnrollmentError(400, "缺少 credential", ErrorCode.BAD_REQUEST)
            # 所有者填写的友好代号（2026-12-26）：仅展示/审计元数据，缺省=不记录
            codenames = {k: payload[k] for k in ("owner_codename", "agent_codename")
                         if k in payload}
            rec = core.enroll.approve(eid, credential, codenames=codenames or None)
            return {"ok": True, "agent_id": rec.agent_id,
                    "note": "发起方可凭配对码领取证书（一次性交付）"}
        except EnrollmentError as e:
            return JSONResponse({"ok": False, "error": str(e)[:300],
                                 "error_code": e.error_code}, status_code=e.code)
        except Exception as e:
            core.audit.log("enroll_verify_endpoint_error", detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    @app.post("/enroll/{eid}/deny")
    def enroll_deny(eid: str):
        try:
            core.enroll.deny(eid, by="page")
            return {"ok": True}
        except EnrollmentError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200],
                                 "error_code": e.error_code}, status_code=e.code)

    def _enroll_or_404(eid: str):
        if core.enroll.get_for_page(eid) is None:
            raise EnrollmentError(404, "无此入驻请求或已过期", ErrorCode.ENROLLMENT_NOT_FOUND)

    @app.post("/enroll/{eid}/begin-registration")
    def enroll_begin_registration(eid: str, request: Request):
        gate = _admin_gate(core, request)
        if gate:
            return gate
        try:
            _enroll_or_404(eid)
            state, opts = core.webauthn.begin_registration()
            return {"ok": True, "state": state, "options": opts}
        except EnrollmentError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=404)

    @app.post("/enroll/{eid}/finish-registration")
    async def enroll_finish_registration(eid: str, request: Request):
        gate = _admin_gate(core, request)
        if gate:
            return gate
        try:
            _enroll_or_404(eid)
            payload = await request.json()
            label = _label_from_ua(request.headers.get("user-agent", ""))
            info = core.webauthn.finish_registration(payload.get("state") or "",
                                                     payload.get("credential"), label)
            core.audit.log("passkey_registered", agent_fp="", label=info["label"],
                           cred_id=info["cid"][:16], sign_count=info["sign_count"],
                           via="enroll")
            return {"ok": True, "label": info["label"], "cred_id16": info["cid"][:16]}
        except EnrollmentError as e:
            return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=404)
        except WebAuthnError as e:
            return JSONResponse({"ok": False, "error": str(e)[:300]}, status_code=403)
        except Exception as e:
            core.audit.log("enroll_register_endpoint_error", detail=f"{type(e).__name__}: {e}"[:200])
            return JSONResponse({"ok": False, "error": "内部错误"}, status_code=500)

    from .admin import register_admin_routes
    register_admin_routes(app, core, base_css=_CSS)

    return app


_UA_ANDROID = re.compile(r"Android\s+\d+(?:\.\d+)?;\s*([^;)]+?)\s*[;)]")


def _admin_gate(core, request: Request):
    """D-001 修复（2026-12-26）：passkey 注册镜像端点的管理员会话闸。

    注册 4 个镜像端点（/approve|/enroll × begin|finish-registration）原先完全公开：
    LAN 任意设备可伪造 attestation(fmt=none) 自注册为「所有者凭证」→ 自批入驻 → 接管 agent。
    现在统一要求管理员会话 cookie（登录 /admin 后由浏览器自动回发，cookie path="/"）。
    无会话 → 401 + 指引文案。bootstrap 先到先得语义不变（见 admin.py AdminGuard 注释）。
    """
    guard = getattr(core, "admin_guard", None)
    if guard is None or not guard.cookie_valid(request.cookies.get(_COOKIE)):
        return JSONResponse(
            {"ok": False, "error": "需要管理员会话：请先打开 /admin 登录，再注册凭证。",
             "error_code": "UNAUTHENTICATED"}, status_code=401)
    return None


def _label_from_ua(ua: str) -> str:
    """从 User-Agent 派生设备标签（替代手动输入，用户零负担）。"""
    if not ua:
        return "unknown-device"
    m = _UA_ANDROID.search(ua)
    if m:
        return m.group(1).strip()[:40]
    for token, label in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Windows NT", "Windows PC"),
                         ("Macintosh", "Mac"), ("Linux", "Linux"), ("HarmonyOS", "HarmonyOS"),
                         ("HUAWEI", "Huawei")):
        if token in ua:
            return label
    return ua[:40]