"""HTTP 反向代理 + 服务端认证注入（方案 B 核心：明文永不出 broker）。

auth.type 支持：
- basic / bearer / header：静态注入（原有）
- session_login：broker 持会话反代。首个请求时代 broker 用 BW 凭证登录上游，
  会话凭证（token/cookie）存内存 _SESSIONS，后续请求自动注入；401 时清缓存重登一次。
  密码与会话凭证都永不出 broker——agent 只见业务响应。

session_login 的 target cfg 形状：
{
  "upstream": "http://host",
  "bw_item": "<BW条目名>",
  "auth": {
    "type": "session_login",
    "content_type": "json|form",       // 登录体编码，默认 json；form 启用 CSRF/隐藏域预取
    "login_path": "/api/admin/login",
    "login_body": {"username": "{user}", "password": "{pass}"},
    "session": {"kind": "json", "path": "token"},   // 或 {"kind":"header","name":"..."}
    "inject": {"kind": "bearer"}                     // bearer | header(+name) | cookie(+name)
  }
}

content_type=form（浏览器忠实，2026-12-22 calibre-web 实证）：_do_login 先 GET 登录页
收割 <input type=hidden>（CSRF/next 等）与 Set-Cookie 会话 cookie，再表单 POST；
_effective_auth 为 form 补默认 session.kind=setcookie + inject.kind=cookie。

请求身份一致性保证（2026-12-22，calibre-web 实证教训的系统化）：上游会话指纹可能
绑定请求参数——flask_login strong 会话保护即 SHA-512(真实连接IP|UA)，每请求重算、
不一致强制登出。broker 保证「客户端原始请求 → 上游所见」在身份维度上确定一致：
① User-Agent 钉扎：预取/登录 POST/业务请求同一 UA（auth.user_agent 可覆盖）；
② 客户端可控的 IP 标识头（XFF/X-Real-IP/Forwarded/CF-Connecting-IP/True-Client-IP）
   一律剥离——上游只见 broker 真实连接身份，不受客户端主张影响（可伪造且每次可变，
   透传即破坏一致性）；③ 所有上游客户端 trust_env=False：恒直连，不受代理环境
   变量/netrc 影响；④ form 登录 POST 带浏览器标准的 Origin/Referer。
其余维度忠实透传：method/path/query/body 原样，Host/Content-Length/hop-by-hop 由
httpx 按真实连接重算，客户端自带 Cookie/Authorization 剥离（broker 独占注入）。
"""
import base64
import html as _html
import json
import re
import urllib.parse

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding as asy_padding

from . import config


class UpstreamError(Exception):
    pass


def rsa_encrypt_pkcs1(spki_b64: str, plaintext: str) -> str:
    """用 SPKI(SPKI DER base64) RSA 公钥做 PKCS#1 v1.5 加密，返回 base64。

    对应前端 node 风格 crypto.publicEncrypt(key, buf).toString("base64")（默认 PKCS#1 v1.5 填充）。
    """
    der = base64.b64decode(spki_b64)
    pub = serialization.load_der_public_key(der)
    ct = pub.encrypt(plaintext.encode(), asy_padding.PKCS1v15())
    return base64.b64encode(ct).decode()


def rsa_encrypt_oaep_sha1(spki_b64: str, plaintext: str) -> str:
    """RSA-OAEP（SHA-1 哈希、MGF1-SHA-1、空 label）加密，返回 base64。

    对应浏览器 crypto polyfill（browserify-rsa 系）的默认填充：无参调用 publicEncrypt 时 w=4 → OAEP(SHA-1)。
    DEEPER NETWORK 前端实测即此方案。
    """
    from cryptography.hazmat.primitives import hashes
    der = base64.b64decode(spki_b64)
    pub = serialization.load_der_public_key(der)
    ct = pub.encrypt(plaintext.encode(), asy_padding.OAEP(
        mgf=asy_padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None))
    return base64.b64encode(ct).decode()


class SessionLoginError(UpstreamError):
    """session_login 登录/提取失败。错误文本只含结构信息（状态码/键名），绝不含凭证值。"""


# 会话存储：target -> 凭证。进程内存，容器重启即清空（冷启动自然重登）。
# asyncio 单线程事件模型下 dict 读写无需加锁。
_SESSIONS: dict[str, str] = {}

_FORM_CT = ("form", "application/x-www-form-urlencoded", "x-www-form-urlencoded", "urlencoded")

# session_login 的 User-Agent 一致性锚。flask_login 系上游（calibre-web 等）常开
# session_protection='strong'：登录时 session['_id']=SHA-512(IP|UA)，之后每请求重算
# ident，不一致即清空会话键强制登出（2026-12-22 calibre-web 实证：登录 POST 用 httpx
# 默认 UA、业务 GET 用 curl UA → 必然被登出）。故登录与业务请求必须钉同一 UA；
# 客户端经 auth.user_agent 可覆盖。
_DEFAULT_LOGIN_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                     "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")


def _login_ua(auth: dict) -> str:
    return (auth.get("user_agent") or "").strip() or _DEFAULT_LOGIN_UA


def _effective_auth(auth: dict) -> dict:
    """session_login 归一：content_type=form 时补浏览器忠实默认——会话从 Set-Cookie
    提取（session.kind=setcookie）、以 Cookie 头注入（inject.kind=cookie）。显式
    session/inject 规格优先（legacy target 模式不受影响）；未知 content_type → 拒绝。"""
    if (auth.get("type") or "basic") != "session_login":
        return auth
    ct = (auth.get("content_type") or "").strip().lower()
    if ct in _FORM_CT:
        out = dict(auth)
        out["content_type"] = "form"
        out.setdefault("session", {"kind": "setcookie"})
        out.setdefault("inject", {"kind": "cookie"})
        return out
    if ct and ct not in ("json", "application/json"):
        raise UpstreamError(f"未知 content_type: {auth.get('content_type')!r}（支持 json/form）")
    return auth


async def _prefetch_form(url: str, timeout: httpx.Timeout, ua: str, audit=None):
    """浏览器忠实预取：GET 登录页收割隐藏域（CSRF/next 等，HTML 反转义）与
    Set-Cookie 会话 cookie。预取网络失败/非 2xx 时静默降级为直接 POST（部分上游
    登录端点不接受 GET），返回 (hidden_fields, cookie_header)。UA 与登录 POST/
    业务请求钉同一值——broker 侧全程单一身份。"""
    hidden: dict = {}
    cookies: list = []
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            r = await client.get(url, headers={"Accept": "text/html,application/xhtml+xml",
                                               "User-Agent": ua})
    except httpx.HTTPError as e:
        if audit:
            audit.log("session_login_prefetch_failed", error=type(e).__name__)
        return hidden, ""
    if r.status_code >= 400:
        if audit:
            audit.log("session_login_prefetch_http_status", status=r.status_code)
        return hidden, ""
    page = r.text or ""
    for m in re.finditer(r"<input\b[^>]*>", page, re.I):
        tag = m.group(0)
        if not re.search(r"type\s*=\s*[\"']?hidden", tag, re.I):
            continue
        nm = re.search(r"name\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\">]+))", tag, re.I)
        if not nm:
            continue
        name = _html.unescape(next((g for g in nm.groups() if g is not None), ""))
        vm = re.search(r"value\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\">]+))", tag, re.I)
        value = _html.unescape(next((g for g in vm.groups() if g is not None), "")) if vm else ""
        hidden.setdefault(name, value)
    for k, v in r.headers.multi_items():
        if k.lower() == "set-cookie" and "=" in v:
            cookies.append(v.split(";", 1)[0].strip())
    return hidden, "; ".join(cookies)


def _render(tpl, user: str, password: str):
    """递归渲染登录体模板中的 {user}/{pass} 占位符。"""
    if isinstance(tpl, str):
        return tpl.replace("{user}", user).replace("{pass}", password)
    if isinstance(tpl, dict):
        return {k: _render(v, user, password) for k, v in tpl.items()}
    if isinstance(tpl, list):
        return [_render(v, user, password) for v in tpl]
    return tpl


def _shape(obj) -> str:
    """仅描述 JSON 结构（键名/类型），绝不含值——用于登录响应形状报错。"""
    if isinstance(obj, dict):
        return "keys=" + str(sorted(obj.keys()))
    if isinstance(obj, list):
        return f"list[{len(obj)}]"
    return type(obj).__name__


def _extract_session(auth: dict, r: "httpx.Response") -> str:
    """按 cfg 从登录响应提取会话凭证。失败时报结构不报值。"""
    spec = auth.get("session") or {}
    kind = spec.get("kind", "json")
    if kind == "header":
        name = (spec.get("name") or "").lower()
        for k, v in r.headers.multi_items():
            if k.lower() == name:
                return v
        raise SessionLoginError(
            f"登录响应缺头 {name!r}；实际头名: {sorted(k for k, _ in r.headers.multi_items())}")
    if kind == "setcookie":
        # 收集全部 Set-Cookie 的 name=value 部分（剥掉属性），拼成 Cookie 头可用的串。
        # cookie 名可能每轮登录随机变化，故原样捕获、不硬编码。
        pairs = []
        for k, v in r.headers.multi_items():
            if k.lower() == "set-cookie" and "=" in v:
                pairs.append(v.split(";", 1)[0].strip())
        if not pairs:
            raise SessionLoginError(
                f"登录响应无 Set-Cookie；头名: {sorted(k for k, _ in r.headers.multi_items())}")
        return "; ".join(pairs)
    path = spec.get("path") or "token"
    try:
        data = json.loads(r.content)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise SessionLoginError(
            f"登录响应非 JSON; content-type={r.headers.get('content-type')!r} len={len(r.content)}")
    cur = data
    for p in (x for x in path.split(".") if x):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
            continue
        if isinstance(cur, list) and p.isdigit() and int(p) < len(cur):
            cur = cur[int(p)]
            continue
        raise SessionLoginError(f"会话路径 '{path}' 不存在（断于段 '{p}'）; 当前层: {_shape(cur)}")
    if not isinstance(cur, str) or not cur:
        raise SessionLoginError(f"会话值非非空字符串; type={type(cur).__name__}")
    return cur


def _inject_auth(cfg: dict, headers: dict, user: str, password: str) -> None:
    auth = cfg.get("auth") or {}
    t = auth.get("type", "basic")
    if t == "basic":
        tok = base64.b64encode(f"{user}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {tok}"
    elif t == "bearer":
        headers["Authorization"] = f"Bearer {password}"
    elif t == "header":
        for name, tpl in (auth.get("headers") or {}).items():
            headers[name] = tpl.replace("{{username}}", user).replace("{{password}}", password)
    else:
        raise UpstreamError(f"未知 auth.type: {t}")


def _inject_session(auth: dict, headers: dict, cred: str) -> None:
    spec = auth.get("inject") or {}
    kind = spec.get("kind", "bearer")
    if kind == "bearer":
        headers["Authorization"] = f"Bearer {cred}"
    elif kind == "header":
        headers[spec.get("name") or "X-Session"] = cred
    elif kind == "cookie":
        # spec 带 name → 单 cookie（name=cred）；不带 → cred 原样作 Cookie 头
        # （setcookie 提取产出的已是 "n1=v1; n2=v2" 组合串）
        name = spec.get("name")
        headers["Cookie"] = f"{name}={cred}" if name else cred
    else:
        raise UpstreamError(f"未知 auth.inject.kind: {kind}")


async def _do_login(cfg: dict, auth: dict, user: str, password: str,
                    timeout: httpx.Timeout, target: str, audit=None) -> str:
    """向上游登录端点 POST 凭证，提取会话存入内存。上游错误文本截断透传（正常错误体不含我方密码）。"""
    upstream = (cfg.get("upstream") or "").rstrip("/")
    url = upstream + (auth.get("login_path") or "/login")
    body_tpl = auth.get("login_body") or {"username": "{user}", "password": "{pass}"}
    body_obj = _render(body_tpl, user, password)
    enc = (auth.get("password_encoding") or "").lower()
    if enc in ("rsa_pkcs1_v15", "rsa", "pkcs1v1.5"):
        spki = auth.get("rsa_public_key_spki_b64") or ""
        field = auth.get("encrypt_password_field") or "password"
        if not spki:
            raise SessionLoginError("password_encoding=rsa 需要 rsa_public_key_spki_b64")
        if isinstance(body_obj, dict) and field in body_obj:
            body_obj[field] = rsa_encrypt_pkcs1(spki, str(body_obj[field]))
        else:
            raise SessionLoginError(f"login_body 中找不到待加密字段 {field!r}")
    elif enc in ("rsa_oaep_sha1", "rsa_oaep"):
        spki = auth.get("rsa_public_key_spki_b64") or ""
        field = auth.get("encrypt_password_field") or "password"
        if not spki:
            raise SessionLoginError("password_encoding=rsa_oaep 需要 rsa_public_key_spki_b64")
        if isinstance(body_obj, dict) and field in body_obj:
            body_obj[field] = rsa_encrypt_oaep_sha1(spki, str(body_obj[field]))
        else:
            raise SessionLoginError(f"login_body 中找不到待加密字段 {field!r}")
    elif enc and enc != "none":
        raise SessionLoginError(f"未知 password_encoding: {enc}")
    ct = (auth.get("content_type") or "").strip().lower()
    form = ct in _FORM_CT
    if form:
        # 浏览器忠实：先 GET 登录页收割隐藏域（CSRF/next）与会话 cookie，再表单 POST。
        # 模板字段优先于收割字段——username/password 由 broker 凭证控制，不被页面值覆盖。
        if not isinstance(body_obj, dict):
            raise SessionLoginError("content_type=form 要求 login_body 为映射")
        hidden, cookie_header = await _prefetch_form(url, timeout, _login_ua(auth), audit)
        merged = dict(hidden)
        merged.update({k: str(v) for k, v in body_obj.items()})
        payload = urllib.parse.urlencode(merged).encode()
        _pu = urllib.parse.urlparse(url)
        # 浏览器同源表单 POST 必带 Origin+Referer；部分上游 CSRF/WAF 策略校验之，
        # 缺失会被拒（2026-12-22 身份一致性梳理：登录请求须浏览器忠实）。
        hdrs = {"Content-Type": "application/x-www-form-urlencoded",
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
                "Origin": f"{_pu.scheme}://{_pu.netloc}",
                "Referer": url}
        if cookie_header:
            hdrs["Cookie"] = cookie_header
    else:
        if ct and ct not in ("json", "application/json"):
            raise SessionLoginError(f"未知 content_type: {auth.get('content_type')!r}（支持 json/form）")
        payload = json.dumps(body_obj).encode()
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    hdrs["User-Agent"] = _login_ua(auth)  # 与业务请求钉同一 UA（会话保护一致性）
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        try:
            r = await client.post(url, content=payload, headers=hdrs)
        except httpx.HTTPError as e:
            raise SessionLoginError(f"登录请求失败: {type(e).__name__}")
    if r.status_code >= 400:
        snippet = r.content[:200].decode("utf-8", "replace")
        raise SessionLoginError(f"登录被拒 HTTP {r.status_code}: {snippet}")
    cred = _extract_session(auth, r)
    _SESSIONS[target] = cred
    if audit:
        audit.log("session_login_ok", target=target, cred_len=len(cred))
    return cred


def _looks_unauthenticated(r: "httpx.Response", auth: dict, request_url: str) -> bool:
    """业务响应是否表明当前会话未被上游认可：401，或重定向回登录页。

    Flask 型应用（calibre-web 等）未认证时返回 302→/login?next=… 而非 401，
    且凭证错误时登录 POST 本身是 200 重渲染——只看 401 会把无效会话缓存下来
    永久卡死（2026-12-22 calibre-web 实证教训）。重定向仅当 Location 为相对
    路径或同 host、且路径指向 login_path 时才采信（避免误伤 SSO 外跳）。"""
    if r.status_code == 401:
        return True
    if r.status_code in (301, 302, 303, 307, 308):
        loc = (r.headers.get("location") or "").strip()
        if not loc:
            return False
        u = urllib.parse.urlparse(loc)
        base = urllib.parse.urlparse(request_url)
        if u.netloc and u.netloc != base.netloc:
            return False  # 外跳（SSO/IdP）不采信
        lp = (auth.get("login_path") or "/login").split("?")[0].rstrip("/") or "/login"
        path = u.path or ""
        return path == lp or path.startswith(lp + "/")
    return False


async def _forward_session(cfg: dict, auth: dict, method: str, url: str,
                           hdrs: dict, body: bytes, user: str, password: str,
                           target: str, audit=None):
    """session_login 主流程：缓存会话 → 注入 → 未认证信号（401/重定向回登录页）
    清缓存重登一次 → 重试。新登录的业务响应仍被判未认证 → 抛错且不留缓存
    （防无效会话投毒：Flask 型上游凭证错误是 200 重渲染，登录层面不可辨）。"""
    if not target:
        raise UpstreamError("session_login 需要 target 名（会话存储键）")
    timeout = httpx.Timeout(config.UPSTREAM_TIMEOUT, connect=10.0)
    r = None
    for attempt in (1, 2):
        cred = _SESSIONS.get(target)
        used_cached = cred is not None
        if cred is None:
            cred = await _do_login(cfg, auth, user, password, timeout, target, audit)
        h = dict(hdrs)
        _inject_session(auth, h, cred)
        # 强制与登录请求同一 UA：flask_login strong 会话保护按 SHA-512(IP|UA) 校验，
        # 客户端（如 curl）UA 与登录 UA 不一致会导致会话被清空强制登出。
        h["User-Agent"] = _login_ua(auth)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
            try:
                r = await client.request(method.upper(), url, headers=h,
                                         content=body if body else None)
            except httpx.HTTPError as e:
                raise UpstreamError(f"上游请求失败: {type(e).__name__}")
        if _looks_unauthenticated(r, auth, url):
            if used_cached and attempt == 1:
                _SESSIONS.pop(target, None)  # 会话过期 → 清缓存，下轮重登
                if audit:
                    audit.log("session_reauth", target=target)
                continue
            _SESSIONS.pop(target, None)  # 新登录即被判无效 → 不留缓存
            raise SessionLoginError("上游判定凭证无效（401/重定向回登录页）")
        break
    resp_headers = [(k, v) for k, v in r.headers.multi_items()]
    if len(r.content) > config.MAX_BODY:
        raise UpstreamError(f"上游响应超上限 {config.MAX_BODY}")
    return r.status_code, resp_headers, r.content


async def forward(cfg: dict, method: str, path: str, query: str, headers: list,
                  body: bytes, user: str, password: str,
                  target: str = "", audit=None) -> tuple[int, list[tuple[str, str]], bytes]:
    """转发业务请求并注入认证。返回 (status, [(name, value)], body)。"""
    upstream = (cfg.get("upstream") or "").rstrip("/")
    if not upstream:
        raise UpstreamError("target 缺少 upstream")
    url = upstream + (path or "/")
    if query:
        url += "?" + query

    hdrs: dict[str, str] = {}
    for k, v in headers:
        if k.lower() not in _STRIP_REQ:
            hdrs[k] = v

    auth = _effective_auth(cfg.get("auth") or {})
    if (auth.get("type") or "basic") == "session_login":
        return await _forward_session(cfg, auth, method, url, hdrs, body,
                                      user, password, target, audit)

    _inject_auth(cfg, hdrs, user, password)

    timeout = httpx.Timeout(config.UPSTREAM_TIMEOUT, connect=10.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        try:
            r = await client.request(method.upper(), url, headers=hdrs,
                                      content=body if body else None)
        except httpx.HTTPError as e:
            raise UpstreamError(f"上游请求失败: {type(e).__name__}")
    resp_headers = [(k, v) for k, v in r.headers.multi_items()]
    if len(r.content) > config.MAX_BODY:
        raise UpstreamError(f"上游响应超上限 {config.MAX_BODY}")
    return r.status_code, resp_headers, r.content


# 不转发给上游的请求头：hop-by-hop、客户端自带认证/cookie 一律剥离（防凭证透传与跨目标串用）。
# IP 标识头同样剥离：flask_login 系上游取 XFF 首值作 remote_addr 参与 SHA-512(IP|UA)
# 会话绑定——客户端主张可随时变化，透传即破坏会话一致性且留下伪造面；上游应只见
# broker 真实连接身份（2026-12-22 身份一致性系统化梳理）。
_STRIP_REQ = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
              "te", "trailer", "transfer-encoding", "upgrade", "content-length",
              "host", "authorization", "cookie",
              "x-forwarded-for", "x-real-ip", "forwarded",
              "cf-connecting-ip", "true-client-ip"}

_STRIP_RESP = {"connection", "keep-alive", "transfer-encoding", "content-length",
               "content-encoding"}  # httpx 已自动解码 body，长度头需重算（由调用方序列化时补）