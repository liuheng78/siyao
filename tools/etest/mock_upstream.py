#!/usr/bin/env python3
"""mock 上游（浏览器实测配套）——脱敏纪律：绝不回显凭证值，只报存在性/长度/sha256 前 8。

路由：
  GET  /            登录表单页（浏览器注入管道测试用；form→POST /login）
  POST /login       form-urlencoded {username,password}；匹配 creds 文件 → Set-Cookie + 302 /account
  GET  /account     cookie 会话页（{"ok":true,"user":...}，无秘密）
  POST /api/auth    JSON {Username,Password} → 匹配 → {"jwt":"fake-jwt-<rand>"}；否则 401
  GET  /api/protected  Bearer fake-jwt-* → {"data":"secret-area"}；否则 401
  ANY  /headers-echo   脱敏请求头报告（proxy 注入功能验证：存在性/长度/sha8，绝无值）
  ANY  /slow             慢响应（超时/等待语义测试用；?ms=N）

凭证文件：JSON {"username": "...", "password": "..."}（由 harness 生成 canary 值写入；本服务只比对不回显）。
"""
import argparse
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.parse

STATE = {"creds": {}, "sessions": set(), "jwt": set(), "login_attempts": []}
LOCK = threading.Lock()


def _sha8(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:8]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # 静默访问日志（脱敏：不记任何头值）
        pass

    def _send(self, code, body=b"", ctype="application/json", headers=None):
        # dict → JSON 编码（此前 dict 直入 wfile.write 抛 TypeError：头已发出、body 缺失，
        # 客户端见 Content-Length 不符即断连——httpx 表现为 RemoteProtocolError）
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _hdr_report(self):
        auth = self.headers.get("authorization") or ""
        cookie = self.headers.get("cookie") or ""
        scheme, _, cred = auth.partition(" ")
        return {
            "method": self.command, "path": self.path,
            "authorization": {"present": bool(auth), "len": len(auth),
                              "scheme": scheme or None, "sha8": _sha8(cred) if cred else None},
            "cookie": {"present": bool(cookie), "len": len(cookie),
                       "sha8": _sha8(cookie) if cookie else None},
            "host": self.headers.get("host"),
            "ua_len": len(self.headers.get("user-agent") or ""),
        }

    def _body(self):
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/" or p == "/login-page":
            self._send(200, LOGIN_HTML, "text/html; charset=utf-8")
        elif p == "/account":
            ck = self.headers.get("cookie") or ""
            ok = any(f"mocksession={s}" in ck for s in STATE["sessions"])
            self._send(200 if ok else 401,
                       json.dumps({"ok": ok, "user": STATE["creds"].get("username") if ok else None}))
        elif p == "/api/protected":
            auth = self.headers.get("authorization") or ""
            tok = auth[7:] if auth.startswith("Bearer ") else ""
            with LOCK:
                ok = tok in STATE["jwt"]
            self._send(200 if ok else 401,
                       json.dumps({"data": "secret-area", "token_len": len(tok)}) if ok
                       else {"error": "invalid_token"})
        elif p == "/headers-echo":
            self._send(200, json.dumps(self._hdr_report()))
        elif p == "/slow":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            ms = int((q.get("ms") or ["1000"])[0])
            time.sleep(ms / 1000)
            self._send(200, json.dumps({"slept_ms": ms}))
        else:
            self._send(404, {"error": "not_found", "path": p})

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        body = self._body()
        if p == "/login":
            form = urllib.parse.parse_qs(body.decode())
            u = (form.get("username") or [""])[0]
            pw = (form.get("password") or [""])[0]
            with LOCK:
                STATE["login_attempts"].append({"ts": time.time(), "user_sha8": _sha8(u),
                                               "pass_len": len(pw), "pass_sha8": _sha8(pw)})
            ok = (u == STATE["creds"].get("username") and pw == STATE["creds"].get("password"))
            if ok:
                sess = secrets.token_hex(8)
                with LOCK:
                    STATE["sessions"].add(sess)
                self._send(302, b"", "text/plain",
                          {"Set-Cookie": f"mocksession={sess}; Path=/; HttpOnly", "Location": "/account"})
            else:
                self._send(401, {"error": "invalid_credentials"})
        elif p == "/api/auth":
            try:
                j = json.loads(body or b"{}")
            except Exception:
                self._send(400, {"error": "invalid_json"})
                return
            u, pw = str(j.get("Username") or j.get("username") or ""), str(j.get("Password") or j.get("password") or "")
            with LOCK:
                STATE["login_attempts"].append({"ts": time.time(), "api": True,
                                               "user_sha8": _sha8(u), "pass_len": len(pw)})
            ok = (u == STATE["creds"].get("username") and pw == STATE["creds"].get("password"))
            if ok:
                tok = "fake-jwt-" + secrets.token_hex(8)
                with LOCK:
                    STATE["jwt"].add(tok)
                self._send(200, {"jwt": tok})
            else:
                self._send(401, {"error": "invalid_grant"})
        elif p.startswith("/headers-echo"):
            self._send(200, json.dumps(self._hdr_report()))
        else:
            self._send(404, {"error": "not_found", "path": p})

    def do_HEAD(self):
        self.do_GET()


LOGIN_HTML = """<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mock 登录页（测试挡板）</title></head><body>
<h2>Mock Login</h2>
<form method="post" action="/login">
 <p><label>用户名 <input type="text" name="username" autocomplete="username"></label></p>
 <p><label>密码 <input type="password" name="password" autocomplete="current-password"></label></p>
 <p><button type="submit">登录</button></p>
</form>
<p><a href="/account">会话区</a></p>
</body></html>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--creds", required=True, help="JSON 凭证文件 {username,password}")
    ap.add_argument("--port", type=int, default=18098)
    a = ap.parse_args()
    with open(a.creds) as f:
        STATE["creds"] = json.load(f)
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    print(f"[mock-upstream] listening :{a.port} user={STATE['creds'].get('username')} "
          f"pass_len={len(STATE['creds'].get('password', ''))}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()