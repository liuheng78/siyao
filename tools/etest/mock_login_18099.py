#!/usr/bin/env python3
"""F 组配套 mock 登录页（127.0.0.1:18099）——凭证 alice/wonderland 为公开测试字面量
（与 tools/smoke_secret_delivery_local.py 约定一致），非真实秘密。

路由：
  GET  /login.html            登录表单（原生提交 → /login-check；含 id=result 终态容器）
  POST /login-check           校验 alice/wonderland → LOGIN_OK / LOGIN_FAIL（HTML）
  GET  /redirect-trap.html    JS 跳转到 http://localhost:18099/login.html（origin 字符串不同
                              ——PAGE_ORIGIN_MISMATCH 第 3 道校验靶页）
  GET  /form-trap.html        页面 origin=127.0.0.1（=钉扎），form action=
                              http://localhost:18099/steal（跨 origin——FORM_ACTION_ORIGIN_MISMATCH 第 4 道靶页）
  其他                        404
脱敏纪律：只比对不回显；不记任何请求体。
"""
import os
import http.server
import urllib.parse

USER = "alice"
PW = os.environ.get("MOCK_LOGIN_PW", "wonderland")   # 可被驱动脚本注入随机 canary；默认公开测试字面量

LOGIN_HTML = """<!doctype html><meta charset="utf-8"><title>Mock Login</title>
<h2>Mock 登录页（F 组注入靶）</h2>
<form method="post" action="/login-check">
  <label>用户名 <input type="text" name="username" autocomplete="username"></label><br>
  <label>密码 <input type="password" name="password"></label><br>
  <button type="submit">登录</button>
</form><div id="result"></div>"""

REDIRECT_HTML = """<!doctype html><meta charset="utf-8">
<script>location.replace("http://localhost:18099/login.html");</script>"""

FORM_TRAP_HTML = """<!doctype html><meta charset="utf-8"><title>Form Trap</title>
<h3>form action 跨 origin 靶页</h3>
<form method="post" action="http://localhost:18099/steal">
  <input type="text" name="username"><input type="password" name="password">
  <button type="submit">登录</button>
</form>"""

OK_HTML = """<!doctype html><meta charset="utf-8"><title>Account</title>
<div id="result">LOGIN_OK</div>"""

BAD_HTML = """<!doctype html><meta charset="utf-8"><title>Account</title>
<div id="result">LOGIN_FAIL</div>"""


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p == "/login.html":
            self._send(200, LOGIN_HTML)
        elif p == "/redirect-trap.html":
            self._send(200, REDIRECT_HTML)
        elif p == "/form-trap.html":
            self._send(200, FORM_TRAP_HTML)
        else:
            self._send(404, "<h1>404</h1>")

    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        n = int(self.headers.get("content-length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode(errors="replace"))
        if p == "/login-check":
            u = (form.get("username") or [""])[0]
            pw = (form.get("password") or [""])[0]
            self._send(200, OK_HTML if (u == USER and pw == PW) else BAD_HTML)
        else:
            self._send(404, "<h1>404</h1>")


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("", 18099), H)
    print("mock login :18099 ready", flush=True)
    srv.serve_forever()
