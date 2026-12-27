"""Agent 侧 mTLS API 服务器：asyncio TLS 终结 + h11 HTTP/1.1。

身份 = 客户端证书 SHA-256 指纹（TLS 层强制 CERT_REQUIRED + 应用层注册表默认拒绝）。
MVP：每连接处理一个请求即关闭（Connection: close）；请求体缓冲上限 MAX_BODY。
错误响应恒带机器可读 error_code（批 A-1，broker/errors.py 为唯一枚举源）。
"""
import asyncio
import hashlib
import json
import ssl
from urllib.parse import parse_qs

import h11

from . import config
from .approval import ApprovalError
from .bw_adapter import BwError
from .errors import ACTIONS, ErrorCode, classify_bw_error, err_body
from .handlers import Core, RateLimited, WindowMissing
from .openapi_spec import build_spec
from .policy import PolicyError
from .proxy import UpstreamError

REASON = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
          405: "Method Not Allowed", 409: "Conflict", 413: "Payload Too Large",
          429: "Too Many Requests", 502: "Bad Gateway", 503: "Service Unavailable",
          500: "Internal Server Error"}

_OPENAPI_DOC = build_spec()


def _resp_bytes(status: int, headers: list[tuple[str, str]], body: bytes) -> bytes:
    phrase = REASON.get(status, "Unknown")
    out = [f"HTTP/1.1 {status} {phrase}\r\n".encode("ascii")]
    for k, v in headers:
        out.append(f"{k}: {v}\r\n".encode("latin-1"))
    out.append(f"Content-Length: {len(body)}\r\n".encode())
    out.append(b"Connection: close\r\n\r\n")
    out.append(body)
    return b"".join(out)


def _json(status: int, obj) -> bytes:
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    return _resp_bytes(status, [("Content-Type", "application/json; charset=utf-8")], body)


class AgentServer:
    def __init__(self, core: Core):
        self.core = core
        self._server = None

    def _ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(config.SERVER_FULL), str(config.SERVER_KEY))
        ctx.load_verify_locations(cafile=str(config.AGENT_CA_PEM))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client, "0.0.0.0", config.AGENT_PORT, ssl=self._ssl_context())

    async def serve_forever(self) -> None:
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    # --- 连接处理 ---
    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        fp: str | None = None
        try:
            first = await asyncio.wait_for(reader.read(65536), timeout=30)
            ssl_object = writer.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
            if not der:
                self.core.audit.log("tls_no_client_cert", remote=str(peer))
                return
            fp = hashlib.sha256(der).hexdigest()
            if self.core.policy.agent(fp) is None:
                # 未注册证书：接受 TLS 但对所有路由回 403（审计留痕）
                self.core.audit.log("agent_unregistered_cert", remote=str(peer), fp=fp[:16])
            await self._http_loop(reader, writer, fp, first)
        except (asyncio.TimeoutError, ConnectionError, OSError, ssl.SSLError, h11.ProtocolError) as e:
            self.core.audit.log("agent_conn_error", remote=str(peer), fp=(fp or "")[:16],
                                detail=f"{type(e).__name__}: {e}"[:160])
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _http_loop(self, reader, writer, fp: str | None, first: bytes) -> None:
        conn = h11.Connection(our_role=h11.SERVER)
        buf = first
        method = target = None
        headers: list[tuple[str, str]] = []
        body = bytearray()
        try:
            while True:
                if buf:
                    data, buf = buf, b""
                else:
                    data = await asyncio.wait_for(reader.read(65536), timeout=75)
                try:
                    conn.receive_data(data)  # b"" = 客户端 EOF
                except h11.ProtocolError:
                    writer.write(_json(400, err_body(ErrorCode.INVALID_JSON, "HTTP 协议错误")))
                    await writer.drain()
                    break
                done = False
                while True:
                    ev = conn.next_event()
                    if ev is h11.NEED_DATA:
                        break
                    if isinstance(ev, type):  # 哨兵类：ConnectionClosed / PAUSED → 停止
                        done = True
                        break
                    if isinstance(ev, h11.Request):
                        method = ev.method.decode("ascii")
                        target = ev.target.decode("latin-1")
                        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in ev.headers]
                        body = bytearray()
                    elif isinstance(ev, h11.Data):
                        body.extend(ev.data)
                        if len(body) > config.MAX_BODY:
                            writer.write(_json(413, err_body(ErrorCode.PAYLOAD_TOO_LARGE, "请求体超上限")))
                            await writer.drain()
                            done = True
                            break
                    elif isinstance(ev, h11.EndOfMessage):
                        status, rheaders, rbody = await self._route(fp, method or "GET", target or "/", headers, bytes(body))
                        writer.write(_resp_bytes(status, rheaders, rbody))
                        await writer.drain()
                        done = True
                        break
                if done:
                    break  # MVP：每连接一个请求（响应带 Connection: close）
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass

    # --- 路由 ---
    async def _route(self, fp: str | None, method: str, uri: str,
                     headers: list, body: bytes) -> tuple[int, list[tuple[str, str]], bytes]:
        path, _, query = uri.partition("?")
        qs = parse_qs(query)
        try:
            if path == "/api/v1/openapi.json":
                return self._ok(_OPENAPI_DOC)  # 纯文档无秘密：未注册证书也可读（onboarding 用）
            if fp is None:
                return _err(ErrorCode.CLIENT_CERT_REQUIRED, "mTLS 客户端证书缺失", 403)
            if path == "/api/v1/whoami":
                return self._ok(self.core.whoami(fp))
            if path == "/api/v1/diagnostics":
                return self._ok(self.core.diagnostics(fp))
            if path == "/api/v1/audit":
                limit = int((qs.get("limit") or ["100"])[0])
                return self._ok(self.core.audit_query(fp, limit))
            if path == "/api/v1/approval/request":
                if method != "POST":
                    return _err(ErrorCode.METHOD_NOT_ALLOWED, "需要 POST", 405)
                try:
                    req = json.loads(body.decode("utf-8") or "{}")
                except json.JSONDecodeError:
                    return _err(ErrorCode.INVALID_JSON, "JSON 无效", 400)
                target_name = str(req.get("target") or "")
                reason = str(req.get("reason") or "")
                # 意图二维声明（M1，2026-12-24）：intent={capability?, purpose?}——
                # capability 非法枚举 → approval 层 400（fail-closed）；用途归一后随 grant 落库
                intent = req.get("intent")
                if intent is None:
                    intent = {}
                if not isinstance(intent, dict):
                    return _err(ErrorCode.BAD_REQUEST, "intent 须为对象 {capability?, purpose?}", 400)
                _unknown_intent = sorted(set(intent) - {"capability", "purpose"})
                if _unknown_intent:
                    return _err(ErrorCode.BAD_REQUEST,
                                f"intent 含未知字段: {_unknown_intent}（允许 capability/purpose）", 400)
                capability = str(intent.get("capability") or "")
                purpose = str(intent.get("purpose") or "")
                if target_name:
                    return self._ok(self.core.request_approval(fp, target_name, reason,
                                                               capability=capability, purpose=purpose))
                # ad-hoc 形态（2026-12-21 所有者流程修正）：{item_ref(必填), upstream?, alias?, auth?, reason?}
                # 检索在 agent 侧完成（vault/search → 对话中列候选给所有者确认），批准页不再提供检索。
                # 仅带 hint 的旧式请求路由到 request_adhoc，由其返回 400 引导信息。
                if req.get("item_ref") or req.get("item_hint"):
                    # auth 兼容两种形态：字符串 "basic|session_login"（legacy）或对象
                    # {type, content_type}（content_type=form 启用 CSRF/隐藏域预取，2026-12-22）
                    # 对象还可带 token 型 API 登录扩展字段（login_path/login_body/session/inject，
                    # 2026-12-22 表单登录型上游对照实证）——透传给 approval 层校验。
                    auth_raw = req.get("auth") or "basic"
                    if isinstance(auth_raw, dict):
                        allowed = {"type", "content_type", "login_path", "login_body",
                                   "session", "inject"}
                        unknown = sorted(set(auth_raw) - allowed)
                        if unknown:
                            return _err(ErrorCode.BAD_REQUEST,
                                        f"auth 对象含未知字段: {unknown}（允许 type/content_type"
                                        "/login_path/login_body/session/inject）", 400)
                        auth_type = str(auth_raw.get("type") or "basic")
                        content_type = str(auth_raw.get("content_type") or "")
                        extra = {k: v for k, v in auth_raw.items()
                                 if k not in ("type", "content_type")}
                    else:
                        auth_type, content_type, extra = str(auth_raw), "", {}
                    return self._ok(self.core.request_adhoc_approval(
                        fp, item_ref=str(req.get("item_ref") or ""),
                        upstream=str(req.get("upstream") or ""),
                        alias=str(req.get("alias") or ""),
                        auth=auth_type, content_type=content_type,
                        auth_extra=extra, reason=reason,
                        capability=capability, purpose=purpose))
                return _err(ErrorCode.BAD_REQUEST,
                            "缺少 target（预注册模式）或 item_ref（ad-hoc 模式）", 400)
            if path == "/api/v1/vault/search":
                if method != "POST":
                    return _err(ErrorCode.METHOD_NOT_ALLOWED, "需要 POST", 405)
                try:
                    req = json.loads(body.decode("utf-8") or "{}")
                except json.JSONDecodeError:
                    return _err(ErrorCode.INVALID_JSON, "JSON 无效", 400)
                q = str(req.get("q") or "")
                try:
                    limit = int(req.get("limit") or 10)
                except (TypeError, ValueError):
                    limit = 10
                return self._ok(self.core.vault_search(fp, q, limit))
            if path == "/api/v1/secret":
                # 本地取密通道（2026-12-23）：批准即门禁（窗口存活才可取），审计 secret_delivered。
                # 客户端契约：仅本地管道消费（bw_fill.sh），明文绝不进 LLM 上下文。
                if method != "POST":
                    return _err(ErrorCode.METHOD_NOT_ALLOWED, "需要 POST", 405)
                try:
                    req = json.loads(body.decode("utf-8") or "{}")
                except json.JSONDecodeError:
                    return _err(ErrorCode.INVALID_JSON, "JSON 无效", 400)
                target_name = str(req.get("target") or "").strip()
                if not target_name:
                    return _err(ErrorCode.BAD_REQUEST, "缺少 target（批准后的绑定别名/注册目标名）", 400)
                return self._ok(await self.core.secret_delivery(fp, target_name))
            if path.startswith("/api/v1/approval/"):
                rest = path[len("/api/v1/approval/"):]
                if rest.endswith("/wait"):
                    cid = rest[: -len("/wait")]
                    timeout = float((qs.get("timeout") or [str(config.APPROVAL_TTL)])[0])
                    return self._ok(await self.core.wait_approval(fp, cid, timeout))
                return self._ok(self.core.approval_status(fp, rest))
            if path == "/proxy" or path.startswith("/proxy/"):
                rest = path[len("/proxy"):].lstrip("/")
                if not rest:
                    return _err(ErrorCode.BAD_REQUEST, "用法: /proxy/<target>/<path>", 404)
                target_name, _, sub = rest.partition("/")
                sub_path = "/" + sub if sub else ""
                status, up_headers, up_body = await self.core.proxy_call(
                    fp, target_name, method, sub_path or "/", query, headers, body)
                return self._proxy_response(status, up_headers, up_body)
            return _err(ErrorCode.BAD_REQUEST, "未知端点", 404)
        except PolicyError as e:
            self.core.audit.log("policy_denied", agent_fp=(fp or "")[:16], detail=e.message[:200])
            return _err(e.error_code or ErrorCode.INTERNAL, e.message, e.code)
        except WindowMissing as e:
            return _err(ErrorCode.WINDOW_NOT_OPEN, str(e), 409)
        except RateLimited as e:
            return _err(ErrorCode.RATE_LIMITED, str(e), 429, retry_after=60)
        except BwError as e:
            # E10 冷态 vs 其他适配器故障：只匹配自家消息模板分类（errors.classify_bw_error）
            code = classify_bw_error(str(e))
            self.core.audit.log("bw_error", agent_fp=(fp or "")[:16], error_code=code,
                                detail=str(e)[:200])
            return _err(code, str(e)[:300], 503)
        except UpstreamError as e:
            return _err(ErrorCode.UPSTREAM_ERROR, f"上游错误: {str(e)[:200]}", 502)
        except ApprovalError as e:
            return _err(ErrorCode.APPROVAL_NOT_FOUND, str(e), 404)
        except Exception as e:  # 兜底：不留栈给客户端，审计留痕
            self.core.audit.log("internal_error", agent_fp=(fp or "")[:16],
                                detail=f"{type(e).__name__}: {e}"[:300])
            return _err(ErrorCode.INTERNAL, "内部错误", 500)

    @staticmethod
    def _ok(obj) -> tuple[int, list[tuple[str, str]], bytes]:
        return 200, _hdr_json_ct, json.dumps(obj, ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _proxy_response(status: int, headers: list, body: bytes):
        out = [(k, v) for k, v in headers if k.lower() not in
               {"connection", "keep-alive", "transfer-encoding", "content-length", "content-encoding"}]
        return status, out, body


_hdr_json_ct = [("Content-Type", "application/json; charset=utf-8")]


def _err(error_code: str, message: str, status: int, retry_after: int | None = None) -> tuple[
        int, list[tuple[str, str]], bytes]:
    """统一错误响应：{error, error_code, action?, retry_after?}（批 A-1）。"""
    body = err_body(error_code, message, action=ACTIONS.get(error_code), retry_after=retry_after)
    return status, _hdr_json_ct, json.dumps(body, ensure_ascii=False).encode("utf-8")
