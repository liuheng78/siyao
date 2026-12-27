#!/usr/bin/env node
// bw_cdp_fill.js — CDP 表单注入助手（零依赖：node ≥21 内置 WebSocket/fetch；防 Homebrew python 漂移）
//
// 硬规则：stdin 的明文凭证只存在于本进程内存——绝不 print、绝不写日志、绝不进环境变量快照。
//         stdout 只输出状态 JSON（无凭证值）。
//
// stdin : {"username":"…","password":"…","pinned_origin":"scheme://host[:port]"}
//         （bw_secret.sh 管道喂入；pinned_origin 为 broker 批准时钉扎的目的地）
// argv  : --port <cdp端口> --url <登录页URL>
//         [--user-sel <CSS>] [--pass-sel <CSS>] [--submit-sel <CSS>]
//         [--timeout-ms <页面加载等待,默认15000>] [--wait-ms <提交后等待,默认3000>]
// stdout: 单行状态 JSON：{ok, filled:{user,pass}, submitted, final_url, final_title, url_changed, elapsed_ms[, error]}
//
// 目的地钉扎强制（2026-12-23 补强，fail-closed）：
//   1. stdin 无 pinned_origin → 拒绝注入（PINNED_ORIGIN_MISSING）
//   2. --url 的 origin ≠ pinned_origin → 拒绝且不导航（URL_ORIGIN_MISMATCH）
//   3. 注入表达式内先验 location.origin（与填值同一原子上下文，防 open redirect
//      落地到他人 origin 后仍被注入）→ 不符拒绝（PAGE_ORIGIN_MISMATCH）
//
// 注入机制：原生 value setter + input/change 事件（兼容 React/Vue 受控组件）；提交按钮自动探测
// （type=submit / 文案含 登录|login|sign in），无按钮时 form.requestSubmit()。

const args = {};
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a.startsWith("--")) {
    const key = a.slice(2);
    const next = process.argv[i + 1];
    if (next !== undefined && !next.startsWith("--")) { args[key] = next; i++; }
    else args[key] = "true";
  }
}

const fail = (err, extra = {}) => {
  console.log(JSON.stringify({ ok: false, error: err, ...extra }));
  process.exitCode = 1;
};

function readStdin() {
  return new Promise((resolve, reject) => {
    let buf = "";
    process.stdin.on("data", (d) => { buf += d; });
    process.stdin.on("end", () => resolve(buf));
    process.stdin.on("error", reject);
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CDP {
  constructor(ws) {
    this.ws = ws;
    this._id = 0;
    this._pending = new Map();
    ws.onmessage = (ev) => {
      let m;
      try { m = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString()); }
      catch { return; }
      if (m.id !== undefined) {
        const p = this._pending.get(m.id);
        if (p) { this._pending.delete(m.id); m.error ? p.reject(new Error(JSON.stringify(m.error))) : p.resolve(m.result); }
      }
    };
    ws.onclose = () => { for (const p of this._pending.values()) p.rej(new Error("WS_CLOSED")); this._pending.clear(); };
    ws.onerror = () => {};
  }
  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this._id;
      this._pending.set(id, { resolve, reject });
      try { this.ws.send(JSON.stringify({ id, method, params })); }
      catch (e) { this._pending.delete(id); reject(e); }
    });
  }
}

function openWS(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error("WS_TIMEOUT")); }, 8000);
    ws.onopen = () => { clearTimeout(timer); resolve(ws); };
    ws.onerror = (e) => { clearTimeout(timer); reject(new Error("WS_ERROR:" + (e.message || e.type || "?"))); };
  });
}

async function evalJs(cdp, expression) {
  const r = await cdp.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: false });
  if (r.exceptionDetails) throw new Error("PAGE_JS:" + JSON.stringify(r.exceptionDetails.exception?.description || r.exceptionDetails.text).slice(0, 200));
  return r.result?.value;
}

(async () => {
  const t0 = Date.now();
  const port = parseInt(args.port || "9333", 10);
  const url = args.url || "";
  const timeoutMs = parseInt(args["timeout-ms"] || "15000", 10);
  const waitMs = parseInt(args["wait-ms"] || "3000", 10);
  if (!url) return fail("NO_URL");
  if (!Number.isInteger(port) || port <= 0) return fail("BAD_PORT");

  // 1) 读密文（stdin；仅内存）
  let secret;
  try { secret = JSON.parse(await readStdin()); } catch { return fail("STDIN_NOT_JSON"); }
  const username = typeof secret.username === "string" ? secret.username : "";
  const password = typeof secret.password === "string" ? secret.password : "";
  if (!password) return fail("NO_PASSWORD_IN_SECRET");

  // 1b) 目的地钉扎强制（fail-closed）：无 pinned_origin 拒绝；--url origin 必须一致
  const pinnedRaw = typeof secret.pinned_origin === "string" ? secret.pinned_origin.trim() : "";
  let pinnedOrigin = null;
  try { if (pinnedRaw) pinnedOrigin = new URL(pinnedRaw).origin; } catch { pinnedOrigin = null; }
  if (!pinnedOrigin) return fail("PINNED_ORIGIN_MISSING",
    { hint: "broker 未交付钉扎目的地——拒绝注入（fail-closed）" });
  let urlObj;
  try { urlObj = new URL(url); } catch { urlObj = null; }
  if (!urlObj || !["http:", "https:"].includes(urlObj.protocol)) {
    return fail("BAD_URL", { hint: "--url 须为 http(s) 绝对地址" });
  }
  if (urlObj.origin !== pinnedOrigin) {
    return fail("URL_ORIGIN_MISMATCH",
      { hint: `--url origin(${urlObj.origin}) ≠ 批准钉扎 origin(${pinnedOrigin})——拒绝导航与注入`,
        pinned_origin: pinnedOrigin, url_origin: urlObj.origin });
  }

  // 2) CDP 存活探测
  let version = null;
  try {
    const r = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(3000) });
    version = await r.json();
  } catch { return fail("CDP_NOT_UP", { hint: `127.0.0.1:${port} 无调试端口——bw_fill.sh 应已自动拉起 Chrome` }); }

  // 3) 找一个 page target（优先 about:blank；没有则新建）
  let target = null;
  try {
    const list = await (await fetch(`http://127.0.0.1:${port}/json/list`, { signal: AbortSignal.timeout(3000) })).json();
    const pages = list.filter((t) => t.type === "page");
    target = pages.find((t) => (t.url || "") === "about:blank") || pages[0] || null;
    if (!target) {
      // 新版 Chrome 要求 PUT /json/new
      let r = await fetch(`http://127.0.0.1:${port}/json/new?url=about:blank`, { method: "PUT", signal: AbortSignal.timeout(3000) });
      if (!r.ok) r = await fetch(`http://127.0.0.1:${port}/json/new?url=about:blank`, { method: "GET", signal: AbortSignal.timeout(3000) });
      if (r.ok) target = await r.json();
    }
  } catch { /* 落到下方统一报错 */ }
  if (!target || !target.webSocketDebuggerUrl) return fail("NO_PAGE_TARGET");

  // 4) 连接 + 导航
  let ws, cdp;
  try { ws = await openWS(target.webSocketDebuggerUrl); cdp = new CDP(ws); }
  catch (e) { return fail(String(e.message || e)); }
  try {
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Page.navigate", { url });

    // 5) 等加载完成（readyState=complete；轮询，超时即止）
    const loaded = await (async () => {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        try {
          const st = await evalJs(cdp, "document.readyState");
          if (st === "complete") return true;
        } catch { /* 导航中 evaluate 可能瞬时失败，继续轮询 */ }
        await sleep(250);
      }
      return false;
    })();

    // 5b) 等待表单字段出现（SPA 水合竞态：readyState=complete 早于 React 挂载表单；
    //     2026-12-25 session_login 上游登录页实证——注入时表单未渲染导致 PASS_FIELD_NOT_FOUND 误报）
    await (async () => {
      const sel = (args["pass-sel"] || "") || 'input[type=password]';
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        try {
          const found = await evalJs(cdp, `!!document.querySelector(${JSON.stringify(sel)})`);
          if (found) return;
        } catch { /* 导航中瞬时失败，继续轮询 */ }
        await sleep(250);
      }
    })();

    const urlBefore = await evalJs(cdp, "location.href").catch(() => url);

    // 6) 注入（原生 setter + input/change 事件；选择器未指定时自动探测）
    //    目的地钉扎第 3 道校验：location.origin 与填值在同一原子上下文——若导航被
    //    open redirect 带到他人 origin，此处拒绝，密文不进任何输入框。
    const injectExpr = `(() => {
      const PINNED = ${JSON.stringify(pinnedOrigin)};
      if (location.origin !== PINNED) {
        return JSON.stringify({ userFound: false, passFound: false, userFilled: false,
          passFilled: false, blocked: "PAGE_ORIGIN_MISMATCH", origin: location.origin });
      }
      const USER_SEL = ${JSON.stringify(args["user-sel"] || "")};
      const PASS_SEL = ${JSON.stringify(args["pass-sel"] || "")};
      const USER = ${JSON.stringify(username)};
      const PASS = ${JSON.stringify(password)};
      const setNative = (el, value) => {
        if (!el) return false;
        const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        const setter = Object.getOwnPropertyDescriptor(proto, "value").set;
        setter.call(el, value);
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return true;
      };
      const vis = (el) => !!el && (el.offsetParent !== null || el.getClientRects().length > 0);
      const passEl = (PASS_SEL && document.querySelector(PASS_SEL)) || document.querySelector("input[type=password]");
      let userEl = null;
      if (USER_SEL) { try { userEl = document.querySelector(USER_SEL); } catch {} }
      if (!userEl) {
        userEl = [...document.querySelectorAll("input")].filter((el) => el !== passEl && vis(el)
          && !el.disabled && el.type !== "hidden"
          && ["text", "email", "tel", "username", ""].includes((el.type || "").toLowerCase())).find(Boolean)
          || [...document.querySelectorAll("input[name*=user i],input[id*=user i],input[name*=account i],input[autocomplete*=username i]")].filter(vis).find((el) => el !== passEl)
          || null;
      }
      const okUser = setNative(userEl, USER);
      const okPass = setNative(passEl, PASS);
      return JSON.stringify({ userFound: !!userEl, passFound: !!passEl, userFilled: okUser, passFilled: okPass });
    })()`;
    let injectInfo;
    try { injectInfo = JSON.parse(await evalJs(cdp, injectExpr) || "{}"); }
    catch (e) { return fail("INJECT_FAILED:" + String(e.message || e).slice(0, 160), { loaded }); }
    if (injectInfo.blocked) {
      return fail(injectInfo.blocked,
        { hint: "页面实际 origin 与批准钉扎不符（可能被重定向）——已拒绝注入",
          pinned_origin: pinnedOrigin, page_origin: injectInfo.origin });
    }
    if (!injectInfo.passFilled) {
      return fail("PASS_FIELD_NOT_FOUND", { hint: "用 --pass-sel 指定密码框 CSS", loaded, url_before: urlBefore });
    }

    // 7) 提交（按钮探测 → requestSubmit 回落）
    //    目的地钉扎第 4 道校验：form action 若指向非钉扎 origin，拒绝提交
    //    （密文绝不跨 origin 投递；同页 JS 主动外发不在此能力范围——那属于
    //    「钉扎目的地本身被攻破」的固有限制，由批准页人工确认兜底）。
    const submitExpr = `(() => {
      const PINNED = ${JSON.stringify(pinnedOrigin)};
      const SUBMIT_SEL = ${JSON.stringify(args["submit-sel"] || "")};
      const vis = (el) => !!el && (el.offsetParent !== null || el.getClientRects().length > 0);
      let btn = null;
      if (SUBMIT_SEL) { try { btn = document.querySelector(SUBMIT_SEL); } catch {} }
      if (!btn) btn = [...document.querySelectorAll("button[type=submit],input[type=submit],button:not([type])")]
        .filter(vis).find((b) => /登录|登\\s*录|login|sign\\s*in|log\\s*in/i.test(String(b.value || b.textContent || "")));
      const pw = document.querySelector("input[type=password]");
      const form = (btn && btn.form) || (pw && pw.form);
      if (form && form.action) {
        try {
          const actionOrigin = new URL(form.action, location.href).origin;
          if (actionOrigin !== PINNED) {
            return JSON.stringify({ via: "none", blocked: "FORM_ACTION_ORIGIN_MISMATCH",
              action_origin: actionOrigin });
          }
        } catch {}
      }
      if (btn) { btn.click(); return JSON.stringify({ via: "click" }); }
      if (form) { if (form.requestSubmit) form.requestSubmit(); else form.submit(); return JSON.stringify({ via: "form" }); }
      return JSON.stringify({ via: "none" });
    })()`;
    let submitInfo;
    try { submitInfo = JSON.parse(await evalJs(cdp, submitExpr) || "{}"); }
    catch { submitInfo = { via: "error" }; }
    if (submitInfo.blocked) {
      return fail(submitInfo.blocked,
        { hint: "表单提交目标非批准钉扎 origin——已拒绝提交（字段已填但未投递）",
          pinned_origin: pinnedOrigin, action_origin: submitInfo.action_origin });
    }

    // 8) 提交后等待：URL 变化 or 超时；采集终态
    const finalInfo = await (async () => {
      const end = Date.now() + waitMs;
      while (Date.now() < end) {
        await sleep(250);
        try {
          const href = await evalJs(cdp, "location.href");
          if (href && href !== urlBefore) {
            await sleep(300);
            const title = await evalJs(cdp, "document.title").catch(() => "");
            return { url: href, title: title || "", changed: true };
          }
        } catch { break; }
      }
      try {
        const href = await evalJs(cdp, "location.href");
        const title = await evalJs(cdp, "document.title").catch(() => "");
        return { url: href, title: title || "", changed: false };
      } catch { return { url: "", title: "", changed: false }; }
    })();

    console.log(JSON.stringify({
      ok: true,
      filled: { user: !!injectInfo.userFilled, pass: !!injectInfo.passFilled },
      submitted: submitInfo.via || "unknown",
      final_url: finalInfo.url,
      final_title: finalInfo.title,
      url_changed: finalInfo.changed,
      page_loaded: loaded,
      elapsed_ms: Date.now() - t0,
    }));
  } catch (e) {
    fail(String(e.message || e));
  } finally {
    try { ws.close(); } catch {}
  }
})();