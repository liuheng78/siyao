// cdp.mjs — 零依赖 Chrome CDP 驱动（node ≥21，内置 WebSocket/fetch）
// 用法（CLI 单发）: node cdp.mjs <port> <cmd> [args...]
//   cmds: tabs | new <url> | nav <url> | eval <jsExpression|@file> | shot <path> | va-on | va-off | logs
// 用法（场景脚本）: import { CDP } from './cdp.mjs'; const c = await CDP.open(9399); ...
import { writeFileSync, readFileSync } from 'node:fs';

export class CDP {
  constructor(ws, port) { this.ws = ws; this.port = port; this.id = 0; this.pending = new Map();
    this.console = []; this.exceptions = []; this.failedRequests = [];
    ws.addEventListener('message', (ev) => this._onMessage(JSON.parse(ev.data))); }

  static async open(port = 9399, url = 'about:blank') {
    const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    let t = targets.find(x => x.type === 'page');
    if (!t) {
      const r = await fetch(`http://127.0.0.1:${port}/json/new?${encodeURIComponent(url)}`, { method: 'PUT' });
      t = await r.json();
    }
    const ws = new WebSocket(t.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.addEventListener('open', res, { once: true });
      ws.addEventListener('error', rej, { once: true }); });
    const c = new CDP(ws, port);
    await c.send('Runtime.enable'); await c.send('Page.enable');
    await c.send('Network.enable'); await c.send('Log.enable');
    await c.send('Page.setLifecycleEventsEnabled', { enabled: true });
    ws.addEventListener('message', () => {}); // noop 保序
    return c;
  }

  _onMessage(msg) {
    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const { resolve, reject } = this.pending.get(msg.id); this.pending.delete(msg.id);
      msg.error ? reject(new Error(`${msg.error.message} (${JSON.stringify(msg.error.data || '')})`)) : resolve(msg.result);
    } else if (msg.method === 'Runtime.consoleAPICalled') {
      this.console.push(msg.params.args.map(a => a.value ?? a.description ?? a.type).join(' '));
    } else if (msg.method === 'Runtime.exceptionThrown') {
      this.exceptions.push(msg.params.exceptionDetails?.text + ' ' + (msg.params.exceptionDetails?.exception?.description || ''));
    } else if (msg.method === 'Network.loadingFailed') {
      this.failedRequests.push(msg.params.errorText);
    }
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.id; this.pending.set(id, { resolve, reject });
      setTimeout(() => { if (this.pending.has(id)) { this.pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`)); } }, 30000);
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async nav(url, waitMs = 800) {
    await this.send('Page.navigate', { url });
    await this._waitLoad(waitMs);
  }
  async _waitLoad(extraMs = 0) {
    // 等 document.readyState=complete（轮询），再静置 extraMs
    for (let i = 0; i < 60; i++) {
      try { const r = await this.eval("document.readyState"); if (r === 'complete') break; } catch {}
      await sleep(100);
    }
    if (extraMs) await sleep(extraMs);
  }
  async eval(expression) {
    const expr = expression.startsWith('@') ? readFileSync(expression.slice(1), 'utf8') : expression;
    const r = await this.send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error('页面 JS 异常: ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  }
  async shot(path) {
    const r = await this.send('Page.captureScreenshot', { format: 'png' });
    writeFileSync(path, Buffer.from(r.data, 'base64'));
    return path;
  }
  async setViewport(w, h) { await this.send('Emulation.setDeviceMetricsOverride',
    { width: w, height: h, deviceScaleFactor: 1, mobile: w < 500 }); }
  async vaOn(opts = {}) { // WebAuthn 虚拟 authenticator（可编程 passkey）
    return this.send('WebAuthn.setVirtualAuthenticator', Object.assign({
      protocolType: 'ctp2', transport: 'usb', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true }, opts));
  }
  async vaOff() { try { await this.send('WebAuthn.clearVirtualAuthenticators'); } catch {} }
  async vaList() { return this.send('WebAuthn.getAssertionResponseForRelyingParty', {}).catch(() => null); }
  close() { try { this.ws.close(); } catch {} }
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// ---- CLI 单发模式 ----
if (import.meta.url === `file://${process.argv[1]}`) {
  const [, , portArg, cmd, ...rest] = process.argv;
  const port = parseInt(portArg || '9399', 10);
  const c = await CDP.open(port);
  try {
    if (cmd === 'tabs') console.log(JSON.stringify(await (await fetch(`http://127.0.0.1:${port}/json/list`)).json(), null, 1));
    else if (cmd === 'new') console.log(await c.eval(`location.href=${JSON.stringify(rest[0])}, 'navigated'`));
    else if (cmd === 'nav') { await c.nav(rest[0]); console.log('ok', await c.eval('location.href')); }
    else if (cmd === 'eval') console.log(JSON.stringify(await c.eval(rest[0])));
    else if (cmd === 'shot') console.log(await c.shot(rest[0]));
    else if (cmd === 'va-on') console.log(JSON.stringify(await c.vaOn()));
    else if (cmd === 'va-off') { await c.vaOff(); console.log('cleared'); }
    else if (cmd === 'logs') { console.log('console:', JSON.stringify(c.console, null, 1));
      console.log('exceptions:', JSON.stringify(c.exceptions, null, 1));
      console.log('netfail:', JSON.stringify(c.failedRequests)); }
    else console.error('unknown cmd:', cmd);
  } finally { c.close(); }
}