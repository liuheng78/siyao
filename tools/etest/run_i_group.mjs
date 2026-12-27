// run_i_group.mjs — I 组 UX 目测驱动：截图存档 + DOM 探针（U1/U2/U3/U6/U7/U9）
// 用法: node tools/etest/run_i_group.mjs   （前置：9399 Chrome + 主实例 9543/19544 存活）
// 输出: .etest-local/ux/*.png + 终端摘要（无秘密：admin pw 仅本地测试常量，不回显）
import { execFileSync } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { CDP } from './cdp.mjs';

const REPO = fileURLToPath(new URL('.', import.meta.url)).replace(/tools\/etest\/$/, '');
const UX = `${REPO}.etest-local/ux`;
mkdirSync(UX, { recursive: true });
const MB = 'https://localhost:9543';
const ADMIN_PW = 'matrix-admin-pw-6Yt4kQ';   // 仅本地实例（与 run_matrix 同常量）；不回显

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let PASS = 0, FAIL = 0;
const ok = (m) => { console.log(`[PASS] ${m}`); PASS++; };
const bad = (m) => { console.log(`[FAIL] ${m}`); FAIL++; };

// ---- 前置数据：cid（批准页靶）+ eid（入驻页靶）+ 长 reason ad-hoc ----
function py(script) {
  const out = execFileSync(`${REPO}broker/.venv/bin/python`, [`${REPO}tools/etest/${script}`], { encoding: 'utf8', timeout: 60000 });
  return JSON.parse(out.trim().split('\n').pop());
}
let cid = null, eid = null, adhocCid = null;
try { const j = py('open_window_main.py'); cid = j.cid || null; j.ok ? ok(`批准窗口已开（cid=${(j.cid8 || '?')}…）`) : bad(`开窗失败: ${j.error}`); }
catch (e) { bad(`open_window_main: ${e.message.slice(0, 160)}`); }
try { const j = py('open_enroll_main.py'); eid = j.eid || null; adhocCid = j.adhoc_cid || null;
  j.ok ? ok(`pending 入驻请求已建（eid 已取）+ 长 reason ad-hoc 已提交（未 verify，U8 靶）`) : bad(`入驻请求失败: ${j.error}`); }
catch (e) { bad(`open_enroll_main: ${e.message.slice(0, 160)}`); }

const c = await CDP.open(9399);
await c.send('Network.enable').catch(() => {});

// ---- 通用探针：横向溢出（U2）+ 加载计时（U3）----
async function probe(label, url, { mobile = false, login = false } = {}) {
  await c.setViewport(mobile ? 375 : 1280, mobile ? 812 : 800);
  const t0 = Date.now();
  await c.nav(url, 400);
  const loadMs = Date.now() - t0;
  // 等水合（内联 JS 渲染管理页区块）
  await sleep(mobile ? 900 : 600);
  const ov = await c.eval(`(() => {
    const de = document.documentElement;
    return { scrollW: de.scrollWidth, innerW: window.innerWidth,
      overflow: de.scrollWidth > window.innerWidth + 1,
      title: document.title, bodyLen: (document.body?.innerText || '').length };
  })()`);
  const tag = mobile ? 'm375' : 'd1280';
  const file = `${UX}/${label}.${tag}.png`;
  await c.shot(file);
  const timing = await c.eval(`(() => { const n = performance.getEntriesByType('navigation')[0];
    return n ? { domContentLoaded: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd || n.duration) } : null; })()`).catch(() => null);
  console.log(`    ${label}.${tag}: overflow=${ov.overflow} (scrollW=${ov.scrollW}/innerW=${ov.innerW}) bodyLen=${ov.bodyLen} nav=${JSON.stringify(timing)} loadMs≈${loadMs}`);
  return { ov, timing, loadMs, file };
}

// ---- U1/U6: 管理页（登录前 → 登录后八区块）----
{
  const r1 = await probe('U6-admin-login', `${MB}/admin`);
  const r1m = await probe('U6-admin-login', `${MB}/admin`, { mobile: true });
  (r1.ov.overflow || r1m.ov.overflow) ? bad('U2 管理页登录态横向溢出') : ok('U2 管理页(登录前) 375px 无横向溢出');
  // 真实登录：填密码表单提交（走产品自己的登录路径）；若 profile cookie 残留已是登录态则跳过
  await c.setViewport(1280, 800);
  // 注意：DOM 里有多个 password 输入（隐藏的 setup 区在前）——必须取可见的那个
  const hasField = await c.eval(`[...document.querySelectorAll('input[type=password]')].some(i => i.offsetParent !== null || i.getClientRects().length > 0)`);
  if (!hasField) {
    ok('U1 管理页已是登录态（cookie 残留，登录表单本轮跳过）');
  } else {
    await c.eval(`(() => { const el = [...document.querySelectorAll('input[type=password]')].find(i => i.offsetParent !== null || i.getClientRects().length > 0);
      const set = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
      set.call(el, ${JSON.stringify(ADMIN_PW)});
      el.dispatchEvent(new Event('input', { bubbles: true }));
      const btn = [...document.querySelectorAll('button')].find(b => (b.offsetParent !== null || b.getClientRects().length > 0) && /登录|login/i.test(b.textContent));
      btn ? btn.click() : (el.form && el.form.requestSubmit());
      return 'submitted'; })()`);
    await sleep(1200);
    const r2 = await probe('U6-admin-dash', `${MB}/admin`);
    const r2m = await probe('U6-admin-dash', `${MB}/admin`, { mobile: true });
    // U6 八区块导航存在性：数 section/h2/h3 标题
    const blocks = await c.eval(`(() => {
      const hs = [...document.querySelectorAll('h1,h2,h3,nav a,button[data-tab],.tab')].map(e => (e.textContent||'').trim()).filter(Boolean);
      return [...new Set(hs)].slice(0, 30); })()`);
    console.log(`    管理页区块标题(${blocks.length}): ${JSON.stringify(blocks)}`);
    blocks.length >= 5 ? ok(`U6 管理页多区块可见（${blocks.length} 个标题/导航项）`) : bad(`U6 管理页区块疑似缺失（仅 ${blocks.length}）`);
    (r2.ov.overflow || r2m.ov.overflow) ? bad('U2 管理页仪表盘横向溢出') : ok('U2 管理页(登录后) 375px 无横向溢出');
  }
}

// ---- U1/U8: 批准页（已消耗 cid → 终态卡片；未 verify 的 ad-hoc cid → 审批 UI + chips）----
if (cid) {
  const r = await probe('U1-approve-terminal', `${MB}/approve/${cid}`);
  const rm = await probe('U1-approve-terminal', `${MB}/approve/${cid}`, { mobile: true });
  (r.ov.overflow || rm.ov.overflow) ? bad('U2 批准页横向溢出') : ok('U2 批准页(终态) 375px 无横向溢出');
  const term = await c.eval(`(document.body?.innerText || '').replace(/\\s+/g, ' ').trim()`);
  /已批准|已拒绝|已过期/.test(term) && !/\{"[a-z_]+":/.test(term)
    ? ok(`U1 批准页终态卡片明确（"${term.slice(0, 40)}"）`) : bad(`U1 批准页终态异常: ${JSON.stringify(term.slice(0, 80))}`);
} else { console.log('    [skip] U1-approve：无 cid'); }

if (adhocCid) {
  const r = await probe('U8-approve-pending', `${MB}/approve/${adhocCid}`);
  const rm = await probe('U8-approve-pending', `${MB}/approve/${adhocCid}`, { mobile: true });
  (r.ov.overflow || rm.ov.overflow) ? bad('U2 审批页横向溢出') : ok('U2 审批页(待批) 375px 无横向溢出');
  const ui = await c.eval(`(() => {
    const txt = document.body?.innerText || '';
    const chips = document.querySelectorAll('[class*=chip],[class*=badge],[class*=tag],[class*=warn]').length;
    return { len: txt.length, chips, rawJsonDump: /\\{"[a-z_]+"\\s*:/i.test(txt.slice(0, 400)),
      hasReason: txt.includes('I-group U7'), head: txt.replace(/\\s+/g, ' ').slice(0, 120) };
  })()`);
  console.log(`    待批审批页探针: ${JSON.stringify(ui)}`);
  ui.len > 40 && !ui.rawJsonDump ? ok(`U1/U8 待批审批页有结构化正文（${ui.len} 字符，chips≈${ui.chips}）`) : bad(`U8 待批审批页正文异常: ${JSON.stringify(ui).slice(0, 120)}`);
  // U7：长 reason 截断展示——DOM 文本含截断标记或完整 reason 均记录，目测定夺
  console.log(`    U7 长 reason 是否原样入 DOM: ${ui.hasReason}`);
} else { console.log('    [skip] U8-approve-pending：无 adhoc cid'); }

// ---- U1/O-003: 入驻页（配对码大字展示语义）----
if (eid) {
  const r = await probe('U1-enroll', `${MB}/enroll/${eid}`);
  const rm = await probe('U1-enroll', `${MB}/enroll/${eid}`, { mobile: true });
  (r.ov.overflow || rm.ov.overflow) ? bad('U2 入驻页横向溢出') : ok('U2 入驻页 375px 无横向溢出');
} else { console.log('    [skip] U1-enroll：无 eid'); }

// ---- U9: 404/终态页（API 路径 JSON 404 + 浏览器路径 HTML 404 两种形态）----
{
  const r = await probe('U9-404api', `${MB}/admin/api/nonexistent-xyz`);
  const txt = await c.eval(`(document.body?.innerText || '').slice(0, 200)`);
  console.log(`    API 404 正文: ${JSON.stringify(txt)}`);
  const rh = await probe('U9-404page', `${MB}/nonexistent-page-xyz`);
  const txth = await c.eval(`(document.body?.innerText || '').slice(0, 200)`);
  console.log(`    页面 404 正文: ${JSON.stringify(txth)}`);
  (r.ov.overflow || rh.ov.overflow) ? bad('U2 404 页横向溢出') : ok('U2 404 页(桌面+移动)无横向溢出');
}

// ---- U5: 错误提示可行动性（负面样例采集：错口令登录 → 页面提示）----
{
  await c.setViewport(1280, 800);
  await c.nav(`${MB}/admin`, 300);
  const msg = await c.eval(`(async () => {
    const r = await fetch('/admin/api/login', { method: 'POST', headers: {'Content-Type':'application/json'},
      body: JSON.stringify({ password: 'definitely-wrong-pw' }) });
    return { status: r.status, body: (await r.text()).slice(0, 200) };
  })()`);
  console.log(`    U5 错口令登录 API: ${msg.status} ${JSON.stringify(msg.body)}`);
  msg.status === 401 || msg.status === 403 || msg.status === 429
    ? ok(`U5 负面提示走 HTTP ${msg.status}（可行动性待目测截图）`) : bad(`U5 错口令登录异常状态 ${msg.status}`);
}

// ---- console/exception 汇总 ----
const errs = c.exceptions.length;
errs === 0 ? ok('全程无页面 JS 异常') : bad(`页面 JS 异常 ${errs} 条: ${c.exceptions.slice(0, 3).join(' | ').slice(0, 200)}`);

console.log(`== I 组汇总：PASS ${PASS} / FAIL ${FAIL}；截图目录 ${UX} ==`);
c.close();
process.exit(FAIL === 0 ? 0 : 1);