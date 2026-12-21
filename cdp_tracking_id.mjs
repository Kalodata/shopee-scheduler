#!/usr/bin/env node
// CDP 取号：在无痕上下文里访问 START_URL，等站点自己跳到带 anti_bot_tracking_id 的验证码页，
// 把 tid / 落地 URL / 该上下文的 shopee cookie 写到 OUT（默认 /tmp/cdp_shopee/tracking.json）。
//
// 只读观察：不点击、不改页面、不注入脚本；上下文用完即销毁。
// 环境变量：CDP_PORT=9222  START_URL=https://shopee.co.id/  OUT=/tmp/cdp_shopee/tracking.json
import fs from "node:fs";
import path from "node:path";

const PORT = process.env.CDP_PORT || 9222;
const START_URL = process.env.START_URL || "https://shopee.co.id/";
const OUT = process.env.OUT || "/tmp/cdp_shopee/tracking.json";
const TIMEOUT_MS = Number(process.env.TIMEOUT_MS || 120000);
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  const ver = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });

  let seq = 0;
  const pending = new Map();
  const handlers = [];
  const send = (m, p = {}, sid) => new Promise(res => {
    const id = ++seq;
    pending.set(id, res);
    ws.send(JSON.stringify({ id, method: m, params: p, ...(sid ? { sessionId: sid } : {}) }));
  });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    for (const h of handlers) h(m);
  };

  const { result: { browserContextId } } = await send("Target.createBrowserContext", { disposeOnDetach: false });
  const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank", browserContextId });
  const result = { startUrl: START_URL, pageUrl: "", tid: "", navs: [], antiFraud: [], error: null };
  try {
    const { result: { sessionId: sid } } = await send("Target.attachToTarget", { targetId, flatten: true });
    await send("Page.enable", {}, sid);
    await send("Network.enable", {}, sid);
    await send("Runtime.enable", {}, sid);

    handlers.push(m => {
      const P = m.params || {};
      if (m.method === "Network.requestWillBeSent") {
        if (P.type === "Document") result.navs.push(P.request.url);
        if (/\/api\/v4\/anti_fraud\//.test(P.request.url)) {
          result.antiFraud.push(P.request.url.split("?")[0].split("/").pop());
        }
      }
    });

    await send("Page.navigate", { url: START_URL }, sid);

    const deadline = Date.now() + TIMEOUT_MS;
    let pageUrl = "";
    while (Date.now() < deadline) {
      await sleep(300);
      const loc = await send("Runtime.evaluate",
        { expression: "location.href", returnByValue: true }, sid);
      pageUrl = (loc.result && loc.result.result && loc.result.result.value) || "";
      if (pageUrl.includes("anti_bot_tracking_id")) break;
    }
    result.pageUrl = pageUrl;
    try { result.tid = new URL(pageUrl).searchParams.get("anti_bot_tracking_id") || ""; } catch {}
    if (!result.tid) result.error = `未在 ${TIMEOUT_MS}ms 内等到 anti_bot_tracking_id（最终 URL: ${pageUrl.slice(0, 120)}）`;

    const cookies = await send("Storage.getCookies", { browserContextId });
    result.cookies = (cookies.result?.cookies || [])
      .filter(c => /shopee|xiapibuy/.test(c.domain))
      .map(c => ({ name: c.name, value: c.value, domain: c.domain, path: c.path }));

    fs.mkdirSync(path.dirname(OUT), { recursive: true });
    fs.writeFileSync(OUT, JSON.stringify(result));
    console.log(`pageUrl: ${pageUrl.slice(0, 100)}`);
    console.log(`tid_len: ${result.tid.length}  anti_fraud: ${result.antiFraud.join(",") || "-"}`);
    console.log(`OUT: ${OUT}`);
  } finally {
    try { await send("Target.closeTarget", { targetId }); } catch {}
    try { await send("Target.disposeBrowserContext", { browserContextId }); } catch {}
    ws.close();
  }
  if (result.error) { console.error(result.error); process.exit(2); }
}

main().catch(e => { console.error("ERR", e); process.exit(1); });
