#!/usr/bin/env node
// CDP：清 cookie → 导航测试入口 → 捕获新会话参数，关闭本脚本创建的页面。
// 产 /tmp/cdp_shopee/session.json 供 python 用（解密拿 cid，然后用 builder 造 a0 实发）。
import fs from "node:fs";
const PORT = process.env.CDP_PORT || 9222;
const START_URL = process.env.CDP_START_URL || "https://id.xiapibuy.com/";
const OUT = "/tmp/cdp_shopee"; fs.mkdirSync(OUT, { recursive: true });
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function main() {
  const ver = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
  const ws = new WebSocket(ver.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let seq = 0; const pending = new Map(); const handlers = [];
  const send = (m, p = {}, sid) => new Promise(res => {
    const id = ++seq; pending.set(id, res);
    ws.send(JSON.stringify({ id, method: m, params: p, ...(sid ? { sessionId: sid } : {}) }));
  });
  ws.onmessage = ev => {
    const m = JSON.parse(ev.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
    for (const h of handlers) h(m);
  };
  const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
  try {
  const { result: { sessionId: sid } } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sid); await send("Runtime.enable", {}, sid); await send("Network.enable", {}, sid);
  await send("Network.clearBrowserCookies", {}, sid);
  await send("Network.clearBrowserCache", {}, sid);
  try { await send("Storage.clearDataForOrigin", { origin: new URL(START_URL).origin, storageTypes: "all" }, sid); } catch (e) {}

  const cap = { getcfg: null, genResp: null };
  const reqs = {};
  handlers.push(async m => {
    const P = m.params || {};
    if (m.method === "Network.requestWillBeSent") {
      const u = P.request.url;
      reqs[P.requestId] = { url: u, postData: P.request.postData };
      if (/anti_fraud\/captcha\/get_config/.test(u) && P.request.postData) cap.getcfg = P.request.postData;
    }
    if (m.method === "Network.loadingFinished") {
      const r = reqs[P.requestId];
      if (r && /anti_fraud\/captcha\/generate/.test(r.url)) {
        try { const b = await send("Network.getResponseBody", { requestId: P.requestId }, sid);
          if (b.result && b.result.body) cap.genResp = b.result.body; } catch (e) {}
      }
    }
  });

  await send("Page.navigate", { url: START_URL }, sid);
  // 等重定向到 captcha + get_config + generate（跳转慢，最多等 ~120s）
  for (let i = 0; i < 240 && !cap.genResp; i++) await sleep(500);
  await sleep(2000);

  const loc = await send("Runtime.evaluate", { expression: "location.href", returnByValue: true }, sid);
  const pageUrl = (loc.result && loc.result.result && loc.result.result.value) || "";
  let appKey = "FlashSale.PC", scene = "crawler_item", tid = "";
  try { const g = JSON.parse(cap.getcfg || "{}"); appKey = g.app_key || appKey; scene = g.scene || scene; tid = g.tracking_id || ""; } catch (e) {}
  if (!tid) { try { tid = new URL(pageUrl).searchParams.get("anti_bot_tracking_id") || ""; } catch (e) {} }

  const out = { pageUrl, appKey, scene, tid, tid_len: tid.length, genResp: cap.genResp };
  fs.writeFileSync(OUT + "/session.json", JSON.stringify(out));
  console.log("pageUrl:", pageUrl.slice(0, 90));
  console.log("appKey:", appKey, "scene:", scene, "tid_len:", tid.length, "genResp:", cap.genResp ? cap.genResp.length + "B" : "无");
  } finally {
    await send("Target.closeTarget", { targetId });
    ws.close();
  }
}
main().catch(e => { console.error("ERR", e); process.exit(1); });
