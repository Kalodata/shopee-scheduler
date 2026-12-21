# -*- coding: utf-8 -*-
"""shopee 滑块 —— 框架内轨迹对齐：v8rt 跑真 bundle，SDK 自己产 a0，我们只喂"答案轨迹"。

与 run_captcha.py（示范，不动）的区别：
  · 资源用 cache_5a2382fb/（bundle 5a2382fb / SDK 10420 / sap 2.48.1214 / sfu-stable，CDP 真机页实测 URL）
  · profile 窗口/屏幕/UA 用 CDP 真机实测值（Chrome 155）
  · generate 响应到达后：解密 → phash → Redis strict(≤5) 查距离 → traj_gen 生成人形轨迹
  · 拖动**按轨迹时间逐点派发**（每点之间 drain 真实时间），screenX/Y 按真机语义 = 窗口位置 + client
  · verify 响应用请求里的 randomStr 解密，判据 = 有无 captcha_signature

用法：改「改这里」区，直接跑。page_url_ 留空 = 调 cdp_fresh_session.mjs 现拿。
"""
import os
import sys
import json
import time
import base64
import hashlib
import pathlib
import subprocess
from urllib.parse import urlparse, parse_qs

_HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE / "vendor"))
import v8rt

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, "/Users/a1234/PythonDemo/shopee/verify")
from run_captcha import decrypt_response, drain_until_js, drain_until, bootstrap_sap  # noqa: E402
import distance  # noqa: E402
from traj_gen import gen_traj  # noqa: E402

# ─────────────────────────── 改这里 ───────────────────────────
page_url_ = ""  # 留空 = CDP 现拿
assets_dir_ = _HERE / "sdk_5a2382fb"
fresh_session_mjs_ = str(_HERE / "cdp_fresh_session.mjs")
# CDP 的入口站：必须落在 id.xiapibuy.com。开了系统代理时 Chrome 落到 shopee.co.id 不会跳到 id 站，
# 而该域名下框架的 captcha/generate 会被反爬拒（HTTP 403，body error=90309999，没有 encrypted_data）
# —— 实测见 tests/shopee/README.md「4.1」。（2026-10-29）
fresh_start_url_ = "https://id.xiapibuy.com/"

# 真机实测（CDP 读 id.xiapibuy.com captcha 页，2026-10-28，Chrome 155）
win_ = {"innerWidth": 1200, "innerHeight": 876, "outerWidth": 1200, "outerHeight": 963,
        "screenX": 2053, "screenY": 111, "devicePixelRatio": 2}
screen_ = {"width": 1920, "height": 1080, "availWidth": 1920, "availHeight": 1050,
           "availLeft": 1728, "availTop": 67, "colorDepth": 24, "pixelDepth": 24}
ua_ = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"

# 把手按下点（真机 PASS a0 的 mousedown clientX/Y，FINDINGS §13）
down_xy_ = (484, 419)
redis_threshold_ = 5          # strict：type5/10 只认 captcha_track_old ≤5
budget_ = 60.0
script_timeout_ = 30.0
wait_generate_ = 10.0
wait_verify_ = 10.0
dump_dir_ = pathlib.Path("/tmp/run_captcha_solve")
# ───────────────────────────────────────────────────────────────

os.environ["V8RT_TLS_VERIFY"] = "false"
dump_dir_.mkdir(parents=True, exist_ok=True)


def fresh_page_url() -> str:
    subprocess.run(["node", fresh_session_mjs_], check=True, capture_output=True, timeout=180,
                   env=dict(os.environ, CDP_START_URL=fresh_start_url_))
    url = json.load(open("/tmp/cdp_shopee/session.json"))["pageUrl"]
    host = urlparse(url).netloc
    if host != urlparse(fresh_start_url_).netloc:
        print(f"  ⚠ CDP 拿到的页面域名是 {host!r}，不是 {urlparse(fresh_start_url_).netloc!r}："
              f"框架在该域名下 generate 会被拒（403 / error=90309999，响应无 encrypted_data）")
    return url


def make_profile(url: str) -> dict:
    origin = "{0.scheme}://{0.netloc}".format(urlparse(url))
    return {
        "page": {"scripts": [url]},
        "entropy": {"seed": int(time.time())},
        "surface": {"window": {
            "location": {"href": url, "origin": origin},
            **win_,
            "navigator": {
                "userAgent": ua_, "appVersion": ua_[len("Mozilla/"):],
                "appName": "Netscape", "appCodeName": "Mozilla", "platform": "MacIntel",
                "vendor": "Google Inc.", "vendorSub": "", "product": "Gecko", "productSub": "20030107",
                "language": "zh-CN", "languages": ["zh-CN", "zh"],
                "hardwareConcurrency": 10, "deviceMemory": 32, "maxTouchPoints": 0,
                "webdriver": False, "cookieEnabled": True, "onLine": True, "pdfViewerEnabled": True,
            },
            "screen": screen_,
            "document": {"hidden": False, "visibilityState": "visible"},
        }},
    }


CAPTURE_JS = r"""
(function(){
  var _f = globalThis.fetch;
  globalThis.__cap = [];
  globalThis.fetch = function(i, it){
    var u = String(i && i.url || i);
    var p;
    try { p = _f.apply(this, arguments); }
    catch (e) { globalThis.__cap.push({url: u, phase: 'sync_err', body: String(e && e.stack || e)}); throw e; }
    if (u.indexOf('captcha') >= 0) {
      var body = it && it.body ? String(it.body) : null;
      globalThis.__cap.push({url: u, phase: 'req', body: body});
      p.then(function(r){
        globalThis.__cap.push({url: u, phase: 'status', body: String(r.status)});
        r.clone().text().then(function(t){ globalThis.__cap.push({url: u, phase: 'resp', body: t}); },
                              function(e){ globalThis.__cap.push({url: u, phase: 'body_err', body: String(e && e.stack || e)}); });
      }, function(e){ globalThis.__cap.push({url: u, phase: 'fetch_err', body: String(e && e.stack || e)}); });
    }
    return p;
  };
})();
"""

# 鼠标事件：screenX/Y = 窗口位置 + client（真机语义；顶部 chrome 高 = outerH - innerH）
FIRE_JS = """
globalThis.__solve_fire = function (target, type, x, y, buttons, Ctor) {
  var sx = %d + x, sy = %d + (%d - %d) + y;
  var ev = new Ctor(type, {
    clientX: x, clientY: y, screenX: sx, screenY: sy,
    button: 0, buttons: buttons, detail: (type.indexOf('move') >= 0 ? 0 : 1),
    bubbles: true, cancelable: true, composed: true, view: window,
    pointerId: 1, pointerType: 'mouse', isPrimary: true, width: 1, height: 1,
    pressure: (buttons ? 0.5 : 0)
  });
  __v8rt_markTrusted(ev);
  target.dispatchEvent(ev);
};
""" % (win_["screenX"], win_["screenY"], win_["outerHeight"], win_["innerHeight"])

FIND_HANDLE_JS = r"""(function(){
  var h = null, all = document.querySelectorAll('*');
  for (var i = 0; i < all.length; i++) {
    var l = __v8rt_listeners(all[i]) || {};
    if (l.mousedown || l.pointerdown || l.touchstart) { h = all[i]; break; }
  }
  globalThis.__solve_handle = h;
  return h ? (h.tagName + '.' + (h.className || '')) : 'NO_HANDLE';
})()"""

DUMP_DOM_JS = r"""(function(){
  var out = [], all = document.querySelectorAll('*');
  for (var i = 0; i < all.length; i++) {
    var e = all[i], l = __v8rt_listeners(e) || {};
    var ev = Object.keys(l);
    out.push({tag: e.tagName, cls: String(e.className || ''), id: e.id || '',
              text: (e.childElementCount ? '' : String(e.textContent || '').slice(0, 40)), ev: ev});
  }
  return JSON.stringify(out);
})()"""


def caps(s):
    return json.loads(s.eval("JSON.stringify(globalThis.__cap || [])") or "[]")


class GenerateRejected(RuntimeError):
    """generate 响应体里没有 encrypted_data —— 请求被反爬/参数拒绝，不是解密失败。"""


def decrypt_generate(body: str) -> dict:
    """generate 响应体 → 明文 dict。没有 encrypted_data 时打印原始体并抛 GenerateRejected。"""
    obj = json.loads(body)
    if "encrypted_data" not in obj:
        print(f"  ✗ generate 响应没有 encrypted_data：{body[:300]}")
        print("    → 页面域名须是 id.xiapibuy.com（shopee.co.id 上会被 403 / error=90309999 拒），"
              "见 tests/shopee/README.md §5")
        raise GenerateRejected(obj.get("error", "no_encrypted_data"))
    return json.loads(decrypt_response(obj["encrypted_data"]))


def decrypt_cryptojs(enc: str, passphrase: str):
    from Crypto.Cipher import AES
    raw = base64.b64decode(enc + "=" * (-len(enc) % 4))
    if raw[:8] != b"Salted__":
        return None
    salt, ct = raw[8:16], raw[16:]
    d, prev = b"", b""
    while len(d) < 48:
        prev = hashlib.md5(prev + passphrase.encode() + salt).digest()
        d += prev
    pt = AES.new(d[:32], AES.MODE_CBC, d[32:48]).decrypt(ct)
    pad = pt[-1]
    return pt[:-pad] if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad) else None


def verify_decrypt_key(req_body: str) -> str:
    """verify 响应的口令 = base64(body[:12])，body = security_data 去掉 header(36)+config_type。"""
    sd = json.loads(req_body)["security_data"].split("||")[0]
    full = base64.b64decode(sd + "=" * (-len(sd) % 4))
    cfg_len = int.from_bytes(full[32:36], "big")
    return base64.b64encode(full[36 + cfg_len: 36 + cfg_len + 12]).decode()


def lookup_distance(bg_b64: str):
    h = distance.calc_phash(bg_b64)
    found, d = distance._find_similar(h, distance.REDIS_KEY, redis_threshold_)
    if not found:
        return h, None
    td = json.loads(distance._get_redis().hget(distance.REDIS_KEY, found))
    return h, distance._distance_of(td)


def drag(s, dist: int):
    pts = gen_traj(abs(dist))
    if dist < 0:
        pts = [{"x": -p["x"], "y": p["y"], "t": p["t"]} for p in pts]
    x0, y0 = down_xy_
    abs_pts = [(round(x0 + p["x"], 2), round(y0 + p["y"], 2), p["t"]) for p in pts]
    # FIRE_JS / FIND_HANDLE_JS 引用框架内部 `__v8rt_*`：生产态（debug=False）这些名字会从 window 上
    # 摘掉（只留框架私有命名空间，防指纹），必须走 `eval_host`（宿主求值，带命名空间）；
    # 用 `eval`（页面作用域）会抛 ReferenceError: __v8rt_markTrusted is not defined。
    s.eval_host(FIRE_JS)
    print(f"  按下把手: {s.eval_host(FIND_HANDLE_JS)}")
    err = s.eval(f"(function(){{try{{__solve_fire(__solve_handle,'pointerdown',{x0},{y0},1,PointerEvent);"
                 f"__solve_fire(__solve_handle,'mousedown',{x0},{y0},1,MouseEvent);return ''}}"
                 f"catch(e){{return String(e&&e.stack||e)}}}})()")
    if err:
        print(f"  ✗ 按下抛错：\n{err}")
        raise SystemExit(7)
    t_prev = 0.0
    t_start = time.perf_counter()
    for x, y, t in abs_pts[1:]:
        s.drain(timeout=max(0.0, (t - t_prev) / 1000.0))
        t_prev = t
        s.eval(f"__solve_fire(document,'pointermove',{x},{y},1,PointerEvent);"
               f"__solve_fire(document,'mousemove',{x},{y},1,MouseEvent);")
    x, y, _ = abs_pts[-1]
    s.eval(f"__solve_fire(document,'pointerup',{x},{y},0,PointerEvent);"
           f"__solve_fire(document,'mouseup',{x},{y},0,MouseEvent);")
    real_ms = (time.perf_counter() - t_start) * 1000
    print(f"  轨迹 {len(abs_pts)} 点  dx={abs_pts[-1][0] - x0:.0f}  设计时长 {abs_pts[-1][2]:.0f}ms  实际 {real_ms:.0f}ms")
    # SDK module 4948 观察 mousemove/mouseup；保留原始派发次数，不从限频 keyframes 反推。
    # 仅返回 Python 宿主已有的派发数据，不向 SDK/事件对象安装观测钩子。
    return {"observed_mouse_events":
            [{"type": "mousemove", "isTrusted": True} for _ in abs_pts[1:]]
            + [{"type": "mouseup", "isTrusted": True}]}


def main() -> int:
    url = page_url_ or fresh_page_url()
    q = parse_qs(urlparse(url).query)
    print(f"URL: {url[:90]}…")

    rt = v8rt.Runtime(pure=False, budget=budget_, script_timeout=script_timeout_,
                      profile=make_profile(url), real_fetch=True)
    s = rt.session()
    s.eval("globalThis.self = globalThis; globalThis.mfeModules = globalThis.mfeModules || [];")
    for name, err in s.load_files(assets_dir_):
        if err:
            print(f"  ⚠ {name}: {err.splitlines()[0]}")
    drain_until_js(s, "(globalThis.mfeModules && globalThis.mfeModules.length > 0)", cap=2.0)
    bootstrap_sap(s)
    print(f"  renderCaptchaDesktop = {s.eval('typeof renderCaptchaDesktop')}")
    s.eval(CAPTURE_JS)

    cfg = {"appKey": q["app_key"][0], "scene": q["scene"][0], "isLiveEnv": True,
           "antiBotTrackingId": q["anti_bot_tracking_id"][0], "isPopupTrackingId": True}
    print("render:", s.eval(f"""(function(){{
        var c=document.createElement('div'); c.id='__cap__'; document.body.appendChild(c);
        try {{ renderCaptchaDesktop(c, {json.dumps(cfg)}); return 'OK'; }} catch(e) {{ return 'ERR: '+(e&&e.stack||e); }}
    }})()"""))
    waited = drain_until(s, "generate", cap=wait_generate_)
    gen = [e for e in caps(s) if "generate" in e["url"] and e["phase"] == "resp"]
    if not gen:
        print(f"  ✗ {waited:.1f}s 内无 generate 响应；网络出口：")
        for e in s.network_log():
            print(f"    {e.get('kind')} {e.get('method')} {str(e.get('url'))[:120]}")
            print(f"      headers={sorted((e.get('headers') or {}).keys()) if isinstance(e.get('headers'), dict) else e.get('headers')}")
            print(f"      stack={str(e.get('stack'))[:300]}")
        print(f"  __cap: {[(c['phase'], c['url'][:70], str(c['body'])[:2000]) for c in caps(s)]}".replace('\\n', '\n'))
        print(f"  missing: {s.missing()[:40]}")
        return 1
    try:
        data = decrypt_generate(gen[-1]["body"])
    except GenerateRejected as e:
        print(f"  ✗ 本会话 generate 被拒（error={e}）；换干净会话再跑")
        return 8
    gdata = data.get("data") or {}
    ctype, cid = gdata.get("captcha_type"), gdata.get("captcha_id")
    bg = (gdata.get("captcha_body") or {}).get("bg_img") or ""
    print(f"generate: error={data.get('error_code', data.get('error'))} type={ctype} cid={cid}")
    s.drain(timeout=1.0)  # 让滑块 DOM 就绪

    dom = json.loads(s.eval_host(DUMP_DOM_JS))   # DUMP_DOM_JS 用 __v8rt_listeners → 必须 eval_host
    (dump_dir_ / "dom.json").write_text(json.dumps(dom, ensure_ascii=False, indent=1))
    print(f"  DOM {len(dom)} 节点 → {dump_dir_/'dom.json'}；带监听的：")
    for n in dom:
        if n["ev"]:
            print(f"    {n['tag']}.{n['cls'][:40]} id={n['id']} ev={n['ev']} text={n['text']!r}")

    if ctype not in (5, 10) or not bg:
        print(f"  type={ctype} 不处理（只做 5/10）")
        return 2
    ph, dist = lookup_distance(bg)
    print(f"phash={ph} → distance={dist}")
    if dist is None:
        print("  Redis strict 未命中（下一版加刷新循环）")
        return 3

    drag(s, int(round(dist)))
    drain_until(s, "verify", cap=wait_verify_)
    vreq = [e for e in caps(s) if "verify" in e["url"] and e["phase"] == "req"]
    vresp = [e for e in caps(s) if "verify" in e["url"] and e["phase"] == "resp"]
    if not vreq:
        print("  ✗ 未发出 verify")
        return 4
    (dump_dir_ / "verify_req.json").write_text(vreq[-1]["body"])
    if not vresp:
        print("  ✗ verify 无响应")
        return 5
    resp = json.loads(vresp[-1]["body"])
    sd = resp.get("security_data", "")
    pt = decrypt_cryptojs(sd, verify_decrypt_key(vreq[-1]["body"])) if sd else None
    print(f"verify: outer_error={resp.get('error')} resp_sd={len(sd)}")
    print(f"  解密: {pt.decode('utf-8', 'replace')[:300] if pt else '(无/解不开)'}")
    ok = bool(pt and (json.loads(pt).get("data") or {}).get("captcha_signature"))
    print(">>>", "✅ PASS（有 captcha_signature）" if ok else "❌ 未通过")
    return 0 if ok else 6


if __name__ == "__main__":
    raise SystemExit(main())
