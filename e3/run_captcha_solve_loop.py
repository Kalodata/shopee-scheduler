# -*- coding: utf-8 -*-
"""shopee 滑块 —— 框架内解题循环：**每次尝试都换一个新的 tracking_id**。

流程（一轮 = 一次尝试 = 一个新 tracking_id）：
  CDP 导航（新 tracking_id 写在页面 URL 里）→ 新 Runtime 跑真 bundle → render → generate
  → phash 查 Redis 距离 → 命中：traj_gen 轨迹逐点拖动 → verify（判据 = 有无 captcha_signature）
  → 未命中 / 未通过：下一轮重新让服务端签一个 tracking_id 再来。

**为什么不再点「刷新」按钮**：真机点刷新实际发的是 `captcha/report` + `captcha/generate`
（用的是**同一个** tracking_id），图的版本号（captcha_id 尾部）由服务端按 tracking_id 递增；
框架里点刷新只发出 generate、缺 report，且同一 tid 换几张就被 31500000 挡。
换图最干净的办法是让服务端重新签 tracking_id（本脚本的做法）。
（真机刷新实测数据见 tests/shopee/README.md §5.1）
"""
import sys
import time
import json
import pathlib
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "vendor"))
import v8rt

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run_captcha_solve as R  # noqa: E402
from run_captcha import drain_until, drain_until_js, bootstrap_sap  # noqa: E402

# ─────────────────────────── 改这里 ───────────────────────────
page_url_ = ""            # 留空 = 每轮都用 CDP 现拿（= 新 tracking_id）；填了就每轮复用同一个
max_attempts_ = 25       # 最多尝试几次（每次一个新 tracking_id）
# 滑块把手：真机实测 DIV._3vcFqg rect=[464,399,40,40]，中心=真机按下点 (484,419)
# （verify_bundle/cdp_probe_handle_at_point.mjs，2026-10-28）
handle_selector_ = "[class*='_3vcFqg']"
debug_ = False            # True = 框架 debug 日志（含 [listener-uncaught] 完整栈）打到 stderr；
#                           生产态（False）也能跑：脚本对框架内部 __v8rt_* 一律走 s.eval_host
# ───────────────────────────────────────────────────────────────

GEN_COUNT_JS = ("(function(){var a=globalThis.__cap||[],n=0;for(var i=0;i<a.length;i++)"
                "if(a[i].phase==='resp'&&String(a[i].url).indexOf('generate')>=0)n++;return n})()")

# attempt() 的返回码
CODE = {0: "PASS", 1: "无 generate 响应", 3: "Redis 未命中", 4: "未发出 verify",
        5: "verify 无响应", 6: "verify 未通过", 7: "generate 报错", 8: "generate 被拒绝"}


def gen_count(s) -> int:
    return int(s.eval(GEN_COUNT_JS))


def latest_generate(s):
    gen = [e for e in R.caps(s) if "generate" in e["url"] and e["phase"] == "resp"]
    data = R.decrypt_generate(gen[-1]["body"])
    g = data.get("data") or {}
    return data.get("error_code", data.get("error")), g.get("captcha_type"), g.get("captcha_id"), \
        (g.get("captcha_body") or {}).get("bg_img") or ""


_T0 = [0.0, 0.0]


def T(label):
    now = time.perf_counter()
    print(f"  ⏱ {label}: +{now - _T0[1]:.2f}s（累计 {now - _T0[0]:.2f}s）")
    _T0[1] = now


def attempt(url: str) -> int:
    """用给定的页面 URL（含 tracking_id）跑一次完整尝试，返回 CODE 里的状态码。"""
    q = parse_qs(urlparse(url).query)
    rt = v8rt.Runtime(pure=False, budget=R.budget_ * 4, script_timeout=R.script_timeout_,
                      profile=R.make_profile(url), real_fetch=True, debug=debug_)
    s = rt.session()
    s.eval("globalThis.self = globalThis; globalThis.mfeModules = globalThis.mfeModules || [];")
    for name, err in s.load_files(R.assets_dir_):
        if err:
            print(f"  ⚠ {name}: {err.splitlines()[0]}")
    drain_until_js(s, "(globalThis.mfeModules && globalThis.mfeModules.length > 0)", cap=2.0)
    bootstrap_sap(s)
    T("建 Runtime + 加载 bundle + SAP 初始化")
    s.eval(R.CAPTURE_JS)

    cfg = {"appKey": q["app_key"][0], "scene": q["scene"][0], "isLiveEnv": True,
           "antiBotTrackingId": q["anti_bot_tracking_id"][0], "isPopupTrackingId": True}
    print("render:", s.eval(f"""(function(){{
        var c=document.createElement('div'); c.id='__cap__'; document.body.appendChild(c);
        try {{ renderCaptchaDesktop(c, {json.dumps(cfg)}); return 'OK'; }} catch(e) {{ return 'ERR: '+(e&&e.stack||e); }}
    }})()"""))
    drain_until(s, "generate", cap=R.wait_generate_)
    if gen_count(s) == 0:
        print("  ✗ 无 generate 响应")
        return 1
    s.drain(timeout=1.0)
    T("render → generate 响应")

    try:
        err, ctype, cid, bg = latest_generate(s)
    except R.GenerateRejected as e:
        print(f"  ✗ generate 被拒（error={e}）")
        return 8
    ph, dist = R.lookup_distance(bg) if (ctype in (5, 10) and bg) else (None, None)
    T("phash + Redis 查询")
    print(f"generate error={err} type={ctype} cid={cid} phash={ph} → distance={dist}")
    if dist is None:
        if err not in (0, None):
            print(f"  ✗ generate 报错 {err}")
            return 7
        return 3

    R.FIND_HANDLE_JS = ("(function(){var h=document.querySelector(%s);globalThis.__solve_handle=h;"
                        "return h?(h.tagName+'.'+h.className):'NO_HANDLE'})()" % json.dumps(handle_selector_))
    R.drag(s, int(round(dist)))
    T("拖动")
    drain_until(s, "verify", cap=R.wait_verify_)
    T("松手 → verify 响应")
    vreq = [e for e in R.caps(s) if "verify" in e["url"] and e["phase"] == "req"]
    vresp = [e for e in R.caps(s) if "verify" in e["url"] and e["phase"] == "resp"]
    if not vreq:
        print("  ✗ 未发出 verify（fetch 钩子没抓到）；框架网络日志里的 captcha 请求：")
        for e in s.network_log():
            if "captcha" in str(e.get("url")):
                print(f"    {e.get('kind')} {e.get('method')} {str(e.get('url')).split('?')[0]}")
        print("  DOM 文案：", [n["text"] for n in json.loads(s.eval_host(R.DUMP_DOM_JS)) if n["text"]])
        return 4
    (R.dump_dir_ / "verify_req.json").write_text(vreq[-1]["body"])
    for e in s.network_log():
        u = str(e.get("url"))
        if "captcha/generate" in u or "captcha/verify" in u:
            h = e.get("headers") or {}
            items = h.items() if isinstance(h, dict) else h
            print(f"  [出口头] {e.get('method')} {u.split('?')[0]}")
            for k, v in items:
                print(f"      {k}: {str(v)[:80]}{'…(' + str(len(str(v))) + ')' if len(str(v)) > 80 else ''}")
    if not vresp:
        print("  ✗ verify 无响应")
        return 5
    (R.dump_dir_ / "verify_resp.json").write_text(vresp[-1]["body"])
    resp = json.loads(vresp[-1]["body"])
    sd = resp.get("security_data", "")
    pt = R.decrypt_cryptojs(sd, R.verify_decrypt_key(vreq[-1]["body"])) if sd else None
    print(f"verify: outer_error={resp.get('error')} resp_sd={len(sd)}")
    print(f"  解密: {pt.decode('utf-8', 'replace')[:300] if pt else '(无/解不开)'}")
    ok = bool(pt and (json.loads(pt).get("data") or {}).get("captcha_signature"))
    print(">>>", "✅ PASS（有 captcha_signature）" if ok else "❌ 未通过")
    return 0 if ok else 6


def main() -> int:
    _T0[0] = _T0[1] = time.perf_counter()
    if page_url_:
        print("⚠ page_url_ 已固定：每轮都是同一个 tracking_id（不会换新 tid）")
    for n in range(1, max_attempts_ + 1):
        url = page_url_ or R.fresh_page_url()
        u = urlparse(url)
        print(f"\n── 第 {n}/{max_attempts_} 次尝试 {u.netloc}{u.path} ──")
        T("CDP 取新 tracking_id")
        code = attempt(url)
        if code == 0:
            return 0
        print(f"  → 结果 {code}（{CODE.get(code, '未知')}），换新 tracking_id 再试")
    print(f"✗ 尝试 {max_attempts_} 次都没通过")
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
