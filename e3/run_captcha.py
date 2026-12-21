# -*- coding: utf-8 -*-
"""shopee 滑块验证码 —— 最终落地脚本（规范示例）。

流程：离线加载缓存 JS（bundle/SAP/sfu）→ 渲染滑块 → 合成拖动 → generate/verify_v2 真发 → 存图。

设计原则（对齐框架当前能力）：
  · **加载用 `s.load_files()`**：Rust 层按浏览器语义加载——每个文件 = 一个 `<script>`
    依次执行、来源 = 文件名、**某个脚本报错不中断**（返回 [(文件名, 错误或None), …]）。
  · **配置模型**：所有**指纹值**在 `profiles/default.json`（`behavior.*` / `surface`）。
    本脚本用 `pure=False` 叠在其上——**换 profile 即换指纹，无需改这里**。
    键与含义见 `v8rt.describe()`。
  · **网络**：`shopee.co.id` 本机可直连（`proxy_url_ = ""`）；抓包时填 Reqable 地址。
  · **输入模态 = 鼠标**（真机桌面语义）：只发 pointer+mouse。同时发鼠标+触摸会让 shopee
    在 document 上的两套监听各开一个会话 → 提交两次。
  · **PointerEvent 字段齐全**（`pointerId/pointerType/isPrimary/…`）：缺字段时采集器直接忽略 → 0 提交。

用法：改下面「── 改这里 ──」区，直接跑（PyCharm 右键 / `uv run python tests/shopee/run_captcha.py`）。
"""
import os
import json
import pathlib
import random
import sys
import base64
import time
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "vendor"))
import v8rt

# ─────────────────────────── 改这里 ───────────────────────────
# 验证码页 URL（含 anti_bot_tracking_id；用浏览器里新鲜抓的）。
page_url_ = 'https://id.xiapibuy.com/verify/captcha?anti_bot_tracking_id=gqRjZGVrxHSFomtptTE0MjUxOnRyYWNraW5nX2lkX2tleaJrdtEAAqRhbGdv0gAAAGSjZGVrwKJjdMRAAAAADLyQlHjbhu_tIJoVd59UO0aGI3u8EPZbMRUCgbeCPd4w23IClM5T1bD7-qxvztQnbHA8L7r5z24rbHP-k6pjaXBoZXJ0ZXh0xQLMAAAADO-vyhU4rXfHAE2v8tISSF4Yth0Q_hJwuNxIhABoTj3GeFxKqTR7wAHUlB6QxWZHWFLXyF6_hHe5V-NOmb9BQ-e7pXdah7JOQhHaumaBRmdOT3M80Ds3E7kcDMatu_Q65ItZuSdFSUEFyXQygzFkVJwsPTp9y6aC7uyWYPsd_YEDIxjJS7O6W1oOsNc5IyQW6CqPupi9eUcdW8e1tPBNsvrpJMc__LNJIdou6ZcVrBbf7ENjo09fdcDfGgBFfMv3fjxa2SaPd4PSyVNPKdehlFp7F8CQ2shls8uEt4h1d1vLeacgEQ65IUL6E3MvXpivzI0VRh41OAvRYZd_ufh2CuYTD2wh_lLAWdG26Cz0j1kCg5Y4brwSfHxHVxQOP3wOfYu4ehFcvzcSm-d9VIeWJps-oNrgPJuvNIgEhZbrmEtxOP0ZAMcm0EC39_ZqHeUiv2MlI4iJtXtamFBv41z8ecUyADDDQacvE9UnPVyI7KmiXJhEobes3usKH-7f8ZW4t80m5n9Z_GdwgVQ4BrSDGcZhpf1aiVK9fEiiM03A_H0RE__cX-pD0jDkb6wLqiBQ-cgq5wTZLhOd2sSc2ZeXSoDXP_inE3cnD3ti88qLH-ldojImI_QqMHKneNPfJh2IRXMh-u_rFQC4HiRlHBpLdlIALJ-ThZX59R9ETsrXgjR9adEEjEb7dRmEAXEDzOP3t75ePC6PQvDZUrGJGkMpMebjRwwx2x2804op4_1NRg70f9WwC9g1SKL3U6eV3S9gglIHIClc791jaliliZ8ruY5ugK8eoCVx-843hSYfbAQ3F0qtW7OkRdlT_rugsRKZss7rs5QRt5JJBWWV7ZM_wr3dgmExIre8N12g0PNKyppLFUKw-VKzkiGMYckuLVBA5sGSCJF8RN9GsQswHK6TOwhstYe7F0UbIt9NHbGxaftX7XFhywdKV-Q&app_key=Search.PC&client_id=1&next=https%3A%2F%2Fid.xiapibuy.com%2Fverify%2Ftraffic%3F%3Fclient_id%3D%26next%3Dhttps%253A%252F%252Fid.xiapibuy.com%252F%26redirect_type%3D2%26should_replace_history%3Dtrue&redirect_type=2&scene=crawler_item&should_replace_history=true'

# 代理：留空 = 直连；抓包时填 "http://127.0.0.1:9000"（Reqable）。
proxy_url_ = ""
# TLS 校验：False 时禁用（仅本地代理/抓包调试用）。
tls_verify_ = False

# 缓存的 JS 目录（由 fetch_assets.py 生成；运行期加载目录里所有 .js）。
assets_dir_ = pathlib.Path("/Users/a1234/gitDemo/v8_rust/tests/shopee/cache")

# 轨迹：滑块把手中心 → 缺口（x 方向）。
x0_, y0_ = 100, 300
x1_, y1_ = 340, 300
steps_ = 30
# 拖拽重试次数：trace 慢可能让某次拖拽撞上内部超时/未就绪 → captcha 刷新。
# 失败就等它刷新新挑战再拖，最多试这么多次，直到发出 verify_v2。
drag_attempts_ = 1

# 运行时长 / 等待。
budget_ = 10.0
script_timeout_ = 15.0
drain_after_render_ = 8.0
drain_after_drag_ = 3.0

# 渲染图片保存目录（从 data:image/* 提取）。
image_dir_ = pathlib.Path("/Users/a1234/gitDemo/v8_rust/tests/shopee/captcha_images")

# 是否真发网络（generate/verify）。
real_fetch_ = True
# 是否打印 generate/verify_v2 的（解密）请求体/响应体，便于观察。
show_bodies_ = True
# 函数级 trace（调试用）：开启=加 --trace-fn（+可选 --no-opt）+ 每次函数调用落盘，
# 让 bundle 对 127KB 响应做 AES 解密等重活变慢，**可能慢到撞上 captcha 内部轨迹对齐限时 →
# 不发 verify**（已实测：trace 关→verify 正常发，trace 开→因超时不发）。
trace_fun_ = False
# trace_no_opt_: False 时**放开 JIT**（仍 trace，解密更快；默认 True = 最完整 trace 但最慢）。
trace_no_opt_ = False
# beat_solve_timeout_: 注入 setTimeout 钩子，把 ≥1500ms 的长定时器延长 100x（已 native 伪装），
# 让**慢速 trace** 也能在 captcha 内部轨迹对齐超时前走完"拖动→提交" → verify 能发。
# 仅治 client 端轨迹对齐限时；server 端 token 新鲜度（~10s）仍需靠快/新 token 保证。
# 生产态（trace 关、本就够快）设不设都无影响；要 trace 又要 verify 就设 True。
beat_solve_timeout_ = False
# trace_mode_: "fn"=函数级（默认），"insn"=简明门控指令级（逐字节码 d@offset bytecode acc=值）。
# insn_func_: 指令级门控的函数 id（函数 trace 行里的 [script#pos]），只 trace 该函数内的字节码。
# env_audit_: True 时开 debug，跑完 dump s.env_trace()（SDK 读过的每个 navigator/screen/... 字段+值），
# 用于环境检测保真审计（对标真机找缺/错）。会让 Runtime 进 debug 态（有红字诊断、略慢）。
env_audit_ = False
# trace_resp_decrypt_: True 时——轨迹对齐阶段 trace 关（不拖慢、verify 稳发）；verify 响应一到
# 就开运行时指令 trace，只 trace**响应解密流程**（看 SDK 用什么 key 解、解出什么明文）。
# 需 debug（让 __v8rt_trace_insn op 存活）。日志落 /tmp/resp_decrypt.log。
trace_resp_decrypt_ = False
trace_mode_ = "fn"
insn_func_ = "30#566672"   # p：tail 拼接函数（trace_mode_="insn" 时用）
insn_enter_ = "30#295325"  # 触发：一进 verify 组装总控就 trace 整棵子树（含 tail cipher）
# ───────────────────────────────────────────────────────────────

if proxy_url_:
    os.environ["V8RT_PROXY"] = proxy_url_
if not tls_verify_:
    os.environ["V8RT_TLS_VERIFY"] = "false"
RESP_TRACE_LOG_ = "/tmp/resp_decrypt.log"
if trace_resp_decrypt_:
    os.environ["V8_TRACE_FN_FILE"] = RESP_TRACE_LOG_  # 运行时指令 trace 落盘点

# 环境 profile：只覆盖本机表面值（location/screen/navigator…）。
# 指纹类值全在 profiles/default.json —— pure=False 会叠在其上，故此处不重复。
profile_inline: dict = {
    "page": {"scripts": [page_url_]},
    "entropy": {"seed": 42},
    "surface": {"window": {
        "location": {"href": page_url_, "origin": "https://id.xiapibuy.com"},
        "devicePixelRatio": 2,
        "innerWidth": 1728, "innerHeight": 1007,
        "outerWidth": 1728, "outerHeight": 1007,
        "screenX": 0, "screenY": 33,
        "navigator": {
            "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
            "appName": "Netscape",
            "appVersion": "5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36",
            "appCodeName": "Mozilla",
            "platform": "MacIntel",
            "vendor": "Google Inc.",
            "vendorSub": "", "product": "Gecko", "productSub": "20030107",
            "language": "zh-CN", "languages": ["zh-CN", "zh"],
            "hardwareConcurrency": 10, "deviceMemory": 32, "maxTouchPoints": 0,
            "webdriver": False, "cookieEnabled": True, "onLine": True, "pdfViewerEnabled": True,
        },
        "screen": {
            "width": 1728, "height": 1117,
            "availWidth": 1728, "availHeight": 1007, "availLeft": 0, "availTop": 33,
            "colorDepth": 30, "pixelDepth": 30,
        },
        "document": {"hidden": False, "visibilityState": "visible"},
    }},
}

KEY_REAL_ = "dRgUkXp2r5u8x/A?D(G+KbPeShVmYq3t"  # a9(665)：真密钥（bundle 模块 6282 o() 用 t?665:666）
# seed=42 下**确定性** aesKey（getRandomValues 种子化 → 每次运行固定；trace 抓到）。
# verify 响应若用客户端 aesKey（CryptoJS 口令）加密，就用它能解。
AES_KEY_DET_ = "xlm0xzx91k8cw9se"


def decrypt_with(encrypted_data: str, key: str):
    """CryptoJS OpenSSL（Salted__）用指定口令解；失败/非该格式返回 None。"""
    import hashlib
    from Crypto.Cipher import AES
    try:
        raw = base64.b64decode(encrypted_data + "=" * (-len(encrypted_data) % 4))
        if raw[:8] != b"Salted__":
            return None
        salt, ct = raw[8:16], raw[16:]
        if len(ct) % 16:
            return None
        d, prev = b"", b""
        while len(d) < 48:
            prev = hashlib.md5(prev + key.encode() + salt).digest()
            d += prev
        pt = AES.new(d[:32], AES.MODE_CBC, d[32:48]).decrypt(ct)
        pad = pt[-1]
        return pt[:-pad] if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad) else None
    except Exception:
        return None


def decrypt_resp_multi(v: str):
    """verify/generate 响应：真 key(665) 解不开就试确定性 aesKey。返回 (明文, 用的key名)。"""
    for name, key in [("real665", KEY_REAL_), ("aesKey(det)", AES_KEY_DET_)]:
        pt = decrypt_with(v, key)
        if pt is not None:
            return pt, name
    return None, None


def decrypt_response(encrypted_data: str):
    """解密 CryptoJS OpenSSL 格式响应（`U2FsdGVkX1…`。

    与 bundle 模块 6282 的 `r().decrypt(t, o(n)).toString()` 等价：
    `Salted__` + 内嵌 salt，EVP_BytesToKey(MD5) 派生 key/iv，AES-CBC + PKCS7。
    （已用 Node crypto-js 回环验证：本函数 ↔ CryptoJS 逐字节一致。）
    """
    import hashlib
    from Crypto.Cipher import AES
    try:
        raw = base64.b64decode(encrypted_data + "=" * (-len(encrypted_data) % 4))
        if raw[:8] != b"Salted__":
            return None
        salt, ct = raw[8:16], raw[16:]
        d, prev = b"", b""
        while len(d) < 48:
            prev = hashlib.md5(prev + KEY_REAL_.encode() + salt).digest()
            d += prev
        pt = AES.new(d[:32], AES.MODE_CBC, d[32:48]).decrypt(ct)
        pad = pt[-1]
        return pt[:-pad] if 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad) else None
    except Exception:
        return None


def drain_until_js(s, cond_js, cap, step=0.05):
    """轮询事件循环，直到 `cond_js`（一段返回 truthy 的 JS）成立即停——像真实浏览器：
    该做的做完就继续，不阻塞空等后台装饰性定时器。`cap` 是安全上限（条件始终不成立时
    兜底，等价旧的固定 drain）。返回实际耗时。"""
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < cap:
        s.drain(timeout=step)
        try:
            if s.eval(cond_js):
                break
        except Exception:
            pass
    return time.perf_counter() - t0


def drain_until(s, url_substr, cap, step=0.1):
    """等到 captcha 某端点**拿到响应**即停（依赖 `show_bodies_` 的 __cap 抓取钩子）。"""
    cond = ("(function(){var a=globalThis.__cap||[];for(var i=0;i<a.length;i++)"
            "if(a[i].phase==='resp'&&String(a[i].url).indexOf(%s)>=0)return true;return false})()"
            % json.dumps(url_substr))
    return drain_until_js(s, cond, cap, step)


def trajectory(x0, y0, x1, y1, n):
    """easeOutCubic 缓动 + 抖动，模拟人手滑动。返回 [[x, y, t_ms], ...]。"""
    pts = []
    for i in range(n + 1):
        t = i / n
        e = 1 - (1 - t) ** 3
        pts.append([
            round(x0 + (x1 - x0) * e + random.uniform(-1.5, 1.5), 2),
            round(y0 + random.uniform(-2, 2), 2),
            i * 16,
        ])
    return pts


# 拖动：**只发鼠标**（真机桌面语义），且 PointerEvent 字段齐全。
DRAG_DOWN_JS = """
    globalThis.__v8rt_fire = function (target, type, p, Ctor) {
      var ev = new Ctor(type, {
        clientX: p[0], clientY: p[1], screenX: p[0], screenY: p[1],
        button: 0, buttons: 1, detail: 1, bubbles: true, cancelable: true, view: window,
        pointerId: 1, pointerType: 'mouse', isPrimary: true, width: 1, height: 1, pressure: 0.5
      });
      __v8rt_markTrusted(ev);
      target.dispatchEvent(ev);
    };
    globalThis.__v8rt_press = function (handle, a) {
      __v8rt_fire(handle, 'pointerdown', a, PointerEvent);
      __v8rt_fire(handle, 'mousedown', a, MouseEvent);
    };
    globalThis.__v8rt_move_up = function (pts) {
      for (var i = 0; i < pts.length; i++) {
        __v8rt_fire(document, 'pointermove', pts[i], PointerEvent);
        __v8rt_fire(document, 'mousemove', pts[i], MouseEvent);
      }
      var z = pts[pts.length - 1];
      __v8rt_fire(document, 'pointerup', z, PointerEvent);
      __v8rt_fire(document, 'mouseup', z, MouseEvent);
    };
    """


def _data_url_to_bytes(url: str) -> bytes:
    """data:image/xxx;base64,YYYY → bytes。"""
    _, _, b64 = url.partition(",")
    return base64.b64decode(b64)


def _next_seq(output_dir: pathlib.Path) -> int:
    """扫描 `*_bg.jpg` 的最大编号，返回下一个可用编号（从 1 起，跨运行持久递增）。"""
    mx = 0
    for p in output_dir.glob("*_bg.jpg"):
        name = p.name[:-len("_bg.jpg")]
        if name.isdigit():
            mx = max(mx, int(name))
    return mx + 1


def save_captcha_pair(captcha_body: dict, captcha_id, captcha_type, seq: int, output_dir: pathlib.Path) -> dict:
    """保存一组验证码图片（bg + puzzle），命名 `{seq:04d}_bg.jpg` / `{seq:04d}_puzzle.jpg`。

    `captcha_body` 来自 generate 响应解密后的 `data.captcha_body`：
      bg_img = 背景大图；puzzle_img = 滑块缺口图；y_coordinate = 缺口 y 坐标（标注）；args = 轨迹参数。
    返回标注 dict（seq/captcha_id/captcha_type/y_coordinate/args），供做模型。
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    bg = captcha_body.get("bg_img") or ""
    puzzle = captcha_body.get("puzzle_img") or ""
    if not bg or not puzzle:
        return {}
    (output_dir / f"{seq:04d}_bg.jpg").write_bytes(_data_url_to_bytes(bg))
    (output_dir / f"{seq:04d}_puzzle.jpg").write_bytes(_data_url_to_bytes(puzzle))
    return {
        "seq": seq,
        "captcha_id": captcha_id,
        "captcha_type": captcha_type,
        "y_coordinate": captcha_body.get("y_coordinate"),
        "args": captcha_body.get("args"),
    }


def load_js(s, assets_dir: pathlib.Path) -> None:
    """**通用**：按浏览器语义加载 js_dir 里所有 JS（依次执行、报错不中断）。

    `s.load_files(目录)` = 依次执行目录里每个 .js（等价于一串 <script>）。
    换项目时这一步不用改——它只负责"把文件当 <script> 跑"。
    """
    files = sorted(assets_dir.glob("*.js"))
    if not files:
        raise RuntimeError(f"{assets_dir} 里没有 .js（先跑 fetch_assets.py 缓存）")
    print(f"  加载 {len(files)} 个 JS: {[f.name for f in files]}")
    s.eval("globalThis.self = globalThis; globalThis.mfeModules = globalThis.mfeModules || [];")
    errs = s.load_files(assets_dir_)  # ← Rust 层按浏览器语义加载（依次执行、报错不中断）
    for name, err in errs:
        if err:
            print(f"    ⚠ {name} 执行报错（不中断）：{err.splitlines()[0]}")
    # 等 sap.js 顶层把模块注册进 mfeModules 即停，不空等其后台定时器（上限 2s 兜底）。
    drain_until_js(s, "(globalThis.mfeModules && globalThis.mfeModules.length > 0)", cap=2.0)


def bootstrap_sap(s) -> bool:
    """**Shopee-SAP 专用引导**（换平台通常删掉或改写这一段）。

    真实浏览器里，`sap.js`(SAP SDK / 模块联邦) 的 factory 是由**宿主页面的 webpack
    module-federation 运行时**调起、再调 `hookInit()` 加签名头。我们只单独加载了 sap.js，
    没有那个宿主容器，所以这里手动补两步：
      1) 遍历 `self.mfeModules`，对每个 factory 给一个最小 `runtime` 把它跑起来（→ 模块进 `__mfeMods`）；
      2) 给装载出的模块调 `hookInit()`（补 x-sap-sec / af-ac-enc-dat 等签名头）。

    换平台：若对方 JS 是普通自初始化 IIFE → **整段删掉**；若对方也用联邦/需宿主引导 → 按它约定改写。
    """
    s.eval(r"""(function(){
        var list = globalThis.mfeModules || [];
        for (var i = 0; i < list.length; i++) {
          var e = list[i];
          if (e && typeof e[2] === 'function') {
            var runtime = { setModule: function (n, mod) { globalThis.__mfeMods = globalThis.__mfeMods || {}; globalThis.__mfeMods[n] = mod; },
                            get: function () { return null; }, register: function () {} };
            try { e[2](runtime)(); } catch (err) { globalThis.__mfeErr = String(err); }
          }
        }
    })()""")
    # 等模块装进 __mfeMods 即停（上限 2s 兜底）。
    drain_until_js(s, "(globalThis.__mfeMods && Object.keys(globalThis.__mfeMods).length > 0)", cap=2.0)
    s.eval(r"""(function(){
        var mods = globalThis.__mfeMods || {};
        for (var k in mods) {
          var d = mods[k] && mods[k].default;
          if (d && typeof d.hookInit === 'function') { try { d.hookInit(); globalThis.__sapHooked = true; } catch (e) {} }
        }
    })()""")
    # 等 hookInit 完成（__sapHooked）即停（上限 1s 兜底）。
    drain_until_js(s, "(globalThis.__sapHooked === true)", cap=1.0)
    ok = s.eval(
        "typeof globalThis.__sapHooked !== 'undefined' && String(globalThis.fetch).indexOf('[native code]') < 0")
    print(f"  ✓ SAP hook {'已生效' if ok else '未生效（无 SAP 模块或未 hook）'}")
    return bool(ok)


def load_assets_dir(s, assets_dir: pathlib.Path) -> bool:
    """加载缓存 JS 并做站点引导（通用加载 + SAP 专用引导）。"""
    load_js(s, assets_dir)
    return bootstrap_sap(s)


def main() -> int:
    t = time.time()
    print(f"── 加载缓存 JS：{assets_dir_} ──")
    rt = v8rt.Runtime(pure=False, budget=budget_, script_timeout=script_timeout_,
                      profile=profile_inline, real_fetch=real_fetch_, debug=(env_audit_ or trace_resp_decrypt_),
                      trace=(({"trace_insn": True, "insn_enter": insn_enter_, "no_opt": trace_no_opt_}
                               if trace_mode_ == "insn_enter"
                               else {"trace_insn": True, "insn_func": insn_func_, "no_opt": trace_no_opt_}
                               if trace_mode_ == "insn"
                               else {"trace_fun": True, "trace_depth": 1, "no_opt": trace_no_opt_})
                             if trace_fun_ else None))
    s = rt.session()

    if beat_solve_timeout_:
        # 延长被测脚本的长定时器（captcha 的轨迹对齐限时 ~3000ms），避免慢速 trace 下内部超时；
        # native 伪装遮蔽 toString，避免被 captcha 的 setTimeout 篡改检测抓到。
        s.eval("(function(){var _st=globalThis.setTimeout;"
               "function setTimeout(f,d){try{if(typeof d==='number'&&d>=1500)d=d*100;}catch(e){}"
               "return _st(f,d);} globalThis.setTimeout=setTimeout;"
               "try{globalThis.__v8rt_native&&__v8rt_native.hide&&__v8rt_native.hide(globalThis.setTimeout,'setTimeout');}catch(e){}})();")

    if not assets_dir_.is_dir():
        print(f"缓存目录不存在: {assets_dir_}（先跑 fetch_assets.py）", file=sys.stderr)
        return 2
    try:
        load_assets_dir(s, assets_dir_)
    except Exception as e:
        print(f"加载 JS 失败: {e}", file=sys.stderr)
        return 1

    # 1) 入口就绪
    entry = s.eval("typeof renderCaptchaDesktop")
    print(f"  renderCaptchaDesktop = {entry}")
    if entry != "function":
        print("bundle 未提供 renderCaptchaDesktop 入口", file=sys.stderr)
        return 1

    # 1b) 捕获 captcha 请求体+响应体（供下面解出 verify_v2 明文的真正结果）
    #     + trace_resp_decrypt_：verify 响应一到就开**运行时指令 trace**（此 .then 先于 SDK 的
    #       解密 .then 执行）→ 只 trace 响应解密流程，不碰前面的轨迹对齐（轨迹对齐阶段 trace 是关的）。
    if show_bodies_:
        s.eval(r"""
        (function(){
          var _f = globalThis.fetch;
          globalThis.__cap = globalThis.__cap || [];
          var TRACE_RESP = %s;
          globalThis.fetch = function(i, it){
            var u = String(i && i.url || i);
            var p = _f.apply(this, arguments);
            if (u.indexOf('captcha') >= 0) {
              var body = it && it.body ? String(it.body) : null;
              if (body) globalThis.__cap.push({url: u, phase: 'req', body: body});
              var isVerify = u.indexOf('verify_v2') >= 0;
              p.then(function(r){
                // 先于 SDK 的解密 .then：verify 响应到达即开 trace（若启用）
                if (TRACE_RESP && isVerify && typeof __v8rt_trace_insn === 'function') __v8rt_trace_insn(true);
                var c = r.clone(); c.text().then(function(t){ globalThis.__cap.push({url: u, phase: 'resp', body: t}); });
              });
            }
            return p;
          };
        })();
        """ % ("true" if trace_resp_decrypt_ else "false"))

    # 2) 渲染滑块
    print("\n── 调用 renderCaptchaDesktop ──")
    q = parse_qs(urlparse(page_url_).query)
    tid = (q.get("anti_bot_tracking_id") or [""])[0]
    render_cfg = {
        "appKey": (q.get("app_key") or [""])[0],
        "scene": (q.get("scene") or [""])[0],
        "isLiveEnv": True,
        "antiBotTrackingId": tid,
        "isPopupTrackingId": True,
    }
    r = s.eval(f"""(function(){{
        if (typeof renderCaptchaDesktop !== 'function') return 'NO_ENTRY';
        var c = document.createElement('div'); c.id='__cap__'; document.body.appendChild(c);
        try {{ renderCaptchaDesktop(c, {json.dumps(render_cfg)}); return 'OK'; }}
        catch (e) {{ return 'ERR: ' + (e && e.stack || e); }}
    }})()""")
    print(r)
    if show_bodies_:
        waited = drain_until(s, "generate", cap=drain_after_render_)
        print(f"  (等 generate 响应就绪 {waited:.2f}s；上限 {drain_after_render_}s，不空等后台定时器)")
    else:
        s.drain(timeout=drain_after_render_)
    print(
        f"界面标题: {s.eval('(function(){var h=document.querySelector(\"h1\");return h?h.textContent:\"(no h1)\"})()')}")

    # DRAG_DOWN_JS 里用到框架内部 __v8rt_markTrusted：生产态（debug=False）该名字不在 window 上，
    # 必须用 eval_host 定义（函数的作用域链带着框架命名空间），否则拖动时抛 ReferenceError。
    s.eval_host(DRAG_DOWN_JS)
    pts = trajectory(x0_, y0_, x1_, y1_, steps_)

    def _count(sub):  # network_log 里某端点出现次数
        return sum(1 for e in (s.network_log() or []) if sub in (e.get("url") or ""))

    def _title():
        return s.eval('(function(){var h=document.querySelector("h1");return h?h.textContent:"(no h1)"})()')

    # ── 拖拽重试循环：失败（超时/只发 feedback）就等 captcha 刷新新挑战再拖 ──
    verify_ok = False
    for attempt in range(1, drag_attempts_ + 1):
        v0 = _count("verify")
        pressed = s.eval_host(f"""(function(){{
            var h = document.querySelector('.dExCsf') || document.querySelector('[class*="slider"]');
            if(!h){{ var all=document.querySelectorAll('*');
              for(var i=0;i<all.length;i++){{var l=__v8rt_listeners(all[i])||{{}};
                if(l.mousedown||l.MouseDown||l.touchstart){{h=all[i];break;}}}} }}
            if(!h) return 'NO_HANDLE';
            __v8rt_press(h, {json.dumps(pts[0])});
            return 'pressed:' + h.tagName + '.' + ((h.className||'').split(' ')[0]);
        }})()""")
        print(f"\n── 第{attempt}/{drag_attempts_}次 按下把手: {pressed}")
        s.drain(timeout=0.2)
        s.eval(f"__v8rt_move_up({json.dumps(pts)})")
        print(f"── 派发轨迹（{len(pts)} 点）→ document + 抬起")
        if show_bodies_:
            waited = drain_until(s, "verify", cap=drain_after_drag_)
            print(f"  (等 verify_v2 {waited:.2f}s；上限 {drain_after_drag_}s)")
        else:
            s.drain(timeout=drain_after_drag_)
        if _count("verify") > v0:
            print(f"   ✓ 第{attempt}次发出 verify_v2（标题:{_title()}）")
            verify_ok = True
            break
        print(f"   第{attempt}次未发 verify（标题:{_title()}）→ 等 captcha 刷新后重试")
        # 等它刷新（超时/失败后自动重发 generate → 新滑块）；最多等 drain_after_render_。
        g0 = _count("generate")
        t_ref = time.perf_counter()
        while time.perf_counter() - t_ref < 3.0:
            s.drain(timeout=0.2)
            if _count("generate") > g0:
                break
        s.drain(timeout=0.8)  # 新滑块就绪
    if not verify_ok:
        print(f"   {drag_attempts_} 次均未发出 verify_v2（标题:{_title()}）")

    # 3c) 响应解密 trace 收尾：verify 已处理（解密已被 trace），再排空一下确保跑完，然后关掉
    #     运行时 trace（限制日志大小）。日志 20MB 缓冲、进程退出才 flush → 跑完后外部读。
    if trace_resp_decrypt_:
        s.drain(timeout=0.5)
        v8rt.Session.set_insn_trace(False)
        print(f"── 响应解密 trace：进程退出后看 {RESP_TRACE_LOG_} ──")

    # 4) 网络出口
    log = s.network_log()
    n_verify = sum(1 for e in log if "verify" in e["url"])
    print(f"\n── 网络出口 {len(log)} 次（verify_v2={n_verify}）──")
    for i, e in enumerate(log):
        url = e["url"]
        short = url if not url.startswith("data:") else (url[:40] + "…[图片]")
        print(f"[{i}] {e['kind']} {e['method']} {short}")

    # 5) 解密打印 generate/verify_v2（**响应也解密**，判断服务端是否接受）
    if show_bodies_:
        print("\n── 挑战/提交（解密）──")

        def _dump(mark, body):
            """请求体/响应体可能是 JSON，也可能直接是 CryptoJS 密文串。"""
            try:
                obj = json.loads(body)
            except Exception:
                obj = None
            if isinstance(obj, dict):
                # ① 请求的 security_data（我们生成的原始结构：header+密文+可选 '||'尾）
                sd = obj.get("security_data")
                if sd:
                    main_b64, _, tail_b64 = sd.partition("||")
                    raw = base64.b64decode(main_b64 + "=" * (-len(main_b64) % 4))
                    tail = base64.b64decode(tail_b64 + "=" * (-len(tail_b64) % 4)).decode("utf-8",
                                                                                          "replace") if tail_b64 else ""
                    print(
                        f"[{mark}] 请求 security_data {len(sd)}chars → {len(raw)}B  有'||'尾: {bool(tail_b64)}  尾={tail!r}")
                # ② 响应里的 CryptoJS 密文（任意键，值以 U2FsdGVkX1 开头）→ **解密**
                for k, v in obj.items():
                    if isinstance(v, str) and v.startswith("U2FsdGVkX1"):
                        pt, kn = decrypt_resp_multi(v)
                        txt = pt.decode('utf-8', 'replace') if pt else '(真key/aesKey 都解不开 → key 非这两者)'
                        print(f"[{mark}] ★ 响应 {k} 解密[{kn}] → {txt}")
                if "error" in obj or "data" in obj:
                    print(f"[{mark}] 响应 error={obj.get('error')} "
                          f"data={json.dumps(obj.get('data'), ensure_ascii=False)[:120]}")
            elif isinstance(body, str) and body.strip().startswith("U2FsdGVkX1"):
                # 整串就是密文（如 verify_v2 的响应体）
                pt = decrypt_response(body)
                print(f"[{mark}] ★ 密文解密 → {(pt.decode('utf-8', 'replace') if pt else '(解密失败)')}")
            else:
                print(f"[{mark}] {str(body)[:160]}")

        caps = json.loads(s.eval("JSON.stringify(globalThis.__cap || [])") or "[]")
        pathlib.Path("/tmp/cap.json").write_text(json.dumps(caps, ensure_ascii=False), encoding="utf-8")
        for e in caps:
            mark = e["url"].rsplit("/", 1)[-1] + ":" + e["phase"]
            _dump(mark, e["body"])

    # 5b) 环境检测审计：dump SDK 读过的每个环境字段 + v8rt 给的值（env_trace）
    if env_audit_:
        try:
            et = s.env_trace()
            pathlib.Path("/tmp/envtrace.json").write_text(
                json.dumps(et, ensure_ascii=False), encoding="utf-8")
            print(f"\n── env 检测审计：env_trace {len(et)} 条 → /tmp/envtrace.json ──")
        except Exception as ex:
            print(f"  env_trace 失败: {ex}", file=sys.stderr)

    # 6) 从 generate 响应提取 bg/puzzle 图 + 标注（做模型用）
    print(f"\n── 保存验证码图片到 {image_dir_} ──")
    labels = []
    seq = _next_seq(image_dir_)
    for e in json.loads(s.eval("JSON.stringify(globalThis.__cap || [])") or "[]"):
        if "generate" not in e["url"] or e["phase"] != "resp":
            continue
        try:
            obj = json.loads(e["body"])
            pt = decrypt_response(obj.get("encrypted_data", ""))
            if not pt:
                continue
            data = json.loads(pt.decode("utf-8", "replace")).get("data", {})
            cb = data.get("captcha_body") or {}
            lab = save_captcha_pair(cb, data.get("captcha_id"), data.get("captcha_type"), seq, image_dir_)
            if lab:
                labels.append(lab)
                seq += 1
        except Exception as ex:
            print(f"  ✗ 存图失败: {ex}", file=sys.stderr)
    if labels:
        lf = image_dir_ / "labels.jsonl"
        with lf.open("a", encoding="utf-8") as f:
            for lab in labels:
                f.write(json.dumps(lab, ensure_ascii=False) + "\n")
        print(f"共保存 {len(labels)} 组（bg+puzzle），标注追加到 {lf.name}")
    else:
        print("未找到 generate 响应（无图片）")

    missing = s.missing()
    if missing:
        cls = s.missing_classified()
        print(f"\n── 缺失环境 {len(missing)} 项 ──")
        if cls.get("data"):
            print(f"  【值类】{cls['data']}")
        if cls.get("behavior"):
            print(f"  【行为类】{cls['behavior']}")
    else:
        print("\n本次无缺失环境 ✓")

    print("用时:", time.time() - t)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
