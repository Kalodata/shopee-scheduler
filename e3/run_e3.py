# -*- coding: utf-8 -*-
"""FINDINGS §17 实验 E3：**结构化 builder** 现算 a0 + 本地 envelope → verify_v2。

与 E2 的唯一区别：a0 不再取框架产物，而是由 core/a0_structured_5a2382fb.py
按序列化器模型（结构表 + 环境基线 + 会话动态）生成。
阶段 1 仍用框架跑 generate/刷新/拖动（拿 cid、轨迹、URL），只对 verify_v2 挂 mock。
默认 set() 验证全 builder；framework_pair 仅用于定位消融，不是全 builder 验收。
"""
import os
import sys
import json
import time
import gzip
import re
import base64
import shutil
import secrets
import string
import pathlib
import subprocess
from datetime import datetime
from urllib.parse import urlparse, parse_qs

HERE = pathlib.Path(__file__).resolve().parent
BIZ = pathlib.Path("/Users/a1234/PythonDemo/shopee/verify")
# 顺序：HERE → BIZ → BIZ/core → vendor（每次 insert(0)，最终的在前）
sys.path.insert(0, str(HERE / "vendor"))
sys.path.insert(0, str(BIZ / "core"))
sys.path.insert(0, str(BIZ))
sys.path.insert(0, str(HERE))

import a0_session_signals as SIG   # 注意：下面的 S 是 builder 模块，别混用
from a0_session_signals import (PAIR_TAGS, overlay_values, replace_pair_only,
                                time_hash)

# ─────────────────────────── 改这里 ───────────────────────────
page_url_ = ""                 # 留空 = CDP 现拿
trace_ = {"trace_fun": True, "no_opt": False}
phase1_debug_ = False         # 与已通过的框架入口保持一致；内部入口通过 eval_host 使用
max_refresh_ = 25
wait_verify_hold_ = 30.0
sap_js_ = HERE / "sdk_5a2382fb" / "sap.js"
sdk_version_file_ = BIZ / "core" / "data" / "sdk_version_10420.txt"
config_type_file_ = BIZ / "core" / "data" / "config_type_10420.bin"
# 这些 signal 的生成算法还没逆出来：给 tag 就用框架本次的值覆盖（定位用，不是最终方案）。
# framework_pair：框架 base/key/所有记录原样保留，只生成 0831/0812。
# set()：全 builder（随机字段现算）；all_diff：全覆盖为框架值；("except", tags)：这些不覆盖。
override_tags_ = set()  # 全 builder；FPS 已按原 VM 的 10→11 确定性变换修复
force_key_ = 0x39            # rekey 模式的目标 key
experiment_nonce_ = None       # None = 安全随机 uint32；固定整数只用于可复现实验
# ───────────────────────────────────────────────────────────────

_CS = string.ascii_lowercase + string.digits
MOCK_VERIFY_JS = ('globalThis[Symbol.for("v8rt.mock")]("captcha/verify_v2",'
                  'JSON.stringify({error:0,data:{}}),200,{"Content-Type":"application/json"})')


def now_ms():
    return int(time.time() * 1000)


def verify_entries(s):
    return [e for e in (s.network_log() or []) if "captcha/verify" in str(e.get("url"))]


# ═════════════════════════════ 阶段 1（子进程） ═════════════════════════════

def phase1(url: str, run_dir: pathlib.Path) -> int:
    import v8rt
    import run_captcha_solve_loop as L
    from run_captcha import drain_until, bootstrap_sap
    R = L.R

    # 在干净的独立上下文测隔离 window，避免额外 iframe 改动被测页面的采集状态。
    rt = v8rt.Runtime(pure=False, budget=R.budget_ * 4, script_timeout=R.script_timeout_,
                      profile=R.make_profile(url), real_fetch=True, debug=phase1_debug_, trace=trace_)
    probe_session = rt.session()
    isolated_window_keys = probe_session.eval("Object.keys(document.createElement('iframe').contentWindow).length")
    del probe_session
    s = rt.session()
    if not s.eval_host("typeof __v8rt_markTrusted === 'function' && typeof __v8rt_listeners === 'function'"):
        raise RuntimeError("当前实验需要 eval_host 提供事件宿主入口")
    q = parse_qs(urlparse(url).query)

    s.eval("globalThis.self = globalThis; globalThis.mfeModules = globalThis.mfeModules || [];")
    for name, err in s.load_files(R.assets_dir_):
        if err:
            print(f"  ⚠ {name}: {err.splitlines()[0]}", flush=True)
    L.drain_until_js(s, "(globalThis.mfeModules && globalThis.mfeModules.length > 0)", cap=2.0)
    bootstrap_sap(s)
    s.eval(R.CAPTURE_JS)

    cfg = {"appKey": q["app_key"][0], "scene": q["scene"][0], "isLiveEnv": True,
           "antiBotTrackingId": q["anti_bot_tracking_id"][0], "isPopupTrackingId": True}
    print("render:", s.eval(f"""(function(){{
        var c=document.createElement('div'); c.id='__cap__'; document.body.appendChild(c);
        try {{ renderCaptchaDesktop(c, {json.dumps(cfg)}); return 'OK'; }} catch(e) {{ return 'ERR: '+(e&&e.stack||e); }}
    }})()"""), flush=True)
    drain_until(s, "generate", cap=R.wait_generate_ * 3)
    if L.gen_count(s) == 0:
        print("  ✗ 无 generate 响应", flush=True)
        return 1
    s.drain(timeout=1.0)

    refresh_idx, dist, cid, ctype, t_base = None, None, None, None, now_ms()
    for rnd in range(max_refresh_ + 1):
        captured = R.caps(s)
        responses = [e for e in captured if "generate" in e["url"] and e["phase"] == "resp"]
        response = responses[-1]
        try:
            outer = json.loads(response["body"])
        except (TypeError, ValueError):
            outer = None
        if not isinstance(outer, dict) or not outer.get("encrypted_data"):
            statuses = [e["body"] for e in captured if e["url"] == response["url"] and e["phase"] == "status"]
            failure = {"stage": "generate", "reason": "missing_encrypted_data",
                       "page_host": urlparse(url).hostname,
                       "http_status": statuses[-1] if statuses else None,
                       "outer_keys": sorted(outer) if isinstance(outer, dict) else None,
                       "outer_error": outer.get("error") if isinstance(outer, dict) else None,
                       "verify_submitted": False}
            (run_dir / "phase1_failure.json").write_text(json.dumps(failure, indent=2))
            print(f"  ✗ generate 无 encrypted_data：HTTP {failure['http_status']}，error={failure['outer_error']}", flush=True)
            return 12
        err, ctype, cid, bg = L.latest_generate(s)
        # 顺手落盘解密后的 generate 响应：用于核对服务端是否下发会话种子（如 a0 的 XOR key）
        try:
            gen_obj = getattr(L, "latest_generate_obj", None)
            raw = response["body"]
            (run_dir / "p1_generate_raw.json").write_text(raw[:200000])
        except Exception:  # noqa: BLE001
            pass
        ph, dist = None, None
        if ctype in (5, 10) and bg:
            from redis.exceptions import ConnectionError as RedisConnectionError, TimeoutError as RedisTimeoutError
            for lookup_attempt in range(3):
                try:
                    ph, dist = R.lookup_distance(bg)
                    break
                except (RedisConnectionError, RedisTimeoutError) as exc:
                    print(f"  ⚠ 距离库连接暂时失败 {type(exc).__name__}（{lookup_attempt + 1}/3）", flush=True)
                    if lookup_attempt == 2:
                        return 3
        print(f"[{rnd}] generate error={err} type={ctype} cid={cid} phash={ph} → distance={dist}", flush=True)
        if ctype != 10:
            print(f"  ⚠ type={ctype} 不在当前距离库/轨迹实验范围，换新会话", flush=True)
            (run_dir / "phase1_failure.json").write_text(json.dumps(
                {"stage": "generate", "reason": "unsupported_captcha_type",
                 "captcha_type": ctype, "verify_submitted": False}, indent=2))
            return 3
        if dist is not None:
            break
        if err not in (0, None):
            print(f"  ✗ generate 报错 {err}：换新会话", flush=True)
            return 7
        if not hasattr(L, "click_refresh"):
            # 当前框架示例已改为新 tracking_id 换图，不再提供旧刷新流程。
            print("  ⚠ 距离未命中；当前示例采用新会话换图，本次不提交", flush=True)
            return 3
        if s.eval_host("typeof __v8rt_listeners") != "function":
            print("  ⚠ 距离未命中且当前构建无刷新探针，换新会话", flush=True)
            return 3
        refresh_idx = L.click_refresh(s, refresh_idx)
        if refresh_idx is None:
            print("  ✗ 找不到刷新按钮", flush=True)
            return 3
    if dist is None:
        return 3

    s.eval(MOCK_VERIFY_JS)
    R.FIND_HANDLE_JS = ("(function(){var h=document.querySelector(%s);globalThis.__solve_handle=h;"
                        "return h?(h.tagName+'.'+h.className):'NO_HANDLE'})()" % json.dumps(L.handle_selector_))
    drag_observations = R.drag(s, int(round(dist)))
    t0 = time.perf_counter()
    while not verify_entries(s) and time.perf_counter() - t0 < wait_verify_hold_:
        s.drain(timeout=0.1)
    held = verify_entries(s)
    if not held:
        print("  ✗ 松手后没有 verify 请求", flush=True)
        return 4
    h = held[-1]
    drag_observations['environment_counts'] = {
        'window': s.eval('Object.keys(window).length'),
        'isolated_window': isolated_window_keys}
    drag_observations['time_origin'] = s.eval('performance.timeOrigin')
    (run_dir / "p1_observations.json").write_text(json.dumps(drag_observations, indent=1))
    rec = {"url": h["url"], "method": h.get("method"), "headers": dict(h.get("headers") or {}),
           "body": h.get("body"), "t_ms": now_ms()}
    print(f"  verify 已被 mock 截住（松手后 {time.perf_counter() - t0:.2f}s）头={list(rec['headers'])}", flush=True)
    (run_dir / "p1_verify_req.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
    (run_dir / "p1_meta.json").write_text(json.dumps(
        {"url": url, "captcha_id": cid, "captcha_type": ctype, "distance": dist}, indent=1))
    print("阶段 1 完成，退出让 trace 落盘", flush=True)
    return 0


# ═════════════════════════════ 阶段 2a：trace → 框架 a0（只用来取会话参数） ═════════════════════════════

TA_RE = re.compile(r"\(TA:(\d+)\)@0x[0-9a-f]+ hex:([0-9a-f]+)")


def scan_trace(path: pathlib.Path):
    a0s, gzs = {}, {}
    with open(path, "rb") as f:
        for ln, raw in enumerate(f):
            if b"hex:03e8" not in raw and b"hex:1f8b08" not in raw:
                continue
            line = raw.decode("utf-8", "replace")
            for m in TA_RE.finditer(line):
                n, hx = int(m.group(1)), m.group(2)
                if len(hx) < 2 * n:
                    print(f"  ⚠ 第{ln}行 TA:{n} hex 被截断（{len(hx) // 2}B）", flush=True)
                    continue
                b = bytes.fromhex(hx[:2 * n])
                where = line[:line.find("(TA:")].strip()[:80]
                if b[:2] == b"\x03\xe8" and n > 5000:
                    a0s.setdefault(b, (ln, where))
                elif b[:3] == b"\x1f\x8b\x08":
                    gzs.setdefault(b, (ln, where))
    return a0s, gzs


def pick_a0(trace_path, fw_pay_len, E):
    a0s, gzs = scan_trace(trace_path)
    print(f"  trace 里 a0 候选 {len(a0s)} 份、gzip 候选 {len(gzs)} 份", flush=True)
    matches = []
    for gz, (ln, where) in gzs.items():
        try:
            plain = gzip.decompress(gz)
        except Exception:  # noqa: BLE001
            continue
        pay = len(E.build_payload(gz, "x" * 16))
        if plain in a0s and pay == fw_pay_len:
            matches.append((plain, gz))
    if len(matches) != 1:
        raise ValueError(f"需要唯一 a0/gzip 候选，实际匹配 {len(matches)} 份")
    plain, gz = matches[0]
    print(f"  ✔ 唯一 a0 {len(plain)}B 与 gzip({len(gz)}B) 一致，payload 对上 {fw_pay_len}", flush=True)
    return plain, gz


def date_collection_times(trace_path):
    """只解析原始 Date getter A#438546 的返回值，不读 0481 的 TLV 值。"""
    samples = []
    head = re.compile(rb'[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2} \d{4} \d{2}:\d{2}:\d{2} GMT[+-]\d{4}')
    with open(trace_path, 'rb') as trace:
        for line in trace:
            if b'#438546] returns ' not in line:
                continue
            value = line.split(b'] returns ', 1)[1].strip()
            if value.startswith(b'(b)hex:'):
                value = bytes.fromhex(value[len(b'(b)hex:'):].decode('ascii'))
            match = head.search(value)
            if not match:
                raise ValueError('Date getter 返回值格式变化，不能猜测采集时间')
            sample = datetime.strptime(match.group().decode('ascii'), '%a %b %d %Y %H:%M:%S GMT%z')
            samples.append(int(sample.timestamp() * 1000))
    if len(samples) != 2:
        raise ValueError(f'期望两次 Date 环境采集，实际 {len(samples)} 次')
    return samples


def raw_fps_observations(trace_path):
    """a1#521144 的输入是 RAF 原始结果；不读取 emit 或 0861 的 TLV payload。"""
    samples = []
    with open(trace_path, 'rb') as trace:
        for line in trace:
            if b'#521144] (args:1)' not in line:
                continue
            match = re.search(rb'\(JAT\)@0x[0-9a-f]+hex:([0-9a-f]+)', line)
            if not match:
                raise ValueError('原始 FPS trace 格式发生变化，拒绝用编码后的字段回填')
            samples.append(list(bytes.fromhex(match.group(1).decode('ascii'))))
    if len(samples) != 1 or len(samples[0]) != 10:
        raise ValueError(f'期望一组十个 RAF 采样，实际长度 {[len(v) for v in samples]}')
    return samples[0]


# ═════════════════════════════ 阶段 2b：框架发 verify ═════════════════════════════

def send_via_framework(url, verify_url, init_headers, body):
    import v8rt
    import run_captcha_solve as R
    from run_captcha import drain_until_js, bootstrap_sap
    rt = v8rt.Runtime(pure=False, budget=30.0, script_timeout=30.0, profile=R.make_profile(url), real_fetch=True)
    s = rt.session()
    s.eval("globalThis.self = globalThis; globalThis.mfeModules = globalThis.mfeModules || [];")
    for name, err in s.load_files([str(sap_js_)]):
        if err:
            print(f"  ⚠ {name}: {err.splitlines()[0]}", flush=True)
    drain_until_js(s, "(globalThis.mfeModules && globalThis.mfeModules.length > 0)", cap=2.0)
    if not bootstrap_sap(s):
        raise RuntimeError("SAP hook 未生效")
    s.eval(f"""globalThis.__e3 = null;
      fetch({json.dumps(verify_url)}, {{method:'POST', headers:{json.dumps(init_headers)}, body:{json.dumps(body)}}})
        .then(function(r){{ return r.text().then(function(t){{ globalThis.__e3 = {{status:r.status, text:t}}; }}); }})
        .catch(function(e){{ globalThis.__e3 = {{err:String(e && e.stack || e)}}; }}); 0""")
    drain_until_js(s, "globalThis.__e3 !== null", cap=20.0)
    out = json.loads(s.eval("JSON.stringify(globalThis.__e3)") or "null")
    sent = verify_entries(s)
    if not sent:
        raise RuntimeError("verify 没从框架发出")
    if sent[-1].get("body") != body:
        raise RuntimeError("SAP 钩子改了 body")
    hdrs = dict(sent[-1].get("headers") or {})
    if not any(k.lower() == "x-sap-ri" for k in hdrs):
        raise RuntimeError("出口没有 x-sap-ri")
    return out, hdrs


def judge(out, decrypt_key, expected_cid):
    import run_captcha_solve as R
    res = {"js": out, "outer_error": None, "resp_sd_len": 0, "decrypted": None,
           "response_class": "invalid_response", "pass": False}
    if not out or "text" not in out:
        return res
    try:
        j = json.loads(out["text"])
    except Exception:  # noqa: BLE001
        return res
    if not isinstance(j, dict):
        return res
    sd = j.get("security_data", "")
    if not isinstance(sd, str):
        return res
    res["outer_error"], res["resp_sd_len"] = j.get("error"), len(sd)
    # 响应封装层与答案判定分开记录；长密文仍须解密核对成功字段。
    res["response_class"] = ("plaintext_rejection" if not sd and j.get("error") is not None
                             else "encrypted_short" if len(sd) == 128
                             else "encrypted_long" if len(sd) > 128
                             else "invalid_response")
    pt = R.decrypt_cryptojs(sd, decrypt_key) if sd else None
    if pt:
        try:
            res["decrypted"] = json.loads(pt)
        except Exception:  # noqa: BLE001
            res["decrypted"] = {"_raw": pt.decode("utf-8", "replace")[:300]}
    d = res["decrypted"]
    data = d.get("data") if isinstance(d, dict) else None
    res["pass"] = bool(out.get("status") == 200 and isinstance(d, dict)
                       and d.get("error_code") == 0 and isinstance(data, dict)
                       and data.get("captcha_id") == expected_cid
                       and data.get("captcha_signature"))
    return res


def main() -> int:
    import run_captcha_solve as R
    sys.path.insert(0, str(BIZ))
    sys.path.insert(0, str(BIZ / "core"))
    import core.envelope as E
    from core.codec import xxhash32
    import a0_codec_5a2382fb as C
    import a0_structured_5a2382fb as S
    E.SDK_VERSION = int(sdk_version_file_.read_text().strip())
    config_type = config_type_file_.read_bytes()

    run_dir = HERE / "runs" / f"e3_{time.strftime('%Y%m%d_%H%M%S')}"
    run_dir.mkdir(parents=True)
    print(f"══ E3 结构化 builder  产物 {run_dir}", flush=True)
    url = page_url_ or R.fresh_page_url()
    print(f"URL: {url[:90]}…", flush=True)
    if urlparse(url).hostname != "id.xiapibuy.com":
        print(f"  ✗ 非预期实验域名：{urlparse(url).hostname}", flush=True)
        return 9

    t_spawn = time.time()
    rc = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve())],
                        env={**os.environ, "E3_PHASE": "1", "E3_URL": url, "E3_RUN_DIR": str(run_dir)}).returncode
    print(f"── 阶段 1 结束 rc={rc}，耗时 {time.time() - t_spawn:.1f}s", flush=True)
    logs = sorted((p for p in HERE.glob("v8trace_fn_*.log") if p.stat().st_mtime >= t_spawn),
                  key=lambda p: p.stat().st_mtime)
    trace_path = None
    if len(logs) > 1:
        raise ValueError("本次时间范围内有多份 trace，拒绝按 mtime 猜测归属")
    if logs:
        trace_path = run_dir / logs[-1].name
        shutil.move(str(logs[-1]), trace_path)
        print(f"  trace: {trace_path.name} {trace_path.stat().st_size / 1e6:.0f}MB", flush=True)
    if rc != 0:
        return rc
    if trace_path is None:
        print("  ✗ 没找到本次 trace 日志", flush=True)
        return 10

    held = json.loads((run_dir / "p1_verify_req.json").read_text())
    fw_full = base64.b64decode(json.loads(held["body"])["security_data"].split("||")[0])
    fw_pay_len = int.from_bytes(fw_full[11:15], "big")
    init_headers = {k: v for k, v in held["headers"].items() if not k.lower().startswith("x-sap")}

    print("── 阶段 2a 从 trace 取框架 a0（作会话参数来源）", flush=True)
    fw_a0, gz = pick_a0(trace_path, fw_pay_len, E)
    if fw_a0 is None:
        print("  ✗ 取不到框架 a0", flush=True)
        return 11
    (run_dir / "fw_a0.bin").write_bytes(fw_a0)

    print(f"── 阶段 2b 生成实验 a0，模式={override_tags_!r}", flush=True)
    d = C.decode(fw_a0, S.TYPES, xxhash32=xxhash32)
    derived_source_key = SIG.derive_key(int.from_bytes(d["base"][0x03E8], "big"),
                                       xxhash32, format(E.RSA_N, "0256x"))
    if derived_source_key != d["key"]:
        raise ValueError("框架产物的 key 不符合当前 bundle 的时间戳派生规则")
    vals = {}
    for r in d["records"]:
        vals.setdefault(r.tag, []).append(r.value)
    kf = json.loads(vals[0x03EE][0].decode())
    cap = json.loads(vals[0x03FA][0].decode())["captcha"]
    observations = json.loads((run_dir / "p1_observations.json").read_text())
    observations['collection_timestamps'] = date_collection_times(trace_path)
    observations['fps_samples'] = raw_fps_observations(trace_path)
    (run_dir / "p1_observations.json").write_text(json.dumps(observations, indent=1))
    sess = S.Session(vals[0x085F][0].decode(), vals[0x03FE][0].decode(),
                     vals[0x03F6][0].decode()[:-2], kf,
                     base_ts=int.from_bytes(d["base"][0x03E8], "big"),
                     refresh_num=cap["captcha_refresh_num"],
                     observed_mouse_events=observations["observed_mouse_events"],
                     environment_counts=observations['environment_counts'],
                     collection_timestamps=observations['collection_timestamps'],
                     time_origin=observations['time_origin'],
                     fps_samples=observations['fps_samples'])
    meta = json.loads((run_dir / "p1_meta.json").read_text())
    if vals[0x03F6][0].decode()[:-2] != meta["captcha_id"]:
        raise ValueError("trace a0 的 captcha_id 与本次 generate 不一致")
    nonce = secrets.randbits(32) if experiment_nonce_ is None else experiment_nonce_
    (run_dir / 'builder_input.json').write_text(json.dumps({
        'session': {'url': sess.url, 'tid': sess.tid, 'cid': sess.cid,
            'keyframes': sess.keyframes, 'base_ts': sess.base_ts,
            'refresh_num': sess.refresh_num, 'time_origin': sess.time_origin,
            'observed_mouse_events': sess.observed_mouse_events,
            'environment_counts': sess.environment_counts,
            'collection_timestamps': sess.collection_timestamps,
            'fps_samples': sess.fps_samples}, 'nonce': nonce}, ensure_ascii=False, indent=1))
    if override_tags_ == "rekey":
        d0 = C.decode(fw_a0, S.TYPES, xxhash32=xxhash32)
        if C.encode(d0["base"], d0["records"], d0["key"]) != fw_a0:
            raise ValueError("codec 无法逐字节往返，禁止提交")
        src_key = d0["key"]
        if force_key_ == src_key:
            raise ValueError("force_key_ 与框架 key 相同，实验无意义")
        for r in d0["records"]:
            r.value = SIG.transcode_value(r.tag, r.value, src_key, force_key_)
        d0["base"][0x03EB] = xxhash32(bytes([force_key_])).to_bytes(4, "big")
        a0 = C.encode(d0["base"], d0["records"], force_key_)
        chk = C.decode(a0, S.TYPES, xxhash32=xxhash32)
        # 自检：重建后的 Record.value 必须等于「原语义按目标 key 重新表示」
        want = [SIG.value_for_key(r.tag, SIG.semantic_value(r.tag, r.value, src_key), force_key_)
                for r in C.decode(fw_a0, S.TYPES, xxhash32=xxhash32)["records"]]
        got = [r.value for r in chk["records"]]
        if got != want or chk["key"] != force_key_ or chk["base"][0x03E8] != d0["base"][0x03E8]:
            raise AssertionError(f"rekey 后语义不自洽（got {len(got)} vs want {len(want)}）")
        experiment = {"mode": "rekey", "source_key": src_key, "forced_key": force_key_,
                      "nonce_untouched": True, "wire_length_equal": len(a0) == len(fw_a0),
                      "record_semantics_equal_under_model": True,
                      "base_changed_tags": [f"{tag:04x}" for tag in d["base"]
                                            if d["base"][tag] != chk["base"][tag]]}
    elif override_tags_ == "framework_pair":
        a0, experiment = replace_pair_only(fw_a0, S.TYPES, nonce, xxhash32)
        print("  两字段消融：其余 wire 字节逐字节不变", flush=True)
    else:
        bd = C.decode(S.build(sess, nonce=nonce), S.TYPES, xxhash32=xxhash32)
        all_tags = {r.tag for r in bd["records"]} | {r.tag for r in d["records"]}
        if isinstance(override_tags_, tuple) and override_tags_[0] == "except":
            selected = all_tags - set(override_tags_[1])
        elif override_tags_ == "all_diff":
            selected = all_tags
        elif isinstance(override_tags_, set):
            selected = override_tags_
        else:
            raise ValueError(f"未知实验模式：{override_tags_!r}")
        overlay_values(bd, d, selected)
        a0 = C.encode(bd["base"], bd["records"], bd["key"])
        experiment = {"mode": "builder", "generated_nonce": nonce,
                      "generated_time_hash": time_hash(nonce), "overlaid_tags": sorted(selected),
                      "generated_pair_retained": not bool(selected & PAIR_TAGS),
                      "source_key": d["key"], "builder_key": bd["key"],
                      "key_matches_timestamp": bd["key"] == derived_source_key}
        experiment["slider_answer"] = S._slider_answer(kf)
        experiment["slider_answer_matches_framework"] = (
            S._slider_answer(kf) == int.from_bytes(
                SIG.semantic_value(0x03F7, vals[0x03F7][0], d["key"]), "big"))
        if not experiment["slider_answer_matches_framework"]:
            raise ValueError("本地位移算法与本次原 JS 的 03f7 不同，禁止提交")
        from core.a0_event_state_5a2382fb import trust_counts
        counts = trust_counts(sess.observed_mouse_events)
        experiment["trusted_mouse_events"] = counts['trusted']
        experiment["trusted_count_matches_framework"] = (
            counts['trusted'] == int.from_bytes(vals[0x07ED][0], "big"))
        if not experiment["trusted_count_matches_framework"]:
            raise ValueError("原始事件计数与本次 JS 的 07ed 不同，禁止提交")
        experiment['environment_counts'] = sess.environment_counts
        experiment['date_samples_source'] = 'original Date getter trace, not TLV values'
        experiment['fps_samples_source'] = 'raw RAF sampler input to a1, before protocol insertion'
        experiment['raw_fps_samples'] = sess.fps_samples
        fps_records = [r for r in bd['records'] if r.tag == 0x0861]
        experiment['fps_encoding_matches_framework'] = (len(fps_records) == 1
            and fps_records[0].value == vals[0x0861][0])
        if not experiment['fps_encoding_matches_framework']:
            raise ValueError('原始 RAF 样本的 Python 编码与原 JS 不同，禁止提交')
        experiment['environment_counts_match_framework'] = all(
            (sess.environment_counts[name] & 0xFF) == int.from_bytes(
                SIG.semantic_value(tag, vals[tag][0], d['key']), 'big')
            for tag, name in ((0x088C, 'window'), (0x0839, 'isolated_window')))
        if not experiment['environment_counts_match_framework']:
            raise ValueError('环境键数测量与本次 JS 信号不同，禁止提交')
        print(f"  跨 key 正确转码并覆盖 {len(selected)} 个 signal", flush=True)
    experiment.update({"page_host": urlparse(url).hostname,
                       "unique_trace_candidate": True, "captcha_id_matches_generate": True})
    submitted_decoded = C.decode(a0, S.TYPES, xxhash32=xxhash32)
    def semantic_map(decoded):
        seen, result = {}, {}
        for record in decoded["records"]:
            index = seen.get(record.tag, 0)
            seen[record.tag] = index + 1
            result[record.tag, index] = SIG.semantic_value(record.tag, record.value, decoded["key"])
        return result
    actual_values, reference_values = semantic_map(submitted_decoded), semantic_map(d)
    experiment["remaining_different_fields"] = [f"{tag:04x}[{index}]"
        for tag, index in sorted(actual_values.keys() | reference_values.keys())
        if actual_values.get((tag, index)) != reference_values.get((tag, index))]
    experiment["record_shape_equal"] = (
        [(r.tag, r.kind, r.width) for r in submitted_decoded["records"]]
        == [(r.tag, r.kind, r.width) for r in d["records"]])
    (run_dir / "experiment.json").write_text(json.dumps(experiment, indent=2))
    (run_dir / "built_a0.bin").write_bytes(a0)
    print(f"  框架 a0 {len(fw_a0)}B → builder {len(a0)}B（轨迹 {len(kf)} 点）", flush=True)

    aes_key = "".join(secrets.choice(_CS) for _ in range(16))
    random_str = "".join(secrets.choice(_CS) for _ in range(secrets.choice(range(8, 13))))
    out = E.build(a0, config_type, aes_key, random_str)
    body = json.dumps({"security_data": out["security_data"]}, separators=(",", ":"))
    print(f"  本地 envelope payload={len(out['payload'])} sd={len(out['security_data'])}", flush=True)
    (run_dir / "e3_verify_req.json").write_text(body)

    js_out, sent_hdrs = send_via_framework(url, held["url"], init_headers, body)
    res = judge(js_out, out["decrypt_key"], meta["captcha_id"])
    res["sent_headers"] = sent_hdrs
    res["fw_a0_len"], res["built_a0_len"] = len(fw_a0), len(a0)
    res["experiment"] = experiment
    res["override_tags"] = (list(override_tags_[0:1]) + [sorted(override_tags_[1])]
                             if isinstance(override_tags_, tuple) else sorted(override_tags_)
                             if isinstance(override_tags_, set) else override_tags_)
    (run_dir / "result.json").write_text(json.dumps(res, ensure_ascii=False, indent=1))
    print(f"verify: status={(js_out or {}).get('status')} outer={res['outer_error']} "
          f"resp_sd={res['resp_sd_len']} class={res['response_class']}", flush=True)
    decoded = res["decrypted"] or {}
    response_data = decoded.get("data") or {}
    print(f"  解密: error_code={decoded.get('error_code')} "
          f"cid_match={response_data.get('captcha_id') == meta['captcha_id']} "
          f"captcha_signature_present={bool(response_data.get('captcha_signature'))}", flush=True)
    print(">>>", "✅ PASS（有 captcha_signature）" if res["pass"] else "❌ 未通过", flush=True)
    return 0 if res["pass"] else 6


if __name__ == "__main__":
    if os.environ.get("E3_PHASE") == "1":
        raise SystemExit(phase1(os.environ["E3_URL"], pathlib.Path(os.environ["E3_RUN_DIR"])))
    raise SystemExit(main())
