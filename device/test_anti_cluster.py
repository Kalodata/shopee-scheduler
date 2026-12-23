"""反聚类动态真机环境与 PDP 请求头自洽性回归测试（全本地离线）。"""

from __future__ import annotations

import json
import math
import unittest

from unittest.mock import patch

from captcha.protocol.a0_env import get_profile as get_a0_profile
from device.endpoints.config import build_config_request
from device.generated.assemble_report import assemble_report
from device.generated.generate_app_context import generate_app_context
from device.pdp import (
    apply_response_cookies,
    build_pdp_request,
    compute_if_none_match,
    compute_tz_offset_minutes,
    context_from_saved,
    fetch_item_batch,
    probe_account_pool,
    probe_concurrent,
)
from device.region_context import accept_language_for_context, check_device_region


class AntiClusterEnvironmentTests(unittest.TestCase):
    def test_production_default_cleans_debug_traces_and_adds_cross_device_variance(self):
        # 生产默认路径（seed=None）必须自动开启 anti_cluster
        ac1 = generate_app_context(region_code="th")
        ac2 = generate_app_context(region_code="th")
        check_device_region(ac1, region_code="th")
        check_device_region(ac2, region_code="th")

        for ac in (ac1, ac2):
            wire = ac.fingerprint.to_report()
            blob = ac.fingerprint.model_dump_json()
            self.assertNotIn("clash.meta", blob)
            self.assertNotIn("fcitx5", blob)
            self.assertNotIn("zh-rCN", wire["337"])
            self.assertNotIn("内置屏幕", wire["213"])
            self.assertNotIn("114.114.114.114", wire["326"])
            self.assertNotIn("zh-CN", accept_language_for_context(ac))
            self.assertNotIn("-dirty", wire["41"])
            self.assertNotIn("libshadowhook", wire["41"])
            self.assertNotIn("libshook", wire["41"])
            self.assertNotIn("libjnihook", wire["41"])
            self.assertNotIn("libshpssdk.so", wire["41"])
            self.assertNotIn("bytehook", wire["290"])
            self.assertNotIn("shadowhook", wire["290"])
            self.assertNotIn("114.114.114.114", wire["326"])
            self.assertEqual(wire["318"], "73497026")
            self.assertNotIn("-dirty", wire["252"])
            self.assertEqual(wire["28"], "none")
            self.assertEqual(wire["40"], "false")
            self.assertEqual(wire["27"], "LOADED")
            self.assertIn(wire["46"], ("LTE", "LTE_CA", "NR", "NR_NSA"))
            self.assertEqual(wire["69"], "th")
            self.assertEqual(wire["98"], "6")
            self.assertGreater(int(wire["99"]), 0)
            self.assertGreater(int(wire["100"]), 0)
            self.assertGreaterEqual(int(wire["101"]), int(wire["99"]))
            self.assertGreaterEqual(int(wire["102"]), int(wire["100"]))
            self.assertEqual(ac.algorithm.state_load_result_22, 1)
            self.assertEqual(ac.algorithm.state_count_23, 1)
            self.assertEqual(ac.algorithm.state_value_24, 0)
            self.assertIn("com.google.android.inputmethod.latin", wire["18"])
            cfg_req = build_config_request(ac)
            self.assertNotIn("zh-CN", cfg_req.headers["Accept-Language"])
            # sdk_bitmap_5 的 ADB bit8 必须为 0
            bitmap_int = int.from_bytes(bytes.fromhex(ac.algorithm.sdk_bitmap_5), "little")
            self.assertEqual((bitmap_int >> 8) & 1, 0)
            # 时间线顺序：ROM 构建 < 首次开机(data) < 安装(install) < 采集(collect)，且 data <= 本次boot < 采集
            sess = ac.environment.session
            self.assertLess(ac.environment.rom.build_time_ms, sess.data_ms)
            self.assertLessEqual(sess.data_ms, sess.boot_ms)
            self.assertLess(sess.data_ms, sess.install_ms)
            self.assertLess(sess.boot_ms, sess.collect_ms)
            self.assertLess(sess.install_ms, sess.collect_ms)

        # 验证跨设备动态化显著增加（原有仅 ~71 项不同，反聚类后更多核心标识与环境状态差异化）
        r1 = ac1.fingerprint.to_report()
        r2 = ac2.fingerprint.to_report()
        diff_keys = {k for k in r1.keys() | r2.keys() if r1.get(k) != r2.get(k)}
        self.assertGreaterEqual(len(diff_keys), 76)
        self.assertNotEqual(r1["356"], r2["356"])
        self.assertNotEqual(r1["357"], r2["357"])
        self.assertNotEqual(r1["37"], r2["37"])
        self.assertNotEqual(r1["41"], r2["41"])

    def test_seed_with_explicit_anti_cluster_is_reproducible_and_pdp_headers_complete(self):
        a = generate_app_context(region_code="tw", seed=123, now_ms=1796000000000, anti_cluster=True)
        b = generate_app_context(region_code="tw", seed=123, now_ms=1796000000000, anti_cluster=True)
        self.assertEqual(a.fingerprint.to_report(), b.fingerprint.to_report())
        loc_tag = a.fingerprint.to_report()["337"]
        self.assertTrue("zh-rTW" in loc_tag or "en-rUS" in loc_tag)

        url, headers, _ = build_pdp_request(a, "123456", "789", rich_params=True, language="en")
        self.assertIn("_pft=4294933503", url)
        self.assertIn("incoming_pdp_page_source=16", url)
        self.assertIn("tz_offset_in_minutes=480", url)
        self.assertNotIn("shopee_http_dns_mode", headers)
        self.assertNotIn("cache-control", headers)
        self.assertNotIn("x-csrftoken", headers)
        self.assertEqual(headers.get("af-ac-cli-id"), "34b3055fd7b9089bae7b8f6ac2f26ca6")
        self.assertEqual(headers["x-shopee-language"], "en")
        self.assertEqual(headers["referer"], "https://mall.shopee.tw")
        self.assertTrue(headers["if-none-match-"].startswith("55b03-"))
        from urllib.parse import unquote
        import re as _re
        decoded_ua = unquote(a.cookie.UA)
        m_chrome = _re.search(r"Chrome/(\d+)\.\d+\.\d+\.\d+", decoded_ua)
        self.assertIsNotNone(m_chrome)
        self.assertGreaterEqual(int(m_chrome.group(1)), 128)
        self.assertNotIn("release-keys", decoded_ua)

        th = generate_app_context(region_code="th", seed=123, now_ms=1796000000000, anti_cluster=True)
        url1, h1, _ = build_pdp_request(th, "55156074456", "1742023298", rich_params=True)
        url2, h2, _ = build_pdp_request(th, "27628397020", "1742023298", rich_params=True)
        self.assertEqual(h1["af-ac-cli-id"], "34b3055fd7b9089bae7b8f6ac2f26ca6")
        self.assertEqual(h2["af-ac-cli-id"], "34b3055fd7b9089bae7b8f6ac2f26ca6")
        self.assertEqual(h1["referer"], "https://mall.shopee.co.th")
        self.assertEqual(th.algorithm.stats_16.response_count_1, 0)
        self.assertIn("libGXAnalyzeDREAndroid.so", json.dumps(th.fingerprint.to_report()["41"]))
        self.assertNotIn("libGXAnalyzeAndroid.so", json.dumps(th.fingerprint.to_report()["41"]))
        self.assertIn("tz_offset_in_minutes=420", url1)
        self.assertEqual(compute_tz_offset_minutes("Asia/Bangkok", 1796000000), "420")
        self.assertEqual(compute_tz_offset_minutes("America/Sao_Paulo", 1796000000), "-180")
        seq1 = int(h1["client-request-id"].rsplit(".", 1)[1])
        seq2 = int(h2["client-request-id"].rsplit(".", 1)[1])
        self.assertGreater(seq2, seq1)
        from urllib.parse import parse_qs, urlsplit
        vid1 = parse_qs(urlsplit(url1).query)["pdp_view_id"][0].split(":")
        vid2 = parse_qs(urlsplit(url2).query)["pdp_view_id"][0].split(":")
        self.assertEqual(vid1[0], th.cookie.SPC_DID)
        self.assertEqual(vid2[0], th.cookie.SPC_DID)
        self.assertTrue(vid1[2].startswith(f"{vid1[1]}0."))
        self.assertTrue(vid2[2].startswith(f"{vid2[1]}0."))
        self.assertNotEqual(vid1[2], vid2[2])
        self.assertEqual(th.algorithm.window_count_27, 2)
        self.assertEqual(th.algorithm.stats_16.response_count_1, 0)
        self.assertEqual(
            compute_if_none_match(url1.split("?", 1)[1]),
            h1["if-none-match-"],
        )

    def test_real_capture_if_none_match_and_safe_set_cookie_backfill(self):
        real_query = (
            "_pft=4294933503&apm_fs=true&apm_p=7&apm_pid=shopee%2F%40shopee-rn%2Fproduct-page%2FPRODUCT_PAGE"
            "&apm_ts=1796897212757&closed_clip_session_ids=&closed_livestream_session_ids=&closed_video_item_ids="
            "&incoming_pdp_page_scenario=0&incoming_pdp_page_source=0&item_id=55156074456&pdp_type=0"
            "&pdp_view_id=XWsmcvZrATxABlBnwAmWkmJokyGQsO5jOjuhjsqzUSc%3D%3A1796897212754%3A17968972127540.6393775798838582"
            "&shop_id=1742023298&tz_offset_in_minutes=480"
        )
        self.assertEqual(compute_if_none_match(real_query), "55b03-b0435497ed461e8042a85d92c39e690f")
        th_38640_query = (
            "_pft=4294967295&ad_voucher_signature=&ads_id=301590505&apm_fs=true&apm_p=7"
            "&apm_pid=shopee%2F%40shopee-rn%2Fproduct-page%2FPRODUCT_PAGE&apm_ts=1796985537238"
            "&closed_clip_session_ids=&closed_livestream_session_ids=&closed_video_item_ids="
            "&display_model_id=276572458540&from_source=search&image_ids=sg-11134253-822wi-mi8ej9ofxl3851"
            "&incoming_pdp_page_scenario=0&incoming_pdp_page_source=17&item_id=41369183409"
            "&model_id=276572458540&model_selection_logic=3&pdp_type=0"
            "&pdp_view_id=SSNydtOEoYQcTEFFnPz%2BCECMWNHI943jZQ38QZhpMLk%3D%3A1796985537238%3A17969855372380.9049760314620662"
            "&shop_id=565729995&tz_offset_in_minutes=480"
        )
        self.assertEqual(compute_if_none_match(th_38640_query), "55b03-65e62d5f1cc15b9ed9f40f4ccb44dd6d")

        ac = generate_app_context(region_code="th", seed=99, now_ms=1796000000000, anti_cluster=True)

        class _Headers:
            def __init__(self, values):
                self._values = values

            def get_all(self, key, default=None):
                return self._values if key.lower() == "set-cookie" else (default or [])

        class _Resp:
            headers = _Headers([
                "SPC_T_ID=fresh_token_abc; Path=/; Domain=.shopee.co.th",
                "SPC_T_ID=; Path=/; Domain=mall.shopee.co.th; Max-Age=0",
                "csrftoken=new_csrf_0123456789abcdef01234567; Path=/",
            ])

        updated = apply_response_cookies(ac, _Resp())
        self.assertEqual(updated["SPC_T_ID"], "fresh_token_abc")
        self.assertEqual(ac.cookie.SPC_T_ID, "fresh_token_abc")
        self.assertEqual(ac.headers.x_csrftoken, "new_csrf_0123456789abcdef01234567")

    def test_probe_concurrent_thread_safety_and_context_from_saved(self):
        base = generate_app_context(region_code="th", seed=55, now_ms=1796000000000, anti_cluster=True)
        base.algorithm.short_dfp_0 = "dummy_risk_token"
        saved = {
            "cookies": base.cookie.model_dump(),
            "algorithm": base.algorithm.model_dump(),
        }
        ac = context_from_saved(saved, region_code="th")
        self.assertEqual(ac.server.risk_token, "dummy_risk_token")
        self.assertEqual(ac.headers.af_ac_enc_sz_token, "dummy_risk_token")
        self.assertEqual(ac.headers.x_csrftoken, base.cookie.csrftoken)

        class _MockResp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload
                self.headers = type("_H", (), {"get_all": lambda *_a, **_kw: []})()
                self.cookies = type("_C", (), {"get_dict": lambda *_a, **_kw: {}})()

            def json(self):
                return self._payload

        seen_req_ids = []

        def _fake_tls_req(method, url, **kwargs):
            seen_req_ids.append(kwargs["headers"]["client-request-id"])
            return _MockResp(200, {"data": {"item": {"itemid": 1}}})

        with patch("device.pdp.tls.request", side_effect=_fake_tls_req):
            recs = probe_concurrent(
                ac,
                [("111", "222"), ("333", "444")],
                times=12,
                concurrency=3,
                gap=0.0,
                jitter=0.0,
                profile="okhttp_cronet_tls",
            )
        self.assertEqual(len(recs), 12)
        self.assertTrue(all(r["kind"] == "ok" for r in recs))
        self.assertEqual(ac.collect.request_stats["pdp_get"].total_count, 12)
        self.assertEqual(ac.collect.request_stats["pdp_get"].response_count, 12)
        self.assertEqual(ac.algorithm.window_count_27, 12)
        self.assertIsNotNone(ac.collect.process_start_second)
        seqs = sorted(int(rid.rsplit(".", 1)[1]) for rid in seen_req_ids)
        self.assertEqual(len(set(seqs)), 12)

    def test_regional_geomagnetism_wifi_evolution_and_captcha_locale(self):
        # 1. 巴西（南大西洋磁异常区）vs 台湾 磁力计总场强合理区分，且 LinkProperties 对齐
        br = generate_app_context(region_code="br", seed=21, now_ms=1796000000000, anti_cluster=True)
        tw = generate_app_context(region_code="tw", seed=21, now_ms=1796000000000, anti_cluster=True)
        br_wire = br.fingerprint.to_report()
        tw_wire = tw.fingerprint.to_report()
        self.assertEqual(br_wire["69"], "br")
        self.assertEqual(tw_wire["69"], "tw")
        self.assertIn(br_wire["64"], br_wire["326"])
        self.assertIn(br_wire["66"], br_wire["326"])

        def mag_norm(wire_obj):
            sensors = json.loads(wire_obj["245"])
            mag = next(s for s in sensors if s["type"] == 2)
            x, y, z = (float(v) for v in mag["values"][0].split(","))
            return math.sqrt(x * x + y * y + z * z)

        self.assertLess(mag_norm(br_wire), 30.0)
        self.assertGreater(mag_norm(tw_wire), 37.0)

        # 2. 动态演进：时间推进 120s 后总/移动流量与时钟增长、传感器刷新
        before_rx = int(br_wire["101"])
        before_mob = int(br_wire["99"])
        later_report = assemble_report(br, now_ms=br.environment.session.collect_ms + 120_000).to_report()
        self.assertGreater(int(later_report["101"]), before_rx)
        self.assertGreaterEqual(int(later_report["99"]), before_mob)
        self.assertGreater(int(later_report["29"]), int(br_wire["29"]))

        # 3. 验证码浏览器指纹按站点匹配当地语言/时区（不发 zh-CN / Asia/Shanghai）
        th_a0 = get_a0_profile(True, origin="https://shopee.co.th")
        self.assertEqual(th_a0.language, "th-TH")
        self.assertEqual(th_a0.timezone, "Asia/Bangkok")
        br_a0 = get_a0_profile(True, origin="https://shopee.com.br")
        self.assertEqual(br_a0.language, "pt-BR")
        self.assertEqual(br_a0.timezone, "America/Sao_Paulo")

    def test_batch_and_account_pool_rotation(self):
        ac1 = generate_app_context(region_code="th", seed=101, now_ms=1796000000000, anti_cluster=True)
        ac2 = generate_app_context(region_code="th", seed=102, now_ms=1796000000000, anti_cluster=True)

        class _Resp:
            def __init__(self, code, payload):
                self.status_code = code
                self._payload = payload
                self.headers = type("_H", (), {"get_all": lambda *_a, **_kw: []})()
                self.cookies = type("_C", (), {"get_dict": lambda *_a, **_kw: {}})()

            def json(self):
                return self._payload

        calls = {"n": 0}

        def _fake_req(method, url, **kwargs):
            if "get_item_batch" in url:
                return _Resp(200, {"data": {"items": [{"item_id": 1}, {"item_id": 2}]}})
            calls["n"] += 1
            if calls["n"] <= 3:
                return _Resp(200, {"data": {"item": {"itemid": calls["n"]}}})
            if calls["n"] == 4:
                return _Resp(418, {"0": 2, "error": 90309999})
            return _Resp(200, {"data": {"item": {"itemid": calls["n"]}}})

        with patch("device.pdp.tls.request", side_effect=_fake_req):
            batch = fetch_item_batch(ac1, [("10", "20"), ("30", "40")], profile="cronet_102")
            self.assertEqual(batch["kind"], "ok")
            self.assertEqual(len(batch["items"]), 2)
            pool_res = probe_account_pool(
                [ac1, ac2],
                [("1", "2"), ("3", "4"), ("5", "6")],
                target_ok=6,
                per_account_cap=4,
                concurrency=1,
                gap=0.0,
                jitter=0.0,
            )
        self.assertTrue(pool_res["reached"])
        self.assertEqual(pool_res["accounts_used"], 2)
        self.assertGreaterEqual(pool_res["ok_total"], 6)

    def test_vpn_bitmap_bit6_and_pdp_companion_bucket(self):
        from device.environment.layout import compute_sdk_bitmap
        from device.pdp import fetch_pdp_companions

        ac = generate_app_context(region_code="th", seed=88, now_ms=1796000000000, anti_cluster=True)
        fp_vpn = ac.fingerprint.model_copy(update={"field_39": "vpn", "field_40": "true"})
        self.assertEqual(compute_sdk_bitmap(fp_vpn), "4001800000000080")
        fp_clean = ac.fingerprint.model_copy(update={"field_39": "", "field_40": "false"})
        self.assertEqual(compute_sdk_bitmap(fp_clean), "0000800000000080")

        class _Resp:
            status_code = 200
            headers = type("_H", (), {"get_all": lambda *_a, **_kw: []})()
            cookies = type("_C", (), {"get_dict": lambda *_a, **_kw: {}})()

            def json(self):
                return {"data": {}}

        seen = []

        def _fake(method, url, **kwargs):
            seen.append((method, url.split("?", 1)[0], kwargs["headers"]))
            return _Resp()

        with patch("device.pdp.tls.request", side_effect=_fake):
            build_pdp_request(ac, "41369183409", "565729995", rich_params=True)
            comp = fetch_pdp_companions(ac, "41369183409", "565729995", language="en")
        self.assertEqual(len(comp), 3)
        self.assertEqual([s[1] for s in seen], [
            "https://mall.shopee.co.th/api/v4/search/get_pdp_prefill",
            "https://mall.shopee.co.th/api/v4/pdp/hot_sales/get_item_cards",
            "https://mall.shopee.co.th/api/v4/recommend/pdp_recommend",
        ])
        self.assertNotIn("af-ac-cli-id", seen[0][2])
        self.assertNotIn("x-csrftoken", seen[1][2])
        self.assertIn("x-csrftoken", seen[2][2])
        # pdp_get + pdp_hot_sales 共享 /api/v4/pdp 模块桶（1 + 1 = 2）
        self.assertEqual(ac.collect.request_stats["pdp_get"].total_count, 1)
        self.assertEqual(ac.collect.request_stats["pdp_hot_sales"].total_count, 1)
        build_pdp_request(ac, "42562103288", "565729995", rich_params=True)
        self.assertEqual(ac.algorithm.stats_16.total_count_0, 3)
        self.assertEqual(ac.algorithm.stats_16.response_count_1, 0)

    def test_external_device_pool_coverage_and_random_draw(self):
        from device.profiles.device_pool import list_device_profile_ids

        pids = list_device_profile_ids()
        self.assertGreaterEqual(len(pids), 20)
        models = set()
        for pid in pids:
            ac = generate_app_context(region_code="th", anti_cluster=True, device_profile=pid)
            fp = ac.fingerprint
            t14 = fp.field_56[0].T14
            self.assertEqual(fp.field_9, t14.S9)
            self.assertEqual(fp.field_10, t14.S10)
            self.assertEqual(fp.field_17, t14.S17)
            self.assertNotIn("-dirty", fp.field_252 or "")
            models.add(ac.environment.hardware.model)
        self.assertGreaterEqual(len(models), 15)
        drawn = {
            generate_app_context(region_code="th", anti_cluster=True).environment.hardware.model
            for _ in range(16)
        }
        self.assertGreaterEqual(len(drawn), 4)

    def test_probe_concurrent_warms_up_single_shot_before_pool_when_missing_cert(self):
        ac = generate_app_context(region_code="th", seed=88, now_ms=1796000000000, anti_cluster=True)
        # Ensure AC_CERT_D is absent initially (AttributeError guard in Pydantic extra field)
        self.assertFalse(getattr(ac.cookie, "AC_CERT_D", ""))
        calls = {"n": 0, "captchas": 0}

        class _FakeResp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload
                self.headers = type("_H", (), {"get_all": lambda *_a, **_kw: []})()
                self.cookies = type("_C", (), {"get_dict": lambda *_a, **_kw: {}})()

            def json(self):
                return self._payload

        def _fake_req(method, url, **kwargs):
            calls["n"] += 1
            if not getattr(ac.cookie, "AC_CERT_D", None):
                return _FakeResp(418, {"0": 3, "4": 1, "6": {"0": "tid-1"}})
            return _FakeResp(200, {"data": {"s1": {}}})

        def _fake_cap(cur_ac, body):
            calls["captchas"] += 1
            cur_ac.cookie.AC_CERT_D = "cert-ok"
            return True

        with patch("device.pdp.tls.request", side_effect=_fake_req):
            recs = probe_concurrent(
                ac, [("100", "200"), ("101", "201")], times=5, concurrency=4, on_captcha=_fake_cap,
            )
        self.assertEqual(calls["captchas"], 1)
        self.assertEqual(sum(1 for r in recs if r["kind"] == "ok"), 4)


    def test_accept_language_follows_region_and_never_leaks_zh_cn(self):
        for code in ("th", "tw", "br", "vn", "id"):
            ac = generate_app_context(region_code=code, seed=42, anti_cluster=True)
            lang = accept_language_for_context(ac)
            self.assertNotIn("zh-CN", lang)
            self.assertTrue(len(lang) > 0)

    def test_202_and_218_219_stay_consistent_even_on_fresh_data_dir(self):
        # 首次开机极短（now_ms 贴近 build_time_ms）时若 update_delta == 0，218/219 不得出现 /data/app/ 更新目录。
        from algorithm.app.device.report_helper import ReportHelper
        ac = generate_app_context(region_code="th", seed=1, now_ms=1794800462 * 1000 + 750_000, anti_cluster=False)
        markers = ReportHelper(ac.environment, ac.region).get_field_202()
        wire = ac.fingerprint.to_report()
        if markers.vending.update_delta_ms == 0:
            self.assertNotIn("218", wire)
        else:
            self.assertIn("218", wire)
        if markers.gms.update_delta_ms == 0:
            self.assertNotIn("219", wire)
        else:
            self.assertIn("219", wire)

    def test_pixel6_physical_invariants_and_pdp_request_alignment(self):
        from device.pdp import build_pdp_request

        for idx in range(10):
            ac = generate_app_context(region_code="th", seed=200 + idx, now_ms=1797100000000, anti_cluster=True)
            wire = ac.fingerprint.to_report()
            f41 = json.loads(wire["41"])
            mag = f41.get("magisk") or {}
            j_priv, j_shared = (int(x) for x in mag["jci"].split(","))
            jcc, jce = int(mag["jcc"]), int(mag["jce"])
            self.assertEqual((j_priv, j_shared), (0, 1))
            self.assertIn(jcc, (1, 2, 3))
            self.assertLessEqual(jce, 1)
            self.assertLessEqual(j_priv + j_shared, jcc)
            self.assertLessEqual(jce, jcc)

            jz_priv, jz_shared = (int(x) for x in mag["jzci"].split(","))
            jzcc, jzce = int(mag["jzcc"]), int(mag["jzce"])
            self.assertEqual((jz_priv, jz_shared), (0, 1))
            self.assertIn(jzcc, (1, 2))
            self.assertLessEqual(jzce, 1)
            self.assertLessEqual(jz_priv + jz_shared, jzcc)
            self.assertLessEqual(jzce, jzcc)

            if ac.fingerprint.field_9 == "Google":
                self.assertEqual(wire["320"].split(",")[4], "5161")
            else:
                self.assertIn(int(wire["320"].split(",")[4]), range(3800, 7601))
            unlisted = ac.environment.installation.unlisted_package_counts
            self.assertGreaterEqual(unlisted.ordinary_non_system, 0)
            self.assertGreaterEqual(unlisted.rounded_time_non_system, 0)
            self.assertGreaterEqual(unlisted.system, 0)

        ac_req = generate_app_context(region_code="th", seed=301, now_ms=1797100000000, anti_cluster=True)
        url, hdrs, _ = build_pdp_request(ac_req, "27628397020", "866917005", rich_params=True)
        self.assertIn("pdp_view_id=", url)
        self.assertIn("tz_offset_in_minutes=420", url)
        self.assertNotIn("x-csrftoken", hdrs)
        self.assertEqual(hdrs["if-none-match-"], compute_if_none_match(url.split("?", 1)[1]))
        self.assertGreaterEqual(int(hdrs["client-request-id"].rsplit(".", 1)[1]), 1)

    def test_mini_report_x_sp_a_and_state_load_sync_on_th6500(self):
        import hashlib
        from unittest.mock import patch
        import requests
        from algorithm.app.context import SDKConfig
        from algorithm.app.device.signature import unwrap_report
        from algorithm.app.signature.decrypt import decrypt_long_value
        from algorithm.app.signature.fields import calculate_key, decode_control_value, extract_path
        from algorithm.app.signature.flatbuffer import deserialize_model
        from device.endpoints.mini_report import apply_mini_report_ack, mini_report, read_mini_report_ack
        from device.endpoints.report import report
        from device.endpoints.request_config import apply_state_load_profile, sync_request_config
        from device.pdp import apply_response_cookies, build_pdp_request
        from device.test_registration import RegistrationTests

        ac = generate_app_context(region_code="th", seed=77, now_ms=1797100000000, anti_cluster=True)

        # 1. 失败的 /mini/rp 不递增 mini_resp_count_dfp；成功后再二次调用递增到 2
        fail_resp = requests.Response()
        fail_resp.status_code = 200
        fail_resp._content = b'{"code":1001,"msg":"bad"}'
        with patch("clients.tls.post", return_value=fail_resp):
            r1 = mini_report(ac)
            with self.assertRaises(ValueError):
                read_mini_report_ack(r1)
        self.assertEqual(ac.environment.session.mini_exec_count, 1)
        self.assertEqual(ac.environment.session.mini_req_count, 1)
        self.assertEqual(ac.environment.session.mini_resp_count_dfp, 0)

        ok_resp = requests.Response()
        ok_resp.status_code = 200
        ok_resp._content = b'{"code":0,"msg":"success"}'
        with patch("clients.tls.post", return_value=ok_resp):
            r2 = mini_report(ac)
            read_mini_report_ack(r2)
            apply_mini_report_ack(ac)
        self.assertEqual(ac.environment.session.mini_exec_count, 2)
        self.assertEqual(ac.environment.session.mini_req_count, 2)
        self.assertEqual(ac.environment.session.mini_resp_count_dfp, 1)

        # 2. X-Sp-A 同步：有效下发 -> 同步到 ac.server.request_config；损坏头 -> 保持原配置不变
        cv = bytes.fromhex("2a" * 32)
        valid_cfg = RegistrationTests.encode_request_config(
            version=11,
            chaining_value=cv,
            timestamp=1797100456,
            difficulty=4,
            url_substrings=["/api/v4/pdp/get"],
        )
        pdp_resp = requests.Response()
        pdp_resp.status_code = 200
        pdp_resp.headers["X-Sp-A"] = valid_cfg
        apply_response_cookies(ac, pdp_resp)
        self.assertIsNotNone(ac.server.request_config)
        self.assertEqual(ac.server.request_config.version, 11)
        self.assertEqual(ac.algorithm.config_timestamp_18, 1797100456)

        bad_resp = requests.Response()
        bad_resp.status_code = 200
        bad_resp.headers["x-sp-a"] = "invalid-base64-payload"
        self.assertIsNone(sync_request_config(ac, bad_resp))
        self.assertEqual(ac.server.request_config.version, 11)

        # 3. state_load_result_22..25 暖机档位切换 + PoW 签名验证
        apply_state_load_profile(ac, state_load_result=6, state_count=6, state_value=703, metric_32=106)
        pdp_url, req_headers, _ = build_pdp_request(ac, "12345", "67890")
        path_q = extract_path(pdp_url)
        ctrl_key = calculate_key(path_q)
        ctrl = decode_control_value(req_headers[ctrl_key])
        self.assertEqual(int.from_bytes(bytes.fromhex(ctrl["header"])[4:8], "little"), 11)

        ri = req_headers["x-sap-ri"]
        long_val = next(
            v for k, v in req_headers.items()
            if k not in (ctrl_key, "x-sap-ri", "user-agent", "referer") and isinstance(v, str) and len(v) > 200
        )
        # Try unlocking long_val using updated chaining_value
        decrypted_dev = None
        for k, v in req_headers.items():
            if k not in (ctrl_key, "x-sap-ri", "user-agent", "referer") and isinstance(v, str) and len(v) > 200:
                try:
                    plain, _ = decrypt_long_value(
                        v, path_q, sdk=SDKConfig(blake3_chaining_value=cv), x_sap_ri_hex=ri,
                    )
                    decrypted_dev = deserialize_model(plain)
                    break
                except Exception:
                    pass
        self.assertIsNotNone(decrypted_dev)
        self.assertEqual(decrypted_dev.config_timestamp_18, 1797100456)
        self.assertEqual(
            (
                decrypted_dev.state_load_result_22,
                decrypted_dev.state_count_23,
                decrypted_dev.state_value_24,
                decrypted_dev.metric_32_25,
            ),
            (6, 6, 703, 106),
        )
        pow_digest = hashlib.sha256((ri + str(decrypted_dev.proof_nonce_28)).encode("ascii")).digest()
        self.assertEqual(int.from_bytes(pow_digest, "big") >> (256 - 4), 0)

        # 验证 /v3/shpsec/report 外层 TLV 41993/61592 与 22..25 同步
        with patch("clients.tls.post", return_value=ok_resp) as post:
            report(ac)
        rep_headers = {k.lower(): v for k, v in post.call_args.kwargs["headers"].items()}
        rep_inner = unwrap_report(rep_headers["x-sap-a"], rep_headers["x-sap-ri"])
        rep_plain, _ = decrypt_long_value(
            rep_inner, "/v3/shpsec/report", sdk=SDKConfig(blake3_chaining_value=cv),
            x_sap_ri_hex=rep_headers["x-sap-ri"],
        )
        rep_dev = deserialize_model(rep_plain)
        self.assertEqual((rep_dev.state_load_result_22, rep_dev.state_count_23, rep_dev.state_value_24),
                         (6, 6, 703))
        tlv_map = {row["tag"]: row["hex"] for row in ac.report_signature.outer_fields}
        self.assertEqual(tlv_map[41993], (6).to_bytes(4, "little").hex())
        self.assertEqual(tlv_map[61592], (703).to_bytes(4, "little").hex())

    def test_cross_region_differentiation_and_non_pixel_entropy_fixes(self):
        from unittest.mock import patch
        from account.endpoints.homepage_info import _build_app_headers
        from device.pdp import extract_pdp_companion_hints, heartbeat_session
        from device.profiles.device_pool import list_device_profile_ids
        from service.models.app.account.RegistrationContextModel import RegistrationContext
        from service.models.app.account.RegistrationOptionsModel import RegistrationOptions

        # 1. 全地区（含 tw / vn / id / th / br）初始签名槽 27 为 1、连续同桶递增、response_count_1=0、26 业务栈非空
        for region_code in ("tw", "th", "vn", "id", "br"):
            ac = generate_app_context(region_code=region_code, anti_cluster=True)
            check_device_region(ac, region_code=region_code)
            self.assertEqual(ac.algorithm.window_count_27, 1)
            self.assertTrue(bool(ac.algorithm.stack_trace_26))
            for idx in range(5):
                build_pdp_request(ac, f"100{idx}", "200", rich_params=True)
            self.assertEqual(ac.algorithm.window_count_27, 5)
            self.assertEqual(ac.algorithm.stats_16.response_count_1, 0)

        # 2. TW/TH/VN/ID/BR 3.87.12 主线 APK 在 prefetch/pdp 携带实测 af-ac-cli-id，BR 3.85.37 历史版本不携带
        tw_ac = generate_app_context(region_code="tw", seed=12, now_ms=1797400000000, anti_cluster=True)
        tw_ctx = RegistrationContext(app=tw_ac, email="t@example.test", password="pw", options=RegistrationOptions())
        tw_hdrs, _ = _build_app_headers(tw_ctx, "https://mall.shopee.tw/api/v4/account/basic/get_account_info", "get_account_info")
        self.assertEqual(tw_hdrs.get("af-ac-cli-id"), "34b3055fd7b9089bae7b8f6ac2f26ca6")

        br_ac = generate_app_context(region_code="br", seed=12, now_ms=1797400000000, anti_cluster=True)
        br_ctx = RegistrationContext(app=br_ac, email="b@example.test", password="pw", options=RegistrationOptions())
        br_hdrs, _ = _build_app_headers(br_ctx, "https://mall.shopee.com.br/api/v4/account/basic/get_account_info", "get_account_info")
        self.assertEqual(br_hdrs.get("af-ac-cli-id"), "34b3055fd7b9089bae7b8f6ac2f26ca6")

        from device.regions import load_br_38537
        br_leg_ac = generate_app_context(
            region_code="br", seed=12, now_ms=1797400000000, region_profile=load_br_38537(), anti_cluster=True,
        )
        br_leg_ctx = RegistrationContext(app=br_leg_ac, email="b2@example.test", password="pw", options=RegistrationOptions())
        br_leg_hdrs, _ = _build_app_headers(br_leg_ctx, "https://mall.shopee.com.br/api/v4/account/basic/get_account_info", "get_account_info")
        self.assertNotIn("af-ac-cli-id", br_leg_hdrs)

        th_ac = generate_app_context(region_code="th", seed=12, now_ms=1797400000000, anti_cluster=True)
        th_ctx = RegistrationContext(app=th_ac, email="t@example.test", password="pw", options=RegistrationOptions())
        th_hdrs, _ = _build_app_headers(th_ctx, "https://mall.shopee.co.th/api/v4/account/basic/get_account_info", "get_account_info")
        self.assertEqual(th_hdrs.get("af-ac-cli-id"), "34b3055fd7b9089bae7b8f6ac2f26ca6")

        # 2.1 全地区 3.87.12 实测 APK 核心参数（version/sdk/CoreComponentFactory/maps/apk_size/SO池）及历史兼容
        expected_apk = {
            "tw": ("3.87.12", 38712, "6500", "500_0_11", "androidx.core.app.CoreComponentFactory",
                   "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w", "70667987", "蝦皮購物"),
            "th": ("3.87.12", 38712, "6500", "500_0_11", "androidx.core.app.CoreComponentFactory",
                   "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w", "73497026", "Shopee"),
            "vn": ("3.87.12", 38712, "6500", "500_0_11", "androidx.core.app.CoreComponentFactory",
                   "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w", "75331121", "Shopee"),
            "id": ("3.87.12", 38712, "6500", "500_0_11", "androidx.core.app.CoreComponentFactory",
                   "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w", "77257804", "Shopee"),
            "br": ("3.87.12", 38712, "6500", "500_0_11", "androidx.core.app.CoreComponentFactory",
                   "AIzaSyDzbRLKcy4_d72nhjHOsRaf1kwXfvwfX-w", "72711417", "Shopee"),
        }
        for rc, (vname, vcode, sdk_s, jsdk, acf, gkey, apk_sz, label) in expected_apk.items():
            ac_reg = generate_app_context(region_code=rc, seed=5, now_ms=1797400000000, anti_cluster=True)
            w_reg = ac_reg.fingerprint.to_report()
            self.assertEqual((ac_reg.region.app_version_name, ac_reg.region.app_version, w_reg["309"], w_reg["207"],
                              w_reg["165"], w_reg["205"], w_reg["318"], w_reg["13"]),
                             (vname, vcode, sdk_s, jsdk, acf, gkey, apk_sz, label), rc)
            self.assertEqual((ac_reg.region.rn_client_version, ac_reg.region.rn_bundle_version, ac_reg.region.rn_version),
                             ("7.27.6", "7027006", 1797320612), rc)
            self.assertIn("SecuritySdkServiceImpl", ac_reg.algorithm.stack_trace_26, rc)
        br_libs = set(next(iter(br_ac.fingerprint.field_41.injectso.values())))
        self.assertNotIn("libndkcamera.so", br_libs)
        self.assertNotIn("libHashSecurity.so", br_libs)
        self.assertNotIn("libscannative.so",
                         next(iter(tw_ac.fingerprint.to_report()["41"] and tw_ac.fingerprint.field_41.injectso.values())))
        # 历史 TH 3.86.40 / TW 3.85.27 / BR 3.85.37 上下文向后兼容校验
        from device.profiles.regions.th import load_th_38640
        from device.profiles.regions.tw import load_tw_legacy
        for leg_reg in (load_th_38640(), load_tw_legacy(), load_br_38537()):
            leg_ac = generate_app_context(region_code=leg_reg.code, seed=5, now_ms=1797400000000,
                                          region_profile=leg_reg, anti_cluster=True)
            check_device_region(leg_ac, region_code=leg_reg.code)

        # 3. 国际版/非 Pixel 多机型全池覆盖（>= 25 个配置），且不再共享 Pixel 6 静态库哈希与 303/366/382
        pids = list_device_profile_ids()
        self.assertGreaterEqual(len(pids), 26)
        sam = generate_app_context(region_code="tw", anti_cluster=True, device_profile="samsung_galaxy_a55_a556e_api35")
        redmi = generate_app_context(region_code="tw", anti_cluster=True, device_profile="redmi_note13_pro_garnet_global_api35")
        px = generate_app_context(region_code="tw", anti_cluster=True, device_profile="pixel6")
        sam_w, redmi_w, px_w = sam.fingerprint.to_report(), redmi.fingerprint.to_report(), px.fingerprint.to_report()
        self.assertNotEqual(sam_w["228"], px_w["228"])
        self.assertNotEqual(redmi_w["229"], px_w["229"])
        self.assertNotEqual(sam_w["228"], redmi_w["228"])
        self.assertNotEqual(sam_w["303"], px_w["303"])
        self.assertEqual(sam_w["366"], sam_w["381"])
        self.assertIn(sam_w["366"], ("0xD503245F,0xD65F03C0", "0xD503233F,0xD65F03C0", "0xD65F03C0,0xD503201F", "0xD65F03C0,0x00000000"))

        # 4. pdp_view_id 超过 16 次浏览自动切批轮转，catid 提取与心跳演进可用
        from urllib.parse import parse_qs, urlsplit
        anchors = set()
        for idx in range(25):
            u, _, _ = build_pdp_request(tw_ac, str(10000 + idx), "5000", rich_params=True)
            anchors.add(parse_qs(urlsplit(u).query)["pdp_view_id"][0].split(":")[2])
        self.assertGreaterEqual(len(anchors), 2)
        self.assertEqual(extract_pdp_companion_hints({"data": {"item": {"cat_id": 11044382}}}), (11044382, ""))

        class _OkMini:
            status_code = 200
            headers = {}
            text = '{"code": 0, "msg": "success"}'

            def raise_for_status(self):
                return None

            def json(self):
                return {"code": 0, "msg": "success"}

        tw_ac.environment.session.collect_ms = 1796000000000 - 60_000
        before_rx = tw_ac.environment.observation.counter_101
        with patch("clients.tls.post", return_value=_OkMini()):
            self.assertTrue(heartbeat_session(tw_ac, scene="3"))
        self.assertGreater(tw_ac.environment.observation.counter_101, before_rx)

    def test_blake3_multichunk_window27_bucket_and_risk_token_sync(self):
        from urllib.parse import urlsplit
        from algorithm.app.signature.core import sign
        from algorithm.app.signature.decrypt import decrypt_long_value
        from algorithm.ciphers.blake3 import _blake3_chunk_cv, _blake3_parent_cv, derive_shared_key
        from device.endpoints.report import apply_risk_token
        from device.signature_stats import update_signature_stats
        from service.models.app.signature.SignRequestModel import SignRequest

        # 1. BLAKE3 multi-chunk (>1024B / >2048B) 须包含 KEYED_HASH (0x10) 与标准 Merkle 左满 2 幂子树
        key = bytes.fromhex("336e6143573766524943316b424471413878726539535432356b48754c486655")
        mat_3chunks = b"A" * 2500
        c0 = _blake3_chunk_cv(key, mat_3chunks[:1024], 0)
        c1 = _blake3_chunk_cv(key, mat_3chunks[1024:2048], 1)
        c2 = _blake3_chunk_cv(key, mat_3chunks[2048:], 2)
        expected_3 = _blake3_parent_cv(key, _blake3_parent_cv(key, c0, c1, root=False), c2, root=True)
        self.assertEqual(derive_shared_key(key, mat_3chunks), expected_3)

        th_ac = generate_app_context(region_code="th", seed=88, now_ms=1797400000000, anti_cluster=True)
        long_url = "https://mall.shopee.co.th/api/v4/search/search_items/?" + ("q=" + "x" * 1120)
        sig_headers = sign(SignRequest(url=long_url, device=th_ac.algorithm))
        long_hdr = next(v for v in sig_headers.values() if len(v) > 200)
        path_q = f"{urlsplit(long_url).path}?{urlsplit(long_url).query}"
        plain, fields = decrypt_long_value(long_hdr, path_q, x_sap_ri_hex=sig_headers["x-sap-ri"])
        self.assertTrue(len(plain) > 0)
        self.assertEqual(fields["str"][19], th_ac.algorithm.package_name_19)

        # 2. window_count_27 与 libshpssdk.so 0xd1e3c..0xd1e78 同桶递增/切桶归 1 逻辑一致
        stat_ac = generate_app_context(region_code="tw", seed=99, now_ms=1797400000000, anti_cluster=True)
        stat_ac.collect.last_stats_bucket = None
        stat_ac.collect.consecutive_bucket_calls = 0
        t0 = 1797400010
        update_signature_stats(stat_ac, "pdp_get", t0)
        self.assertEqual(stat_ac.algorithm.window_count_27, 1)
        update_signature_stats(stat_ac, "pdp_hot_sales", t0 + 1)
        self.assertEqual(stat_ac.algorithm.window_count_27, 2)
        update_signature_stats(stat_ac, "search_items", t0 + 2)
        self.assertEqual(stat_ac.algorithm.window_count_27, 1)
        update_signature_stats(stat_ac, "search_page_common", t0 + 3)
        self.assertEqual(stat_ac.algorithm.window_count_27, 2)
        update_signature_stats(stat_ac, "shop_info", t0 + 4)
        self.assertEqual(stat_ac.algorithm.window_count_27, 1)
        self.assertEqual(stat_ac.algorithm.stats_16.response_count_1, 0)

        # 3. apply_risk_token 同步更新 report_signature.plain 与 outer tag 15174 / 8147
        fake_token = "tok_synced_value_123456"
        before_word = stat_ac.algorithm.sdk_status_word_21
        apply_risk_token(stat_ac, fake_token)
        self.assertTrue(stat_ac.report_signature.plain.sdk_boolean_14)
        self.assertEqual(stat_ac.report_signature.plain.sdk_status_word_21, before_word | (1 << 10))
        row_15174 = next(r for r in stat_ac.report_signature.outer_fields if r["tag"] == 15174)
        self.assertEqual(row_15174["hex"], (before_word | (1 << 10)).to_bytes(8, "little").hex())
        self.assertEqual(stat_ac.report_signature.plain.short_dfp_0, fake_token)

        # 4. 非 BR/TH 地区（tw/vn/id）同样清理旧版含明文 antifraud 的残留业务栈
        from device.generated.generate_environment import generate_environment
        from device.regions import load_region
        for code in ("tw", "vn", "id"):
            stale_env = generate_environment(load_region(code), seed=42, now_ms=1797400000000, anti_cluster=True)
            stale_env.session.business_stack_trace = "com.shopee.antifraud.LegacyFrame"
            with patch("device.generated.generate_app_context.generate_environment", return_value=stale_env):
                rebuilt = generate_app_context(region_code=code, anti_cluster=True)
            self.assertNotIn("antifraud", rebuilt.algorithm.stack_trace_26)
            self.assertTrue(bool(rebuilt.algorithm.stack_trace_26))

    def test_v387_companions_and_anti_penalty_invariants(self):
        """验证 3.87 5-companion 伴随流、signature_stats 桶映射、fdinfo/proc/TLS 避罚不变量"""
        import json
        from types import SimpleNamespace
        from clients.tls.rust_client import _STICKY_WEIGHTED_POOL
        from device.endpoints.report import assemble_report
        from device.pdp import fetch_pdp_companions_v387
        from device.signature_stats import update_signature_stats

        # 1. TLS 加权池中 cronet_102_perm 占主导 (>= 50%)
        self.assertGreaterEqual(
            _STICKY_WEIGHTED_POOL.count("cronet_102_perm") / len(_STICKY_WEIGHTED_POOL),
            0.5,
        )

        # 2. 多 seed 生成环境满足 field_295 mount_id <= 840 且 proc_minor 锁定 19
        for seed in range(1, 21):
            ac = generate_app_context(region_code="th", seed=seed, now_ms=1797400000000 + seed * 1000)
            payload = assemble_report(ac).model_dump(by_alias=True)
            f295 = payload.get("295", "0,0")
            matched_v, mount_v = (int(x) for x in str(f295).split(",")[:2])
            if matched_v == 0:
                self.assertLessEqual(mount_v, 840, f"seed={seed} field_295={f295} exceeded safe bound")
            f212 = json.loads(str(payload["212"]))
            for key in ("status", "maps", "mountinfo", "proc"):
                self.assertEqual(str(f212[key]), "0:19", f"seed={seed} field_212[{key}]={f212[key]}")
            mountinfo_lines = json.loads(str(payload["292"]))
            proc_entries = [ln for ln in mountinfo_lines if " /proc " in ln]
            self.assertTrue(proc_entries, f"seed={seed} missing /proc in field_292")
            self.assertIn(" 0:19 ", proc_entries[0], f"seed={seed} /proc entry={proc_entries[0]}")

        # 3. fetch_pdp_companions_v387 full (5 endpoints) & light (3 endpoints) + bucket mapping
        ac = generate_app_context(region_code="th", seed=101, now_ms=1797400000000)
        called_urls = []

        def fake_request(method, url, **kwargs):
            called_urls.append((method, url))
            return SimpleNamespace(status_code=200, headers={}, cookies={}, content=b"{}")

        with patch("device.pdp.tls.request", side_effect=fake_request):
            full_res = fetch_pdp_companions_v387(ac, item_id="123456", shop_id="789", concurrent=False, light=False)
            called_urls.clear()
            light_res = fetch_pdp_companions_v387(ac, item_id="123456", shop_id="789", concurrent=False, light=True)

        self.assertEqual(
            [r["endpoint"] for r in full_res],
            ["get_recommend_batch_info", "get_pdp_prefill", "pdp_hot_sales", "itemcard_elements", "shop_get_ratings"],
        )
        self.assertEqual(
            [r["endpoint"] for r in light_res],
            ["get_recommend_batch_info", "get_pdp_prefill", "pdp_hot_sales"],
        )
        self.assertEqual(len(called_urls), 3)
        # 验证 shop_get_ratings / itemcard_elements 分别落在独立桶中计数（各自累加而非串桶）
        ac2 = generate_app_context(region_code="th", seed=102, now_ms=1797400000000)
        update_signature_stats(ac2, "shop_get_ratings", 1797400001)
        self.assertEqual(ac2.algorithm.stats_16.total_count_0, 1)
        update_signature_stats(ac2, "itemcard_elements", 1797400002)
        self.assertEqual(ac2.algorithm.stats_16.total_count_0, 1)
        update_signature_stats(ac2, "shop_get_ratings", 1797400003)
        self.assertEqual(ac2.algorithm.stats_16.total_count_0, 2)

    def test_ubt_telemetry_dd_token_and_zero_penalty_invariants(self):
        """验证 UBT/dd_token 提取与透传、get_daily_discover 桶映射，及 55/296/38 反惩罚不变量"""
        import json
        from types import SimpleNamespace
        from urllib.parse import parse_qs, urlparse
        from device.endpoints.report import assemble_report
        from device.pdp import build_pdp_request
        from device.signature_stats import update_signature_stats
        from device.ubt import _extract_cards_with_dd_token, submit_ubt_async

        # 1. 多 seed 校验：field_55.plugged != "2"、field_296 IPv6 首接口段无前导零压缩、field_38 >= 8 非自有用户包且 > 48h 安装窗
        for seed in range(1, 25):
            now_ms = 1797400000000 + seed * 1000
            ac = generate_app_context(region_code="th", seed=seed, now_ms=now_ms)
            payload = assemble_report(ac).model_dump(by_alias=True)

            f55 = json.loads(str(payload["55"]))
            self.assertIn(str(f55.get("plugged")), ("0", "1"), f"seed={seed} unexpected plugged={f55.get('plugged')}")

            f296 = str(payload["296"])
            self.assertTrue(f296.startswith("fe80::"), f"seed={seed} unexpected field_296={f296}")
            first_iface_hextet = f296.split("::", 1)[1].split(":")[0]
            self.assertEqual(len(first_iface_hextet), 4, f"seed={seed} compressed field_296={f296}")

            pkgs = json.loads(str(payload["38"]))
            user_pkgs = [p.split(",") for p in pkgs if p.endswith(",1") and p.split(",")[1] != ac.region.package_name]
            self.assertGreaterEqual(len(user_pkgs), 8, f"seed={seed} user_pkgs={len(user_pkgs)}")
            collect_ms = int(ac.environment.session.collect_ms)
            for parts in user_pkgs:
                inst_ms = int(parts[0])
                self.assertLessEqual(
                    inst_ms,
                    collect_ms - 48 * 3600 * 1000,
                    f"seed={seed} recent install pkg={parts[1]} age_h={(collect_ms - inst_ms) / 3600000:.2f}",
                )

        # 2. _extract_cards_with_dd_token 提取与 build_pdp_request(dd_token=...) 透传验证
        sample_resp = {
            "data": {
                "cards": [
                    {
                        "dd_token": "DD_TOK_ABC123",
                        "item_data": {
                            "itemid": 99887766,
                            "shopid": 55443322,
                            "item_card_display_price": {"model_id": 11223344},
                        },
                        "item_card_displayed_asset": {"images": ["img_hash_01"]},
                        "extra_data": {"pub_context_id": "pub_ctx_9", "token": "t1", "signature": "s1"},
                        "recommendation_info": "rec_meta",
                    }
                ]
            }
        }
        cards = _extract_cards_with_dd_token(sample_resp)
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertEqual(card["product_id"], "99887766")
        self.assertEqual(card["dd_token"], "DD_TOK_ABC123")
        self.assertEqual(card["from_source"], "dd")

        ac_pdp = generate_app_context(region_code="th", seed=88, now_ms=1797400000000)
        url, _, _ = build_pdp_request(
            ac_pdp,
            card["item_id"],
            card["shop_id"],
            rich_params=True,
            dd_token=card["dd_token"],
            from_source=card["from_source"],
            display_model_id=card["model_id"],
            image_ids=card["image_id"],
        )
        qs = parse_qs(urlparse(url).query)
        self.assertEqual(qs.get("dd_token"), ["DD_TOK_ABC123"])
        self.assertEqual(qs.get("from_source"), ["dd"])
        self.assertEqual(qs.get("model_id"), ["11223344"])
        self.assertEqual(qs.get("model_selection_logic"), ["3"])

        # 3. get_daily_discover 落入独立签名桶递增 & submit_ubt_async 回调生效
        update_signature_stats(ac_pdp, "get_daily_discover", 1797400005)
        self.assertEqual(ac_pdp.algorithm.stats_16.total_count_0, 1)
        update_signature_stats(ac_pdp, "get_daily_discover", 1797400006)
        self.assertEqual(ac_pdp.algorithm.stats_16.total_count_0, 2)
        seen = []
        done_evt = __import__("threading").Event()

        def _on_st(st):
            seen.append(st)
            done_evt.set()

        submit_ubt_async(lambda x: x, 200, on_status=_on_st)
        self.assertTrue(done_evt.wait(timeout=3.0))
        self.assertEqual(seen, [200])


if __name__ == "__main__":
    unittest.main()
