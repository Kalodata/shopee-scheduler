"""多地区 APK 注册中心、统一设备画像与 DeviceContext 生命周期单元测试。"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from device.apps import (
    AF_AC_CLI_ID_387,
    REGION_CATALOGS,
    get_apk_release,
    is_valid_sdk_device_combo,
    list_supported_versions,
    load_region_profile,
)
from device.context import DeviceContext
from device.pool import load_device_pool, pool_catalog
from device.profiles import hardware_inputs, load_base_device, load_region_base_report, source_inputs


class RefactoredArchitectureTests(unittest.TestCase):
    """验证区域注册中心、硬件设备池拆分、及 DeviceContext 生命周期句柄一致性。"""

    def test_region_catalog_and_apk_release_specs(self):
        self.assertEqual(set(REGION_CATALOGS.keys()), {"tw", "th", "vn", "id", "br"})
        expected_387_sizes = {
            "tw": 70667987,
            "th": 73497026,
            "vn": 75331121,
            "id": 77257804,
            "br": 72711417,
        }
        for code, size in expected_387_sizes.items():
            reg = load_region_profile(code)
            rel = get_apk_release(code)
            self.assertEqual(reg.app_version, 38712)
            self.assertEqual(reg.sdk_version, 6500)
            self.assertEqual(rel.java_sdk_versions, "500_0_11")
            self.assertEqual(rel.base_apk_size, size)
            self.assertEqual(rel.app_component_factory, "androidx.core.app.CoreComponentFactory")
            self.assertEqual(rel.af_ac_cli_id, AF_AC_CLI_ID_387)
            self.assertTrue(
                is_valid_sdk_device_combo(reg.package_name, reg.sdk_version, reg.app_version_name, rel.java_sdk_versions)
            )
        self.assertIn("3.86.40", list_supported_versions("th"))
        self.assertIn("3.70.28", list_supported_versions("id"))
        self.assertFalse(is_valid_sdk_device_combo("com.shopee.th", 5940, "3.70.28", "472_0_9"))

    def test_decoupled_base_profiles_replace_per_region_pixel_clones(self):
        base = load_base_device()
        self.assertEqual(base.field_10, "Pixel 6")
        hw = hardware_inputs()
        src = source_inputs()
        self.assertIn("total_memory_bytes", hw)
        self.assertIn("shopee_certificate_der_hex", src)

        tw_base = load_region_base_report(load_region_profile("tw"))
        th_base = load_region_base_report(load_region_profile("th"))
        br_base = load_region_base_report(load_region_profile("br"))
        br_leg_base = load_region_base_report(load_region_profile("br", "3.85.37"))
        id_leg_base = load_region_base_report(load_region_profile("id", "3.70.28"))

        self.assertEqual(tw_base.field_76, "com.shopee.tw")
        self.assertEqual(tw_base.field_13, "蝦皮購物")
        self.assertEqual(tw_base.field_318, "70667987")
        self.assertEqual(th_base.field_309, "6500")
        self.assertEqual(br_base.field_309, "6500")
        self.assertEqual(br_base.field_318, "72711417")
        self.assertEqual(br_leg_base.field_309, "6410")
        self.assertEqual(id_leg_base.field_309, "5940")
        self.assertIsNone(tw_base.field_247)
        self.assertIsNone(br_base.field_247)
        self.assertIsNotNone(br_leg_base.field_247)

    def test_device_pool_catalog_and_context_lifecycle(self):
        pool = load_device_pool()
        catalog = pool_catalog()
        self.assertGreaterEqual(len(pool), 25)
        self.assertEqual(len(pool), len(catalog))

        ctx = DeviceContext.create(region_code="th", seed=1234, now_ms=1797320000000, anti_cluster=True)
        before_rx = ctx.app.environment.observation.counter_101
        ctx.evolve(45_000)
        self.assertGreater(ctx.app.environment.observation.counter_101, before_rx)

        url, headers, _cookies = ctx.build_pdp_request("27586400164", "918925876", rich_params=True)
        self.assertIn("/api/v4/pdp/get?", url)
        self.assertEqual(headers.get("af-ac-cli-id"), AF_AC_CLI_ID_387)
        self.assertIn("x-sap-ri", headers)

        with tempfile.TemporaryDirectory() as tmpdir:
            saved_path = Path(tmpdir) / "dev_ctx.json"
            ctx.save(saved_path)
            restored = DeviceContext.load(saved_path)
            self.assertEqual(restored.app.region, ctx.app.region)
            self.assertEqual(restored.app.cookie.SPC_DID, ctx.app.cookie.SPC_DID)

    def test_pool_default_random_and_explicit_device_selection(self):
        # 1. 不传 anti_cluster 时（即便传入 seed），默认均走设备池随机抽取，不再锁定单一固定机型
        sampled_models = {
            DeviceContext.create(region_code="th", seed=1000 + i).app.environment.hardware.model
            for i in range(12)
        }
        self.assertGreaterEqual(len(sampled_models), 4)

        # 2. 支持通过 device_profile 显式指定任意全球版或全采录机型，并生成合法 feature_text / camera
        s24 = DeviceContext.create(
            region_code="th",
            seed=99,
            device_profile="samsung-s24-s921b-api36",
        ).app
        self.assertEqual(s24.environment.hardware.model, "SM-S921B")
        self.assertEqual(s24.environment.hardware.brand, "samsung")
        self.assertNotIn("feature:", s24.environment.rom.inputs.feature_text)
        self.assertNotIn("\n", s24.environment.rom.inputs.feature_text)
        self.assertIn("com.samsung.feature.samsung_experience_mobile", s24.environment.rom.inputs.feature_text)
        self.assertEqual((s24.fingerprint.field_86[0].width, s24.fingerprint.field_86[0].height), (4000, 3000))

        # 3. 确定性目录检查：device/profiles/data 下仅含 devices 与 assets，无旧区域/pixel6 残留文件夹
        data_root = Path(__file__).resolve().parent / "profiles" / "data"
        subdirs = {p.name for p in data_root.iterdir() if p.is_dir()}
        self.assertEqual(subdirs, {"assets", "devices"})

    def test_overseas_market_alignment_and_cross_layer_consistency(self):
        import json
        import re as _re
        from collections import Counter
        from urllib.parse import unquote

        # 1. 新增巴西主力 Motorola 与 SEA 中端 Global 机型全字段映射校验
        moto = DeviceContext.create(
            region_code="br",
            seed=42,
            device_profile="motorola-edge50-pro-global-api35",
        ).app
        self.assertEqual(moto.environment.hardware.brand, "motorola")
        self.assertEqual(moto.environment.hardware.model, "Motorola Edge 50 Pro")
        self.assertEqual(moto.fingerprint.field_8267, "hudsoncm")
        self.assertIn("Qualcomm", moto.fingerprint.field_8322)
        self.assertIn("com.motorola.hardware.motodisplay", moto.environment.rom.inputs.feature_text)
        self.assertTrue(
            len(moto.fingerprint.field_288) <= 5
            and any(pkg.startswith("com.motorola.") for pkg in moto.fingerprint.field_288)
        )
        self.assertEqual((moto.fingerprint.field_86[0].width, moto.fingerprint.field_86[0].height), (4096, 3072))

        # 2. 五国区域抽样：CN 内地专版占比 <= 5%，BR 含 Motorola+Samsung 主力，WebView 与已安装 Chrome 严密一致
        for rc in ("br", "th", "tw", "vn", "id"):
            brands = Counter()
            cn_skus = 0
            mac_global = 0
            whatsapp_versions = set()
            for i in range(60):
                ac = DeviceContext.create(region_code=rc, seed=5000 + i).app
                fp = ac.fingerprint
                brands[(fp.field_52 or fp.field_9).lower()] += 1
                if (
                    "CNXM" in (fp.field_17 or "")
                    or "(CN" in str(fp.field_8267 or "")
                    or any(
                        x in fp.field_10
                        for x in (
                            "V2203A", "V2314A", "V2361A", "PGZ110", "RMX3372",
                            "RMX8899", "24117RK2CC", "24122RKC7C", "24090RA29C",
                            "24069RA21C", "23113RKC6C", "22041216C", "22011211C",
                            "2605EPN8EC", "M2007J1SC",
                        )
                    )
                ):
                    cn_skus += 1
                self.assertNotIn("cn.google.services", ac.environment.rom.inputs.feature_text)
                ua = unquote(ac.cookie.UA)
                m = _re.search(r"Chrome/(\d+\.\d+\.\d+\.\d+)", ua)
                self.assertIsNotNone(m)
                for pkg in fp.field_38.packages:
                    if pkg.package_name == "com.android.chrome":
                        self.assertEqual(pkg.version_name, m.group(1))
                    elif pkg.package_name == "com.whatsapp":
                        whatsapp_versions.add(pkg.version_name)
                mac = ac.environment.user_network.mac
                if mac and (int(mac.split(":")[0], 16) & 0x02) == 0:
                    mac_global += 1

            self.assertEqual(cn_skus, 0, f"{rc} 不应再抽中国行专版机型: {cn_skus}/60")
            self.assertGreaterEqual(mac_global, 1, f"{rc} 应存在真实全球单播 OUI MAC")
            if rc != "vn":
                self.assertGreaterEqual(len(whatsapp_versions), 2, f"{rc} WhatsApp 版本号不应写死")
            if rc == "br":
                self.assertEqual(brands["motorola"], 0)
                self.assertGreaterEqual(brands["samsung"], 14)
            elif rc in ("th", "id"):
                self.assertGreaterEqual(brands["oppo"], 7)
                self.assertGreaterEqual(brands["vivo"], 6)
            elif rc == "tw":
                self.assertEqual(brands["samsung"], 0)
                self.assertGreaterEqual(brands["oppo"], 12)
                self.assertGreaterEqual(brands["google"], 10)

        # 3. 硬件芯片/Vulkan/MediaCodec/Display/ro.bootmode 深层跨层真实性校验
        # (a) Exynos 1380 (S5E8835) 必须识别为 ARM Mali-G68 MP5（5045/9），不得错配 Samsung Xclipse（5199/25）
        a35 = DeviceContext.create(region_code="id", seed=77, device_profile="samsung_galaxy_a35_a356e_global_api35").app.fingerprint
        self.assertEqual((a35.field_83, a35.field_348, a35.field_352), ("ARM", "5045", "9"))
        self.assertNotIn("VK_GOOGLE_surfaceless_query", a35.field_344)
        self.assertEqual(a35.field_359, "1")
        self.assertEqual(json.loads(a35.field_362), ["0,1", "0,7", "0,11"])
        # (b) POCO F6 (SM8635) Adreno driverInfo 无 GL V@/GIT 残影，且严格遵循 field_276 过滤规则（仅含硬件视频解码器）
        f6 = DeviceContext.create(region_code="th", seed=77, device_profile="poco_f6_peridot_global_api35").app.fingerprint
        self.assertEqual(f6.field_354, "512.744.0")
        self.assertNotIn("V@", f6.field_354)
        self.assertIn("VK_QCOM_render_pass_transform", f6.field_344)
        self.assertEqual(str(len(f6.field_344.split(","))), f6.field_343)
        self.assertEqual(f6.field_8298, "normal")
        self.assertTrue(f6.field_213[0].hdr_supported)
        f6_codecs = {c.name for c in f6.field_276}
        self.assertIn("c2.qti.hevc.decoder", f6_codecs)
        self.assertFalse(any("encoder" in n or n.startswith("c2.android.") or "av1" in n for n in f6_codecs))
        self.assertEqual(f6.field_379, "12575")
        self.assertTrue(f6.field_368.endswith(".000") or len(f6.field_368.split(",")[-1].split(".")[1]) == 3)
        self.assertRegex(f6.field_339.split(",")[0], r"^[0-9a-f]{32}[0-9]+$")
        # (c) 入门预算机 Galaxy A15 (MT6789) 不虚报 HDR 与多余解码器，且走 UMA 单堆 Vulkan 内存
        a15 = DeviceContext.create(region_code="br", seed=77, device_profile="samsung_galaxy_a15_a155f_global_api34").app.fingerprint
        self.assertFalse(a15.field_213[0].hdr_supported)
        self.assertIn("c2.mtk.hevc.decoder", {c.name for c in a15.field_276})
        self.assertFalse(any("encoder" in c.name or "av1" in c.name for c in a15.field_276))
        self.assertEqual(a15.field_359, "1")

        # 4. 4G 芯片/API<30 蜂窝制式约束、AudioStreams 去 Pixel 残影、environ/mountinfo OS-OEM 一致性与 TLS OS-代际分层
        from clients.tls.rust_client import STICKY_PROFILE_POOL_LEGACY

        for pid in (
            "samsung_galaxy_a15_a155f_global_api34",
            "oppo_a78_cph2565_global_api34",
            "vivo_y36_pd2278f_global_api34",
        ):
            for rc in ("th", "tw"):
                for s in range(100, 125):
                    fp4g = DeviceContext.create(region_code=rc, seed=s, device_profile=pid).app.fingerprint
                    self.assertIn(fp4g.field_46, ("LTE", "LTE_CA"), f"{pid}/{rc} 不应上报 5G: {fp4g.field_46}")

        usb_levels = []
        for s in range(1, 25):
            a55_fp = DeviceContext.create(region_code="br", seed=s, device_profile="samsung_galaxy_a55_a556e_api35").app.fingerprint
            self.assertEqual(a55_fp.field_262.music.levels.maximum, 15)
            usb_levels.append(a55_fp.field_262.music.settings["volume_music_usb_headset"])
        self.assertGreaterEqual(usb_levels.count(-1), 15)

        legacy_ctx = DeviceContext.create(region_code="id", seed=42, device_profile="redmi_note8pro")
        legacy_fp = legacy_ctx.app.fingerprint
        legacy_env = set(legacy_fp.field_154.split(","))
        self.assertIn("ANDROID_RUNTIME_ROOT", legacy_env)
        self.assertNotIn("ANDROID_ART_ROOT", legacy_env)
        self.assertNotIn("ANDROID_I18N_ROOT", legacy_env)
        self.assertIn(legacy_ctx.app.tls_profile, STICKY_PROFILE_POOL_LEGACY)
        self.assertNotIn(legacy_ctx.app.tls_profile, ("okhttp_android16", "cronet_124"))

        moto_fp = DeviceContext.create(region_code="br", seed=77, device_profile="motorola_edge50_pro_global_api35").app.fingerprint
        moto_mounts = "\n".join(moto_fp.field_292)
        self.assertNotIn("/mnt/vendor/efs_backup", moto_mounts)
        self.assertNotIn("/mnt/vendor/modem_img", moto_mounts)

        # 5. 刷新率物理上限、多供应链传感器打破芯片死锁、3.5mm 孔音频约束、ClientStats 5G、Accept-Language 与存档 TLS 粘性恢复
        from pathlib import Path
        from device.endpoints.clientstats import _CELLULAR_TYPE_MAP
        from device.environment.realistic import evolve_environment
        from device.pdp import context_from_saved
        from device.region_context import accept_language_for_context

        for pid_90 in ("oppo_a78_cph2565_global_api34", "vivo_y36_pd2278f_global_api34", "samsung_galaxy_a15_a155f_global_api34"):
            hz_seen = {DeviceContext.create(region_code="id", seed=s, device_profile=pid_90).app.fingerprint.field_82 for s in range(1, 20)}
            self.assertNotIn("120.0", hz_seen, f"{pid_90} 不应虚标 120Hz")
            self.assertIn("90.0", hz_seen)

        a55_hz = {DeviceContext.create(region_code="th", seed=s, device_profile="samsung_galaxy_a55_a556e_api35").app.fingerprint.field_82 for s in range(1, 25)}
        self.assertIn("120.0", a55_hz)

        qcom_imus = {
            DeviceContext.create(region_code="th", seed=s, device_profile="poco_f6_peridot_global_api35").app.fingerprint.field_245[0].name
            for s in range(1, 20)
        }
        mtk_imus = {
            DeviceContext.create(region_code="id", seed=s, device_profile="oppo_reno12_cph2625_global_api35").app.fingerprint.field_245[0].name
            for s in range(1, 20)
        }
        self.assertGreaterEqual(len(qcom_imus), 2, "高通机型传感器不应单一标签聚团")
        self.assertGreaterEqual(len(mtk_imus), 2, "联发科机型传感器不应单一标签聚团")

        f6_ctx = DeviceContext.create(region_code="br", seed=9, device_profile="poco_f6_peridot_global_api35")
        self.assertEqual(f6_ctx.app.fingerprint.field_262.music.settings["volume_music_headphone"], -1)
        evolve_environment(f6_ctx.app, 60_000)

        self.assertEqual(_CELLULAR_TYPE_MAP["NR"], "NETWORK_TYPE_NR")
        id_ctx = DeviceContext.create(region_code="id", seed=3, device_profile="oppo_a78_cph2565_global_api34")
        id_ctx.app.fingerprint.field_68 = "id-ID"
        self.assertEqual(accept_language_for_context(id_ctx.app), "id-ID,id;q=0.9,en-US;q=0.8")

        restored_profiles = set()
        for k in range(12):
            ck = id_ctx.app.cookie.model_dump()
            ck["SPC_DID"] = f"did-restored-{k:04d}====================="
            r_ac = context_from_saved(
                {
                    "cookies": ck,
                    "algorithm": id_ctx.app.algorithm.model_dump(),
                    "risk_token": "tok-test",
                },
                region_code="th",
            )
            restored_profiles.add(r_ac.tls_profile)
        self.assertEqual(restored_profiles, {"cronet_102_perm"})

        endpoints_dir = Path(__file__).resolve().parent.parent / "account" / "endpoints"
        for fname in (
            "accept_terms.py", "check_email.py", "check_terms.py", "enable_quick_login.py",
            "init_email.py", "login_methods.py", "login_nonce.py", "refresh.py",
            "send_email.py", "verify_email.py",
        ):
            src = (endpoints_dir / fname).read_text(encoding="utf-8")
            self.assertIn('"accept-encoding": "gzip"', src, f"{fname} 必须显式指定 accept-encoding: gzip")

        # 6. Android 10 (API 29) ART/mountinfo/Configuration HDR 一致性、真 X.509 DER 证书与 OEM 系统核心包/无 UWB 清理
        import hashlib
        from cryptography import x509

        r8p_ctx = DeviceContext.create(region_code="id", seed=42, device_profile="redmi_note8pro")
        r8p_fp = r8p_ctx.app.fingerprint
        r8p_mounts = "\n".join(r8p_fp.field_292)
        for bad_m in ("/data_mirror", "/linkerconfig", "/apex/com.android.art", "/bootstrap-apex/com.android.i18n"):
            self.assertNotIn(bad_m, r8p_mounts)
        self.assertEqual(r8p_fp.field_302.lc_glkl.path, "/apex/com.android.runtime/lib64/libart.so")
        self.assertIn("-nowidecg-lowdr-", r8p_fp.field_337)
        self.assertNotIn("-widecg-highdr-", r8p_fp.field_337)

        a78_fp = DeviceContext.create(region_code="id", seed=15, device_profile="oppo_a78_cph2565_global_api34").app.fingerprint
        self.assertFalse(a78_fp.field_213[0].hdr_supported)
        self.assertIn("-nowidecg-lowdr-", a78_fp.field_337)

        a55_ctx = DeviceContext.create(region_code="br", seed=77, device_profile="samsung_galaxy_a55_a556e_api35")
        der_bytes = bytes.fromhex(a55_ctx.app.environment.rom.inputs.system_certificate_der_hex)
        cert = x509.load_der_x509_certificate(der_bytes)
        self.assertIn("Samsung", cert.subject.rfc4514_string())
        cert_md5 = hashlib.md5(der_bytes).hexdigest()
        self.assertEqual(a55_ctx.app.fingerprint.field_201, cert_md5)
        self.assertEqual(a55_ctx.app.fingerprint.field_235, cert_md5)
        a55_sys = {pkg.package_name for pkg in a55_ctx.app.fingerprint.field_38.packages if pkg.is_system}
        self.assertNotIn("com.android.uwb.resources", a55_sys)
        self.assertIn("com.sec.android.app.launcher", a55_sys)

        f6_sys = {pkg.package_name for pkg in f6_ctx.app.fingerprint.field_38.packages if pkg.is_system}
        self.assertNotIn("com.android.uwb.resources", f6_sys)
        self.assertIn("com.miui.home", f6_sys)

        # 7. ro.hardware/ro.product.name/ro.product.board 对齐、Pixel 6 Widevine Build 联动与 procfs 设备号同步
        moto_fp = DeviceContext.create(region_code="th", seed=88, device_profile="motorola_edge50_pro_global_api35").app.fingerprint
        self.assertEqual((moto_fp.field_51, moto_fp.field_53, moto_fp.field_59, moto_fp.field_60), ("qcom", "eqe_g", "crow", "eqe"))
        self.assertEqual(moto_fp.field_8192, "eqe_g")

        px_fp = DeviceContext.create(region_code="tw", seed=99, device_profile="pixel6_oriole_bp4a_251205_006_round1").app.fingerprint
        self.assertEqual(px_fp.field_275.vs, f"19.5.0@{px_fp.field_8193}")

        for s in range(1, 25):
            chk_fp = DeviceContext.create(region_code="br", seed=s, device_profile="samsung_galaxy_a55_a556e_api35").app.fingerprint
            proc_dev_str = f"{chk_fp.field_212.proc.major}:{chk_fp.field_212.proc.minor}"
            self.assertNotIn(proc_dev_str, ("0:20", "0:21"))
            proc_rows = [r for r in chk_fp.field_292 if " /proc " in r or " / /proc " in r]
            self.assertTrue(proc_rows and f" {proc_dev_str} " in proc_rows[0], f"212={proc_dev_str} 与 292={proc_rows} 不一致")

        # 8. 电池 AC/未插电日常分布、EROFS(field_37) 与 mountinfo(field_292) 文件系统一致性、TcpBufferSizes 多态化
        plugged_vals = [DeviceContext.create(region_code="th", seed=s, device_profile="motorola_edge50_pro_global_api35").app.fingerprint.field_55.plugged for s in range(1, 45)]
        self.assertGreaterEqual(plugged_vals.count("0"), 25)
        self.assertIn("1", plugged_vals)

        erofs_seen = set()
        for pid_e in ("poco_f6_peridot_global_api35", "oppo_reno12_cph2625_global_api35", "vivo_v30_pd2323f_global_api35", "motorola_edge50_pro_global_api35"):
            efp = DeviceContext.create(region_code="id", seed=77, device_profile=pid_e).app.fingerprint
            fstype = efp.field_37.split(",")[0]
            erofs_seen.add(fstype)
            root_mount = next((r for r in efp.field_292 if " / / " in r), "")
            if fstype == "3774210530":
                self.assertIn(" - erofs ", root_mount)
            else:
                self.assertIn(" - ext4 ", root_mount)
        self.assertIn("3774210530", erofs_seen)

        tcp_buf_seen = set()
        for s in range(1, 20):
            tfp = DeviceContext.create(region_code="id", seed=s, device_profile="poco_f6_peridot_global_api35").app.fingerprint
            if tfp.field_326:
                m_tcp = _re.search(r"TcpBufferSizes:\s*(\S+)", tfp.field_326[0])
                if m_tcp:
                    tcp_buf_seen.add(m_tcp.group(1))
        self.assertGreaterEqual(len(tcp_buf_seen), 2)

        # 9. 全设备池构建、environ/mountinfo/APEX/EROFS跨层分化、context_from_saved 与伴随请求 af-ac-cli-id
        from device.pool import list_device_profile_ids
        from device.pdp import context_from_saved, fetch_pdp_companions, fetch_search_items
        from unittest.mock import patch

        all_pids = list_device_profile_ids()
        self.assertGreaterEqual(len(all_pids), 30)
        env154_seen = set()
        apex_tags_seen = set()
        for idx_p, pid_a in enumerate(all_pids):
            fp_a = DeviceContext.create(region_code="th", seed=200 + idx_p, device_profile=pid_a).app.fingerprint
            if int(fp_a.field_90) >= 34:
                env154_seen.add(fp_a.field_154)
            if int(fp_a.field_90) == 35 and fp_a.field_52.lower() != "google":
                for row in fp_a.field_292:
                    m_ax = _re.search(r"com\.android\.adservices@(35\d+)", row)
                    if m_ax:
                        apex_tags_seen.add(m_ax.group(1))
        self.assertGreaterEqual(len(env154_seen), 3)
        self.assertGreaterEqual(len(apex_tags_seen), 3)
        self.assertNotIn("351099999", apex_tags_seen)

        # API 29 不出现 Android 11/12 才引入的 /system_ext /vendor_dlkm /bootstrap-apex
        api29_fp = DeviceContext.create(region_code="id", seed=44, device_profile="redmi_note8pro_begonia_miui_v12_0_5_0").app.fingerprint
        for mrow in api29_fp.field_292:
            self.assertNotIn(" /system_ext ", mrow)
            self.assertNotIn(" /vendor_dlkm ", mrow)
            self.assertNotIn("/bootstrap-apex", mrow)

        # 真机实测 filesystems['/'] EROFS 保持只读高占比且与 mountinfo 联动（且同型不同实例分化防聚死）
        k70_fp1 = DeviceContext.create(region_code="id", seed=17, device_profile="redmi_k70_vermeer_os2_0_217_api35_1080p").app.fingerprint
        k70_fp2 = DeviceContext.create(region_code="id", seed=99, device_profile="redmi_k70_vermeer_os2_0_217_api35_1080p").app.fingerprint
        self.assertTrue(k70_fp1.field_37.startswith("3774210530,"))
        self.assertNotEqual(k70_fp1.field_37, k70_fp2.field_37)
        _, k70_tot_s, k70_used_s = k70_fp1.field_37.split(",")
        self.assertGreaterEqual(int(k70_used_s.removesuffix("B")) / int(k70_tot_s.removesuffix("B")), 0.92)
        k70_root = next((r for r in k70_fp1.field_292 if " / / " in r), "")
        self.assertIn(" - erofs ", k70_root)

        # context_from_saved 从精简快照重建时保持原机型、厂商、OS API 与指纹完全自洽
        orig_sam = DeviceContext.create(region_code="th", seed=88, device_profile="samsung_galaxy_a55_a556e_api35").app
        orig_sam.algorithm.short_dfp_0 = "tok-sam-88"
        restored_sam = context_from_saved(
            {"cookies": orig_sam.cookie.model_dump(), "algorithm": orig_sam.algorithm.model_dump()},
            region_code="th",
        )
        self.assertEqual(restored_sam.environment.hardware.model, "SM-A556E")
        self.assertEqual(restored_sam.environment.rom.android_api, 35)
        self.assertEqual(restored_sam.fingerprint.field_52.lower(), "samsung")
        self.assertIn("a55x", restored_sam.fingerprint.field_17)
        self.assertIn("os_ver=35", restored_sam.headers.user_agent)

        captured_hdrs = []

        class _FakeResp:
            status_code = 200
            headers = type("_H", (), {"get_all": lambda *_a, **_k: []})()
            cookies = type("_C", (), {"get_dict": lambda *_a, **_k: {}})()

            @staticmethod
            def json():
                return {"items": []}

        def _cap_tls(method, url, **kw):
            captured_hdrs.append((url, kw.get("headers") or {}))
            return _FakeResp()

        from device.pdp import build_pdp_request
        _, main_hdrs, _ = build_pdp_request(restored_sam, "12345", "67890", rich_params=True)
        self.assertTrue(bool(main_hdrs.get("af-ac-cli-id")))
        with patch("device.pdp.tls.request", side_effect=_cap_tls):
            fetch_pdp_companions(restored_sam, "12345", "67890")
            fetch_search_items(restored_sam, "shoes", limit=5)
        self.assertGreaterEqual(len(captured_hdrs), 4)
        for _, h in captured_hdrs:
            self.assertEqual(h.get("accept-encoding"), "gzip")

        # 10. 10核 Exynos S24 CPU/Binder 一致性、自动亮度分布、多档 font_scale 与印尼/巴西时区语言映射
        s24_ac = DeviceContext.create(region_code="id", seed=31, device_profile="samsung_galaxy_s24_s921b_api36").app
        s24_fp = s24_ac.fingerprint
        self.assertEqual(s24_fp.field_21, "10")
        self.assertEqual(s24_fp.field_322, "10")
        self.assertEqual(s24_fp.field_333, "0-9")
        self.assertEqual(s24_fp.field_336, "8")
        self.assertEqual(s24_fp.field_56[0].T14.S21, "10")
        from device.pdp import compute_tz_offset_minutes
        from device.region_context import accept_language_for_context
        self.assertEqual(accept_language_for_context(s24_ac), "id-ID,id;q=0.9,en-US;q=0.8" if s24_fp.field_68 != "en-US" else "en-US,en;q=0.9")

        auto_bright = [DeviceContext.create(region_code="th", seed=s, device_profile="poco_f6_peridot_global_api35").app.fingerprint.field_80 for s in range(1, 51)]
        self.assertGreaterEqual(auto_bright.count("1"), 32)
        font_scales = {DeviceContext.create(region_code="th", seed=s, device_profile="poco_f6_peridot_global_api35").app.fingerprint.field_211 for s in range(1, 30)}
        self.assertGreaterEqual(len(font_scales), 3)
        self.assertEqual(compute_tz_offset_minutes("America/Manaus", 1796000000), "-240")
        self.assertEqual(compute_tz_offset_minutes("Asia/Makassar", 1796000000), "480")
        gms_sizes = {DeviceContext.create(region_code="th", seed=100 + i, device_profile=p).app.fingerprint.field_338.apk_size for i, p in enumerate(all_pids[:12])}
        self.assertGreater(max(gms_sizes) - min(gms_sizes), 5_000_000)

        # 11. 快照恢复后 outer_fields/android_version 同步、account.context.device_info 完整对齐及 homepage 网络状态联动
        from account.context import device_info
        from device.endpoints.homepage import homepage
        from service.models.app.account.RegistrationContextModel import RegistrationContext

        orig_th = DeviceContext.create(region_code="th", seed=22, device_profile="pixel6_oriole_bp4a_251205_006_round1").app
        orig_th.server.risk_token = orig_th.algorithm.short_dfp_0 = "tok-saved-check"
        algo_dump = orig_th.algorithm.model_dump()
        algo_dump["android_api_43"] = 34
        restored_th = context_from_saved(
            {"cookies": orig_th.cookie.model_dump(), "algorithm": algo_dump, "risk_token": "tok-saved-check"},
            region_code="th",
        )
        self.assertEqual(restored_th.environment.rom.android_version, "14")
        self.assertEqual(restored_th.fingerprint.field_12, "14")
        model_hex = next(row["hex"] for row in restored_th.report_signature.outer_fields if row["tag"] == 17371)
        adid_hex = next(row["hex"] for row in restored_th.report_signature.outer_fields if row["tag"] == 3604)
        self.assertEqual(bytes.fromhex(model_hex).decode(), restored_th.algorithm.model_36)
        self.assertEqual(bytes.fromhex(adid_hex).decode(), restored_th.algorithm.advertising_id_33)

        reg_ctx = RegistrationContext(app=orig_th, email="x@example.test", password="pw")
        di = device_info(reg_ctx)
        self.assertEqual(di["appversion"], orig_th.region.app_version)
        self.assertEqual(di["region"], "TH")
        self.assertEqual(di["app_package_name"], "com.shopee.th")
        self.assertEqual(di["device_model"], orig_th.environment.hardware.model)

        orig_th.fingerprint.field_54 = "rmnet_data0"
        orig_th.fingerprint.field_98 = "8"
        captured_hp = []
        with patch("device.endpoints.homepage.tls.post", side_effect=lambda *a, **kw: captured_hp.append(json.loads(kw["data"].decode())) or type("R", (), {"status_code": 200, "headers": {}, "text": "{}"})()):
            homepage(orig_th)
        self.assertEqual(captured_hp[0]["network_type"], "cellular")
        self.assertIn("network=2;", captured_hp[0]["client_info"])

        # 12. Samsung Xclipse ANGLE/0x144D 对齐、高通 Vulkan driverVersion 位编码对齐、OPPO/OnePlus 铃声与 Vulkan UUID 零撞库
        s24_vk = DeviceContext.create(region_code="th", seed=17, device_profile="samsung_galaxy_s24_s921b_api36").app.fingerprint
        self.assertEqual(s24_vk.field_348, "5197")
        self.assertIn("ANGLE", s24_vk.field_85)
        self.assertNotIn("eac0", s24_vk.field_85)
        self.assertEqual(s24_vk.field_354, "24.2.0")

        f6_vk = DeviceContext.create(region_code="th", seed=17, device_profile="poco_f6_peridot_global_api35").app.fingerprint
        self.assertEqual(f6_vk.field_354, "512.744.0")
        self.assertEqual(int(f6_vk.field_351), (512 << 22) | (744 << 12))

        oppo_fp = DeviceContext.create(region_code="th", seed=17, device_profile="oppo_reno12_cph2625_global_api35").app.fingerprint
        self.assertIn("OPPO_Tune", oppo_fp.to_report()["261"])
        op_fp = DeviceContext.create(region_code="th", seed=17, device_profile="oneplus_op5911_s_220ffe6_1_10985e_api35").app.fingerprint
        self.assertIn("OnePlusTune", op_fp.to_report()["261"])

        uuids_same_seed = {
            fp_i.field_356
            for fp_i in (s24_vk, f6_vk, oppo_fp)
        }
        self.assertEqual(len(uuids_same_seed), 3)

        # 验证 MTK icm4x6xx+mmc5603x 传感器组合在 evolve_environment 后保持 0.025uT 磁力计步进
        import random
        from algorithm.ciphers.primitives import float32
        from device.environment.realistic import evolve_environment

        mtk_ctx = DeviceContext.create(region_code="th", seed=5, device_profile="oppo_reno12_cph2625_global_api35").app
        mtk_ctx.environment.observation.sensor_samples[0].name = "icm4x6xx Accelerometer"
        mtk_ctx.environment.observation.sensor_samples[1].name = "mmc5603x Magnetometer"
        evolve_environment(mtk_ctx, 30_000, rng=random.Random(99))
        mag_x = float(mtk_ctx.environment.observation.sensor_samples[1].values[0].x)
        lsb_mtk = float(float32(0.025))
        self.assertAlmostEqual(abs(mag_x - round(mag_x / lsb_mtk) * lsb_mtk), 0.0, places=4)

        # 13. 旧快照缝合栈平滑迁移至同源 Cronet、daily_discover 网络态联动与长跨度 refresh_risk suspend_ms 演进
        app_dump = orig_th.model_dump(mode="json")
        app_dump["tls_profile"] = "okhttp_cronet_perm"
        migrated_ac = context_from_saved({"app": app_dump}, region_code="th")
        self.assertEqual(migrated_ac.tls_profile, "cronet_102_perm")

        from account.endpoints.homepage_info import get_daily_discover
        reg_dd = RegistrationContext(app=orig_th, email="d@example.test", password="pw")
        orig_th.fingerprint.field_54 = "rmnet_data0"
        orig_th.fingerprint.field_98 = "8"
        dd_bodies = []
        with patch("account.endpoints.homepage_info.request", side_effect=lambda *a, **kw: dd_bodies.append(json.loads(kw["data"])) or type("R", (), {"status_code": 200, "headers": {}, "text": "{}"})()):
            get_daily_discover(reg_dd)
        self.assertEqual(dd_bodies[0]["network"], "cellular")

        import time
        from device.main import refresh_device_risk_token
        stale_ac = DeviceContext.create(region_code="th", seed=88, now_ms=int(time.time() * 1000) - 7_200_000).app
        old_suspend = int(stale_ac.environment.session.suspend_ms)
        fake_ok = type("R", (), {"status_code": 200, "headers": {}, "text": "{}", "raise_for_status": lambda s: None, "json": lambda s: {"data": {"riskToken": "tok-s", "random_key": "", "ciphertext": ""}}})()
        with patch("device.main.homepage", return_value=fake_ok), \
                patch("device.main.send_config_request", return_value=fake_ok), \
                patch("device.main.decode_response", return_value=(None, "env", {"k": 1})), \
                patch("device.main.report", return_value=fake_ok), \
                patch("device.main.mini_report", return_value=type("R", (), {"status_code": 200, "headers": {}, "text": '{"code":0}', "raise_for_status": lambda s: None, "json": lambda s: {"code": 0}})()):
            refresh_device_risk_token(stale_ac, call_clientstats=False)
        self.assertGreater(int(stale_ac.environment.session.suspend_ms), old_suspend)
        self.assertLess(int(stale_ac.environment.session.suspend_ms), int(stale_ac.environment.session.java_clock_ms - stale_ac.environment.session.boot_ms))

    def test_pool_storage_uniqueness_and_mtk_4g_samsung_baseband_parity(self):
        from device.context import DeviceContext
        from device.pool import load_device_pool

        pool = load_device_pool()
        storage_bytes = [int(item.get("internal_storage_total_bytes") or 0) for item in pool]
        self.assertEqual(len(storage_bytes), len(set(storage_bytes)), "全设备池 userdata 总字节数不可碰撞")
        for item in pool:
            sb = int(item.get("internal_storage_total_bytes") or 0)
            self.assertGreater(sb, 0)
            self.assertEqual(sb % 4096, 0, f"{item.get('profile_id')} storage {sb} 未对齐 4096")
            if item.get("profile_id") != "pixel6_oriole_bp4a_251205_006_round1":
                self.assertNotEqual(sb, 118396899328, f"{item.get('profile_id')} 不得照搬 Pixel 6 存储大小")

        a15 = DeviceContext.create(region_code="th", seed=201, device_profile="samsung_galaxy_a15_a155f_global_api34").app
        self.assertTrue(a15.fingerprint.field_47.startswith("A155FXXU"), a15.fingerprint.field_47)
        self.assertEqual(a15.fingerprint.field_56[0].T14.S47, a15.fingerprint.field_47)

        rn14 = DeviceContext.create(region_code="th", seed=202, device_profile="redmi_note14_tanzanite_global_api35").app
        self.assertTrue(rn14.fingerprint.field_47.startswith("MOLY.LR13."), rn14.fingerprint.field_47)

        x14t = DeviceContext.create(region_code="th", seed=203, device_profile="xiaomi_14t_degas_global_api35").app
        self.assertTrue(x14t.fingerprint.field_47.startswith("MOLY.NR17."), x14t.fingerprint.field_47)

    def test_installed_packages_no_future_timestamps_no_linear_steps_and_api29_clean(self):
        import time
        from device.context import DeviceContext

        now_ms = int(time.time() * 1000)
        for region in ("th", "tw", "vn", "id", "br"):
            for seed in range(1, 7):
                ac = DeviceContext.create(region_code=region, seed=seed, now_ms=now_ms).app
                for pkg in ac.fingerprint.field_38.packages:
                    self.assertLessEqual(pkg.first_install_ms, pkg.last_update_ms)
                    self.assertLessEqual(pkg.last_update_ms, now_ms)

        a55 = DeviceContext.create(region_code="th", seed=301, now_ms=now_ms, device_profile="samsung_galaxy_a55_a556e_api35").app
        sys_pkgs = [pkg for pkg in a55.fingerprint.field_38.packages if pkg.is_system]
        inode_diffs = {b.apk_inode - a.apk_inode for a, b in zip(sys_pkgs, sys_pkgs[1:])}
        ts_diffs = {b.first_install_ms - a.first_install_ms for a, b in zip(sys_pkgs, sys_pkgs[1:])}
        self.assertGreater(len(inode_diffs), 2, f"系统包 inode 不应呈单一等差数列: {inode_diffs}")
        self.assertGreater(len(ts_diffs), 2, f"系统包安装时间戳不应呈单一等差数列: {ts_diffs}")
        for pkg in sys_pkgs:
            self.assertFalse(str(pkg.version_code).endswith("1099999"), f"不应保留 1099999 静态占位: {pkg}")

        legacy = DeviceContext.create(region_code="id", seed=302, now_ms=now_ms, device_profile="redmi_note8pro_begonia_miui_v12_0_5_0").app
        legacy_sys = {pkg.package_name: pkg for pkg in legacy.fingerprint.field_38.packages if pkg.is_system}
        self.assertNotIn("com.android.server.deviceconfig.resources", legacy_sys)
        self.assertEqual(legacy_sys["com.android.permissioncontroller"].version_code, 29)
        self.assertEqual(legacy_sys["android.ext.services"].version_code, 29)

    def test_dalvik_http_ua_matches_field_248_without_release_keys(self):
        from unittest.mock import patch
        from device.context import DeviceContext
        from device.endpoints.config import build_config_request
        from device.endpoints.mini_report import mini_report
        from device.endpoints.report import report

        for pid in ("pixel6_oriole_bp4a_251205_006_round1", "samsung_galaxy_a55_a556e_api35", "xiaomi_14t_degas_global_api35"):
            ac = DeviceContext.create(region_code="th", seed=404, device_profile=pid).app
            expected_ua = ac.fingerprint.field_248
            self.assertNotIn("release-keys", expected_ua)
            cfg = build_config_request(ac)
            self.assertEqual(cfg.headers["User-Agent"], expected_ua)

            seen_uas = []
            ok_resp = type("R", (), {"status_code": 200, "headers": {}, "text": '{"code":0,"data":{"riskToken":"tk"}}', "json": lambda s: {"code": 0, "data": {"riskToken": "tk"}}})()
            with patch("device.endpoints.report.tls.post", side_effect=lambda *_a, **kw: (seen_uas.append(kw["headers"]["User-Agent"]), ok_resp)[1]), \
                    patch("device.endpoints.mini_report.tls.post", side_effect=lambda *_a, **kw: (seen_uas.append(kw["headers"]["User-Agent"]), ok_resp)[1]):
                report(ac)
                mini_report(ac)
            self.assertEqual(seen_uas, [expected_ua, expected_ua])


if __name__ == "__main__":
    unittest.main()
