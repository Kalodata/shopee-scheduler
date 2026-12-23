"""设备生成与report来源回归：29组装时刻、146缓存、147分类、268及其余独立输入。"""
import unittest

from algorithm.app.device import fields
from algorithm.app.device.report_helper import ReportHelper
from device.generated.assemble_report import assemble_report
from device.generated.generate_app_context import generate_app_context
from device.generated.generate_environment import generate_environment
from device.profiles import load_base_device
from device.regions import load_id


class ReportSourceTests(unittest.TestCase):
    def setUp(self):
        self.ac = generate_app_context(seed=7, now_ms=1796000000000)
        self.env = self.ac.environment
        self.helper = ReportHelper(self.env, self.ac.region)

    def test_boot_id_is_per_device_and_not_shared(self):
        # 纯协议每台设备都是新的虚拟开机：4取本设备随机值，两台设备不能相同。
        session = self.env.session
        self.assertEqual(self.helper.get_field_4(), session.report_uuid)
        other = generate_app_context(seed=8, now_ms=1796000000000)
        self.assertNotEqual(other.environment.session.report_uuid, session.report_uuid)
        self.assertNotEqual(other.fingerprint.field_4, self.ac.fingerprint.field_4)

    def test_field29_is_assembly_time(self):
        now = self.env.session.collect_ms + 90_000
        report = assemble_report(self.ac, now_ms=now)
        self.assertEqual(report.field_29, str(now))
        self.assertEqual(self.env.session.collect_ms, now)
        # 采集阶段时间戳与29一起平移，生命周期更早的时间不动。
        self.assertLessEqual(self.env.session.native_start_ms, now)
        self.assertLess(self.env.rom.build_time_ms, self.env.session.data_ms)
        self.assertLess(self.env.session.data_ms, self.env.session.boot_ms)

    def test_sz_time_cache_is_written_once_then_cleared(self):
        first = assemble_report(self.ac, now_ms=self.env.session.collect_ms + 1_000)
        self.assertIsNone(first.field_146)
        token = "risk-token"
        self.env.session.sz_time_hex = fields.field146(token, self.env.installation.package.first_install_ms)
        second = assemble_report(self.ac, now_ms=self.env.session.collect_ms + 2_000)
        self.assertEqual(second.field_146, fields.field146(
            token, self.env.installation.package.first_install_ms))
        self.assertIsNone(self.env.session.sz_time_hex)
        third = assemble_report(self.ac, now_ms=self.env.session.collect_ms + 3_000)
        self.assertIsNone(third.field_146)

    def test_mini_upg_time_follows_package_update(self):
        package = self.env.installation.package
        package.last_update_ms = package.first_install_ms + 3_600_000
        payload = self.helper.get_mini_report().payload
        self.assertEqual(payload.upgTime, "3600000")
        self.assertEqual(payload.insTime, str(package.first_install_ms))

    def test_mini_persistent_counters_are_explicit_inputs(self):
        session = self.env.session
        default = self.helper.get_mini_report().payload
        self.assertEqual(default.execCount, "1")
        self.assertEqual(default.respCount, "0")
        session.mini_exec_count = 4
        session.mini_report_scene = "5"
        session.mini_resp_count = 2
        payload = self.helper.get_mini_report().payload
        self.assertEqual((payload.execCount, payload.reportScene, payload.respCount), ("4", "5", "2"))

    def test_field137_sorts_and_skips_empty_names(self):
        self.env.rom.inputs.input_device_names = ["z", "", "a", "a"]
        self.assertEqual(self.helper.get_field_137(), "a,a,z")
        self.assertEqual(self.helper.get_field_138(), fields.md5_hex(b"a,a,z"))

    def test_adb_setting_uses_integer_comparison(self):
        for value, expected in (("1", "true"), ("00", "false"), ("-1", "false"), ("0", "false")):
            self.env.user_network.settings["adb_enabled"] = value
            self.assertEqual(self.helper.get_java_payload()[0].T14.S40, expected, value)

    def test_battery_status_keeps_raw_broadcast_value(self):
        self.env.observation.battery_plugged = "1"
        self.env.observation.battery_level = 80
        self.env.observation.battery_status = None
        self.assertEqual(self.helper.get_battery().status, "2")
        self.env.observation.battery_status = "4"
        self.assertEqual(self.helper.get_battery().status, "4")

    def test_play_gms_and_system_packages_are_reanchored_per_device(self):
        data = self.env.session.data_ms
        markers = self.helper.get_field_202()
        # 202按本设备首次开机锚定，与profile中那份真机绝对时间无关。
        self.assertTrue(data < markers.vending.first_install_ms <= data + 240_000)
        self.assertTrue(data < markers.gms.first_install_ms <= data + 300_000)
        self.assertNotEqual(markers.vending.first_install_ms,
                            self.env.rom.observations.field_202.vending.first_install_ms)
        for getter in (self.helper.get_field_338, self.helper.get_field_340):
            package = getter()
            self.assertTrue(data <= package.first_install_ms <= data + 120_000)
            self.assertEqual(package.certificate_md5, self.helper.get_system_certificate_md5())
        settings = self.helper.get_field_339().split(",")
        self.assertTrue(data <= int(settings[3]) <= data + 120_000)

    def test_devices_do_not_share_absolute_install_times(self):
        # 反聚类：同参数不同设备，系统包/Play/GMS/自身安装时间都必须是本设备自己的值。
        other = generate_app_context(seed=8, now_ms=1796000000000)
        current = self.ac
        for name in ("data_ms", "install_ms"):
            self.assertNotEqual(getattr(other.environment.session, name),
                                getattr(current.environment.session, name))
        self.assertNotEqual(other.fingerprint.field_42.first_install_ms,
                            current.fingerprint.field_42.first_install_ms)
        self.assertNotEqual(other.fingerprint.field_202, current.fingerprint.field_202)
        self.assertNotEqual(other.fingerprint.field_338, current.fingerprint.field_338)
        self.assertNotEqual(other.fingerprint.field_339, current.fingerprint.field_339)
        self.assertNotEqual(other.fingerprint.field_340, current.fingerprint.field_340)

    def test_package_shift_preserves_installed_counts(self):
        # 38的时间平移量取整秒，147的“整秒安装”分类不随对齐时间轴改变。
        self.assertEqual(self.helper.get_field_147(), self.env.rom.observations.field_147)

    def test_early_collection_keeps_timeline_order(self):
        build_ms = int(load_base_device(legacy_sdk5940=True).field_49) * 1000
        for delta in (60_000, 120_000, 3_600_000):
            env = generate_environment(load_id(), seed=7, now_ms=build_ms + delta)
            self.assertGreaterEqual(env.session.boot_ms, env.rom.build_time_ms)
            self.assertGreaterEqual(env.session.data_ms, env.rom.build_time_ms)
            self.assertLessEqual(env.session.data_ms, env.session.boot_ms)
            self.assertLess(env.session.install_ms, env.session.collect_ms)


if __name__ == "__main__":
    unittest.main()
