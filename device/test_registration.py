import base64
import json
import struct
import unittest
import tempfile
from pathlib import Path
import zlib
from unittest.mock import patch

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from algorithm.app.context import SDKConfig
from algorithm.app.device.decrypt import decode_body
from algorithm.app.device.encrypt import encrypt_body
from algorithm.app.device.mini import decrypt_mini268
from algorithm.app.device.materials import make_body_params
from algorithm.app.device.signature import sign_report, unwrap_report
from algorithm.app.signature.decrypt import decrypt_long_value
from algorithm.app.signature.fields import calculate_key, decode_control_value
from algorithm.app.signature.flatbuffer import deserialize_model
from algorithm.ciphers.xxhash import xxhash32
from clients.tcp import frame
from device.endpoints.clientstats import clientstats
from device.endpoints.mini_report import apply_mini_report_ack, mini_report, read_mini_report_ack
from device.endpoints.report import read_risk_token, report
from device.main import initialize_device, refresh_device_risk_token
from device.pdp import context_from_saved, ensure_pdp_risk_token, should_refresh_pdp_risk_token
from device.environment.layout import from_captured
from device.generated.generate_app_context import generate_app_context
from device.generated.generate_environment import generate_environment
from device.profiles import load_base_device, load_region_base_report
from device.regions import load_br, load_br_38537, load_id, load_id_legacy
from service.models.app.device.AppContextModel import AppContext


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        self.ac = generate_app_context(seed=7, now_ms=1796000000000)
        self.params = make_body_params(
            nonce_seed_us=123456, timestamp_ms=1796000000000,
            iv_seed_ns=123456789, private_scalar=12345,
        )

    @staticmethod
    def response(payload, *, status_code=200, headers=None):
        response = requests.Response()
        response.status_code = status_code
        response._content = json.dumps(payload).encode()
        if headers:
            response.headers.update(headers)
        return response

    @staticmethod
    def encode_request_config(*, version: int, chaining_value: bytes, timestamp: int,
                              difficulty: int, url_substrings: list[str]) -> str:
        # FlatBuffer layout matching algorithm.app.signature.v3_config.read_request_config
        # vtable: 2B vtable_size(20) + 2B obj_size(28) + 8*2B slot offsets
        # object at offset 24: 4B soffset(20) + version(4B) + cv_ref(4B) + ts(8B) + diff(4B) + urls_ref(4B) = 28B
        root = 24
        buf = bytearray(root + 28)
        struct.pack_into("<I", buf, 0, root)
        struct.pack_into("<HHHHHHHHHH", buf, 4, 20, 28, 4, 8, 12, 20, 0, 0, 0, 24)
        struct.pack_into("<i", buf, root, root - 4)
        struct.pack_into("<I", buf, root + 4, version)
        struct.pack_into("<Q", buf, root + 12, timestamp)
        struct.pack_into("<I", buf, root + 20, difficulty)

        cv_pos = len(buf)
        struct.pack_into("<I", buf, root + 8, cv_pos - (root + 8))
        buf += struct.pack("<I", len(chaining_value)) + chaining_value

        while len(buf) % 4:
            buf.append(0)
        urls_vec_pos = len(buf)
        struct.pack_into("<I", buf, root + 24, urls_vec_pos - (root + 24))
        buf += struct.pack("<I", len(url_substrings))
        slot_positions = [urls_vec_pos + 4 + i * 4 for i in range(len(url_substrings))]
        buf += bytearray(4 * len(url_substrings))
        for idx, sub in enumerate(url_substrings):
            str_pos = len(buf)
            struct.pack_into("<I", buf, slot_positions[idx], str_pos - slot_positions[idx])
            encoded = sub.encode("utf-8")
            buf += struct.pack("<I", len(encoded)) + encoded + b"\x00"
            while len(buf) % 4:
                buf.append(0)

        data = bytes(buf)
        return base64.b64encode(struct.pack("<I", xxhash32(data)) + data).decode("ascii")

    def test_identity_persistence_and_isolation(self):
        ac = self.ac
        restored = AppContext.model_validate_json(ac.model_dump_json())
        self.assertEqual(restored.fingerprint.to_report(), ac.fingerprint.to_report())
        mini = restored.fingerprint.field_268.payload
        self.assertEqual(mini.aid, restored.algorithm.android_id_10)
        self.assertEqual(mini.adid, restored.cookie.SPC_AFTID)
        self.assertEqual(mini.miniUuid, restored.algorithm.mini_uuid_31)
        self.assertEqual(restored.fingerprint.field_56[0].T14.gaid, mini.adid)
        self.assertEqual(ac.environment, generate_environment(load_id(), seed=7, now_ms=1796000000000))
        other = generate_app_context(seed=8, now_ms=1796000000000)
        ac.server.risk_token = "changed"
        ac.report_signature.outer_fields[0]["hex"] = "ff"
        self.assertEqual(other.server.risk_token, "")
        self.assertEqual(other.report_signature.outer_fields[0]["hex"], "01")
        self.assertNotEqual(other.cookie.SPC_DID, ac.cookie.SPC_DID)

    def test_timeline_and_mounts(self):
        build_ms = int(load_base_device().field_49) * 1000
        for delta in (60000, 120000, 3600000):
            env = generate_environment(load_id(), seed=7, now_ms=build_ms + delta)
            self.assertGreaterEqual(env.session.boot_ms, env.rom.build_time_ms)
            self.assertGreaterEqual(env.session.native_clock_ms - env.session.boot_ms, env.session.suspend_ms)
        report_data = self.ac.fingerprint
        layout = from_captured(report_data.field_292)
        self.assertEqual(report_data.field_295, f'0,{self.ac.environment.filesystem.fdinfo_mount_id}')
        for name, path in (("m1", "/data/system/"), ("m3", "/storage/emulated"), ("n0", "/data/user")):
            self.assertEqual(getattr(report_data.field_174, name).dev, layout.dev_of(path))

    def test_directory_times_are_independent_of_installation(self):
        from algorithm.app.device.report_helper import ReportHelper
        env = self.ac.environment.model_copy(deep=True)
        stats = env.filesystem.directory_stats
        stats.m1.atime_sec = 1700000000
        stats.m1.mtime_sec = 1700000000 + 32 * 86400
        stats.m3.atime_sec = 1700000001
        stats.m3.mtime_sec = 1700000037
        helper = ReportHelper(env, self.ac.region)
        before = helper.get_field_174()
        env.installation.package.first_install_ms -= 40 * 86400000
        env.session.install_ms -= 40 * 86400000
        after = helper.get_field_174()
        self.assertEqual(before, after)
        self.assertEqual(after.m1.mtime_sec - after.m1.atime_sec, 32 * 86400)
        self.assertEqual(after.m3.mtime_sec - after.m3.atime_sec, 36)
        after.m1.mtime_sec += 1
        self.assertEqual(helper.get_field_174(), before)
        restored = AppContext.model_validate_json(self.ac.model_dump_json())
        self.assertEqual(restored.environment.filesystem.directory_stats,
                         self.ac.environment.filesystem.directory_stats)

    def test_package_and_filesystem_fields_follow_inputs(self):
        from algorithm.app.device.report_helper import ReportHelper
        env = self.ac.environment.model_copy(deep=True)
        helper = ReportHelper(env, self.ac.region)
        before = helper.get_field_147()
        entry = env.installation.packages[0].model_copy(deep=True)
        entry.package_name = "example.extra"
        entry.is_system = False
        entry.first_install_ms = 1700000000001
        env.installation.packages.append(entry)
        self.assertEqual(helper.get_field_147().ordinary_non_system, before.ordinary_non_system + 1)
        self.assertIn("example.extra", [p.package_name for p in helper.get_field_38().packages])
        env.filesystem.system_available_bytes -= 4096
        expected_used = env.filesystem.system_total_bytes - env.filesystem.system_available_bytes
        self.assertTrue(helper.get_field_37().endswith(f",{expected_used}B"))
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "probe.bin"
            file.write_bytes(b"a" * 8192)
            env.filesystem.probe_files["/system/lib64/libc.so"] = str(file)
            first = helper.get_field_228()
            file.write_bytes(b"b" * 8192)
            self.assertNotEqual(helper.get_field_228(), first)
        restored = AppContext.model_validate_json(self.ac.model_dump_json())
        self.assertEqual(restored.environment.installation.packages,
                         self.ac.environment.installation.packages)

    def test_default_probe_state_and_encoding(self):
        from algorithm.app.device.report_helper import ReportHelper
        for region in ("id", "br"):
            ac = generate_app_context(region_code=region, seed=7, now_ms=1796000000000)
            helper = ReportHelper(ac.environment, ac.region)
            self.assertEqual(ac.environment.installation.launcher_packages, [])
            self.assertEqual(ac.environment.probes.code_differences, {})
            self.assertIsNone(helper.get_field_177())
            self.assertNotIn("177", ac.fingerprint.to_report())
            self.assertEqual(helper.get_field_378(), "000000000")
            probes = ac.environment.probes
            probes.selinux_access_results = [1] * 8
            self.assertEqual(int(helper.get_field_371()), 0x5555000000000000)
            probes.selinux_access_results[0] = 2
            self.assertEqual(int(helper.get_field_371()), 0x9555000000000000)
            probes.accepted_contexts = [True] + [False] * 7
            self.assertEqual(helper.get_field_372(), "1")
            probes.error_bits = [1, 6, 6]
            self.assertEqual(helper.get_field_373(), "66")
            probes.thread_context = "u:r:app_zygote:s0:c512,c768\n\0"
            self.assertEqual(helper.get_field_375(), "u:r:app_zygote:s0:c512,c768")
            probes.socket_peer_contexts = ["u:r:ZTYPE:s0", "invalid", "u:r:ATYPE:s0:c1", "u:r:ZTYPE:s0"]
            self.assertEqual(helper.get_field_383(), "ATYPE,ZTYPE")
            probes.bind_attempted = False
            self.assertEqual(helper.get_field_380(), "0")
            self.assertEqual(AppContext.model_validate_json(ac.model_dump_json()).environment.probes, probes)

    def test_mount_matching_uses_numeric_first_column(self):
        from algorithm.app.device.report_helper import ReportHelper
        env = self.ac.environment.model_copy(deep=True)
        env.filesystem.fdinfo_mount_id = 678
        helper = ReportHelper(env, self.ac.region)
        for rows, expected in ((["12 678 0:1 / / rw"], "0,678"),
                               (["6780 1 0:1 / / rw"], "0,678"),
                               (["00678"], "1,678")):
            env.filesystem.mount_rows = rows
            self.assertEqual(helper.get_field_295(), expected)

    def test_br_runtime_sources_and_shared_hash(self):
        import struct
        from algorithm.app.device import fields
        from algorithm.app.device.report_helper import ReportHelper
        from algorithm.ciphers.xxhash import xxhash64
        ac = generate_app_context(region_code="br", region_profile=load_br_38537(), seed=7, now_ms=1796000000000, anti_cluster=False)
        helper = ReportHelper(ac.environment, ac.region)
        wire = ac.fingerprint.to_report()
        self.assertEqual(wire["356"], load_region_base_report(load_br_38537()).field_356)
        self.assertNotIn("39", wire)
        self.assertNotIn("255", wire)
        self.assertNotIn("257", wire)
        self.assertEqual(wire["28"], "adb")
        self.assertEqual(wire["40"], "true")
        self.assertEqual(ac.fingerprint.field_56[0].T14.S40, "true")
        ac.environment.user_network.settings["adb_enabled"] = "0"
        ac.environment.user_network.adbd_running = False
        self.assertEqual(helper.get_field_40(), "false")
        self.assertEqual(helper.get_java_payload()[0].T14.S40, "false")
        self.assertEqual(helper.get_settings().adb_enabled, "0")
        path = fields.STAT_PATHS[0]
        raw = b"library" + path.encode() + struct.pack("<Qqq", 123, 1700000000, 0)
        expected = xxhash64(raw)
        self.assertEqual(fields.field175({"/system/lib64/libandroid.so": b"library"},
                                        {path: (123, 1700000000, 0)}), expected)
        with patch("algorithm.app.device.fields.xxh64", return_value=0xffffffffffffffff):
            self.assertEqual(fields.field175({"/system/lib64/libandroid.so": b"x"},
                                            {path: (1, 1, 0)}), 0xffffffffffffffff)

    def test_body_roundtrip(self):
        for fields in (self.ac.config_plaintext.to_fields(), self.ac.fingerprint.to_report()):
            body = encrypt_body(fields, **self.params)
            self.assertEqual(decode_body(body, self.params["mask_hex"]), {int(k): v for k, v in fields.items()})
            self.assertEqual(body, encrypt_body(fields, **self.params))

    def test_report_signature_identity_and_ri(self):
        headers = sign_report(b"body", self.ac.report_signature.model_dump(), runtime={
            "seconds": 1796000000, "ri_ns": 123456789, "control_us": 123456789,
            "control_ns": 123456789, "word_ns": 123456789, "suffix_ns": 123456789,
            "elapsed_ms": 0,
        })
        value = unwrap_report(headers["x-sap-a"], headers["x-sap-ri"])
        plain, _ = decrypt_long_value(value, "/v3/shpsec/report", x_sap_ri_hex=headers["x-sap-ri"])
        device = deserialize_model(plain)
        self.assertEqual(device.android_id_10, self.ac.environment.identity.android_id)
        self.assertEqual(device.mmp_id_37, self.ac.environment.installation.mmp_id)
        self.assertEqual(device.ri_hash_9, xxhash32(headers["x-sap-ri"].encode()))

    def test_endpoint_sequence_and_tcp_payload(self):
        ac = self.ac
        key = b"spsdtCloud@#2021"
        cipher = AESGCM(key).encrypt(key, zlib.compress(b'{"enabled":true}'), b"")
        envelope = {"content": base64.b64encode(cipher[:-16]).decode(),
                    "contenttag": base64.b64encode(cipher[-16:]).decode()}
        outer = base64.b64encode(json.dumps(envelope).encode())
        encrypted = AESGCM(bytes.fromhex(self.params["mask_hex"])).encrypt(
            bytes.fromhex(self.params["iv_hex"]), outer, b"",
        )
        home = self.response({})
        home.cookies.set("SPC_SI", "session-cookie")
        cv = bytes.fromhex("11" * 32)
        x_sp_a = self.encode_request_config(
            version=9,
            chaining_value=cv,
            timestamp=1797000123,
            difficulty=4,
            url_substrings=["/api/v4/pdp/get"],
        )
        responses = [
            home,
            self.response({"data": base64.b64encode(encrypted).decode()}, headers={"X-Sp-A": x_sp_a}),
            self.response({"data": {"riskToken": "test-token"}}),
            self.response({"code": 0, "msg": "success"}),
        ]

        def command(packet, request_id, *args, **kwargs):
            _, body = frame.unpack_frame(packet)
            device = frame.parse_message(frame.parse_message(body)[3])
            self.assertEqual(device[1], base64.b64decode(ac.cookie.SPC_DID))
            self.assertEqual(frame.proto_text(device, 33), "test-token")
            response = frame.text(1, request_id) + frame.integer(2, 0) + frame.text(4, "test-client")
            return {"fields": frame.parse_message(response), "errcode": 0, "message": ""}

        with patch("clients.tls.post", side_effect=responses) as post, patch(
            "device.endpoints.config.make_body_params", return_value=self.params,
        ), patch("device.endpoints.clientstats.Session") as session:
            session.return_value.command.side_effect = command
            initialize_device(ac)
            session.return_value.close.assert_called_once()
        self.assertEqual(post.call_count, 4)
        self.assertTrue(post.call_args_list[0].args[0].endswith("/api/v4/native/homepage"))
        self.assertTrue(post.call_args_list[1].args[0].endswith("/v3/config"))
        self.assertTrue(post.call_args_list[2].args[0].endswith("/v3/shpsec/report"))
        self.assertTrue(post.call_args_list[3].args[0].endswith("/mini/rp"))

        # 验证 X-Sp-A 已同步到 server.request_config 及后续签名状态
        self.assertIsNotNone(ac.server.request_config)
        self.assertEqual(ac.server.request_config.version, 9)
        self.assertEqual(ac.server.request_config.chaining_value, cv.hex())
        self.assertEqual(ac.server.request_config.timestamp, 1797000123)
        self.assertEqual(ac.algorithm.config_timestamp_18, 1797000123)

        # 验证 /mini/rp 正文与外层/内层签名均使用同步后的 request_config 与 /mini/rp path
        mini_call = post.call_args_list[3]
        mini_hdr_ver, mini_plain_json = decrypt_mini268(mini_call.kwargs["data"].decode("ascii"))
        self.assertEqual(mini_hdr_ver, "0100000002")
        mini_payload = json.loads(mini_plain_json)
        self.assertEqual(mini_payload["reportScene"], "2")
        self.assertEqual(mini_payload["execCount"], "1")
        self.assertEqual(mini_payload["reqCount"], "1")
        self.assertEqual(mini_payload["respCount_dfp"], "0")

        mini_req_headers = {k.lower(): v for k, v in mini_call.kwargs["headers"].items()}
        mini_inner = unwrap_report(mini_req_headers["x-sap-a"], mini_req_headers["x-sap-ri"])
        mini_sig_plain, _ = decrypt_long_value(
            mini_inner, "/mini/rp", sdk=SDKConfig(blake3_chaining_value=cv),
            x_sap_ri_hex=mini_req_headers["x-sap-ri"],
        )
        mini_sig_dev = deserialize_model(mini_sig_plain)
        self.assertEqual(mini_sig_dev.package_name_19, ac.region.package_name)
        self.assertEqual(mini_sig_dev.short_dfp_0, "test-token")

        self.assertEqual(ac.cookie.SPC_SI, "session-cookie")
        self.assertEqual(ac.server.cloud_configuration, {"enabled": True})
        self.assertEqual(ac.algorithm.short_dfp_0, "test-token")
        self.assertEqual(ac.headers.af_ac_enc_sz_token, "test-token")
        self.assertEqual(ac.algorithm.request_count_7, 3)
        self.assertEqual(ac.report_signature.plain.request_count_7, 3)
        self.assertEqual(ac.environment.session.mini_exec_count, 1)
        self.assertEqual(ac.environment.session.mini_req_count, 1)
        self.assertEqual(ac.environment.session.mini_resp_count_dfp, 1)
        self.assertEqual(ac.environment.session.mini_report_scene, "2")
        self.assertEqual(ac.fingerprint.field_268.payload.respCount_dfp, "1")
        self.assertEqual(ac.cookie.SPC_CLIENTID, "test-client")
        restored = AppContext.model_validate_json(ac.model_dump_json())
        self.assertEqual(restored.cookie.SPC_CLIENTID, "test-client")
        self.assertEqual(restored.server.cloud_configuration, {"enabled": True})
        self.assertEqual(restored.server.request_config, ac.server.request_config)

    def test_br_version_fields_and_persistence(self):
        import struct
        ac = generate_app_context(region_code="br", seed=7, now_ms=1796000000000, anti_cluster=False)
        wire = ac.fingerprint.to_report()
        self.assertEqual(ac.region.package_name, "com.shopee.br")
        self.assertEqual(wire["14"], "3.87.12")
        self.assertEqual(wire["309"], "6500")
        self.assertEqual(wire["207"], "500_0_11")
        self.assertEqual(wire["318"], "72711417")
        leg_ac = generate_app_context(region_code="br", region_profile=load_br_38537(), seed=7, now_ms=1796000000000, anti_cluster=False)
        leg_wire = leg_ac.fingerprint.to_report()
        self.assertEqual((leg_wire["14"], leg_wire["309"], leg_wire["207"]), ("3.85.37", "6410", "493_1_11"))
        self.assertIn("382", wire)
        self.assertIn("382", self.ac.fingerprint.to_report())
        legacy_ac = generate_app_context(region_code="id", region_profile=load_id_legacy(), seed=7, now_ms=1796000000000)
        self.assertNotIn("382", legacy_ac.fingerprint.to_report())
        self.assertNotIn("255", wire)
        self.assertNotIn("257", wire)
        self.assertEqual(len(wire["281"]), 16)
        self.assertEqual(ac.algorithm.sdk_status_word_21, int(wire["173"]))
        self.assertEqual(AppContext.model_validate_json(ac.model_dump_json()).fingerprint.to_report(), wire)
        params = make_body_params(sdk_version=6410, private_scalar=12345,
                                  nonce_seed_us=123456, iv_seed_ns=123456789,
                                  timestamp_ms=1796000000000)
        self.assertEqual(struct.unpack_from(">I", bytes.fromhex(params["prefix_hex"]), 19)[0], 6410)
        self.assertEqual(decode_body(encrypt_body(wire, **params), params["mask_hex"]),
                         {int(k): v for k, v in wire.items()})

    def test_failed_responses_preserve_server_state(self):
        ac = self.ac
        with patch("clients.tls.post", return_value=self.response({"data": {"riskToken": ""}})):
            response = report(ac)
            with self.assertRaises(ValueError):
                read_risk_token(response)
        self.assertEqual(ac.server.risk_token, "")
        ac.server.risk_token = "existing"
        with patch("device.endpoints.clientstats.Session") as session:
            session.return_value.command.return_value = {"fields": {}, "errcode": 7, "message": "error"}
            response = clientstats(ac, "test-request")
            self.assertEqual(response["errcode"], 7)
            session.return_value.close.assert_called_once()
        self.assertEqual(ac.cookie.SPC_CLIENTID, "")

    def test_context_from_saved_and_refresh_device_risk_token(self):
        base = generate_app_context(region_code="th", seed=88, now_ms=1796000000000, anti_cluster=True)
        base.algorithm.short_dfp_0 = "old-risk-token"
        base.algorithm.request_count_7 = 25
        base.cookie.SPC_CLIENTID = "saved-client-id"
        base.cookie.SPC_U = "99887766"
        saved = {
            "cookies": base.cookie.model_dump(),
            "algorithm": base.algorithm.model_dump(),
        }
        ac = context_from_saved(saved, region_code="th")
        self.assertEqual(ac.environment.identity.android_id, base.algorithm.android_id_10)
        self.assertEqual(ac.environment.identity.advertising_id, base.algorithm.advertising_id_33)
        self.assertEqual(ac.environment.installation.persistent_uuid, base.algorithm.persistent_uuid_17)
        self.assertEqual(ac.environment.installation.mini_uuid, base.algorithm.mini_uuid_31)
        self.assertEqual(ac.config_plaintext.device_model, base.algorithm.model_36)
        self.assertEqual(ac.server.risk_token, "old-risk-token")

        home = self.response({})
        home.cookies.set("SPC_SI", "refreshed-si")
        key = b"spsdtCloud@#2021"
        cipher = AESGCM(key).encrypt(key, zlib.compress(b'{"enabled":true}'), b"")
        envelope = {"content": base64.b64encode(cipher[:-16]).decode(),
                    "contenttag": base64.b64encode(cipher[-16:]).decode()}
        outer = base64.b64encode(json.dumps(envelope).encode())
        encrypted = AESGCM(bytes.fromhex(self.params["mask_hex"])).encrypt(
            bytes.fromhex(self.params["iv_hex"]), outer, b"",
        )
        responses = [
            home,
            self.response({"data": base64.b64encode(encrypted).decode()}),
            self.response({"data": {"riskToken": "new-ip-risk-token"}}),
            self.response({"code": 0, "msg": "success"}),
        ]

        def command(packet, request_id, *args, **kwargs):
            resp = frame.text(1, request_id) + frame.integer(2, 0) + frame.text(4, "new-client-id")
            return {"fields": frame.parse_message(resp), "errcode": 0, "message": ""}

        with patch("clients.tls.post", side_effect=responses) as post, patch(
            "device.endpoints.config.make_body_params", return_value=self.params,
        ), patch("device.endpoints.clientstats.Session") as session:
            session.return_value.command.side_effect = command
            new_tok = refresh_device_risk_token(ac)
            session.return_value.close.assert_called_once()

        self.assertEqual(new_tok, "new-ip-risk-token")
        self.assertEqual(post.call_count, 4)
        self.assertEqual(ac.server.risk_token, "new-ip-risk-token")
        self.assertEqual(ac.algorithm.short_dfp_0, "new-ip-risk-token")
        self.assertEqual(ac.report_signature.plain.short_dfp_0, "new-ip-risk-token")
        self.assertEqual(ac.headers.af_ac_enc_sz_token, "new-ip-risk-token")
        self.assertEqual(ac.cookie.SPC_SI, "refreshed-si")
        self.assertEqual(ac.cookie.SPC_CLIENTID, "new-client-id")
        self.assertEqual(ac.algorithm.state_load_result_22, 6)
        self.assertEqual(ac.algorithm.request_count_7, 3)

        # 刷新完 risk_token 后同代理直接跑 pdp/get 应跳过刷新；切代理则自动触发刷新
        self.assertEqual(ac.server.risk_token_proxy, "")
        self.assertFalse(ac.server.from_saved_snapshot)
        self.assertEqual(should_refresh_pdp_risk_token(ac, mode="auto"), (False, "same_proxy_ready"))
        self.assertEqual(ensure_pdp_risk_token(ac, refresh_risk_token="auto"), (False, "same_proxy_ready"))

        ac.transport.http_proxy = "http://127.0.0.1:7890"
        self.assertEqual(should_refresh_pdp_risk_token(ac, mode="auto"), (True, "proxy_changed"))

        # 号池/SavedAccount 恢复默认判定需要用当前代理先刷一次；显式 never 可关闭
        saved_ac = context_from_saved(saved, region_code="th")
        self.assertEqual(should_refresh_pdp_risk_token(saved_ac, mode="auto"), (True, "from_saved_snapshot"))
        self.assertEqual(should_refresh_pdp_risk_token(saved_ac, mode="never"), (False, "disabled"))

    def test_th_clientstats_full_device_info_and_register_device(self):
        import struct
        from clients.tcp.commands import (
            CMD_REGISTER_DEVICE,
            EXT_CMD_CLIENT_STATS,
            clientstats_frame,
        )
        from clients.tcp.header import parse as parse_tcp_header
        from device.endpoints.clientstats import build_clientstats_device_info

        ac = generate_app_context(region_code="th", seed=9, now_ms=1797100000000, anti_cluster=True, device_profile="pixel6.json")
        ac.server.risk_token = ac.algorithm.short_dfp_0 = "risk_th_9"

        # 1) 未设置 pn_token 时，ClientStats 仍按 TH 3.87.12 发全 25 项（pn_token=b""，pn_target=""）
        empty_dev = build_clientstats_device_info(ac)
        self.assertEqual(empty_dev["machine_code"], "android_gcm")
        self.assertEqual(empty_dev["pn_token"], b"")
        self.assertEqual(empty_dev["pn_target"], "")
        self.assertEqual(empty_dev["system_version"], f"android {ac.environment.rom.android_version}")
        self.assertEqual(empty_dev["language"], "ไทย")
        self.assertEqual(empty_dev["network_type"], "1")
        self.assertEqual(empty_dev["cellular_type"], "NETWORK_TYPE_UNKNOWN")
        self.assertEqual(empty_dev["location_setting"], 0)
        self.assertEqual(empty_dev["user_agent"],
                         f"Brand/google Model/pixel_6 OSVer/{ac.environment.rom.android_api} Manufacturer/Google")
        self.assertIn(empty_dev["carrier"], ("AIS", "TRUE-H", "dtac", "TrueMove H"))

        pkt_empty = clientstats_frame(empty_dev, "", "req-empty", country="TH")
        _, body_empty = frame.unpack_frame(pkt_empty)
        di_empty = frame.parse_message(frame.parse_message(body_empty)[3])
        self.assertEqual(di_empty[2], b"android_gcm")
        self.assertEqual(di_empty[4], b"")
        self.assertEqual(di_empty[6], 0)   # is_rooted=False
        self.assertEqual(di_empty[8], 0)   # is_fingerprint_tempered=False
        self.assertEqual(di_empty[9], b"") # fingerprint_before_temper=b""
        self.assertAlmostEqual(struct.unpack("<f", di_empty[11])[0], 0.0)
        self.assertAlmostEqual(struct.unpack("<f", di_empty[12])[0], 0.0)
        self.assertEqual(di_empty[13], 0)  # location_setting=0
        self.assertEqual(di_empty[14], 4)  # platform=ANDROID_APP
        self.assertEqual(di_empty[15], b"2201")
        self.assertEqual(di_empty[16], f"android {ac.environment.rom.android_version}".encode())
        self.assertEqual(di_empty[18], "ไทย".encode("utf-8"))
        self.assertEqual(di_empty[22], b"1")
        self.assertEqual(di_empty[23], b"NETWORK_TYPE_UNKNOWN")
        self.assertEqual(di_empty[25], b"android")
        self.assertEqual(di_empty[27], b"com.shopee.th")
        self.assertEqual(di_empty[28], 0)  # is_using_vpn=False
        self.assertEqual(di_empty[29].decode(), empty_dev["carrier"])
        self.assertEqual(di_empty[33], b"risk_th_9")
        self.assertEqual(di_empty[34], b"TH")
        self.assertEqual(di_empty[37], b"")

        # 2) 传入真机格式 FCM token 后，initialize_device 会同步发 ClientStats + RegisterDevice(cmd=158)
        sample_fcm = "feVbnbPISFmQ_njGYMeDHP:APA91bFNzpjzSQhqSjzDsG8L5NVrKs7Zc20swR2Ctenc3DQt0_0bwPYI"
        cv = bytes.fromhex("22" * 32)
        config_x_sp_a = self.encode_request_config(
            version=11, chaining_value=cv, timestamp=1797100100, difficulty=4, url_substrings=["/mini/rp"],
        )
        home_resp = self.response({})
        home_resp.cookies.set("SPC_SI", "th-si")
        key = b"spsdtCloud@#2021"
        cipher = AESGCM(key).encrypt(key, zlib.compress(b'{"enabled":true}'), b"")
        envelope = {"content": base64.b64encode(cipher[:-16]).decode(),
                    "contenttag": base64.b64encode(cipher[-16:]).decode()}
        outer = base64.b64encode(json.dumps(envelope).encode())
        encrypted = AESGCM(bytes.fromhex(self.params["mask_hex"])).encrypt(
            bytes.fromhex(self.params["iv_hex"]), outer, b"",
        )
        http_responses = [
            home_resp,
            self.response({"data": base64.b64encode(encrypted).decode()}),
            self.response({"data": {"riskToken": "th-token"}}),
            self.response({"code": 0, "msg": "success"}, headers={"X-Sp-A": config_x_sp_a}),
        ]

        seen_cmds = []

        def cs_command(packet, request_id, cmd, **kwargs):
            seen_cmds.append(cmd)
            self.assertEqual(cmd, EXT_CMD_CLIENT_STATS)
            _, body = frame.unpack_frame(packet)
            di = frame.parse_message(frame.parse_message(body)[3])
            self.assertEqual(di[4], sample_fcm.encode("utf-8"))
            self.assertEqual(di[37], b"")
            resp = frame.text(1, request_id) + frame.integer(2, 0) + frame.text(4, "th-client-id")
            return {"fields": frame.parse_message(resp), "errcode": 0, "message": ""}

        def rd_command(packet, request_id, cmd, **kwargs):
            seen_cmds.append(cmd)
            self.assertEqual(cmd, CMD_REGISTER_DEVICE)
            raw_hdr, body = frame.unpack_frame(packet)
            self.assertEqual(parse_tcp_header(raw_hdr)["country_id"], "th")
            fields = frame.parse_message(body)
            self.assertEqual(frame.proto_text(fields, 1), request_id)
            dev = frame.parse_message(fields[2])
            self.assertEqual(dev[1], base64.b64decode(ac.cookie.SPC_DID))
            self.assertEqual(dev[2], sample_fcm.encode("utf-8"))
            self.assertEqual(dev[6], 38712)
            self.assertEqual(dev[7], b"TH")
            self.assertEqual(dev[8], b"android_gcm")
            resp = frame.text(1, request_id) + frame.integer(2, 0)
            return {"fields": frame.parse_message(resp), "errcode": 0, "message": ""}

        with patch("clients.tls.post", side_effect=http_responses), \
                patch("device.endpoints.config.make_body_params", return_value=self.params), \
                patch("device.endpoints.clientstats.Session") as cs_sess, \
                patch("device.endpoints.register_device.Session") as rd_sess:
            cs_sess.return_value.command.side_effect = cs_command
            rd_sess.return_value.command.side_effect = rd_command
            initialize_device(ac, pn_token=sample_fcm)
            cs_sess.return_value.close.assert_called_once()
            rd_sess.return_value.close.assert_called_once()

        self.assertEqual(seen_cmds, [EXT_CMD_CLIENT_STATS, CMD_REGISTER_DEVICE])
        self.assertEqual(ac.server.pn_token, sample_fcm)
        self.assertTrue(ac.server.pn_registered_device)


if __name__ == "__main__":
    unittest.main()
