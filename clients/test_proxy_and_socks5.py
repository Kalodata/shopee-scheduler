"""IPIPGO-only 代理提取与 SOCKS5/HTTP CONNECT 隧道测试（纯本地 mock，不触发业务接口）。"""

from __future__ import annotations

import os
import socket
import struct
import threading
import unittest
from unittest.mock import patch

import requests

from clients import proxy as ipipgo_proxy
from clients.tls.legacy_client import _tcp


def _mock_response(payload: dict, status_code: int = 200) -> requests.Response:
    import json

    resp = requests.Response()
    resp.status_code = status_code
    resp._content = json.dumps(payload).encode("utf-8")
    return resp


class IpipgoProxyTests(unittest.TestCase):
    def test_reads_project_env_and_rejects_other_providers(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(ipipgo_proxy.proxy_setting("TK_PROXY_PROVIDER"), "ipipgo")
            self.assertEqual(ipipgo_proxy.proxy_setting("TK_PROXY_PROTOCOL"), "socks5")
            self.assertEqual(ipipgo_proxy.proxy_setting("TK_PROXY_API_KEY"), "7dcf523c")
            self.assertEqual(ipipgo_proxy.proxy_setting("TK_PROXY_SESSION_MINUTES"), "10")
            url = ipipgo_proxy.extraction_url("tw")
            self.assertIn("cty=TW", url)
            self.assertIn("pt=2", url)
            self.assertIn("key=7dcf523c", url)
            self.assertIn("ts=10", url)

        with patch.dict(os.environ, {"TK_PROXY_PROVIDER": "miyaip"}, clear=True):
            with self.assertRaisesRegex(ValueError, "仅允许使用 ipipgo"):
                ipipgo_proxy.extract_ipipgo_proxy("tw")

    def test_extract_ipipgo_proxy_builds_socks5h_and_transport(self):
        resp = _mock_response({"code": 200, "data": [{"ip": "38.55.17.121", "port": 52003}]})
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(requests.Session, "get", return_value=resp) as get_mock:
            transport = ipipgo_proxy.ipipgo_transport("tw")
        get_mock.assert_called_once()
        self.assertEqual(transport.http_proxy, "socks5h://38.55.17.121:52003")
        self.assertEqual(transport.tcp_proxy, "socks5h://38.55.17.121:52003")
        self.assertEqual(transport.proxies, {
            "http": "socks5h://38.55.17.121:52003",
            "https": "socks5h://38.55.17.121:52003",
        })

    def test_extract_ipipgo_proxy_reports_api_errors(self):
        resp = _mock_response({"code": 205, "success": False, "msg": "whitelist"})
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(requests.Session, "get", return_value=resp):
            with self.assertRaisesRegex(ValueError, "白名单"):
                ipipgo_proxy.extract_ipipgo_proxy("id")


class Socks5AndConnectTunnelTests(unittest.TestCase):
    def test_socks5h_remote_dns_and_auth_and_http_connect(self):
        captured = {}

        def start_socks5_server(require_auth: bool):
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            srv.settimeout(3)

            def serve():
                with srv:
                    conn, _ = srv.accept()
                    with conn:
                        conn.settimeout(3)
                        ver, nmethods = conn.recv(2)
                        assert ver == 5 and nmethods >= 1, (ver, nmethods)
                        methods = conn.recv(nmethods)
                        assert len(methods) == nmethods
                        captured["methods"] = (ver, list(methods))
                        if require_auth:
                            conn.sendall(b"\x05\x02")
                            aver, ulen = conn.recv(2)
                            user = conn.recv(ulen)
                            plen = conn.recv(1)[0]
                            pwd = conn.recv(plen)
                            captured["auth"] = (aver, user.decode(), pwd.decode())
                            conn.sendall(b"\x01\x00")
                        else:
                            conn.sendall(b"\x05\x00")
                        hdr = conn.recv(4)
                        captured["cmd_hdr"] = hdr
                        atyp = hdr[3]
                        if atyp == 3:
                            dlen = conn.recv(1)[0]
                            host = conn.recv(dlen).decode()
                            port = struct.unpack("!H", conn.recv(2))[0]
                            captured["target"] = ("domain", host, port)
                        elif atyp == 1:
                            ip = socket.inet_ntoa(conn.recv(4))
                            port = struct.unpack("!H", conn.recv(2))[0]
                            captured["target"] = ("ipv4", ip, port)
                        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                        captured["payload"] = conn.recv(4)
                        conn.sendall(b"PONG")

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            return srv.getsockname()[1], t

        port, thread = start_socks5_server(require_auth=False)
        sock = _tcp("api.shopee.tw", 20443, 3, f"socks5h://127.0.0.1:{port}")
        try:
            sock.sendall(b"PING")
            self.assertEqual(sock.recv(4), b"PONG")
        finally:
            sock.close()
            thread.join(timeout=3)
        self.assertEqual(captured["target"], ("domain", "api.shopee.tw", 20443))

        captured.clear()
        port, thread = start_socks5_server(require_auth=True)
        sock = _tcp("1.2.3.4", 20443, 3, f"socks5://u%401:p%3A2@127.0.0.1:{port}")
        try:
            sock.sendall(b"PING")
            self.assertEqual(sock.recv(4), b"PONG")
        finally:
            sock.close()
            thread.join(timeout=3)
        self.assertEqual(captured["auth"], (1, "u@1", "p:2"))
        self.assertEqual(captured["target"], ("ipv4", "1.2.3.4", 20443))

        with self.assertRaises(ValueError):
            _tcp("api.shopee.tw", 443, 3, "ftp://127.0.0.1:21")


class TlsAndRetryTests(unittest.TestCase):
    def test_rust_session_pool_lru_and_clear(self):
        from clients.tls import client as tls_client, rust_client

        rust_client.close_pooled_sessions()
        with patch.object(rust_client, "Session", side_effect=lambda **kw: object()) as ctor:
            s1 = rust_client._get_pooled_session("okhttp_android16", "socks5://1.1.1.1:1080", True, None, None, 15.0)
            s2 = rust_client._get_pooled_session("okhttp_android16", " socks5h://1.1.1.1:1080 ", True, None, None, 15.0)
            self.assertIs(s1, s2)
            self.assertEqual(ctor.call_count, 1)
            self.assertEqual(ctor.call_args.kwargs["proxy"], "socks5h://1.1.1.1:1080")
            tls_client.close_pooled_sessions()
            self.assertEqual(len(rust_client._SESSION_POOL), 0)

    def test_okhttp_profile_injects_gzip_accept_encoding(self):
        from clients.tls import client as tls_client, rust_client

        hdrs_default, _ = rust_client._prepare_headers_and_body(
            {"user-agent": "Android app Shopee"}, profile="okhttp_android16"
        )
        self.assertIn(("accept-encoding", "gzip"), [(k.lower(), v) for k, v in hdrs_default])

        hdrs_explicit, _ = rust_client._prepare_headers_and_body(
            {"Accept-Encoding": "identity"}, profile="okhttp_android16"
        )
        ae_vals = [v for k, v in hdrs_explicit if k.lower() == "accept-encoding"]
        self.assertEqual(ae_vals, ["identity"])

        hdrs_cronet, _ = rust_client._prepare_headers_and_body(
            {"user-agent": "Cronet"}, profile="cronet_102"
        )
        self.assertEqual(
            [v for k, v in hdrs_cronet if k.lower() == "accept-encoding"],
            ["gzip, deflate, br"],
        )

    def test_tools_proxy_manager_uses_ipipgo_and_outlook_wrapper_reuses_platform(self):
        from tools import outlook_oauth2, proxy_manager
        from service.models.app.device.AppContextModel import TransportSettings

        with patch("tools.proxy_manager.ipipgo_transport", return_value=TransportSettings(http_proxy="socks5h://1.2.3.4:5555", tcp_proxy="socks5h://1.2.3.4:5555")) as mk:
            px = proxy_manager.AsiyunProxy("th")
            self.assertEqual(px.proxies, {"http": "socks5h://1.2.3.4:5555", "https": "socks5h://1.2.3.4:5555"})
            self.assertEqual(px.session_proxies, px.proxies)
            mk.assert_called()

        with patch("tools.outlook_oauth2.OutlookOAuthCode.latest", return_value={"ready": False}) as latest, \
                patch("tools.outlook_oauth2.OutlookOAuthCode.wait", return_value="654321") as wait:
            code = outlook_oauth2.get_code_oauth2("a@outlook.com----pw----cid----rt")
            self.assertEqual(code, "654321")
            latest.assert_called_once_with("a@outlook.com")
            wait.assert_called_once()

    def test_retry_does_not_retry_protocol_error_but_retries_rust_tls_error(self):
        from clients.retry import retry_call
        from clients.tcp.session import ProtocolError
        from clients.tls.client import RustTlsError

        calls = {"n": 0}

        def bad_proto():
            calls["n"] += 1
            raise ProtocolError("bad frame")

        with self.assertRaises(ProtocolError):
            retry_call("proto", bad_proto, attempts=3, pause=0)
        self.assertEqual(calls["n"], 1)

        calls["n"] = 0

        def flaky_tls():
            calls["n"] += 1
            if calls["n"] < 2:
                raise RustTlsError("reset")
            return "ok"

        self.assertEqual(retry_call("tls", flaky_tls, attempts=3, pause=0), "ok")
        self.assertEqual(calls["n"], 2)

    def test_legacy_response_has_rust_compatible_fields(self):
        from email.message import Message
        from clients.tls.legacy_client import Response as LegacyResponse

        resp = LegacyResponse(200, Message(), b"{}", "https://example.test", "TLSv1.3", "TLS_AES_128_GCM_SHA256")
        self.assertEqual(resp.http_version, "HTTP/1.1")
        self.assertIsNone(resp.remote_addr)
        self.assertEqual(resp.elapsed_ms, 0.0)

    def test_vpsnb_transport_formats_socks5h_session_url(self):
        env = {
            "VPSNB_PROXY_HOST": "overseas-proxy.vpsnb.net",
            "VPSNB_PROXY_PORT": "10000",
            "VPSNB_PROXY_USER_ID": "734",
            "VPSNB_PROXY_ORDER_ID": "000000",
            "VPSNB_PROXY_PASSWORD": "secret",
            "VPSNB_PROXY_SESSION_MINUTES": "1",
        }
        with patch.dict(os.environ, env, clear=True):
            tr = ipipgo_proxy.vpsnb_transport("th", session_id="123456")
        self.assertEqual(
            tr.http_proxy,
            "socks5h://userID-000-orderid-000000-region-TH-sessionID-123456-sessiontime-1:secret@overseas-proxy.vpsnb.net:10000",
        )
        self.assertEqual(tr.tcp_proxy, tr.http_proxy)

    def test_dynamic_tls_profiles_and_sticky_device_routing(self):
        from clients.tls import client as tls_client, rust_client
        from device.endpoints.request_config import (
            resolve_context_tls_kwargs,
            resolve_context_tls_options,
            resolve_context_tls_profile,
        )
        from device.generated.generate_app_context import generate_app_context
        from service.models.app.device.AppContextModel import TransportSettings

        avail = set(rust_client.available_profiles())
        for pool in (rust_client.FIXED_PROFILE_POOL, rust_client.DYNAMIC_CRONET_POOL, rust_client.STICKY_PROFILE_POOL):
            for name in pool:
                self.assertIn(name, avail)

        self.assertEqual(rust_client.DEFAULT_PROFILE, "cronet_102")
        self.assertEqual(rust_client.DEFAULT_TLS_MODE, "fixed")
        self.assertEqual(rust_client.resolve_profile("auto"), "cronet_102")
        self.assertEqual(rust_client.choose_device_profile("dev-a"), "cronet_102")
        self.assertEqual(rust_client.choose_device_profile("dev-a", mode="fixed"), "cronet_102")
        self.assertEqual(
            rust_client.choose_device_profile("dev-a", mode="sticky"),
            rust_client.choose_device_profile("dev-a", mode="sticky"),
        )

        # 显式 sticky 模式：全量收口至实测寿命最优且带扩展乱序的 cronet_102_perm，并剔除低存活指纹
        seen_list = [rust_client.choose_device_profile(f"dev-{i}", mode="sticky") for i in range(400)]
        seen = set(seen_list)
        self.assertEqual(seen, {"cronet_102_perm"})
        self.assertNotIn("cronet_108_fixed", seen)
        self.assertNotIn("okhttp_android16", seen)
        self.assertTrue(all(p in rust_client.DYNAMIC_CRONET_POOL for p in seen))
        top_share = sum(1 for p in seen_list if p == "cronet_102_perm") / len(seen_list)
        self.assertEqual(top_share, 1.0)

        # fixed 模式（默认）强制锁定并禁用扩展乱序；random 模式强制开启扩展乱序
        prof_f, perm_f = rust_client.resolve_profile_and_permute(None, mode="fixed")
        self.assertEqual(prof_f, "cronet_102")
        self.assertFalse(perm_f)
        prof_f2, perm_f2 = rust_client.resolve_profile_and_permute("cronet_120", mode="fixed")
        self.assertEqual(prof_f2, "cronet_120")
        self.assertFalse(perm_f2)
        prof_r, perm_r = rust_client.resolve_profile_and_permute(None, mode="random")
        self.assertIn(prof_r, rust_client.DYNAMIC_CRONET_POOL)
        self.assertTrue(perm_r)

        ac = generate_app_context(region_code="th", seed=123, now_ms=1796000000000, anti_cluster=False)
        self.assertEqual(ac.tls_profile, "cronet_102")
        self.assertEqual(ac.tls_mode, "fixed")
        self.assertFalse(ac.tls_permute)

        ac_default = generate_app_context(region_code="th", seed=123, now_ms=1796000000000)
        self.assertEqual(ac_default.tls_mode, "sticky")

        with patch.dict(os.environ, {"SHOPEE_TLS_MODE": "sticky"}):
            ac_sticky = generate_app_context(region_code="th", seed=123, now_ms=1796000000000, anti_cluster=True)
            self.assertIn(ac_sticky.tls_profile, rust_client.STICKY_PROFILE_POOL)
            # 即使外部重建 TransportSettings 覆盖代理，设备自身的 tls_profile 粘性也应保持
            ac_sticky.transport = TransportSettings(http_proxy="http://127.0.0.1:7890")
            self.assertEqual(resolve_context_tls_profile(ac_sticky), ac_sticky.tls_profile)

        # 默认粘性池紧贴 APK 原生 libcronet.102 与 OkHttp 3.12.4/Conscrypt，不混入 Chrome 116-124 与 OkHttp 4.x；现代池不含 3DES；全池严禁 TLS/H2 缝合栈
        for pool in (rust_client.STICKY_PROFILE_POOL, rust_client.STICKY_PROFILE_POOL_MODERN, rust_client.STICKY_PROFILE_POOL_LEGACY):
            for forbidden in ("cronet_116", "cronet_120", "cronet_124", "cronet_116_fixed", "cronet_120_fixed", "cronet_124_fixed", "okhttp_410", "okhttp_412", "okhttp_cronet_tls", "okhttp_cronet_perm"):
                self.assertNotIn(forbidden, pool)
        for pool in (rust_client.FIXED_PROFILE_POOL, rust_client.DYNAMIC_CRONET_POOL):
            self.assertNotIn("okhttp_cronet_tls", pool)
            self.assertNotIn("okhttp_cronet_perm", pool)
        self.assertNotIn("okhttp_shopee", rust_client.STICKY_PROFILE_POOL)
        self.assertNotIn("okhttp_shopee", rust_client.STICKY_PROFILE_POOL_MODERN)
        self.assertIn("okhttp_shopee", rust_client.STICKY_PROFILE_POOL_LEGACY)
        self.assertNotIn("okhttp_conscrypt_strict", rust_client.STICKY_PROFILE_POOL_LEGACY)

        # clients.tls.request 在未传 profile 且 mode="random" 时不得提前硬锁成 cronet_102
        dispatched = []
        with patch.object(tls_client, "rust_request", side_effect=lambda *_a, **kw: dispatched.append((kw["profile"], kw["permute_extensions"]))):
            for _ in range(12):
                tls_client.request("GET", "https://mall.shopee.co.th/api/v4/pdp/get", mode="random")
        self.assertTrue(all(p in rust_client.DYNAMIC_CRONET_POOL and perm is True for p, perm in dispatched))

        # TransportSettings 显式指定可覆盖为固定或动态特征
        ac.transport.tls_profile = "cronet_120_fixed"
        ac.transport.tls_mode = "fixed"
        ac.transport.tls_permute = False
        self.assertEqual(resolve_context_tls_options(ac), ("cronet_120_fixed", "fixed", False))
        self.assertEqual(
            resolve_context_tls_kwargs(ac),
            {"profile": "cronet_120_fixed", "mode": "fixed", "permute_extensions": False},
        )

    def test_scoped_session_pool_isolation_and_close(self):
        from concurrent.futures import ThreadPoolExecutor
        from clients.tls import client as tls_client, rust_client
        from device.endpoints.request_config import _lock_for, release_context_lock
        from device.generated.generate_app_context import generate_app_context

        rust_client.close_pooled_sessions()
        p1 = rust_client.ScopedSessionPool(session_key="acct-1")
        p2 = rust_client.ScopedSessionPool(session_key="acct-2")

        with tls_client.scoped_sessions(p1):
            s1_a = rust_client._get_pooled_session("cronet_102", None, True, None, True, 5.0)
            s1_b = rust_client._get_pooled_session("cronet_102", None, True, None, True, 5.0)
            self.assertIs(s1_a, s1_b)
        # 外部传入 pool 在 with 退出时仍可用（由显式 close 释放）；而默认自建 pool 会自动关闭
        with tls_client.scoped_sessions(p2):
            s2 = rust_client._get_pooled_session("cronet_102", None, True, None, True, 5.0)
            self.assertIsNot(s1_a, s2)

        # 同账号内 4 并发共享同一个 ScopedSessionPool 时线程安全且命中同一 Session
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [
                ex.submit(
                    rust_client._get_pooled_session,
                    "cronet_102",
                    None,
                    True,
                    None,
                    True,
                    5.0,
                    session_pool=p1,
                )
                for _ in range(8)
            ]
            got = [f.result() for f in futs]
        self.assertTrue(all(x is s1_a for x in got))

        p1.close()
        p2.close()
        self.assertIsNone(s1_a._inner)
        self.assertIsNone(s2._inner)

        # 未传外部 pool 的 scoped_sessions 退出作用域后立即关闭释放，不写入全局 _SESSION_POOL
        with tls_client.scoped_sessions() as auto_pool:
            auto_sess = rust_client._get_pooled_session("cronet_102", None, True, None, True, 5.0)
            self.assertIsNotNone(auto_sess._inner)
        self.assertIsNone(auto_sess._inner)
        self.assertEqual(len(rust_client._SESSION_POOL), 0)

        ac = generate_app_context(region_code="th", seed=1, now_ms=1796000000000, anti_cluster=True)
        _ = _lock_for(ac)
        release_context_lock(ac)

    def test_cronet_no_zstd_leak_and_dalvik_tls_alignment(self):
        from clients.tls import rust_client
        from device.endpoints.request_config import resolve_dalvik_tls_kwargs
        from device.generated.generate_app_context import generate_app_context

        # Cronet <= 120 缺少 accept-encoding 时补 gzip, deflate, br（绝不注入 zstd）
        for prof in ("cronet_102", "cronet_102_perm", "cronet_108", "cronet_116", "cronet_120"):
            hdrs, _ = rust_client._prepare_headers_and_body(headers={"user-agent": "Android app Shopee"}, profile=prof)
            ae_vals = [v for k, v in hdrs if k.lower() == "accept-encoding"]
            self.assertEqual(ae_vals, ["gzip, deflate, br"])
            self.assertNotIn("zstd", ae_vals[0])

        ok_hdrs, _ = rust_client._prepare_headers_and_body(headers={"user-agent": "Dalvik/2.1.0"}, profile="okhttp_android16")
        self.assertEqual([v for k, v in ok_hdrs if k.lower() == "accept-encoding"], ["gzip"])

        # sticky 设备抽到 cronet_102_perm 时，Dalvik/2.1.0 接口（/v3/config, /v3/shpsec/report, /mini/rp）
        # 自动对齐至同代际原生 OkHttp+Conscrypt TLS 栈
        ac_modern = generate_app_context(region_code="th", seed=10, now_ms=1796000000000, anti_cluster=True)
        ac_modern.tls_mode = "sticky"
        ac_modern.tls_profile = "cronet_102_perm"
        ac_modern.environment.rom.android_api = 35
        dk_modern = resolve_dalvik_tls_kwargs(ac_modern)
        self.assertIn(dk_modern["profile"], ("okhttp_android16", "okhttp_conscrypt_strict"))
        self.assertFalse(dk_modern["permute_extensions"])

        ac_legacy = generate_app_context(region_code="id", seed=11, now_ms=1796000000000, anti_cluster=True, device_profile="redmi_note8pro")
        ac_legacy.tls_mode = "sticky"
        ac_legacy.tls_profile = "cronet_102"
        dk_legacy = resolve_dalvik_tls_kwargs(ac_legacy)
        self.assertEqual(dk_legacy["profile"], "okhttp_shopee")
        self.assertFalse(dk_legacy["permute_extensions"])

    def test_sticky_permute_profiles_randomize_wire_clienthello_extensions(self):
        from clients.tls import rust_client
        from device.endpoints.request_config import resolve_context_tls_kwargs
        from device.generated.generate_app_context import generate_app_context

        def _capture_exts(profile: str, mode: str) -> list[int]:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            buf = bytearray()

            def _accept():
                conn, _ = srv.accept()
                conn.settimeout(2.0)
                try:
                    buf.extend(conn.recv(4096))
                except Exception:
                    pass
                conn.close()
                srv.close()

            th = threading.Thread(target=_accept, daemon=True)
            th.start()
            try:
                rust_client.request("GET", f"https://localhost:{port}/t", profile=profile, mode=mode, timeout=2, verify=False)
            except Exception:
                pass
            th.join(timeout=2.0)
            data = bytes(buf)
            pos = 9 + 2 + 32
            pos += 1 + data[pos]
            pos += 2 + struct.unpack_from("!H", data, pos)[0]
            pos += 1 + data[pos]
            ext_len = struct.unpack_from("!H", data, pos)[0]
            pos += 2
            end = pos + ext_len
            exts = []
            while pos + 4 <= end:
                et, el = struct.unpack_from("!HH", data, pos)
                if (et & 0x0F0F) != 0x0A0A:
                    exts.append(et)
                pos += 4 + el
            return exts

        for prof in ("cronet_102_perm", "cronet_108"):
            resolved_prof, resolved_perm = rust_client.resolve_profile_and_permute(prof, mode="sticky")
            self.assertEqual(resolved_prof, prof)
            self.assertTrue(resolved_perm)
            samples = [tuple(_capture_exts(prof, "sticky")) for _ in range(4)]
            self.assertGreater(len(set(samples)), 1, f"{prof} sticky 下应实际重排 ClientHello 扩展: {samples}")

        for fixed_prof in ("cronet_102", "cronet_108_fixed", "okhttp_android16"):
            s1 = _capture_exts(fixed_prof, "sticky")
            s2 = _capture_exts(fixed_prof, "sticky")
            self.assertEqual(s1, s2, f"{fixed_prof} 不应意外开启扩展随机重排")

        ac = generate_app_context(region_code="th", seed=12, now_ms=1796000000000, anti_cluster=True)
        ac.tls_mode = "sticky"
        ac.tls_profile = "cronet_108"
        ac.tls_permute = None
        kw = resolve_context_tls_kwargs(ac)
        self.assertEqual(kw, {"profile": "cronet_108", "mode": "sticky", "permute_extensions": True})


if __name__ == "__main__":
    unittest.main()
