import json
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from account.context import check_context
from account.main import main, register_account
from account.mail.platform import LambdaCode
from account.persistence import SavedAccount, save_account
from clients.tcp import frame, header
from device.generated.generate_app_context import generate_app_context
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.device.AppContextModel import TransportSettings


class RegistrationTests(unittest.TestCase):
    def context(self, region_code="id"):
        ac = generate_app_context(region_code=region_code, seed=1)
        ac.server.risk_token = ac.algorithm.short_dfp_0 = "risk"
        ac.cookie.SPC_CLIENTID = "client"
        return RegistrationContext(app=ac, email="test@example.test", password="password")

    def response(self, data):
        class Response:
            status_code = 200
            headers = Message()

            def json(self):
                return {"error": 0, "data": data}
        return Response()

    def test_complete_sequence(self):
        self.assert_complete_sequence("id")

    def test_br_complete_sequence(self):
        self.assert_complete_sequence("br")

    def test_tw_complete_sequence(self):
        self.assert_complete_sequence("tw")

    def assert_complete_sequence(self, region_code):
        context = self.context(region_code)
        if region_code == "tw":
            context.options.transport = TransportSettings(
                http_proxy="http://127.0.0.1:7890", tcp_interface="en0",
                tcp_dns_mode="doh", tcp_send_sni=False)
        site = context.app.region
        network = context.options.transport
        initial_count = context.app.collect.signature_count
        responses = [self.response({"exist": False}), self.response({"need_captcha": region_code == "tw"}),
                     self.response({}), self.response({"email_otp_token": "otp"}),
                     self.response({}), self.response({}), self.response({}),
                     self.response({"need_tos_consent": True}), self.response({}),
                     self.response({"need_tos_consent": False}), self.response({})]
        def command(packet, identifier, cmd, **kwargs):
            raw_header, raw = frame.unpack_frame(packet)
            self.assertEqual(header.parse(raw_header)["country_id"], site.country.lower())
            fields = frame.parse_message(raw)
            self.assertEqual(frame.proto_text(fields, 3), context.email)
            if cmd == 12:
                self.assertEqual(frame.proto_text(fields, 9), site.country)
                self.assertEqual(frame.proto_text(fields, 13), site.lang)
                self.assertFalse(kwargs["retry"])
                self.assertEqual(frame.proto_text(fields, 29), "otp")
                result = frame.integer(6, 123) + frame.text(12, frame.text(15, "new_user"))
            else:
                self.assertEqual(cmd, 13)
                self.assertEqual(frame.proto_text(fields, 7), site.country)
                self.assertEqual(frame.proto_text(fields, 36), site.lang)
                self.assertEqual(fields[11], site.app_version)
                self.assertEqual(frame.proto_text(fields, 19), site.app_version_name)
                self.assertEqual(fields[21], int(site.rn_bundle_version))
                self.assertTrue(kwargs["retry"])
                result = frame.text(15, "session")
            return {"errcode": 0, "message": "", "fields": frame.parse_message(result)}
        targets = [f"account.endpoints.{name}.request" for name in (
            "check_email", "init_email", "send_email", "verify_email", "refresh",
            "login_methods", "login_nonce", "check_terms", "accept_terms", "enable_quick_login")]
        from contextlib import ExitStack
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            calls = []
            def http(method, url, **kwargs):
                calls.append(url)
                self.assertTrue(url.startswith(f"https://{site.mall_host}/api/v4/"))
                self.assertEqual(kwargs["headers"]["host"], site.mall_host)
                self.assertEqual(kwargs["headers"]["referer"], f"https://{site.mall_host}/")
                self.assertEqual(kwargs["cookies"]["language"], site.lang)
                self.assertEqual(kwargs["cookies"]["shopee_app_version"], str(site.app_version))
                self.assertEqual(kwargs["proxy"], network.http_proxy or None)
                if url.endswith("check_account_exist"):
                    self.assertEqual("input" in json.loads(kwargs["data"]), site.check_email_has_input)
                return responses.pop(0)
            for target in targets:
                stack.enter_context(patch(target, side_effect=http))
            stack.enter_context(patch("builtins.input", return_value="123456"))
            captcha = stack.enter_context(patch("account.captcha.solve", return_value={
                "ok": True, "x": "test_captcha"}))
            session = stack.enter_context(patch("account.context.Session"))
            session.return_value.command.side_effect = command
            with patch("account.persistence._push_to_redis"):
                register_account(context, Path(directory))
            self.assertTrue(context.account.complete)
            self.assertEqual(context.app.cookie.shopee_token, "session")
            self.assertEqual(session.call_count, 1)
            self.assertEqual(session.call_args.kwargs, {
                "host": site.tcp_host, "port": site.tcp_port, "timeout": network.tcp_timeout,
                "proxy": network.tcp_proxy, "interface": network.tcp_interface,
                "dns_mode": network.tcp_dns_mode, "send_sni": network.tcp_send_sni,
                "dns_proxy": network.http_proxy,
            })
            session.return_value.close.assert_called_once()
            self.assertEqual(len(calls), 11)
            self.assertEqual(context.app.collect.signature_count, initial_count + 11)
            for name, stat in context.app.collect.request_stats.items():
                self.assertEqual(stat.response_count, stat.total_count, name)
            if region_code == "tw":
                captcha.assert_called_once()
                self.assertEqual(captcha.call_args.args[0],
                                 "https://shopee.tw/verify/captcha/popup?__mobile__=1&app_key=User.APP&scene=signup_email")
                self.assertEqual(captcha.call_args.kwargs["proxy"], network.http_proxy)
            else:
                captcha.assert_not_called()
            payload = json.loads((Path(directory) / region_code / "new_user.json").read_text())
            self.assertEqual(set(payload), {"cookies", "algorithm"})
            self.assertEqual(payload["cookies"]["SPC_CLIENTID"], "client")

    def test_saved_accounts_are_formatted_and_separated_by_country(self):
        with tempfile.TemporaryDirectory() as directory, patch("account.persistence._push_to_redis"):
            paths = []
            for region in ("id", "br", "tw", "th"):
                with self.subTest(region=region):
                    context = self.context(region)
                    context.account.username = "same_user"
                    context.password = "测试密码-Example123"
                    path = save_account(context, Path(directory), include_credentials=True)
                    self.assertEqual(path, Path(directory) / region / "same_user.json")
                    text = path.read_text(encoding="utf-8")
                    payload = json.loads(text)
                    self.assertEqual(list(payload), ["cookies", "algorithm", "email", "password"])
                    self.assertEqual(payload["cookies"], context.app.cookie.model_dump(mode="json"))
                    self.assertEqual(payload["algorithm"], context.app.algorithm.model_dump(mode="json"))
                    self.assertIn("测试密码", text)
                    self.assertEqual(text, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
                    restored = SavedAccount.model_validate_json(text)
                    self.assertEqual(restored.password, context.password)
                    no_cred_path = save_account(context, Path(directory))
                    no_cred_payload = json.loads(no_cred_path.read_text(encoding="utf-8"))
                    self.assertEqual(list(no_cred_payload), ["cookies", "algorithm"])
                    SavedAccount.model_validate_json(no_cred_path.read_text(encoding="utf-8"))
                    paths.append(path)
            self.assertEqual(len(set(paths)), 4)
            self.assertTrue(all(path.is_file() for path in paths))

    def test_tw_main_loads_matching_context_and_transport(self):
        context = self.context("tw")
        context.app.transport = TransportSettings(
            http_proxy="http://127.0.0.1:7890", tcp_interface="en0",
            tcp_dns_mode="doh", tcp_send_sni=False)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ac_tw.json"
            path.write_text(context.app.model_dump_json(), encoding="utf-8")
            with patch("account.main.register_account", side_effect=lambda ac, output: ac) as register:
                restored = main(path, context.email, context.password, region_code="tw",
                                output_dir=directory)
                check_context(restored)
                self.assertEqual(restored.app.region.code, "tw")
                self.assertEqual(restored.options.transport, context.app.transport)
                self.assertIsNot(restored.options.transport, restored.app.transport)
                register.reset_mock()
                with self.assertRaisesRegex(ValueError, "入口地区br.*上下文地区tw"):
                    main(path, context.email, context.password, region_code="br")
                register.assert_not_called()

    def test_tw_rejects_mixed_context_before_requests(self):
        original = self.context("tw")
        check_context(original)
        mismatches = []
        for name, update in (
                ("country", {"country": "BR"}), ("language", {"lang": "pt-BR"}),
                ("version", {"app_version": 38537}),
                ("web", {"web_host": "shopee.com.br"}),
                ("mall", {"mall_host": "mall.shopee.co.id"}),
                ("df", {"df_host": "df.infra.shopee.com.br"}),
                ("tcp", {"tcp_host": "api.shopee.com.br"})):
            context = original.model_copy(deep=True)
            context.app.region = context.app.region.model_copy(update=update)
            mismatches.append((name, context))
        context = original.model_copy(deep=True)
        context.app.report_signature.plain.package_name_19 = "com.shopee.br"
        mismatches.append(("report_package", context))
        context = original.model_copy(deep=True)
        context.app.cookie.language = "pt-BR"
        mismatches.append(("cookie_language", context))
        context = original.model_copy(deep=True)
        context.app.fingerprint.field_14 = "3.85.37"
        mismatches.append(("report_version", context))
        context = original.model_copy(deep=True)
        context.app.report_signature.plain.certificate_md5_13 = "0" * 32
        mismatches.append(("report_device", context))
        context = original.model_copy(deep=True)
        context.app.report_signature.outer_fields = []
        mismatches.append(("outer_state", context))
        for name, context in mismatches:
            with self.subTest(name=name), patch("account.main.check_email") as http, \
                    patch("account.context.Session") as session:
                with self.assertRaises(ValueError):
                    register_account(context)
                http.assert_not_called()
                session.assert_not_called()

    def test_registered_account_survives_login_failure(self):
        context = self.context()
        with tempfile.TemporaryDirectory() as directory, \
                patch("account.main.check_email", return_value=self.response({"exist": False})), \
                patch("account.main.init_email", return_value=self.response({"need_captcha": False})), \
                patch("account.main.send_email", return_value=self.response({})), \
                patch("account.main.receive_code"), \
                patch("account.main.verify_email"), \
                patch("account.main.register") as registered, \
                patch("account.main.login", side_effect=RuntimeError("offline")):
            def create(ctx):
                ctx.account.registered = True
                ctx.account.username = "partial"
                ctx.account.userid = 1
            registered.side_effect = create
            with patch("account.persistence._push_to_redis"):
                register_account(context, Path(directory))
            self.assertTrue((Path(directory) / "id" / "partial.json").exists())
            self.assertFalse(context.account.complete)

    def test_routes_come_from_ac(self):
        from account.endpoints.check_email import check_email
        from account.context import tcp_session
        context = self.context()
        context.app.region = context.app.region.model_copy(update={
            "code": "test", "mall_host": "mall.example.test", "tcp_host": "api.example.test",
            "tcp_port": 23456, "check_email_has_input": False,
        })
        with patch("account.endpoints.check_email.sign", return_value={"x-sap-ri": "r", "x-sap-a": "a"}) as signer, \
                patch("account.endpoints.check_email.request", return_value=self.response({"exist": False})) as http:
            check_email(context)
            req = signer.call_args.args[0]
            self.assertIsNotNone(req.runtime.ri_ns)
            self.assertIsNotNone(req.runtime.control_ns)
            self.assertIsNotNone(req.runtime.word_ns)
            self.assertIsNotNone(req.runtime.suffix_ns)
            self.assertEqual(http.call_args.args[1], "https://mall.example.test/api/v4/account/basic/check_account_exist")
            self.assertEqual(http.call_args.kwargs["headers"]["client-request-id"].rsplit(".", 1)[1],
                             str(context.app.collect.signature_count))
            self.assertNotIn("input", json.loads(http.call_args.kwargs["data"]))
        with patch("account.context.Session") as session:
            tcp_session(context)
            self.assertEqual(session.call_args.kwargs["host"], "api.example.test")
            self.assertEqual(session.call_args.kwargs["port"], 23456)
            context.close()

    def test_account_http_endpoints_use_device_runtime_and_increment_request_id(self):
        from account.endpoints.accept_terms import accept_terms
        from account.endpoints.check_email import check_email
        from account.endpoints.check_terms import check_terms
        from account.endpoints.enable_quick_login import enable_quick_login
        from account.endpoints.init_email import init_email
        from account.endpoints.login_methods import login_methods
        from account.endpoints.login_nonce import login_nonce
        from account.endpoints.refresh import refresh
        from account.endpoints.send_email import send_email
        from account.endpoints.verify_email import verify_email

        context = self.context("th")
        context.otp.code = "123456"
        seqs = []
        endpoints = (
            ("check_email", check_email, {"exist": False}),
            ("init_email", init_email, {"need_captcha": False}),
            ("send_email", send_email, {}),
            ("verify_email", verify_email, {"email_otp_token": "otp"}),
            ("refresh", refresh, {}),
            ("login_methods", login_methods, {}),
            ("login_nonce", login_nonce, {}),
            ("check_terms", check_terms, {"need_tos_consent": False}),
            ("accept_terms", accept_terms, {}),
            ("enable_quick_login", enable_quick_login, {}),
        )
        for name, fn, payload in endpoints:
            with patch(f"account.endpoints.{name}.sign", return_value={"x-sap-ri": "r", "x-sap-a": "a"}) as signer, \
                    patch(f"account.endpoints.{name}.request", return_value=self.response(payload)) as http:
                fn(context)
                runtime = signer.call_args.args[0].runtime
                self.assertIsNotNone(runtime.ri_ns, name)
                self.assertIsNotNone(runtime.control_ns, name)
                self.assertIsNotNone(runtime.word_ns, name)
                self.assertIsNotNone(runtime.suffix_ns, name)
                seqs.append(int(http.call_args.kwargs["headers"]["client-request-id"].rsplit(".", 1)[1]))
        self.assertEqual(seqs, list(range(seqs[0], seqs[0] + len(endpoints))))

    def test_unknown_registration_is_not_retried(self):
        from account.endpoints.register import register
        from clients.tcp.session import ConnectionLost
        context = self.context()
        context.otp.email_otp_token = "otp"
        with patch("account.context.Session") as session:
            session.return_value.command.side_effect = ConnectionLost("response lost")
            with self.assertRaises(ConnectionLost):
                register(context)
            self.assertEqual(session.return_value.command.call_count, 1)
            self.assertFalse(session.return_value.command.call_args.kwargs["retry"])
            self.assertTrue(context.account.registration_uncertain)
            context.close()
        with tempfile.TemporaryDirectory() as directory, patch("account.persistence._push_to_redis"):
            path = save_account(context, Path(directory), include_credentials=True)
            self.assertEqual(path.parent, Path(directory) / "id")
            self.assertEqual(path.name, "unconfirmed_test@example.test.json")
            restored = SavedAccount.model_validate_json(path.read_text(encoding="utf-8"))
            self.assertEqual(restored.cookies.SPC_CLIENTID, "client")
            self.assertEqual(restored.email, context.email)

    def test_endpoint_success_response_variants(self):
        from account.response import response_data
        from account.errors import RegistrationError
        context = self.context()
        for payload in ({"error": None, "data": {}}, {"data": {}}):
            response = self.response({})
            response.json = lambda: payload
            self.assertEqual(response_data(context, response, "refresh", allow_empty_error=True), {})
            with self.assertRaises(RegistrationError):
                response_data(context, response, "send_email")
        response = self.response({})
        response.status_code = 404
        response.json = lambda: {"error": "error_not_found"}
        self.assertFalse(response_data(context, response, "check_terms", allow_missing_terms=True)["need_tos_consent"])
        response.status_code = 200
        response.json = lambda: {"error": 42}
        with self.assertRaises(RegistrationError):
            response_data(context, response, "refresh", allow_empty_error=True)

    def test_mail_recipient_and_freshness(self):
        platform = LambdaCode("https://example.test")
        payload = {"code": "012345", "email_to": "test@example.test", "subject": "Shopee", "s3_time": "2026-11-27T00:00:00Z"}
        baseline = platform.parse(payload, "test@example.test")
        newer = platform.parse({**payload, "code": "654321", "s3_time": "2026-11-27T00:00:01Z"}, "test@example.test")
        with patch.object(platform, "latest", side_effect=[baseline, newer]), patch("account.mail.platform.time.sleep"):
            self.assertEqual(platform.wait("test@example.test", baseline), "654321")

    def test_homepage_info_handles_418_captcha_and_syncs_ac_cert_d(self):
        from account.endpoints.homepage_info import visit_homepage_info
        from device.test_registration import RegistrationTests as DeviceTests
        from service.models.app.account.RegistrationOptionsModel import RegistrationOptions

        context = self.context("th")
        context.app.cookie.userid = "999"
        context.app.cookie.username = "u_999"
        context.app.cookie.shopee_token = "tok"
        context.options = RegistrationOptions(
            visit_homepage_after_login=True,
            homepage_daily_discover=True,
            solve_homepage_captcha=True,
            transport=TransportSettings(http_proxy="http://127.0.0.1:7890"),
        )

        x_sp_a = DeviceTests.encode_request_config(
            version=12,
            chaining_value=bytes.fromhex("33" * 32),
            timestamp=1797100999,
            difficulty=4,
            url_substrings=["/api/v4/homepage/get_daily_discover"],
        )

        def make_resp(status_code, payload, *, set_cookies=(), extra_headers=None):
            hdrs = Message()
            for sc in set_cookies:
                hdrs["Set-Cookie"] = sc
            for k, v in (extra_headers or {}).items():
                hdrs[k] = v

            class Resp:
                pass

            r = Resp()
            r.status_code = status_code
            r.headers = hdrs
            r.url = "https://mall.shopee.co.th"
            r.text = json.dumps(payload)
            r.json = lambda p=payload: p
            return r

        account_418 = make_resp(
            418,
            {"0": 3, "3": 90309999, "4": 1, "6": {"0": "tid_home_001", "1": ""}},
        )
        account_200 = make_resp(
            200,
            {"error": None, "data": {"userid": 999, "username": "u_999"}},
            set_cookies=("SPC_SI=fresh_si; Path=/; HttpOnly",),
            extra_headers={"X-Sp-A": x_sp_a},
        )
        discover_200 = make_resp(
            200,
            {"error": None, "data": {"feeds": [{"type": "item"}]}},
        )

        with patch("account.endpoints.homepage_info.request", side_effect=[account_418, account_200, discover_200]) as http, \
                patch("account.captcha.solve", return_value={"ok": True, "x": "CERT_D_HOME"}) as solver:
            res = visit_homepage_info(context)

        self.assertEqual(http.call_count, 3)
        self.assertEqual(http.call_args_list[0].args[1], "https://mall.shopee.co.th/api/v4/account/basic/get_account_info")
        self.assertEqual(http.call_args_list[2].args[1], "https://mall.shopee.co.th/api/v4/homepage/get_daily_discover")
        self.assertEqual(http.call_args_list[1].kwargs["cookies"]["AC_CERT_D"], "CERT_D_HOME")
        solver.assert_called_once()
        self.assertIn("https://shopee.co.th/verify/captcha?", solver.call_args.args[0])
        self.assertIn("anti_bot_tracking_id=tid_home_001", solver.call_args.args[0])
        self.assertTrue(solver.call_args.kwargs["exchange_certificate_after_verify"])
        self.assertEqual(context.app.cookie.AC_CERT_D, "CERT_D_HOME")
        self.assertEqual(context.app.cookie.SPC_SI, "fresh_si")
        self.assertEqual(context.app.server.request_config.version, 12)
        self.assertTrue(res["account_captcha"]["triggered"])
        self.assertTrue(res["account_captcha"]["solved"])
        self.assertTrue(context.account.steps["homepage_info"]["ac_cert_d"])

    def test_auto_register_pipeline_with_homepage_captcha(self):
        from account.auto_register import register_with_device
        from service.models.app.account.RegistrationOptionsModel import RegistrationOptions

        ac = generate_app_context(region_code="th", seed=7, now_ms=1797100000000, anti_cluster=True)
        ac.server.risk_token = ac.algorithm.short_dfp_0 = "risk_th"
        ac.cookie.SPC_CLIENTID = "client_th"
        options = RegistrationOptions(
            mail_endpoint="http://mail.example.test/code",
            visit_homepage_after_login=True,
            homepage_daily_discover=True,
            solve_homepage_captcha=True,
            transport=TransportSettings(http_proxy="http://127.0.0.1:7890"),
        )

        def fake_register_account(ctx, output_dir=None):
            ctx.app.cookie.userid = "777888"
            ctx.app.cookie.username = "th_user_777"
            ctx.app.cookie.AC_CERT_D = "CERT_777"
            ctx.account.registered = True
            ctx.account.userid = 777888
            ctx.account.username = "th_user_777"
            ctx.account.complete = True
            return ctx

        with tempfile.TemporaryDirectory() as directory, \
                patch("account.auto_register.initialize_device") as init_dev, \
                patch("account.auto_register.register_account", side_effect=fake_register_account) as reg_acc, \
                patch("account.auto_register.save_context") as save_ctx:
            result = register_with_device(
                ac,
                email="th@example.test",
                mail_code="http://127.0.0.1:9999/code",
                password="Password123!",
                options=options,
                output_dir=Path(directory) / "accounts",
                context_dir=Path(directory) / "contexts",
            )
        init_dev.assert_called_once_with(ac)
        reg_acc.assert_called_once()
        save_ctx.assert_called_once()
        self.assertEqual(save_ctx.call_args.args[1], Path(directory) / "contexts" / "th_777888.json")
        self.assertTrue(result.account.complete)
        self.assertEqual(result.options.mail_endpoint, "http://127.0.0.1:9999/code")

        with patch("account.auto_register.initialize_device"), \
                patch("account.auto_register.register_account", side_effect=fake_register_account):
            default_res = register_with_device(
                ac,
                email="th2@example.test",
                mail_code="http://127.0.0.1:9999/code",
                password="Password123!",
                options=None,
            )
        self.assertEqual(default_res.options.transport.http_proxy, "http://127.0.0.1:7890")
        self.assertTrue(default_res.options.visit_homepage_after_login)

    def test_homepage_info_succeeds_without_preexisting_ac_cert_d(self):
        from account.endpoints.homepage_info import visit_homepage_info

        context = self.context("th")
        self.assertEqual(context.app.cookie.AC_CERT_D, "")
        r_acc = self.response({"userid": 1001, "username": "u_1001"})
        r_disc = self.response({"feeds": []})
        with patch("account.endpoints.homepage_info.request", side_effect=[r_acc, r_disc]) as http:
            res = visit_homepage_info(context)
        self.assertEqual(http.call_count, 2)
        self.assertEqual(res["ac_cert_d_len"], 0)
        self.assertFalse(res["account_captcha"]["triggered"])
        self.assertFalse(res["discover_captcha"]["triggered"])
        self.assertTrue(context.account.steps["homepage_info"]["ok"])
        self.assertFalse(context.account.steps["homepage_info"]["ac_cert_d"])

    def test_th_login_syncs_clientstats_and_set_user_info(self):
        import base64
        from contextlib import ExitStack
        from clients.tcp.commands import CMD_SET_USER_INFO, EXT_CMD_CLIENT_STATS

        for pn_token in ("", "feVbnbPISFmQ_njGYMeDHP:APA91bTestToken123"):
            with self.subTest(has_pn_token=bool(pn_token)):
                context = self.context("th")
                context.app.server.pn_token = pn_token
                site = context.app.region
                responses = [
                    self.response({"exist": False}),
                    self.response({"need_captcha": False}),
                    self.response({}),
                    self.response({"email_otp_token": "otp"}),
                    self.response({}),
                    self.response({}),
                    self.response({}),
                    self.response({"need_tos_consent": False}),
                    self.response({}),
                ]
                tcp_cmds = []
                cs_cmds = []

                def tcp_command(packet, identifier, cmd, **kwargs):
                    tcp_cmds.append(cmd)
                    raw_header, raw = frame.unpack_frame(packet)
                    self.assertEqual(header.parse(raw_header)["country_id"], "th")
                    fields = frame.parse_message(raw)
                    if cmd == 12:
                        res = frame.integer(6, 456) + frame.text(12, frame.text(15, "th_user"))
                    elif cmd == 13:
                        res = frame.text(15, "th_session")
                    else:
                        self.assertEqual(cmd, CMD_SET_USER_INFO)
                        self.assertEqual(frame.proto_text(fields, 1), identifier)
                        self.assertEqual(frame.proto_text(fields, 3), "TH")
                        self.assertEqual(frame.proto_text(fields, 5), "android_gcm")
                        self.assertEqual(fields[6], base64.b64decode(context.app.cookie.SPC_DID))
                        self.assertEqual(frame.proto_text(fields, 8), "th")
                        self.assertEqual(fields[13], pn_token.encode("utf-8"))
                        self.assertEqual(fields[17], 38712)
                        ext = frame.parse_message(fields[21])
                        self.assertEqual(ext[3], base64.b64decode(context.app.cookie.SPC_DID))
                        self.assertEqual(ext[9], 0)   # is_rooted=False
                        self.assertEqual(ext[10], 0)  # is_fingerprint_tempered=False
                        self.assertEqual(fields[26], b"")
                        res = frame.text(1, identifier) + frame.integer(2, 0)
                    return {"errcode": 0, "message": "", "fields": frame.parse_message(res)}

                def cs_command(packet, identifier, cmd, **kwargs):
                    cs_cmds.append(cmd)
                    self.assertEqual(cmd, EXT_CMD_CLIENT_STATS)
                    _, raw = frame.unpack_frame(packet)
                    outer = frame.parse_message(raw)
                    self.assertEqual(frame.proto_text(outer, 2), "client")
                    di = frame.parse_message(outer[3])
                    self.assertEqual(di[4], pn_token.encode("utf-8"))
                    resp = frame.text(1, identifier) + frame.integer(2, 0) + frame.text(4, "client")
                    return {"errcode": 0, "message": "", "fields": frame.parse_message(resp)}

                targets = [f"account.endpoints.{name}.request" for name in (
                    "check_email", "init_email", "send_email", "verify_email", "refresh",
                    "login_methods", "login_nonce", "check_terms", "enable_quick_login",
                )]
                with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                    for target in targets:
                        stack.enter_context(patch(target, side_effect=lambda *a, **kw: responses.pop(0)))
                    stack.enter_context(patch("builtins.input", return_value="123456"))
                    sess = stack.enter_context(patch("account.context.Session"))
                    sess.return_value.command.side_effect = tcp_command
                    cs_sess = stack.enter_context(patch("device.endpoints.clientstats.Session"))
                    cs_sess.return_value.command.side_effect = cs_command
                    with patch("account.persistence._push_to_redis"):
                        register_account(context, Path(directory))

                self.assertTrue(context.account.complete)
                self.assertEqual(cs_cmds, [EXT_CMD_CLIENT_STATS])
                self.assertTrue(context.account.steps["clientstats_login"]["ok"])
                if pn_token:
                    self.assertEqual(tcp_cmds, [12, 13, CMD_SET_USER_INFO])
                    self.assertTrue(context.account.steps["set_user_info"]["ok"])
                    self.assertTrue(context.app.server.pn_registered_user)
                else:
                    self.assertEqual(tcp_cmds, [12, 13])
                    self.assertNotIn("set_user_info", context.account.steps)
                    self.assertFalse(context.app.server.pn_registered_user)


if __name__ == "__main__":
    unittest.main()
