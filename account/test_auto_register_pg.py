import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from account.auto_register_pg import (
    JSONB_COLUMNS,
    STATUS_AVAILABLE,
    STATUS_CAPTCHA_REQUIRED,
    STATUS_IN_USE,
    STATUS_UNAVAILABLE,
    PgAccountStore,
    PgConfig,
    claim_available_account,
    derive_account_status,
    extract_account_record,
    import_account_directory,
    normalize_exit_ip,
    reassemble_app_context,
    register_batch_pg,
    register_with_device_pg,
    save_account_to_pg,
    update_account_cookie,
    update_account_jsonb,
    update_account_status,
)
from account.persistence import SavedAccount
from device.generated.generate_app_context import generate_app_context
from service.models.app.account.RegistrationBatchModel import RegistrationJob
from service.models.app.account.RegistrationContextModel import RegistrationContext
from service.models.app.account.RegistrationOptionsModel import RegistrationOptions
from service.models.app.device.AppContextModel import TransportSettings


class _FakeCursor:
    def __init__(self, row=None):
        self._row = row

    def fetchone(self):
        return self._row


class _FakeTransaction:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class _FakeConnection:
    def __init__(self, handler):
        self.handler = handler
        self.executed: list[tuple[str, object]] = []
        self.committed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def transaction(self):
        return _FakeTransaction()

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        return _FakeCursor(self.handler(sql, params))

    def commit(self):
        self.committed = True


class AutoRegisterPgTests(unittest.TestCase):
    def _build_registered_context(self, region_code: str = "th") -> RegistrationContext:
        ac = generate_app_context(region_code=region_code, seed=42)
        ac.tls_profile = "cronet_102"
        ac.tls_mode = "fixed"
        ac.tls_permute = False
        ac.server.risk_token = "risk_token_abc"
        ac.algorithm.short_dfp_0 = "risk_token_abc"
        ac.algorithm.request_count_7 = 5
        ac.cookie.SPC_CLIENTID = "client_id_xyz"
        ac.cookie.SPC_EC = "ec_val"
        ctx = RegistrationContext(
            app=ac,
            email="th.user@example.test",
            password="StrongPassword!1",
        )
        ctx.account.registered = True
        ctx.account.userid = 987654321
        ctx.account.username = "th_user_987"
        ctx.account.complete = True
        ctx.account.steps = {"register": {"ok": True}, "login": {"ok": True}}
        return ctx

    def test_pg_config_env_and_file_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                'PGHOST=10.0.0.2\nPGPORT=5433\nPGDATABASE=mydb\nPGUSER=myuser\nPGPASSWORD="secret_file"\n',
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"PGHOST": "10.0.0.9", "PGPASSWORD": ""}, clear=False):
                os.environ.pop("PGPASSWORD", None)
                cfg = PgConfig.from_env(env_file)
                self.assertEqual(cfg.host, "10.0.0.9")
                self.assertEqual(cfg.port, 5433)
                self.assertEqual(cfg.dbname, "mydb")
                self.assertEqual(cfg.user, "myuser")
                self.assertEqual(cfg.password, "secret_file")

            without_pwd = PgConfig(password="")
            with self.assertRaises(ValueError):
                without_pwd.connect_kwargs(require_password=True)

            dsn_cfg = PgConfig.from_dsn("postgresql://shopee:p%40ss%231@127.0.0.1:5432/shopee?sslmode=require")
            self.assertEqual(dsn_cfg.host, "127.0.0.1")
            self.assertEqual(dsn_cfg.port, 5432)
            self.assertEqual(dsn_cfg.dbname, "shopee")
            self.assertEqual(dsn_cfg.user, "shopee")
            self.assertEqual(dsn_cfg.password, "p@ss#1")
            self.assertEqual(dsn_cfg.sslmode, "require")

    def test_normalize_exit_ip_variants(self):
        self.assertEqual(normalize_exit_ip("203.0.113.5:8080"), "203.0.113.5")
        self.assertEqual(normalize_exit_ip("[2001:db8::1]"), "2001:db8::1")
        self.assertIsNone(normalize_exit_ip("overseas-proxy.vpsnb.net:10000"))
        self.assertIsNone(normalize_exit_ip(""))

        local_tr = TransportSettings(http_proxy="http://127.0.0.1:7890")
        self.assertIsNone(normalize_exit_ip(None, transport=local_tr, allow_proxy_host=True))
        pub_tr = TransportSettings(http_proxy="socks5h://45.12.34.56:10001")
        self.assertEqual(normalize_exit_ip(None, transport=pub_tr, allow_proxy_host=True), "45.12.34.56")

    def test_derive_account_status_cases(self):
        ctx = self._build_registered_context()
        self.assertEqual(derive_account_status(ctx), STATUS_AVAILABLE)

        ctx.account.steps["homepage_info"] = {"ok": True, "captcha_triggered": True, "captcha_solved": False}
        self.assertEqual(derive_account_status(ctx), STATUS_CAPTCHA_REQUIRED)

        ctx.account.steps["homepage_info"] = {"ok": True, "captcha_triggered": False, "captcha_solved": False}
        ctx.account.registration_uncertain = True
        self.assertEqual(derive_account_status(ctx), STATUS_UNAVAILABLE)

    def test_extract_record_and_reassemble_roundtrip(self):
        ctx = self._build_registered_context("th")
        ctx.app.transport = TransportSettings(http_proxy="socks5h://u:p@198.51.100.2:9000")
        record = extract_account_record(
            ctx,
            exit_ip="198.51.100.2",
            exit_region="th",
            strip_proxy_credentials=True,
        )
        self.assertEqual(record.userid, "987654321")
        self.assertEqual(record.app_version_3, ctx.app.region.app_version_name)
        self.assertEqual(record.sdk_version_1, ctx.app.region.sdk_version)
        self.assertEqual(record.package_name_19, "com.shopee.th")
        self.assertEqual(record.register_region, "TH")
        self.assertEqual(record.exit_region, "TH")
        self.assertEqual(record.exit_ip, "198.51.100.2")
        self.assertEqual(record.status, STATUS_AVAILABLE)
        self.assertEqual(record.cookie["userid"], "987654321")
        self.assertEqual(record.cookie["SPC_U"], "987654321")
        self.assertEqual(record.cookie["username"], "th_user_987")
        self.assertEqual(record.headers["af_ac_enc_sz_token"], "risk_token_abc")
        self.assertEqual(record.collect["signature_count"], 5)
        self.assertEqual(record.transport["tls_profile"], "cronet_102")
        self.assertEqual(record.transport["tls_mode"], "fixed")
        self.assertEqual(record.transport["tls_permute"], False)
        self.assertEqual(record.transport["http_proxy"], "socks5h://198.51.100.2:9000")

        for col in JSONB_COLUMNS:
            self.assertIsInstance(getattr(record, col), dict)

        row_dict = record.model_dump()
        restored = reassemble_app_context(row_dict)
        self.assertEqual(restored.cookie.userid, "987654321")
        self.assertEqual(restored.tls_profile, "cronet_102")
        self.assertEqual(restored.tls_mode, "fixed")
        self.assertEqual(restored.tls_permute, False)
        self.assertEqual(restored.server.risk_token, "risk_token_abc")

        # 测试 §10 部分列重装（无 fingerprint/config_plaintext/report_signature）
        partial_row = {
            "userid": record.userid,
            "region": record.region,
            "environment": record.environment,
            "algorithm": record.algorithm,
            "cookie": record.cookie,
            "headers": record.headers,
        }
        restored_partial = reassemble_app_context(partial_row)
        self.assertEqual(restored_partial.cookie.userid, "987654321")
        self.assertEqual(restored_partial.environment.hardware.model, ctx.app.environment.hardware.model)

    def test_saved_account_legacy_import_and_pg_store_operations(self):
        legacy_ac = generate_app_context(region_code="id", seed=7)
        legacy_ac.cookie.userid = "555666"
        legacy_ac.cookie.username = "legacy_id"
        saved = SavedAccount(
            cookies=legacy_ac.cookie,
            algorithm=legacy_ac.algorithm,
            email="legacy@example.test",
            password="pw",
        )
        rec = extract_account_record(saved.model_dump(mode="json"))
        self.assertEqual(rec.userid, "555666")
        self.assertEqual(rec.register_region, "ID")
        self.assertEqual(rec.package_name_19, "com.shopee.id")

        connections: list[_FakeConnection] = []
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)

        def fake_connect(*args, **kwargs):
            def handler(sql, params):
                if "SELECT id FROM account" in sql:
                    return None
                if sql.lstrip().startswith("INSERT INTO account") or sql.lstrip().startswith("UPDATE account\n    SET\n        userid"):
                    return {"id": 101, "userid": params["userid"], "status": params["status"], "created_at": now}
                if "FOR UPDATE SKIP LOCKED" in sql:
                    return {"id": 101, "userid": "555666", "status": STATUS_IN_USE, "region": rec.region}
                if sql.lstrip().startswith("UPDATE account SET"):
                    return {"id": 101}
                return None

            conn = _FakeConnection(handler)
            connections.append(conn)
            return conn

        store = PgAccountStore(PgConfig(password="test_pw"))
        with patch("account.auto_register_pg.psycopg.connect", side_effect=fake_connect):
            inserted = save_account_to_pg(saved.model_dump(mode="json"), store=store)
            self.assertEqual(inserted["id"], 101)
            self.assertEqual(inserted["userid"], "555666")
            insert_params = connections[-1].executed[0][1]
            for col in JSONB_COLUMNS:
                self.assertEqual(type(insert_params[col]).__name__, "Jsonb")

            # 测试 upsert=True 已存在同 userid 时触发 UPDATE
            def fake_connect_upsert(*args, **kwargs):
                def handler(sql, params):
                    if "SELECT id FROM account" in sql:
                        return {"id": 88}
                    if "UPDATE account" in sql:
                        return {"id": 88, "userid": params["userid"], "status": params["status"], "created_at": now}
                    return None
                conn = _FakeConnection(handler)
                connections.append(conn)
                return conn

            with patch("account.auto_register_pg.psycopg.connect", side_effect=fake_connect_upsert):
                updated = save_account_to_pg(saved.model_dump(mode="json"), store=store, upsert=True)
            self.assertEqual(updated["id"], 88)
            self.assertEqual(connections[-1].executed[1][1]["id"], 88)

            claimed = claim_available_account("id", store=store)
            self.assertIsNotNone(claimed)
            self.assertEqual(claimed["status"], STATUS_IN_USE)

            self.assertTrue(update_account_status(101, STATUS_CAPTCHA_REQUIRED, store=store))
            self.assertTrue(update_account_cookie(101, {"userid": "555666", "SPC_EC": "new"}, store=store))
            self.assertTrue(update_account_jsonb(101, "headers", {"x_csrftoken": "abc"}, store=store))

            with self.assertRaises(ValueError):
                update_account_jsonb(101, "password", {"bad": 1}, store=store)

        with tempfile.TemporaryDirectory() as tmp:
            sub = Path(tmp) / "th"
            sub.mkdir()
            th_ac = generate_app_context(region_code="th", seed=9)
            th_ac.cookie.userid = "777888"
            (sub / "th_acc.json").write_text(
                json.dumps(SavedAccount(cookies=th_ac.cookie, algorithm=th_ac.algorithm).model_dump()),
                encoding="utf-8",
            )
            (sub / "unconfirmed_skip.json").write_text(
                json.dumps(SavedAccount(cookies=th_ac.cookie.model_copy(update={"userid": "0"}), algorithm=th_ac.algorithm).model_dump()),
                encoding="utf-8",
            )
            with patch("account.auto_register_pg.psycopg.connect", side_effect=fake_connect):
                migrated = import_account_directory(Path(tmp), store=store)
            self.assertEqual(len(migrated), 2)
            self.assertTrue(migrated[0]["ok"])
            self.assertEqual(migrated[0]["userid"], "777888")
            self.assertTrue(migrated[1].get("skipped"))

    def test_register_with_device_and_batch_pg_no_file_drop(self):
        saved_records: list[dict] = []
        now = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)

        class _FakeStore:
            def insert_account(self, record, *, upsert=False):
                saved_records.append(record.model_dump())
                return {
                    "id": len(saved_records),
                    "userid": record.userid,
                    "status": record.status,
                    "created_at": now,
                }

        def fake_register(context, output_dir=None):
            self.assertIsNone(output_dir)
            context.account.registered = True
            context.account.userid = 10000 + len(saved_records)
            context.account.username = f"user_{len(saved_records)}"
            context.account.complete = True
            context.account.steps["login"] = {"ok": True}
            return context

        fake_store = _FakeStore()
        ac = generate_app_context(region_code="id", seed=1)
        opts = RegistrationOptions(transport=TransportSettings(http_proxy="http://127.0.0.1:7890"))
        with patch("account.auto_register_pg.initialize_device"), \
             patch("account.auto_register_pg.register_account", side_effect=fake_register), \
             patch("account.main.save_account") as mock_save_file, \
             patch("account.auto_register_pg.release_context_lock") as mock_release:
            ctx = register_with_device_pg(
                ac,
                email="one@example.test",
                mail_code="http://mail.test/code",
                password="pw!",
                options=opts,
                store=fake_store,
                exit_ip="203.0.113.10",
                exit_region="id",
            )
        mock_save_file.assert_not_called()
        mock_release.assert_called_once()

        # 未注入 PGPASSWORD 时应在发起网络注册前立即报错，不浪费代理与邮箱
        ac_nopw = generate_app_context(region_code="id", seed=3)
        with patch.dict(os.environ, {}, clear=False), \
             patch("account.auto_register_pg.initialize_device") as mock_init_nopw:
            os.environ.pop("PGPASSWORD", None)
            with self.assertRaises(ValueError):
                register_with_device_pg(
                    ac_nopw,
                    email="nopw@example.test",
                    mail_code="http://mail.test/code",
                    password="pw!",
                    options=opts,
                    db_config=PgConfig(password=""),
                )
        mock_init_nopw.assert_not_called()
        self.assertEqual(ctx.account.steps["pg_save"]["id"], 1)
        self.assertEqual(saved_records[0]["exit_ip"], "203.0.113.10")

        jobs = [
            RegistrationJob(email="a@example.test", mail_code="http://m/a", password="pw", region_code="th"),
            RegistrationJob(email="b@example.test", mail_code="http://m/b", password="pw", region_code="tw"),
        ]
        with patch("account.auto_register_pg.initialize_device"), \
             patch("account.auto_register_pg.register_account", side_effect=fake_register):
            batch_results = register_batch_pg(jobs, options=opts, max_workers=2, store=fake_store)
        self.assertEqual(len(batch_results), 2)
        self.assertTrue(all(res.account_id is not None for res in batch_results))
        self.assertEqual([r.email for r in batch_results], ["a@example.test", "b@example.test"])

        # 测试 registration_uncertain 异常时不丢记录且不吞掉原异常
        def uncertain_register(context, output_dir=None):
            context.account.registration_uncertain = True
            raise RuntimeError("tcp dropped after submit")

        ac_u = generate_app_context(region_code="id", seed=2)
        with patch("account.auto_register_pg.initialize_device"), \
             patch("account.auto_register_pg.register_account", side_effect=uncertain_register):
            with self.assertRaises(RuntimeError):
                register_with_device_pg(
                    ac_u,
                    email="uncertain@example.test",
                    mail_code="http://mail.test/code",
                    password="pw!",
                    options=opts,
                    store=fake_store,
                    save_on_uncertain=True,
                )
        self.assertEqual(saved_records[-1]["userid"], "uncertain:uncertain@example.test")
        self.assertEqual(saved_records[-1]["status"], STATUS_UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
