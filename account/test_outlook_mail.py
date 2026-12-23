import unittest
from unittest.mock import patch

import requests

from account.mail.platform import make_platform


def _json_response(payload: dict, status: int = 200) -> requests.Response:
    import json

    resp = requests.Response()
    resp.status_code = status
    resp._content = json.dumps(payload).encode("utf-8")
    return resp


class OutlookMailTests(unittest.TestCase):
    def test_parses_four_part_line_and_extracts_shopee_code(self):
        line = "OdetteHalcyon5140@outlook.com----en670985----cid-123----rt-456"
        platform = make_platform("outlook", line)
        oauth_resp = _json_response({"access_token": "tok-1", "expires_in": 3600, "refresh_token": "rt-new"})
        inbox_resp = _json_response({
            "value": [
                {
                    "Id": "m-old-tiktok",
                    "Subject": "999999 is your TikTok verification code",
                    "From": {"EmailAddress": {"Address": "noreply@account.tiktok.com"}},
                    "ToRecipients": [{"EmailAddress": {"Address": "OdetteHalcyon5140@outlook.com"}}],
                    "CcRecipients": [],
                    "ReceivedDateTime": "2026-12-13T03:00:00Z",
                    "BodyPreview": "Your verification code is 999999",
                    "Body": {"ContentType": "Text", "Content": "999999"},
                },
                {
                    "Id": "m-shopee",
                    "Subject": "Shopee Email Verification",
                    "From": {"EmailAddress": {"Address": "no-reply@shopee.tw"}},
                    "ToRecipients": [{"EmailAddress": {"Address": "odettehalcyon5140@outlook.com"}}],
                    "CcRecipients": [],
                    "ReceivedDateTime": "2026-12-13T03:50:00Z",
                    "BodyPreview": "Your OTP is 482913",
                    "Body": {"ContentType": "HTML", "Content": "<p style='color:#123456'>OTP: <b>482913</b></p>"},
                },
            ]
        })
        empty_resp = _json_response({"value": []})

        with patch.object(requests.Session, "post", return_value=oauth_resp), \
                patch.object(requests.Session, "get", side_effect=[inbox_resp, empty_resp]):
            mail = platform.latest("OdetteHalcyon5140@outlook.com")

        self.assertTrue(mail["ready"])
        self.assertEqual(mail["code"], "482913")
        self.assertEqual(platform.refresh_token, "rt-new")

    def test_invalid_grant_is_non_retryable_and_rest_403_falls_back_to_graph(self):
        from account.errors import RegistrationError

        line = "a@outlook.com----pw----cid-123----rt-old"
        platform = make_platform("outlook", line)
        bad_oauth = _json_response({"error": "invalid_grant", "error_description": "AADSTS70000: expired"}, status=400)
        with patch.object(requests.Session, "post", return_value=bad_oauth) as mock_post:
            with self.assertRaises(RegistrationError) as ctx:
                platform.latest("a@outlook.com")
        self.assertIn("invalid_grant", ctx.exception.detail)
        # 非重试错误，只发 1 次授权请求，不会退避睡眠 3 次
        self.assertEqual(mock_post.call_count, 1)

        # REST v2 返回 403 时自动降级到 Graph v1.0 并成功解析验证码
        ok_oauth = _json_response({"access_token": "tok-rest", "expires_in": 3600})
        ok_graph_oauth = _json_response({"access_token": "tok-graph", "expires_in": 3600})
        rest_403 = _json_response({"error": {"code": "ErrorAccessDenied"}}, status=403)
        graph_inbox = _json_response({
            "value": [{
                "id": "g-1",
                "subject": "Shopee: OTP 739104",
                "from": {"emailAddress": {"address": "no-reply@mail.shopee.co.th"}},
                "toRecipients": [{"emailAddress": {"address": "a@outlook.com"}}],
                "ccRecipients": [],
                "receivedDateTime": "2026-12-16T06:00:00Z",
                "bodyPreview": "Your OTP is 739104",
                "body": {"contentType": "Text", "content": "739104"},
            }]
        })
        graph_junk = _json_response({"value": []})
        with patch.object(requests.Session, "post", side_effect=[ok_oauth, ok_graph_oauth]), \
                patch.object(requests.Session, "get", side_effect=[rest_403, graph_inbox, graph_junk]):
            mail = platform.latest("a@outlook.com")
        self.assertTrue(mail["ready"])
        self.assertEqual(mail["code"], "739104")


if __name__ == "__main__":
    unittest.main()
