"""查活只验证授权和邮件接口，不获取验证码或邮件正文。"""
import requests
import imaplib
import ssl
import history


class MailError(Exception):
    def __init__(self, message, status=502, retry_after=0, auth_failed=False):
        super().__init__(message)
        self.status, self.retry_after, self.auth_failed = status, retry_after, auth_failed


def request_json(method, url, **kwargs):
    try:
        response = requests.request(method, url, timeout=(5, 20), allow_redirects=False, **kwargs)
        if response.status_code == 429:
            retry = response.headers.get("Retry-After", "60")
            seconds = min(86400, max(15, int(retry))) if retry.isdigit() else 60
            raise MailError("微软接口限流，请稍后重试", 429, seconds)
        data = response.json()
    except (requests.RequestException, ValueError):
        raise MailError("微软接口暂时不可用，请稍后重试") from None
    if not isinstance(data, dict):
        raise MailError("微软接口返回了未知格式")
    if not 200 <= response.status_code < 300:
        description = str(data.get("error_description", "")).lower()
        if data.get("error") in ("invalid_scope", "consent_required") or 'scopes requested are unauthorized' in description:
            raise MailError("当前应用未获所请求的邮件权限，请核对已有授权", 409)
        auth = data.get("error") in ("invalid_grant", "interaction_required", "consent_required")
        auth = auth or (url.startswith("https://graph.microsoft.com/") and response.status_code in (401, 403))
        if auth:
            raise MailError("授权失效或缺少读信权限，请重新授权邮箱", 409, auth_failed=True)
        reason = data.get("error")
        if isinstance(reason, str) and reason in ("invalid_client", "invalid_scope", "unauthorized_client"):
            raise MailError(f"微软授权配置错误（{reason}），请检查客户端 ID 和授权范围")
        raise MailError("微软接口请求失败，请检查客户端 ID 和授权配置")
    return data


def refresh_access(client_id, refresh_token):
    data = request_json("POST", "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
                        data={"client_id": client_id, "refresh_token": refresh_token,
                              "grant_type": "refresh_token"})
    if not data.get("access_token"):
        raise MailError("微软未返回访问令牌")
    return data["access_token"], data.get("refresh_token"), data.get("scope", "")


def check_access(access_token):
    data = request_json("GET", "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages",
                        headers={"Authorization": f"Bearer {access_token}"},
                        params={"$top": 1, "$select": "id"})
    if not isinstance(data.get("value"), list):
        raise MailError("邮件接口未返回预期结果")


def inspect_mailbox(access_token, address, scopes, scan_history=False):
    result = {'platforms': [], 'complete': True}
    if 'IMAP.AccessAsUser.All' not in scopes:
        if 'outlook.office.com/' in scopes:
            raise MailError('现有授权缺少 IMAP 读信权限', 409)
        check_access(access_token)
        if scan_history:
            try:
                result = history.scan_graph(access_token, request_json)
            except MailError:
                result = {'platforms': [], 'complete': False}
        return result
    try:
        with imaplib.IMAP4_SSL('outlook.office365.com', 993, ssl_context=ssl.create_default_context(), timeout=20) as client:
            auth = ('user=' + address + '\x01auth=Bearer ' + access_token + '\x01\x01').encode()
            try:
                client.authenticate('XOAUTH2', lambda challenge: b'' if challenge else auth)
            except imaplib.IMAP4.error:
                raise MailError('IMAP 授权认证失败', 409, auth_failed=True) from None
            typ, _ = client.select('INBOX', readonly=True)
            if typ != 'OK':
                raise MailError('收件箱当前不可访问')
            if scan_history:
                try:
                    result = history.scan_imap(client)
                except (OSError, imaplib.IMAP4.error):
                    result = {'platforms': [], 'complete': False}
            return result
    except MailError:
        raise
    except (OSError, imaplib.IMAP4.error):
        raise MailError('邮件服务器暂时不可用，请稍后重试') from None
