"""接码平台：一个平台 = 一条查询地址 + 一套取码规则。

和 captcha.py 区分：captcha.py 是人机滑块，这里负责收 6 位验证码（邮箱/短信）。

不写代码就能适配一个平台——三件事都可配：

    1. 鉴权放哪：token_in = 'param'（?token=xxx）/ 'header'（Authorization）/ 'path'（URL 里的 {token}）
    2. 额外请求头：headers = {'X-App-Id': '...', 'Authorization': 'Bearer ...'}
    3. 取码字段：code_field / time_field

    # query 里放 key
    make_platform('json', 'https://api.example.com/code', 'SECRET',
                  token_in='param', token_name='key')

    # 请求头带 Bearer
    make_platform('json', 'https://api.example.com/code', 'SECRET',
                  token_in='header', token_name='Authorization', token_prefix='Bearer ')

    # 直接拼在 URL 路径里
    make_platform('json', 'https://api.example.com/code/{token}', 'SECRET', token_in='path')

响应解析确实和平台差太远时，再继承 CodePlatform 覆盖 parse()，然后在 PLATFORMS 登记。
"""
import base64
import email as email_stdlib
from email.header import decode_header
import html
import imaplib
import json
import math
import re
import time
from datetime import datetime
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import quote

import requests
from loguru import logger

from account.mail.network import requests_proxies
from logs.trace import trace

from account.errors import RegistrationError

DEFAULT_PLATFORM = 'lambda'

# token_in 的三种放法；空串表示这个接口不需要 token
TOKEN_PLACEMENTS = ('param', 'header', 'path', '')


def _six_digits(value, payload):
    """统一成 6 位数字字符串；平台返回 int 或带前导零的字符串都能用。"""
    if isinstance(value, int) and 0 <= value <= 999999:
        value = str(value).zfill(6)
    if not isinstance(value, str) or re.fullmatch(r'[0-9]{6}', value) is None:
        raise RegistrationError('mail', '接码接口的 code 不是6位验证码', payload)
    return value


def _received_at(stamp):
    """平台给的时间戳转成带时区的时间；缺时间时用当前时间。"""
    return _as_datetime(stamp) or datetime.now().astimezone()


def _as_datetime(value):
    """时间字段可能是秒/毫秒数字，也可能是 ISO 或 'YYYY-MM-DD HH:MM:SS' 文本。"""
    if value in (None, ''):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000 if value > 1e11 else value
        return datetime.fromtimestamp(seconds).astimezone()
    text = str(value).strip().replace('Z', '+00:00')
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.astimezone()


class CodePlatform:
    """接码平台基类：发一次请求 → 解析出验证码；等待、重试、去重都在这。

    子类通常只需要覆盖 parse()；请求怎么发由下面这些参数决定。
    """

    name = 'base'
    # 这两类属于"可以再试一次"；其它错误（收件人不匹配、格式不对）重试也没用
    retryable = ('接码接口连接失败', '接码接口 HTTP')

    def __init__(self, endpoint, token='', *, timeout=120, interval=2, proxy='',
                 http_timeout=20, attempts=3, pause=4.0,
                 method='GET', email_param='email',
                 token_in='param', token_name='', token_prefix='',
                 headers=None, static_params=None):
        self.endpoint = endpoint
        self.token = token
        self.timeout = timeout          # 等一封新验证码的总秒数
        self.interval = interval        # 轮询间隔
        self.proxy = proxy              # 与 HTTP 前置共用同一份出口
        self.http_timeout = http_timeout
        self.attempts = attempts        # 连接类故障的重试次数
        self.pause = pause
        self.method = (method or 'GET').upper()
        self.email_param = email_param  # 邮箱放哪个字段；空串表示不放
        self.token_in = token_in        # 'param' / 'header' / 'path' / ''
        self.token_name = token_name    # query 参数名或请求头名
        self.token_prefix = token_prefix  # 头值前缀，如 'Bearer '
        self.headers = dict(headers or {})
        self.static_params = dict(static_params or {})

    def __repr__(self):
        if not self.token:
            where = '无需 token'
        elif self.token_in == 'header':
            where = 'header:%s' % (self.token_name or 'Authorization')
        elif self.token_in == 'path':
            where = 'URL 路径'
        elif self.token_in == 'param':
            where = 'query:%s' % (self.token_name or 'token')
        else:
            where = '不放 token'
        return '<%s %s %s token=%s>' % (type(self).__name__, self.method,
                                        self.endpoint or '(未配置)', where)

    # ---- 对外 ----
    def latest(self, email):
        """读一次该邮箱最新验证码；没收到新邮件时 ready=False。"""
        for attempt in range(1, self.attempts + 1):
            try:
                return self.parse(self.query(email), email)
            except RegistrationError as error:
                if attempt >= self.attempts or not error.detail.startswith(self.retryable):
                    raise
                logger.warning('[读取邮箱] 第{}/{}次失败 | {} | {}秒后重试',
                               attempt, self.attempts, error.detail, self.pause)
                time.sleep(self.pause)

    def wait(self, email, baseline=None):
        """轮询到一封比 baseline 新的验证码，返回 6 位字符串。

        只和 baseline 自己比（marker + 它的时间），不拿本机时钟判断新旧：
        接码平台返回的时间时区不一定和本机一致，用墙钟会把刚到的新邮件误判成旧的。
        """
        deadline = time.monotonic() + self.timeout
        marker = (baseline or {}).get('marker')
        base_time = (baseline or {}).get('received_at')
        while time.monotonic() < deadline:
            mail = self.latest(email)
            if mail['ready'] and mail['marker'] != marker:
                if base_time is None or mail['received_at'] >= base_time:
                    return mail['code']
            time.sleep(min(self.interval, max(0, deadline - time.monotonic())))
        raise RegistrationError('mail', '等待验证码邮件超时',
                                {'email': email, 'timeout': self.timeout})

    # ---- 发请求 ----
    def build_request(self, email):
        """按配置把邮箱与 token 放到 URL / query / 请求头，返回 (url, params, headers)。

        endpoint 里可以写 {token} 和 {email}，需要直接拼进路径时用；
        token_in='path' 就靠这个占位符。
        """
        if self.token_in not in TOKEN_PLACEMENTS:
            raise ValueError('token_in 只能是 %s，收到 %r'
                             % ('/'.join(repr(v) for v in TOKEN_PLACEMENTS), self.token_in))
        filled = {'token': quote(self.token or '', safe=''), 'email': quote(email, safe='@')}
        url = (self.endpoint.format(**filled)
               if '{token}' in self.endpoint or '{email}' in self.endpoint else self.endpoint)
        params = dict(self.static_params)
        headers = dict(self.headers)
        if self.email_param:
            params[self.email_param] = email
        if self.token and self.token_in == 'param':
            params[self.token_name or 'token'] = self.token
        if self.token and self.token_in == 'header':
            headers[self.token_name or 'Authorization'] = self.token_prefix + self.token
        return url, params, headers

    def query(self, email):
        """发一次请求，返回解析后的 JSON 对象。"""
        if not self.endpoint:
            raise RegistrationError('mail', '没有提供接码接口地址', {'platform': self.name})
        url, params, headers = self.build_request(email)
        common = {'timeout': self.http_timeout, 'allow_redirects': False,
                  'proxies': requests_proxies(self.proxy)}
        try:
            if self.method == 'POST':
                response = requests.post(url, json=params or None,
                                         headers=headers or None, **common)
            else:
                response = requests.get(url, params=params or None,
                                        headers=headers or None, **common)
        except requests.RequestException as error:
            raise RegistrationError('mail', '接码接口连接失败',
                                    {'error': type(error).__name__}) from None
        trace(f"[mail] HTTP {response.status_code} {url}")
        trace(f"[mail] response: {response.text[:8000]}")
        if response.status_code != 200:
            raise RegistrationError('mail', '接码接口 HTTP %s' % response.status_code,
                                    {'body': response.text[:200]})
        try:
            payload = response.json()
        except ValueError:
            raise RegistrationError('mail', '接码接口返回不是 JSON',
                                    {'body': response.text[:200]}) from None
        if not isinstance(payload, dict):
            raise RegistrationError('mail', '接码接口返回类型不是对象',
                                    {'body': str(payload)[:200]})
        return payload

    # ---- 解析 ----
    def parse(self, payload, email):
        """响应 JSON → {'ready', 'code', 'received_at', 'marker'}；子类实现。"""
        raise NotImplementedError('接码平台 %s 没有实现 parse()' % self.name)


class LambdaCode(CodePlatform):
    """当前在用的接码服务：返回 {code, email_to, email_from, subject, s3_time}。

    会校验收件人就是本轮邮箱、并且邮件确实来自 Shopee，避免拿到别的信。
    请求形态沿用默认值：GET + query 里带 email 和 token。
    """

    name = 'lambda'

    def parse(self, payload, email):
        if payload.get('code') in (None, ''):
            return {'ready': False, 'raw': payload}
        if parseaddr(str(payload.get('email_to', '')))[1].casefold() != email.casefold():
            raise RegistrationError('mail', '接码接口的收件人与本轮邮箱不匹配', payload)
        if 'shopee' not in (str(payload.get('email_from', '')) + ' '
                            + str(payload.get('subject', ''))).lower():
            raise RegistrationError('mail', '邮件不是预期的 Shopee 验证邮件', payload)
        code = _six_digits(payload['code'], payload)
        stamp = payload.get('s3_time')
        return {'ready': True, 'code': code, 'received_at': _received_at(stamp),
                'marker': '%s%s' % (stamp or '', code)}


class BillionVipCode(CodePlatform):
    """mail.billionvip.com 共享邮箱：GET 收件列表，从最新一封里取 6 位验证码。

    请求形态（和平台示例一致，不需要额外配置）：
        GET https://mail.billionvip.com/api/allEmail/list
        Authorization: <token>            # 请求头里放原始 token，没有 Bearer 前缀
        ?accountEmail=<本轮邮箱地址>

    响应是邮件列表（可能包在 data / list / records / items / rows 里）。
    取码顺序：记录里现成的 code 类字段 → 标题/正文里的 6 位数字。
    共享邮箱里混着别的平台的邮件（真实响应里就有 TikTok），所以默认只认
    发件人地址/显示名/标题里含 'shopee' 的那封；sender_filter='' 表示不过滤。
    """

    name = 'billionvip'
    LIST_KEYS = ('data', 'result', 'list', 'records', 'items', 'rows')
    TIME_KEYS = ('createTime', 'createdAt', 'sendTime', 'receivedAt', 'date', 'time')
    # 发件人：真实响应里的 sendEmail（地址）+ name（显示名）
    FROM_KEYS = ('sendEmail', 'from', 'fromEmail', 'fromAddress', 'sender', 'name')
    SUBJECT_KEYS = ('subject', 'title')
    # 正文：真实响应里的 listText 是纯文本摘要
    BODY_KEYS = ('listText', 'content', 'body', 'html', 'text', 'plainText')
    CODE_KEYS = ('code', 'verifyCode', 'verificationCode', 'vcode')

    def __init__(self, endpoint, token='', *, code_pattern=r'(?<!\d)(\d{6})(?!\d)',
                 sender_filter='shopee', **kwargs):
        # 这个平台的请求形态是固定的；调用方仍可用参数覆盖
        kwargs.setdefault('token_in', 'header')
        kwargs.setdefault('token_name', 'Authorization')
        kwargs.setdefault('email_param', 'accountEmail')
        super().__init__(endpoint, token, **kwargs)
        self.code_pattern = code_pattern
        # 只看这个来源发来的邮件（发件人地址 / 显示名 / 标题里含这个子串）；
        # 传空串表示不过滤。真实响应里 TikTok 和 Shopee 的邮件混在同一个列表。
        self.sender_filter = (sender_filter or '').strip().lower()

    # ---- 解析 ----
    def parse(self, payload, email):
        messages = self._messages(payload)
        if not messages:
            return {'ready': False, 'raw': payload}
        if self.sender_filter:
            matched = [m for m in messages if self._matches_sender(m)]
            if not matched:
                return {'ready': False, 'raw': payload}
            messages = matched
        latest = messages[0]
        for candidate in messages[1:]:
            if self._time_value(candidate) >= self._time_value(latest):
                latest = candidate
        code = self._code(latest)
        if code is None:
            return {'ready': False, 'raw': payload}
        stamp = self._time_value(latest)
        raw_time = self._first(latest, self.TIME_KEYS)
        received = _as_datetime(raw_time) or datetime.now().astimezone()
        return {'ready': True, 'code': code, 'received_at': received,
                'marker': '%s%s' % (stamp or '', code)}

    def _messages(self, payload, depth=0):
        """把响应的各种外壳剥掉，拿到邮件记录列表。"""
        if depth > 3 or not isinstance(payload, dict):
            return []
        for key in self.LIST_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
            if isinstance(value, dict):
                found = self._messages(value, depth + 1)
                if found:
                    return found
        if depth == 0:
            # 结构对不上时给一条线索：DEBUG 级别，轮询时不会刷屏
            logger.debug('[接码] 响应里没找到邮件列表 | 顶层键={}', sorted(payload))
        return []

    def _matches_sender(self, message):
        """发件人地址、显示名或标题里含 sender_filter 就算命中。"""
        parts = [str(message.get(key, '')) for key in self.FROM_KEYS + self.SUBJECT_KEYS]
        return self.sender_filter in ' '.join(parts).lower()

    def _time_value(self, message):
        parsed = _as_datetime(self._first(message, self.TIME_KEYS))
        return parsed.timestamp() if parsed is not None else 0.0

    def _code(self, message):
        for key in self.CODE_KEYS:
            value = message.get(key)
            if value not in (None, ''):
                try:
                    return _six_digits(value, message)
                except RegistrationError:
                    continue
        text = '\n'.join(str(message.get(k, '')) for k in self.SUBJECT_KEYS + self.BODY_KEYS)
        found = re.search(self.code_pattern, text)
        return found.group(1) if found else None

    @staticmethod
    def _first(message, keys):
        for key in keys:
            if message.get(key) not in (None, ''):
                return message[key]
        return None


class JsonCode(CodePlatform):
    """通用 JSON 平台：只按字段名取码，不校验来信来源。

    适用于"换个链接就能用"的接口；字段名不一样就传 code_field / time_field，
    鉴权位置用 token_in / token_name / token_prefix / headers 调。
    """

    name = 'json'

    def __init__(self, endpoint, token='', *, code_field='code',
                 time_field='s3_time', **kwargs):
        super().__init__(endpoint, token, **kwargs)
        self.code_field = code_field
        self.time_field = time_field

    def parse(self, payload, email):
        raw = payload.get(self.code_field)
        if raw in (None, ''):
            return {'ready': False, 'raw': payload}
        code = _six_digits(raw, payload)
        stamp = payload.get(self.time_field)
        return {'ready': True, 'code': code, 'received_at': _received_at(stamp),
                'marker': '%s%s' % (stamp or '', code)}


class RegexCode(CodePlatform):
    """完整接码地址 → 正则取码。

    地址可以是 UUID 路径，不要求带 email/token；请求原样发出，不追加参数。
    响应既可以是 JSON（优先找 code 类字段），也可以是纯文本，最后统一在
    响应文本里匹配固定格式的 6 位验证码。
    """

    name = 'regex'
    CODE_KEYS = ('code', 'verifyCode', 'verificationCode', 'vcode', 'otp', 'otpCode')

    def __init__(self, endpoint, token='', *, code_pattern=r'(?<!\d)(\d{6})(?!\d)', **kwargs):
        kwargs.setdefault('email_param', '')
        kwargs.setdefault('token_in', '')
        super().__init__(endpoint, token, **kwargs)
        self.code_pattern = code_pattern

    def query(self, email):
        if not self.endpoint:
            raise RegistrationError('mail', '没有提供接码接口地址', {'platform': self.name})
        url, params, headers = self.build_request(email)
        common = {'timeout': self.http_timeout, 'allow_redirects': False,
                  'proxies': requests_proxies(self.proxy)}
        try:
            if self.method == 'POST':
                response = requests.post(url, json=params or None, headers=headers or None, **common)
            else:
                response = requests.get(url, params=params or None, headers=headers or None, **common)
        except requests.RequestException as error:
            raise RegistrationError('mail', '接码接口连接失败',
                                    {'error': type(error).__name__}) from None
        trace(f"[mail] HTTP {response.status_code} {url}")
        trace(f"[mail] response: {response.text[:8000]}")
        if response.status_code != 200:
            raise RegistrationError('mail', '接码接口 HTTP %s' % response.status_code,
                                    {'body': response.text[:200]})
        return {'__text__': response.text}

    def parse(self, payload, email):
        text = payload.get('__text__', '')
        code = None
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if data is not None:
            code = self._key_code(data)
            if code is None:
                text = json.dumps(data, ensure_ascii=False)
        if code is None:
            matches = re.findall(self.code_pattern, text)
            if matches:
                code = matches[-1]
        if code is None:
            trace('[mail] regex parsed: no code')
            return {'ready': False, 'raw': text[:200]}
        trace(f'[mail] regex parsed: code={code}')
        return {'ready': True, 'code': code, 'received_at': datetime.now().astimezone(),
                'marker': code}

    def _key_code(self, node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in self.CODE_KEYS and value not in (None, ''):
                    try:
                        return _six_digits(value, node)
                    except RegistrationError:
                        pass
            for value in node.values():
                found = self._key_code(value)
                if found:
                    return found
        elif isinstance(node, list):
            for item in reversed(node):
                found = self._key_code(item)
                if found:
                    return found
        return None


class OutlookOAuthCode(CodePlatform):
    """Outlook OAuth2 邮箱（email----password----client_id----refresh_token）：通过 Outlook REST API 收取 6 位验证码。"""

    name = 'outlook'
    retryable = ('Outlook 授权连接失败', 'Outlook 授权 HTTP', 'Outlook 收信连接失败', 'Outlook 收信 HTTP')

    def __init__(self, endpoint='', token='', *, client_id='', refresh_token='',
                 code_pattern=r'(?<![0-9#])(\d{6})(?![0-9])', sender_filter='shopee',
                 use_proxy=False, **kwargs):
        super().__init__(endpoint, token, **kwargs)
        parsed_client_id, parsed_refresh_token = self._parse_credentials(
            endpoint, token, client_id, refresh_token
        )
        self.client_id = parsed_client_id
        self.refresh_token = parsed_refresh_token
        self.code_pattern = code_pattern
        self.sender_filter = (sender_filter or '').strip().lower()
        self.use_proxy = bool(use_proxy)
        self._access_token = ''
        self._expires_at = 0.0

    @staticmethod
    def _parse_credentials(endpoint, token, client_id, refresh_token):
        if client_id and refresh_token:
            return str(client_id).strip(), str(refresh_token).strip()
        raw = str(endpoint or token or '').strip()
        parts = [part.strip() for part in raw.split('----')]
        if len(parts) == 4:
            return parts[2], parts[3]
        if len(parts) == 2:
            return parts[0], parts[1]
        raise ValueError('Outlook 邮箱配置需包含 client_id 与 refresh_token（支持 email----password----client_id----refresh_token）')

    def _session_proxies(self):
        return requests_proxies(self.proxy) if self.use_proxy else None

    def _get_access_token(self, scope: str = ''):
        cache_key = scope or '_default'
        if not hasattr(self, '_token_cache'):
            self._token_cache = {}
        if cache_key == '_default' and self._access_token and time.monotonic() < self._expires_at:
            return self._access_token
        cached = self._token_cache.get(cache_key)
        if cached and time.monotonic() < cached[1]:
            return cached[0]
        form = {
            'client_id': self.client_id,
            'refresh_token': self.refresh_token,
            'grant_type': 'refresh_token',
        }
        if scope:
            form['scope'] = scope
        try:
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(
                    'https://login.microsoftonline.com/common/oauth2/v2.0/token',
                    data=form,
                    timeout=self.http_timeout,
                    allow_redirects=False,
                    proxies=self._session_proxies(),
                )
        except requests.RequestException as error:
            raise RegistrationError('mail', 'Outlook 授权连接失败',
                                    {'error': type(error).__name__}) from None
        if response.status_code != 200:
            body_preview = (response.text or '')[:400]
            if 'invalid_grant' in body_preview or 'AADSTS' in body_preview:
                raise RegistrationError('mail', 'Outlook 授权已失效(invalid_grant)',
                                        {'status': response.status_code, 'body': body_preview[:200]})
            raise RegistrationError('mail', 'Outlook 授权 HTTP %s' % response.status_code,
                                    {'body': body_preview[:200]})
        try:
            payload = response.json()
            access_token = payload['access_token']
            lifetime = float(payload['expires_in'])
            rotated = payload.get('refresh_token') or self.refresh_token
            if not isinstance(access_token, str) or not access_token or not math.isfinite(lifetime):
                raise ValueError('invalid token')
        except (ValueError, TypeError, KeyError):
            raise RegistrationError('mail', 'Outlook 授权响应无效',
                                    {'body': response.text[:200]}) from None
        self.refresh_token = str(rotated)
        exp = time.monotonic() + max(0.0, lifetime - 60.0)
        self._token_cache[cache_key] = (access_token, exp)
        if cache_key == '_default':
            self._access_token = access_token
            self._expires_at = exp
        return access_token

    @staticmethod
    def _normalize_graph_row(row: dict, folder: str) -> dict:
        from_obj = row.get('from') or {}
        if 'emailAddress' in from_obj and isinstance(from_obj['emailAddress'], dict):
            from_norm = {'EmailAddress': {'Address': from_obj['emailAddress'].get('address', '')}}
        else:
            from_norm = row.get('From') or {}
        to_norm = []
        for r in row.get('toRecipients') or []:
            addr = ((r.get('emailAddress') or {}).get('address') or '') if isinstance(r, dict) else ''
            if addr:
                to_norm.append({'EmailAddress': {'Address': addr}})
        cc_norm = []
        for r in row.get('ccRecipients') or []:
            addr = ((r.get('emailAddress') or {}).get('address') or '') if isinstance(r, dict) else ''
            if addr:
                cc_norm.append({'EmailAddress': {'Address': addr}})
        body_in = row.get('body') or {}
        return {
            'Id': row.get('id') or row.get('Id', ''),
            'Subject': row.get('subject') if 'subject' in row else row.get('Subject', ''),
            'From': from_norm,
            'ToRecipients': to_norm or row.get('ToRecipients') or [],
            'CcRecipients': cc_norm or row.get('CcRecipients') or [],
            'ReceivedDateTime': row.get('receivedDateTime') or row.get('ReceivedDateTime'),
            'BodyPreview': row.get('bodyPreview') if 'bodyPreview' in row else row.get('BodyPreview', ''),
            'Body': {'ContentType': body_in.get('contentType', 'HTML'), 'Content': body_in.get('content', '')}
            if isinstance(body_in, dict) and 'content' in body_in else (row.get('Body') or {}),
            '_folder': folder,
        }

    def _query_rest_v2(self, access: str) -> list[dict]:
        headers = {'Authorization': f'Bearer {access}'}
        items = []
        with requests.Session() as session:
            session.trust_env = False
            for folder in ('Inbox', 'JunkEmail'):
                try:
                    response = session.get(
                        f'https://outlook.office.com/api/v2.0/me/MailFolders/{folder}/messages',
                        params={
                            '$top': 25,
                            '$orderby': 'ReceivedDateTime desc',
                            '$select': 'Id,Subject,From,ToRecipients,CcRecipients,ReceivedDateTime,BodyPreview,Body',
                        },
                        headers=headers,
                        timeout=self.http_timeout,
                        allow_redirects=False,
                        proxies=self._session_proxies(),
                    )
                except requests.RequestException as error:
                    raise RegistrationError('mail', 'Outlook 收信连接失败',
                                            {'error': type(error).__name__}) from None
                trace(f'[mail] outlook {folder} HTTP {response.status_code}')
                if response.status_code == 401:
                    self._access_token = ''
                    self._expires_at = 0.0
                if response.status_code != 200:
                    raise RegistrationError('mail', 'Outlook 收信 HTTP %s' % response.status_code,
                                            {'folder': folder, 'status': response.status_code, 'body': response.text[:200]})
                try:
                    payload = response.json()
                except ValueError:
                    raise RegistrationError('mail', 'Outlook 返回不是 JSON',
                                            {'folder': folder, 'body': response.text[:200]}) from None
                for row in payload.get('value') or []:
                    if isinstance(row, dict):
                        row['_folder'] = folder
                        items.append(row)
        return items

    def _query_graph_v1(self) -> list[dict]:
        access = self._get_access_token('https://graph.microsoft.com/Mail.Read offline_access')
        headers = {'Authorization': f'Bearer {access}'}
        items = []
        with requests.Session() as session:
            session.trust_env = False
            for folder in ('Inbox', 'JunkEmail'):
                response = session.get(
                    f'https://graph.microsoft.com/v1.0/me/mailFolders/{folder}/messages',
                    params={
                        '$top': 25,
                        '$orderby': 'receivedDateTime desc',
                        '$select': 'id,subject,from,toRecipients,ccRecipients,receivedDateTime,bodyPreview,body',
                    },
                    headers=headers,
                    timeout=self.http_timeout,
                    allow_redirects=False,
                    proxies=self._session_proxies(),
                )
                trace(f'[mail] graph {folder} HTTP {response.status_code}')
                if response.status_code != 200:
                    raise RegistrationError('mail', 'Outlook Graph HTTP %s' % response.status_code,
                                            {'folder': folder, 'body': response.text[:200]})
                payload = response.json()
                for row in payload.get('value') or []:
                    if isinstance(row, dict):
                        items.append(self._normalize_graph_row(row, folder))
        return items

    @staticmethod
    def _decode_mime_header(raw_val: str) -> str:
        parts = []
        for chunk, enc in decode_header(raw_val or ''):
            if isinstance(chunk, bytes):
                parts.append(chunk.decode(enc or 'utf-8', errors='replace'))
            else:
                parts.append(str(chunk))
        return ''.join(parts)

    def _query_imap_xoauth2(self, email_addr: str) -> list[dict]:
        access = self._get_access_token('https://outlook.office.com/IMAP.AccessAsUser.All offline_access')
        auth_bytes = f'user={email_addr}\x01auth=Bearer {access}\x01\x01'.encode('utf-8')
        items = []
        conn = imaplib.IMAP4_SSL('outlook.office365.com', 993, timeout=self.http_timeout)
        try:
            conn.authenticate('XOAUTH2', lambda _challenge: auth_bytes)
            for folder in ('INBOX', 'Junk'):
                typ, _ = conn.select(folder, readonly=True)
                if typ != 'OK':
                    continue
                typ, data = conn.search(None, 'ALL')
                if typ != 'OK' or not data or not data[0]:
                    continue
                uids = data[0].split()[-15:]
                for uid_bytes in reversed(uids):
                    ft, msg_data = conn.fetch(uid_bytes, '(RFC822)')
                    if ft != 'OK' or not msg_data:
                        continue
                    raw_msg = next((part[1] for part in msg_data if isinstance(part, tuple) and len(part) >= 2), b'')
                    if not raw_msg:
                        continue
                    msg = email_stdlib.message_from_bytes(raw_msg)
                    subj = self._decode_mime_header(msg.get('Subject', ''))
                    frm = parseaddr(msg.get('From', ''))[1]
                    to_addr = parseaddr(msg.get('To', ''))[1]
                    dt_iso = None
                    if msg.get('Date'):
                        try:
                            dt_iso = parsedate_to_datetime(msg['Date']).isoformat()
                        except Exception:
                            dt_iso = None
                    body_text = ''
                    if msg.is_multipart():
                        for part in msg.walk():
                            ctype = part.get_content_type()
                            if ctype in ('text/plain', 'text/html') and 'attachment' not in str(part.get('Content-Disposition', '')):
                                payload_b = part.get_payload(decode=True) or b''
                                body_text += '\n' + payload_b.decode(part.get_content_charset() or 'utf-8', errors='replace')
                    else:
                        payload_b = msg.get_payload(decode=True) or b''
                        body_text = payload_b.decode(msg.get_content_charset() or 'utf-8', errors='replace')
                    items.append({
                        'Id': uid_bytes.decode('ascii', errors='ignore'),
                        'Subject': subj,
                        'From': {'EmailAddress': {'Address': frm}},
                        'ToRecipients': [{'EmailAddress': {'Address': to_addr}}] if to_addr else [],
                        'CcRecipients': [],
                        'ReceivedDateTime': dt_iso,
                        'BodyPreview': body_text[:300],
                        'Body': {'ContentType': 'HTML', 'Content': body_text},
                        '_folder': folder,
                    })
        finally:
            try:
                conn.logout()
            except Exception:
                pass
        return items

    def query(self, email):
        access = self._get_access_token()
        try:
            return {'value': self._query_rest_v2(access)}
        except RegistrationError as rest_err:
            status = (rest_err.official or {}).get('status') if isinstance(rest_err.official, dict) else None
            if status not in (400, 401, 403):
                raise
            # REST v2 受限时依次降级尝试 Graph API v1.0 与 IMAP XOAUTH2
            for fallback_fn in (self._query_graph_v1, lambda: self._query_imap_xoauth2(email)):
                try:
                    return {'value': fallback_fn()}
                except Exception as fb_err:
                    logger.debug('[mail] Outlook 兜底通道失败: {}', fb_err)
            raise rest_err

    @staticmethod
    def _clean_html(raw_html):
        text = re.sub(r'(?is)<(script|style).*?>.*?</\1>', ' ', raw_html or '')
        text = re.sub(r'<[^>]+>', ' ', text)
        return html.unescape(text)

    def _extract_code(self, item):
        subject = str(item.get('Subject') or '')
        preview = str(item.get('BodyPreview') or '')
        body_obj = item.get('Body') or {}
        body_raw = str(body_obj.get('Content') or '') if isinstance(body_obj, dict) else ''
        body_text = self._clean_html(body_raw)
        for text in (subject, preview, body_text):
            matches = re.findall(self.code_pattern, text)
            if matches:
                return matches[0]
        return None

    def parse(self, payload, email):
        target = email.strip().casefold()
        candidates = []
        for item in payload.get('value') or []:
            recipients = {
                str((r.get('EmailAddress') or {}).get('Address') or '').strip().casefold()
                for r in list(item.get('ToRecipients') or []) + list(item.get('CcRecipients') or [])
                if isinstance(r, dict)
            }
            if recipients and target not in recipients:
                continue
            sender = str(((item.get('From') or {}).get('EmailAddress') or {}).get('Address') or '')
            subject = str(item.get('Subject') or '')
            preview = str(item.get('BodyPreview') or '')
            body_obj = item.get('Body') or {}
            body_raw = str(body_obj.get('Content') or '') if isinstance(body_obj, dict) else ''
            body_text = self._clean_html(body_raw)
            if self.sender_filter and self.sender_filter not in f'{sender} {subject} {preview} {body_text}'.lower():
                continue
            code = self._extract_code(item)
            trace(f'[mail] outlook matched sender={sender!r} subject={subject!r} code={bool(code)}')
            if not code:
                continue
            received = _received_at(item.get('ReceivedDateTime'))
            msg_id = f"{item.get('_folder', 'Inbox')}:{item.get('Id', '')}"
            candidates.append((received, msg_id, code))
        if not candidates:
            return {'ready': False, 'raw': {'count': len(payload.get('value') or [])}}
        received, msg_id, code = max(candidates, key=lambda row: row[0])
        return {
            'ready': True,
            'code': code,
            'received_at': received,
            'marker': f'{msg_id}:{code}',
        }


PLATFORMS = {platform.name: platform for platform in
             (LambdaCode, JsonCode, BillionVipCode, RegexCode, OutlookOAuthCode)}


def make_platform(name=None, endpoint='', token='', *, timeout=120, proxy='', **extra):
    """按名字造一个平台；名字留空用默认平台。

    extra 直接进平台构造函数，用来适配不同接口：
        method='GET' / 'POST'        请求方法（POST 时参数走 JSON body）
        email_param='email'          邮箱放哪个字段；'' 表示不放
        token_in='param'/'header'/'path'/''   token 放哪
        token_name='token'           query 参数名或请求头名（header 默认 Authorization）
        token_prefix='Bearer '       请求头值前缀
        headers={...}                额外固定请求头（其它认证信息放这里）
        static_params={...}          额外固定 query 参数
        code_field / time_field      仅 json 平台：取码与时间字段名
    """
    key = (name or DEFAULT_PLATFORM).strip().lower()
    selected = PLATFORMS.get(key)
    if selected is None:
        raise ValueError('不支持的接码平台 %r；可用：%s' % (name, ', '.join(sorted(PLATFORMS))))
    settings = {'timeout': timeout, 'proxy': proxy}
    settings.update(extra)          # extra 里给了同名项就以 extra 为准
    return selected(endpoint, token, **settings)

