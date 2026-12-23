"""原生 TCP 会话：连一条 TLS 连接，发命令，按 cmd + requestid 配对响应。

从 account/transport.py 里抽出来的传输层，不依赖任何业务模型：
上层只提供「已经拼好的帧 + cmd + requestid」，这里负责收发与错误分类。

错误分两类，语义不同，上层据此决定能否重试：
    ConnectionLost  连接在收发中途失效 → 换连接重发是安全的
    ProtocolError   帧不合规或形态未支持（压缩/扩展未实现）→ 重发没有意义

出口选择：proxy 非空时建立 HTTP CONNECT 或 SOCKS5/SOCKS5h 隧道；否则按系统路由直连，
    可用 interface 绑定物理网卡（macOS 如 en0）。这是客户端配置，不是协议限制。
    直连可显式选择system或doh解析，按模式分别缓存；doh不回退到系统结果。
    DNS、网卡绑定及是否发送TLS SNI是独立选项，证书域名校验始终保留。
"""
import ipaddress
import socket
import struct
import time
from urllib.parse import urlsplit

from .. import tls
from ..tls.client import _tcp as open_proxy_socket
from ..tls.native import connect_native

from . import frame, header
from .dns import send_doh_request

HOST, PORT = 'api.shopee.co.id', 20443
TIMEOUT = 25
MAX_FRAME = 16 * 1024 * 1024
MAX_FRAMES = 32

CONNECT_ATTEMPTS = 2      # 握手阶段可安全重试的次数
RETRY_DELAY = 0.8         # 重试前的等待秒数
ADDRESS_TTL = 300         # 解析结果缓存秒数

DOH_URLS = ('https://dns.google/resolve?name={}&type=A',
            'https://1.1.1.1/dns-query?name={}&type=A')

_ADDRESS = {}             # (host, dns_mode, dns_proxy) -> (ip, 过期时间)
_FAKE_IP_NETWORK = ipaddress.ip_network('198.18.0.0/15')


class SessionError(Exception):
    """会话层错误基类。"""


class ResolutionError(SessionError):
    """DNS未得到可用地址，保留每个DoH服务的失败原因。"""


class ConnectionLost(SessionError):
    """连接在收发中途失效：这条连接必须丢弃，不能继续复用。"""


class ProtocolError(SessionError):
    """帧不合规，或收到当前实现还不支持的帧形态。"""


class Session:
    """一条可复用的原生 TLS 会话。"""

    def __init__(self, *, host=HOST, port=PORT, timeout=TIMEOUT, proxy='', interface='',
                 dns_mode='system', send_sni=True, dns_proxy=''):
        if dns_mode not in ('system', 'doh'):
            raise ValueError('TCP DNS模式必须是system或doh')
        self.host = host
        self.port = port
        self.timeout = timeout
        self.proxy = proxy
        self.interface = interface
        self.dns_mode = dns_mode
        self.send_sni = send_sni
        self.dns_proxy = dns_proxy
        self.address = ''            # 本轮固定使用的 api 侧 IP（直连时）
        self._connection = None
        self._socket = None

    # ---- 连接 ----
    def connection(self):
        """返回可用的 TLS 连接：已有连接直接复用，否则新建一条。"""
        if self._connection is not None:
            return self._connection
        last = None
        last_stage = 'tcp_connect'
        last_address = ''
        for _ in range(CONNECT_ATTEMPTS):
            raw = None
            stage = 'tcp_connect'
            try:
                raw = self._open_tcp()
                stage = 'tls_handshake'
                connection = connect_native(raw, self.host, send_sni=self.send_sni)
            except BaseException as error:      # 握手失败时没有发出业务数据
                last = error
                last_stage = 'dns_resolve' if isinstance(error, ResolutionError) else stage
                last_address = self.address
                _close_quietly(raw)
                self.address = ''
                forget_address(self.host)
                time.sleep(RETRY_DELAY)
                continue
            self._socket, self._connection = raw, connection
            if not self.proxy:
                self.address = raw.getpeername()[0]
            return connection
        self.address = ''
        raise SessionError('原生 TLS 连接失败（%d 次）：%s: %s '
                           '[stage=%s target=%s:%d address=%s dns=%s sni=%s exit=%s]'
                           % (CONNECT_ATTEMPTS, type(last).__name__, last, last_stage,
                              self.host, self.port, last_address or '-', self.dns_mode,
                              self.send_sni, 'proxy' if self.proxy else self.interface or 'system_route'))

    def _open_tcp(self):
        if self.proxy:
            return open_proxy_socket(self.host, self.port, self.timeout, self.proxy)
        self.address = self.address or resolve_real(self.host, dns_mode=self.dns_mode,
                                                   dns_proxy=self.dns_proxy)
        return open_direct(self.host, self.port, self.timeout, self.interface, self.address)

    # ---- 收发 ----
    def command(self, request_frame, request_id, cmd, retry=False, allow_extended=False):
        """发一条命令并等待 cmd 与 requestid 都匹配的响应。

        先按 cmd 和消息类型过滤同一连接上的其他帧，再解码对应响应。
        allow_extended=True 时接受扩展消息（ClientStats 这类）；对应命令的压缩响应
        仍然报错，因为解压尚未实现。每次连接就绪后独立计算收发截止时间，
        重试不沿用已经过期的截止时间。
        """
        started = time.monotonic()
        attempts = 2 if retry else 1
        for attempt in range(attempts):
            connection = self.connection()
            deadline = time.monotonic() + self.timeout
            try:
                return self._exchange(connection, request_frame, request_id, cmd,
                                      started, deadline, allow_extended)
            except ConnectionLost:
                self._drop()
                if attempt + 1 >= attempts:
                    raise
                time.sleep(RETRY_DELAY)
        raise ConnectionLost('未收到 cmd 与 requestid 匹配的响应')

    def _exchange(self, connection, request_frame, request_id, cmd, started, deadline,
                  allow_extended=False):
        received_frames = 0
        ignored = {'cmd': 0, 'extended': 0, 'request_id': 0}
        last_header = {}
        stage = 'send'
        try:
            connection.settimeout(max(.001, deadline - time.monotonic()))
            connection.sendall(request_frame)
            for _ in range(MAX_FRAMES):
                stage = 'frame_length'
                prefix = _read_exact(connection, 4, deadline)
                size = struct.unpack('<I', prefix)[0]
                if not 9 <= size <= MAX_FRAME:
                    raise ProtocolError('响应帧长度不正确：%d' % size)
                stage = 'frame_body'
                raw = prefix + _read_exact(connection, size, deadline)
                header_raw, body_raw = frame.unpack_frame(raw)
                parsed = header.parse(header_raw)
                received_frames += 1
                last_header = parsed
                if parsed['cmd'] != cmd:
                    ignored['cmd'] += 1
                    continue
                if header.is_extended(parsed) and not allow_extended:
                    # 其他服务也可能使用相同 cmd，不把它当成本次普通命令的响应。
                    ignored['extended'] += 1
                    continue
                if parsed['compressed']:
                    raise ProtocolError('已识别压缩响应；当前未实现解压')
                fields = frame.parse_message(body_raw)
                if frame.proto_text(fields, 1) != request_id:
                    ignored['request_id'] += 1
                    continue
                code = fields.get(2)
                if not isinstance(code, int):
                    raise ProtocolError('匹配响应没有 errcode')
                code &= 0xFFFFFFFF
                if code >= 1 << 31:
                    code -= 1 << 32
                return {'errcode': code, 'message': frame.proto_text(fields, 26),
                        'fields': fields, 'header': parsed,
                        'elapsed_ms': round((time.monotonic() - started) * 1000, 1)}
        except ProtocolError:
            raise
        except ValueError as error:
            raise ProtocolError('帧解析失败：%s' % error) from None
        except (OSError, EOFError) as error:
            raise ConnectionLost(
                '%s: %s [stage=%s cmd=%s address=%s received_frames=%d '
                'ignored=%s last_cmd=%s last_service_id=%s]'
                % (type(error).__name__, error, stage, cmd, self.address or self.host,
                   received_frames, ignored, last_header.get('cmd'), last_header.get('service_id'))
            ) from None
        raise ConnectionLost('未收到 cmd 与 requestid 匹配的响应')

    def _drop(self):
        connection, sock = self._connection, self._socket
        self._connection = self._socket = None
        _close_quietly(connection)
        _close_quietly(sock)

    def close(self):
        self._drop()


def _read_exact(sock, size, deadline):
    data = b''
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('读取响应超时')
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError('连接已关闭')
        data += chunk
    return data


def _close_quietly(stream):
    if stream is None:
        return
    try:
        stream.close()
    except Exception:
        pass


# ---------------------------------------------------------------- 出口

def _is_real_ipv4(address):
    try:
        parsed = ipaddress.ip_address(address)
    except (ValueError, TypeError):
        return False
    return parsed.version == 4 and parsed not in _FAKE_IP_NETWORK


def resolve_real(host, *, dns_mode='system', dns_proxy=''):
    """DoH出口由dns_proxy显式指定，和原生TCP出口独立；不依赖环境代理。"""
    if dns_mode not in ('system', 'doh'):
        raise ValueError('TCP DNS模式必须是system或doh')
    cached = _ADDRESS.get((host, dns_mode, dns_proxy))
    if cached and cached[1] > time.monotonic() and _is_real_ipv4(cached[0]):
        return cached[0]
    candidates = []
    if dns_mode == 'system':
        try:
            candidates = [row[4][0] for row in socket.getaddrinfo(host, 443, socket.AF_INET)]
        except OSError:
            pass
    for address in candidates:
        if _is_real_ipv4(address):
            _remember(host, address, dns_mode, dns_proxy)
            return address
    failures = []
    for url in DOH_URLS:
        provider = urlsplit(url).hostname
        try:
            response = send_doh_request(url.format(host), proxy=dns_proxy)
            response.raise_for_status()
            answer = response.json()
            if not isinstance(answer, dict):
                raise ValueError('DoH响应不是JSON对象')
            records = answer.get('Answer', [])
            if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
                raise ValueError('DoH Answer不是记录数组')
        except Exception as error:
            detail = str(error).replace(dns_proxy, '<configured_proxy>') if dns_proxy else str(error)
            failures.append('%s: %s: %s' % (provider, type(error).__name__, detail))
            continue
        if answer.get('Status', 0) != 0:
            failures.append('%s: DNS Status=%s' % (provider, answer.get('Status')))
            continue
        for row in records:
            if row.get('type') == 1 and _is_real_ipv4(row.get('data')):
                _remember(host, row['data'], dns_mode, dns_proxy)
                return row['data']
        failures.append('%s: 响应没有可用IPv4 A记录' % provider)
    raise ResolutionError('无法解析 %s 的真实 IP [doh_exit=%s; %s]'
                          % (host, 'http_proxy' if dns_proxy else 'direct', '; '.join(failures)))


def forget_address(host=HOST):
    """握手失败后丢掉缓存的 IP，下次重新解析（可能换一个后端）。"""
    for key in list(_ADDRESS):
        if key[0] == host:
            _ADDRESS.pop(key, None)


def _remember(host, address, dns_mode='system', dns_proxy=''):
    _ADDRESS[(host, dns_mode, dns_proxy)] = (address, time.monotonic() + ADDRESS_TTL)


def open_direct(host, port, timeout, interface='', address=''):
    """解析真实 IP，必要时绑定物理网卡后直连（绕过本机代理/TUN）。"""
    address = address or resolve_real(host)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if interface:
            # An explicit interface must be honored. Falling back silently can
            # send traffic through a different exit and invalidate comparisons.
            index = socket.if_nametoindex(interface)
            sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_BOUND_IF', 25), index)
        sock.connect((address, port))
    except BaseException:
        _close_quietly(sock)
        raise
    return sock


def public_ip(tcp_proxy='', interface='', timeout=8):
    """返回出口的公网 IP；取不到返回空串。"""
    if tcp_proxy:
        try:
            import requests
            with requests.Session() as client:
                client.trust_env = False
                return client.get('http://api.ipify.org', timeout=timeout,
                                  proxies={'http': tcp_proxy, 'https': tcp_proxy}).text.strip()
        except Exception:
            sock = None
            try:
                sock = open_proxy_socket('api.ipify.org', 80, timeout, tcp_proxy)
                sock.sendall(b'GET / HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\nUser-Agent: curl/8.0\r\n\r\n')
                data = b''
                while chunk := sock.recv(4096):
                    data += chunk
                body = data.split(b'\r\n\r\n', 1)[-1].decode('utf-8', 'replace').strip()
                return body.splitlines()[0].strip() if body else ''
            except Exception:
                return ''
            finally:
                _close_quietly(sock)
    for host, path in (('api.ipify.org', '/'), ('ifconfig.me', '/ip')):
        try:
            sock = open_direct(host, 80, timeout, interface)
        except Exception:
            continue
        data = b''
        try:
            sock.sendall(('GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n'
                          'User-Agent: curl/8.0\r\n\r\n' % (path, host)).encode())
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except Exception:
            data = b''
        finally:
            sock.close()
        body = data.split(b'\r\n\r\n', 1)[-1].decode('utf-8', 'replace').strip()
        if body:
            return body.splitlines()[0].strip()
    return ''
