"""请求库核心实现：通过 import tls 调用。

HTTP：get / post / request，固定 TLS 配置，返回 Response。
二进制：tcp_request / pack_frame / unpack_frame，标准 ssl。
HTTP 安装依赖见外层 tls/requirements.txt；原生 TCP 只用标准库。
"""
import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message
import gzip
import ipaddress
import json as jsonlib
from pathlib import Path
import socket
import ssl
import struct
import threading
import time
import warnings
from urllib.parse import unquote, urlencode, urlsplit
import zlib

_LEGACY_CA_LOCK = threading.Lock()
_LEGACY_CA_CACHE: dict[str, object] = {}


def _get_legacy_root_store(ca_file=None):
    import certifi
    from cryptography import x509
    from cryptography.utils import CryptographyDeprecationWarning
    from cryptography.x509.verification import Store

    resolved = str(Path(ca_file or certifi.where()).resolve())
    with _LEGACY_CA_LOCK:
        cached = _LEGACY_CA_CACHE.get(resolved)
        if cached is not None:
            return cached
        with warnings.catch_warnings():
            warnings.filterwarnings('ignore', category=CryptographyDeprecationWarning,
                                    message="Parsed a serial number which wasn't positive")
            roots = x509.load_pem_x509_certificates(Path(resolved).read_bytes())
        store = Store(roots)
        _LEGACY_CA_CACHE[resolved] = store
        return store

__all__ = [
    "get", "post", "request", "Response", "tcp_request", "TCPResponse",
    "pack_frame", "unpack_frame",
]

# 1. TLS 配置与握手

# 顺序有意义，不能排序。前 3 项是 TLS 1.3，后面是旧版套件声明。
CIPHERS = [
    0x1301, 0x1302, 0x1303,
    0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8,
    0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
]
EXTENSION_ORDER = [0, 23, 65281, 10, 11, 35, 16, 5, 13, 51, 45, 43]
SIGNATURE_ALGORITHMS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805,
                        0x0501, 0x0806, 0x0601, 0x0201]

class ALPNNotNegotiated(ConnectionError):
    """服务端没有协商到 h2：调用方可安全回落到 HTTP/1.1。"""


def connect(sock, hostname, ca_file=None, alpn=None):
    """按固定配置握手并校验证书；HTTP 依赖只在调用时导入。"""
    import certifi
    from cryptography import x509
    from cryptography.utils import CryptographyDeprecationWarning
    from cryptography.x509.verification import PolicyBuilder, Store
    from tlslite import HandshakeSettings, TLSConnection
    from tlslite.errors import TLSAuthenticationError
    from tlslite.extensions import (
        ECPointFormatsExtension, PaddingExtension, RenegotiationInfoExtension,
        SignatureAlgorithmsExtension, StatusRequestExtension,
        SupportedGroupsExtension, TLSExtension,
    )
    from tlslite.messages import ClientHello

    class AndroidConnection(TLSConnection):
        def __init__(self, sock):
            super().__init__(sock)
            self.hello_sent = False

        def _sendMsg(self, message, randomizeFirstBlock=True, update_hashes=True):
            if isinstance(message, ClientHello):
                if self.hello_sent:
                    raise RuntimeError("暂不支持 HelloRetryRequest 或重新握手")
                self.hello_sent = True
                extensions = {ext.extType: ext for ext in message.extensions}
                # 保留 TLSLite 生成的真实 key share，以及与它配对的私钥。
                if [share.group for share in extensions[51].client_shares] != [29]:
                    raise RuntimeError("需要一个 X25519 key share")
                extensions.update({
                    23: TLSExtension().create(23, bytearray()),
                    65281: RenegotiationInfoExtension().create(bytearray()),
                    10: SupportedGroupsExtension().create([29, 23, 24]),
                    11: ECPointFormatsExtension().create([0]),
                    35: TLSExtension().create(35, bytearray()),
                    5: StatusRequestExtension().create(),
                    13: SignatureAlgorithmsExtension().create([
                        (code >> 8, code & 255) for code in SIGNATURE_ALGORITHMS
                    ]),
                })
                message.cipher_suites = CIPHERS[:]
                message.extensions = [extensions[kind] for kind in EXTENSION_ORDER]
                # 普通域名的 ClientHello 补齐到 512 字节；长域名不强行裁剪。
                length = len(message.write())
                if length < 512:
                    message.extensions.append(PaddingExtension().create(max(1, 512 - length - 4)))
            yield from super()._sendMsg(message, randomizeFirstBlock, update_hashes)

    settings = HandshakeSettings()
    settings.minVersion, settings.maxVersion = (3, 3), (3, 4)
    settings.versions = [(3, 4), (3, 3)]
    settings.cipherImplementations = ["python"]
    settings.eccCurves = ["x25519", "secp256r1", "secp384r1"]
    settings.keyShares = ["x25519"]
    settings.psk_modes = ["psk_dhe_ke"]
    settings.useEncryptThenMAC = False
    settings.useExtendedMasterSecret = True
    settings.use_heartbeat_extension = False
    settings.record_size_limit = None
    settings.certificate_compression_receive = []

    store = _get_legacy_root_store(ca_file)

    def verify(connection):
        try:
            chain = connection.session.serverCertChain
            certificates = [x509.load_der_x509_certificate(bytes(cert.bytes)) for cert in chain.x509List]
            try:
                subject = x509.IPAddress(ipaddress.ip_address(hostname))
            except ValueError:
                subject = x509.DNSName(hostname)
            verifier = (PolicyBuilder().store(store).time(datetime.now(timezone.utc))
                        .build_server_verifier(subject))
            verifier.verify(certificates[0], certificates[1:])
        except Exception as error:
            raise TLSAuthenticationError(f"证书链或域名验证失败：{error}") from error

    connection = AndroidConnection(sock)
    offerings = alpn if alpn is not None else ["http/1.1"]
    connection.handshakeClientCert(settings=settings, checker=verify, serverName=hostname,
                                   alpn=[bytearray(x.encode()) for x in offerings])
    try:
        negotiated = connection.session.appProto
        if isinstance(negotiated, (bytes, bytearray)):
            negotiated = bytes(negotiated).decode("ascii", "replace")
        connection.negotiated_alpn = negotiated or None
    except Exception:
        connection.negotiated_alpn = None
    if connection.version not in ((3, 3), (3, 4)):
        connection.close()
        raise RuntimeError(f"不支持的 TLS 协商版本：{connection.version}")
    return connection


# 2. HTTP 组包、请求、响应

class ResponseCookies(dict):
    def get_dict(self) -> dict[str, str]:
        return dict(self)


@dataclass
class Response:
    status_code: int
    headers: Message
    content: bytes
    url: str
    tls_version: str
    cipher: str
    http_version: str = "HTTP/1.1"
    remote_addr: str | None = None
    elapsed_ms: float = 0.0

    @property
    def text(self):
        return self.content.decode(self.headers.get_content_charset() or "utf-8", errors="replace")

    @property
    def cookies(self) -> ResponseCookies:
        jar = ResponseCookies()
        for raw in self.headers.get_all("Set-Cookie") or ():
            pair = raw.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                name = name.strip()
                if name:
                    jar[name] = value.strip()
        return jar

    def json(self):
        return jsonlib.loads(self.content)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}: {self.url}")


def _recv_exact_plain(sock, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("代理握手期间连接提前关闭")
        data.extend(chunk)
    return bytes(data)


def _socks5_connect(sock, hostname: str, port: int, address) -> None:
    username = unquote(address.username).encode("utf-8") if address.username is not None else None
    password = unquote(address.password).encode("utf-8") if address.password is not None else None
    has_auth = username is not None or password is not None
    if has_auth:
        user_bytes = username or b""
        pass_bytes = password or b""
        if len(user_bytes) > 255 or len(pass_bytes) > 255:
            raise ValueError("SOCKS5 用户名或密码过长")
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    ver, method = _recv_exact_plain(sock, 2)
    if ver != 5:
        raise ConnectionError(f"非法的 SOCKS5 协议版本：{ver}")
    if method == 0x02:
        if not has_auth:
            raise ConnectionError("SOCKS5 代理要求用户名密码认证")
        sock.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
        auth_ver, status = _recv_exact_plain(sock, 2)
        if auth_ver != 1 or status != 0:
            raise ConnectionError(f"SOCKS5 认证失败：status={status}")
    elif method != 0x00:
        raise ConnectionError(f"SOCKS5 代理拒绝认证方式：{method}")

    remote_dns = address.scheme == "socks5h"
    target_ip = None
    try:
        target_ip = ipaddress.ip_address(hostname)
    except ValueError:
        if not remote_dns:
            resolved = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            if not resolved:
                raise ConnectionError(f"无法解析目标主机：{hostname}")
            resolved.sort(key=lambda row: 0 if row[0] == socket.AF_INET else 1)
            target_ip = ipaddress.ip_address(resolved[0][4][0])

    if target_ip is not None:
        if target_ip.version == 4:
            addr_part = b"\x01" + target_ip.packed
        else:
            addr_part = b"\x04" + target_ip.packed
    else:
        host_bytes = hostname.encode("idna")
        if len(host_bytes) > 255:
            raise ValueError(f"目标域名过长：{hostname}")
        addr_part = b"\x03" + bytes([len(host_bytes)]) + host_bytes

    sock.sendall(b"\x05\x01\x00" + addr_part + struct.pack("!H", port))
    rep_ver, rep_code, _, atyp = _recv_exact_plain(sock, 4)
    if rep_ver != 5:
        raise ConnectionError(f"非法的 SOCKS5 响应版本：{rep_ver}")
    if rep_code != 0:
        raise ConnectionError(f"SOCKS5 CONNECT 失败：rep={rep_code}")
    if atyp == 1:
        _recv_exact_plain(sock, 6)
    elif atyp == 4:
        _recv_exact_plain(sock, 18)
    elif atyp == 3:
        domain_len = _recv_exact_plain(sock, 1)[0]
        _recv_exact_plain(sock, domain_len + 2)
    else:
        raise ConnectionError(f"未知的 SOCKS5 响应地址类型：{atyp}")


def _normalize_socket_timeouts(timeout):
    if isinstance(timeout, (tuple, list)):
        connect_t = timeout[0] if len(timeout) >= 1 else None
        read_t = timeout[1] if len(timeout) >= 2 else connect_t
        return connect_t, read_t
    return timeout, timeout


def _set_tcp_nodelay(sock) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def _tcp(hostname, port, timeout, proxy):
    """代理只建立隧道（支持 http CONNECT 与 socks5/socks5h），不终止 TLS，也不解密流量。"""
    connect_timeout, read_timeout = _normalize_socket_timeouts(timeout)
    if not proxy:
        sock = socket.create_connection((hostname, port), timeout=connect_timeout)
        _set_tcp_nodelay(sock)
        sock.settimeout(read_timeout)
        return sock
    address = urlsplit(proxy)
    scheme = (address.scheme or "").lower()
    if scheme not in ("http", "socks5", "socks5h") or not address.hostname:
        raise ValueError("proxy 仅支持 http://、socks5:// 或 socks5h:// 代理")
    default_port = 80 if scheme == "http" else 1080
    sock = socket.create_connection((address.hostname, address.port or default_port), timeout=connect_timeout)
    _set_tcp_nodelay(sock)
    try:
        if scheme in ("socks5", "socks5h"):
            _socks5_connect(sock, hostname, port, address)
            sock.settimeout(read_timeout)
            return sock
        target = f"{hostname}:{port}"
        connect_req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
        if address.username is not None or address.password is not None:
            raw_auth = f"{unquote(address.username or '')}:{unquote(address.password or '')}".encode("utf-8")
            token = base64.b64encode(raw_auth).decode("ascii")
            connect_req += f"Proxy-Authorization: Basic {token}\r\n"
        sock.sendall((connect_req + "\r\n").encode("ascii"))
        reply = bytearray()
        while not reply.endswith(b"\r\n\r\n"):
            value = sock.recv(1)
            if not value or len(reply) >= 16384:
                raise ConnectionError("CONNECT 响应不完整或过长")
            reply.extend(value)
        if int(reply.split(b" ", 2)[1]) != 200:
            raise ConnectionError(f"CONNECT 失败：{reply.splitlines()[0]!r}")
        sock.settimeout(read_timeout)
        return sock
    except BaseException:
        sock.close()
        raise


def _prepare(method, url, headers, data, json, params, cookies=None):
    import h11

    address = urlsplit(url)
    if address.scheme != "https" or not address.hostname or address.username or address.password:
        raise ValueError("只接受不带用户名/密码的 https:// URL")
    hostname = address.hostname.encode("idna").decode("ascii")
    if ":" in hostname or hostname.replace(".", "").isdigit():
        raise ValueError("当前 TLS 配置需要 DNS 域名，请不要使用 IP 地址")
    port = address.port or 443
    target = address.path or "/"
    query = address.query
    if params:
        query += ("&" if query else "") + urlencode(params, doseq=True)
    if query:
        target += "?" + query
    if data is not None and json is not None:
        raise ValueError("data 和 json 只能提供一个")
    if json is not None:
        body = jsonlib.dumps(json, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    elif isinstance(data, str):
        body = data.encode("utf-8")
    elif data is None or isinstance(data, bytes):
        body = data or b""
    else:
        raise TypeError("data 只接受 bytes 或 str；JSON 对象请用 json=")

    # list[tuple] 可保留重复头、大小写和顺序，签名场景优先传这种形式。
    pairs = list(headers.items() if hasattr(headers, "items") else headers or [])
    pairs = [(name if isinstance(name, bytes) else str(name).encode("ascii"),
              value if isinstance(value, bytes) else str(value).encode("latin-1")) for name, value in pairs]
    names = {name.lower() for name, _ in pairs}
    if cookies is not None:
        if b"cookie" in names:
            raise ValueError("cookies 和 headers 中的 Cookie 只能提供一个")
        if isinstance(cookies, str):
            cookie_header = cookies
        else:
            items = cookies.items() if hasattr(cookies, "items") else cookies
            cookie_header = "; ".join(f"{name}={value}" for name, value in items)
        if cookie_header:
            pairs.append((b"Cookie", cookie_header.encode("latin-1")))
    if b"transfer-encoding" in names:
        raise ValueError("请求正文使用 Content-Length，不支持手动 Transfer-Encoding")
    defaults = [(b"Host", (hostname if port == 443 else f"{hostname}:{port}").encode("ascii")),
                (b"Connection", b"close"), (b"Accept-Encoding", b"gzip, deflate")]
    if body or data is not None or json is not None:
        defaults.append((b"Content-Length", str(len(body)).encode("ascii")))
    if json is not None:
        defaults.append((b"Content-Type", b"application/json"))
    pairs.extend((name, value) for name, value in defaults if name.lower() not in names)

    parser = h11.Connection(h11.CLIENT)
    method_bytes, target_bytes = method.upper().encode("ascii"), target.encode("ascii")
    # h11 校验语法和 Content-Length，并推进响应解析状态；不采用其自动重排 Host 的输出。
    parser.send(h11.Request(method=method_bytes, target=target_bytes, headers=pairs))
    if body:
        parser.send(h11.Data(data=body))
    parser.send(h11.EndOfMessage())
    wire = (method_bytes + b" " + target_bytes + b" HTTP/1.1\r\n"
            + b"\r\n".join(name + b": " + value for name, value in pairs)
            + b"\r\n\r\n" + body)
    return hostname, port, wire, parser


def request(method, url, *, headers=None, cookies=None, data=None, json=None, params=None,
            timeout=15, proxy=None, ca_file=None, http2=None):
    """cookies 接受字符串、字典或键值对列表；proxy 接受 HTTP CONNECT 代理。

    http2: 默认走 HTTP/2（与官方 App 的 OkHttp 一致：ALPN h2、ENABLE_PUSH=0、
    初始窗口 16MB）；服务端不协商 h2 时自动回落 HTTP/1.1。传 http2=False 可强制 1.1。
    每次新建连接；不重试、不跟随跳转，不自动保存响应 Cookie。
    """
    import h11

    if http2 is not False:
        try:
            return _h2_request(method, url, headers=headers, cookies=cookies, data=data, json=json,
                               params=params, timeout=timeout, proxy=proxy, ca_file=ca_file)
        except ALPNNotNegotiated:
            # 服务端不支持 h2（真机 OkHttp 同样回落 HTTP/1.1），用同参数重来一次
            return request(method, url, headers=headers, cookies=cookies, data=data, json=json,
                           params=params, timeout=timeout, proxy=proxy, ca_file=ca_file,
                           http2=False)

    started = time.monotonic()
    hostname, port, wire, parser = _prepare(method, url, headers, data, json, params, cookies)
    sock = _tcp(hostname, port, timeout, proxy)
    connection = None
    try:
        connection = connect(sock, hostname, ca_file)
        connection.write(wire)
        status, response_headers, chunks = None, Message(), []
        while True:
            event = parser.next_event()
            if event is h11.NEED_DATA:
                parser.receive_data(bytes(connection.read(max=65536, min=1)))
            elif isinstance(event, h11.Response):
                status = event.status_code
                for name, value in event.headers:
                    response_headers[name.decode("ascii")] = value.decode("latin-1")
            elif isinstance(event, h11.InformationalResponse) and event.status_code == 101:
                raise ValueError("不支持协议升级响应")
            elif isinstance(event, h11.Data):
                chunks.append(bytes(event.data))
            elif isinstance(event, h11.EndOfMessage):
                break
            elif isinstance(event, h11.ConnectionClosed):
                raise ConnectionError("响应未完成，连接已关闭")
        content = b"".join(chunks)
        encoding = (response_headers.get("Content-Encoding") or "").strip().lower() or "identity"
        if content and encoding == "gzip":
            content = gzip.decompress(content)
        elif content and encoding == "deflate":
            content = zlib.decompress(content)
        elif encoding not in ("identity", "gzip", "deflate"):
            raise ValueError(f"不支持响应编码 {encoding!r}")
        return Response(status, response_headers, content, url,
                        connection.getVersionName(), connection.getCipherName(),
                        http_version="HTTP/1.1",
                        elapsed_ms=round((time.monotonic() - started) * 1000, 1))
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            sock.close()


def _h2_prepare(method, url, headers, data, json, params, cookies=None):
    """h2 请求头（pseudo-headers + 常规头），复用 _prepare 的校验/编码逻辑。"""
    hostname, port, wire, parser = _prepare(method, url, headers, data, json, params, cookies)
    # 从已经校验过的 wire 里取正文和请求头，避免重复实现
    head, _, body = wire.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")[1:]
    pairs = []
    for line in lines:
        name, _, value = line.partition(b": ")
        lowered = name.lower()
        # h2 禁止这两个：Connection 是连接级头，Host 用 :authority 代替
        if lowered in (b"connection", b"host", b"transfer-encoding", b"keep-alive",
                       b"proxy-connection", b"upgrade"):
            continue
        pairs.append((name, value))
    address = urlsplit(url)
    target = address.path or "/"
    query = address.query
    if params:
        query += ("&" if query else "") + urlencode(params, doseq=True)
    if query:
        target += "?" + query
    return hostname, port, [
        (b":method", method.upper().encode("ascii")),
        (b":scheme", b"https"),
        (b":authority", (hostname if port == 443 else f"{hostname}:{port}").encode("ascii")),
        (b":path", target.encode("ascii")),
    ] + pairs, body


def _h2_request(method, url, *, headers=None, cookies=None, data=None, json=None, params=None,
                timeout=15, proxy=None, ca_file=None):
    import h2.config
    import h2.connection
    import h2.events

    started = time.monotonic()
    hostname, port, h2_headers, body = _h2_prepare(method, url, headers, data, json, params, cookies)
    sock = _tcp(hostname, port, timeout, proxy)
    connection = None
    try:
        connection = connect(sock, hostname, ca_file, alpn=["h2", "http/1.1"])
        if getattr(connection, "negotiated_alpn", None) != "h2":
            raise ALPNNotNegotiated(
                f"ALPN 未协商到 h2：{getattr(connection, 'negotiated_alpn', None)!r}")
        config = h2.config.H2Configuration(client_side=True, header_encoding=None,
                                           validate_inbound_headers=False,
                                           normalize_inbound_headers=False)
        h2c = h2.connection.H2Connection(config=config)
        # hyper-h2 的属性赋值不会写进 SETTINGS，必须用 Settings(initial_values=...) 覆盖。
        # 取值按 OkHttp 画像：ENABLE_PUSH=0、初始流窗口 16MB。
        from h2.settings import SettingCodes, Settings as H2Settings
        h2c.local_settings = H2Settings(client=True, initial_values={
            SettingCodes.ENABLE_PUSH: 0,
            SettingCodes.INITIAL_WINDOW_SIZE: 16 * 1024 * 1024,
        })
        h2c.initiate_connection()
        # 连接级窗口同样补到 16MB（OkHttp 建立连接后立即 WINDOW_UPDATE）
        h2c.increment_flow_control_window(16 * 1024 * 1024 - 65535)
        connection.sendall(h2c.data_to_send())
        stream = h2c.get_next_available_stream_id()
        h2c.send_headers(stream, h2_headers, end_stream=not body)
        if body:
            # HTTP/2 单帧上限 16384 字节；大 body（如 report 的 20KB）必须分片，否则 send_data 抛 FrameTooLargeError。
            limit = h2c.max_outbound_frame_size
            view = memoryview(body)
            for start in range(0, len(body), limit):
                piece = bytes(view[start:start + limit])
                h2c.send_data(stream, piece, end_stream=(start + limit >= len(body)))
        connection.sendall(h2c.data_to_send())

        status, response_headers, chunks = None, Message(), []
        done = False
        while not done:
            raw = connection.read(max=65536, min=1)
            if not raw:
                raise ConnectionError("响应未完成，连接已关闭")
            for event in h2c.receive_data(raw):
                if isinstance(event, h2.events.ResponseReceived):
                    for name, value in event.headers:
                        name = name.decode("latin-1")
                        if name.startswith(":"):
                            if name == ":status":
                                status = int(value)
                            continue
                        response_headers[name] = value.decode("latin-1")
                elif isinstance(event, h2.events.DataReceived):
                    chunks.append(event.data)
                    h2c.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    done = True
                elif isinstance(event, h2.events.StreamReset):
                    raise ConnectionError(f"h2 流被重置：{event.error_code}")
            pending = h2c.data_to_send()
            if pending:
                connection.sendall(pending)
        content = b"".join(chunks)
        encoding = (response_headers.get("Content-Encoding") or "").strip().lower() or "identity"
        if content and encoding == "gzip":
            content = gzip.decompress(content)
        elif content and encoding == "deflate":
            content = zlib.decompress(content)
        elif encoding not in ("identity", "gzip", "deflate"):
            raise ValueError(f"不支持响应编码 {encoding!r}")
        return Response(status, response_headers, content, url,
                        connection.getVersionName(), connection.getCipherName(),
                        http_version="HTTP/2.0",
                        elapsed_ms=round((time.monotonic() - started) * 1000, 1))
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            sock.close()


def get(url, **kwargs):
    return request("GET", url, **kwargs)


def post(url, **kwargs):
    return request("POST", url, **kwargs)


# 3. 原生二进制帧与标准 TLS 收发

_U32 = struct.Struct('<I')
_MAX_FRAME = 16 * 1024 * 1024  # 本实现的保护上限，不代表 App 的协议上限。


def pack_frame(header: bytes, body: bytes) -> bytes:
    payload = b'\xbc' + _U32.pack(len(header)) + header + _U32.pack(len(body)) + body
    return _U32.pack(len(payload)) + payload


def unpack_frame(raw: bytes) -> tuple[bytes, bytes]:
    if len(raw) < 13 or _U32.unpack_from(raw)[0] != len(raw) - 4:
        raise ValueError('封包总长度不正确')
    if raw[4] != 0xBC:
        raise ValueError('只支持 0xBC 封包')
    body_length_at = 9 + _U32.unpack_from(raw, 5)[0]
    if body_length_at + 4 > len(raw):
        raise ValueError('消息头长度超出封包')
    body_at = body_length_at + 4
    if body_at + _U32.unpack_from(raw, body_length_at)[0] != len(raw):
        raise ValueError('正文长度不正确')
    return raw[9:body_length_at], raw[body_at:]


def _protobuf(data: bytes) -> dict:
    """读取 protobuf 标量，未知字段保留在原始 body；不依赖生成的类。"""
    offset, fields = 0, {}

    def varint():
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            if offset >= len(data):
                raise ValueError('protobuf varint 被截断')
            byte = data[offset]
            offset += 1
            if shift == 63 and byte > 1:
                raise ValueError('protobuf varint 超出64位')
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError('protobuf varint 过长')

    while offset < len(data):
        key = varint()
        tag, wire = key >> 3, key & 7
        if not tag:
            raise ValueError('protobuf 字段号为0')
        if wire == 0:
            value = varint()
        else:
            if wire == 2:
                size = varint()
            elif wire in (1, 5):
                size = 8 if wire == 1 else 4
            else:
                raise ValueError(f'不支持 protobuf wire type {wire}')
            if offset + size > len(data):
                raise ValueError('protobuf 字段被截断')
            value = data[offset:offset+size]
            offset += size
        fields[tag] = value
    return fields


def _text(fields, tag):
    value = fields.get(tag)
    return value.decode('utf-8') if isinstance(value, bytes) else None


def _header(raw):
    fields = _protobuf(raw)
    names = {1: 'extended_service', 3: 'cmd', 5: 'compressed', 6: 'message_type', 7: 'app_type'}
    return {name: bool(fields[tag]) if tag in (1, 5) else fields[tag]
            for tag, name in names.items() if tag in fields}


def _recv_exact(sock, size, deadline):
    data = bytearray()
    while len(data) < size:
        remaining = deadline-time.monotonic()
        if remaining <= 0:
            raise TimeoutError('等待 TCP 响应超时')
        sock.settimeout(remaining)
        chunk = sock.recv(size-len(data))
        if not chunk:
            raise EOFError(f'连接提前关闭：已收到 {len(data)}/{size} 字节')
        data.extend(chunk)
    return bytes(data)


@dataclass
class TCPResponse:
    command: int
    requestid: str | None
    errcode: int | None
    err_message: str | None
    requestid_matches: bool
    header: dict
    tls_version: str
    cipher: str
    elapsed_ms: float
    body: bytes = field(repr=False)
    raw: bytes = field(repr=False)

    def json(self):
        """仅解码 ResponseCommon 的三个常用字段，其他字段可从 body 读取。"""
        return {'requestid': self.requestid, 'errcode': self.errcode, 'err_message': self.err_message}

    def summary(self):
        """适合打印/保存的概要，不输出账号、密码派生值或 token。"""
        return {'cmd': self.command, 'errcode': self.errcode, 'err_message': self.err_message,
                'requestid_matches': self.requestid_matches, 'header': self.header,
                'response_bytes': len(self.raw), 'TLS': self.tls_version,
                'cipher': self.cipher, 'elapsed_ms': self.elapsed_ms}


def tcp_request(host, port, frame: bytes, *, timeout=12, ca_file=None) -> TCPResponse:
    """原样发一帧，等待 cmd/requestid 匹配的响应；不重试，不生成认证字段。"""
    if timeout <= 0:
        raise ValueError('timeout 必须大于0')
    frame = bytes(frame)
    if len(frame) > _MAX_FRAME + 4:
        raise ValueError('发送帧超过本实现的长度上限')
    header_bytes, body = unpack_frame(frame)
    header = _header(header_bytes)
    requestid = _text(_protobuf(body), 1)
    command = header.get('cmd')
    if not isinstance(command, int) or not requestid:
        raise ValueError('请求缺少 cmd 或正文 requestid')
    if header.get('compressed') or header.get('extended_service'):
        raise ValueError('当前示例只处理普通、未压缩的 protobuf 封包')

    if ca_file is None:
        try:
            import certifi
            ca_file = certifi.where()
        except ImportError:
            pass
    context = ssl.create_default_context(cafile=ca_file)
    started = time.monotonic()
    deadline = started + timeout
    with socket.create_connection((host, port), timeout=timeout) as raw:
        raw.settimeout(max(0.001, deadline-time.monotonic()))
        with context.wrap_socket(raw, server_hostname=host) as sock:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError('TLS 握手超过请求时限')
            sock.settimeout(remaining)
            sock.sendall(frame)  # 唯一一次业务发送，保持输入字节不变。
            for _ in range(16):
                prefix = _recv_exact(sock, 4, deadline)
                size = _U32.unpack(prefix)[0]
                if not 9 <= size <= _MAX_FRAME:
                    raise ValueError('接收帧长度超出本实现的上限')
                received = prefix + _recv_exact(sock, size, deadline)
                h, body = unpack_frame(received)
                h = _header(h)
                if h.get('cmd') != command:
                    continue
                if h.get('compressed') or h.get('extended_service'):
                    raise ValueError('当前示例未实现响应压缩或扩展业务分派')
                fields = _protobuf(body)
                rid = _text(fields, 1)
                if rid != requestid:
                    continue
                error = fields.get(2)
                if error is not None:
                    if not isinstance(error, int):
                        raise ValueError('响应 errcode 类型不正确')
                    error &= 0xFFFFFFFF
                    if error >= 1 << 31:
                        error -= 1 << 32
                return TCPResponse(command, rid, error, _text(fields, 26), True, h,
                                   sock.version(), sock.cipher()[0],
                                   round((time.monotonic()-started)*1000, 1), body, received)
            raise ValueError('收到16帧仍没有匹配 cmd/requestid 的响应')
