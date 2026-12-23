"""DNS来源、握手阶段和无SNI时的真实证书验证；不连接外部服务。"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import queue
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from tlslite.errors import TLSAuthenticationError

from clients.tcp import session
from clients.tcp.dns import send_doh_request
from clients.tls.native import connect_native


class DnsModeTests(unittest.TestCase):
    @staticmethod
    def response(answer, status=200):
        response = requests.Response()
        response.status_code = status
        response.url = 'https://resolver.example.test/dns-query'
        response._content = json.dumps(answer).encode()
        return response

    def setUp(self):
        session._ADDRESS.clear()

    def tearDown(self):
        session._ADDRESS.clear()

    def test_doh_does_not_reuse_public_system_dns_or_its_cache(self):
        poisoned = [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('31.13.96.195', 443))]
        answer = {'Status': 0, 'Answer': [{'type': 1, 'data': '198.51.100.29'}]}
        with patch.object(session.socket, 'getaddrinfo', return_value=poisoned) as system, \
                patch.object(session, 'send_doh_request', return_value=self.response(answer)) as doh:
            self.assertEqual(session.resolve_real('tcp.example.test'), '31.13.96.195')
            self.assertEqual(session.resolve_real('tcp.example.test', dns_mode='doh'), '198.51.100.29')
            self.assertEqual(session.resolve_real('tcp.example.test', dns_mode='doh'), '198.51.100.29')
            system.assert_called_once()
            doh.assert_called_once()
        session.forget_address('tcp.example.test')
        self.assertEqual(session._ADDRESS, {})

    def test_explicit_doh_failure_does_not_fall_back_to_system(self):
        with patch.object(session.socket, 'getaddrinfo') as system, \
                patch.object(session, 'send_doh_request', side_effect=OSError('test DNS unavailable')):
            with self.assertRaises(session.SessionError):
                session.resolve_real('tcp.example.test', dns_mode='doh')
            system.assert_not_called()

    def test_doh_rejects_negative_answers_and_fake_ip(self):
        answers = [
            {'Status': 3, 'Answer': [{'type': 1, 'data': '198.51.100.29'}]},
            {'Status': 0, 'Answer': [{'type': 1, 'data': '198.18.0.4'}]},
        ]
        with patch.object(session, 'send_doh_request', side_effect=[self.response(answer) for answer in answers]):
            with self.assertRaises(session.SessionError):
                session.resolve_real('tcp.example.test', dns_mode='doh')

    def test_doh_failure_keeps_provider_and_http_error_details(self):
        errors = [requests.exceptions.SSLError('test TLS failure'), self.response({}, status=503)]
        with patch.object(session, 'send_doh_request', side_effect=errors):
            with self.assertRaises(session.ResolutionError) as caught:
                session.resolve_real('tcp.example.test', dns_mode='doh', dns_proxy='http://127.0.0.1:7890')
        message = str(caught.exception)
        self.assertIn('dns.google: SSLError', message)
        self.assertIn('1.1.1.1: HTTPError', message)
        self.assertIn('503', message)
        self.assertIn('doh_exit=http_proxy', message)

    def test_doh_proxy_routes_have_separate_cached_answers(self):
        answers = [self.response({'Answer': [{'type': 1, 'data': address}]})
                   for address in ('198.51.100.29', '198.51.100.30')]
        with patch.object(session, 'send_doh_request', side_effect=answers) as request:
            self.assertEqual(session.resolve_real('tcp.example.test', dns_mode='doh'), '198.51.100.29')
            self.assertEqual(session.resolve_real('tcp.example.test', dns_mode='doh', dns_proxy='http://proxy.example.test'),
                             '198.51.100.30')
            self.assertEqual(session.resolve_real('tcp.example.test', dns_mode='doh', dns_proxy='http://proxy.example.test'),
                             '198.51.100.30')
            self.assertEqual(request.call_count, 2)
            self.assertEqual(request.call_args.kwargs['proxy'], 'http://proxy.example.test')

    def test_connection_error_distinguishes_tcp_from_tls(self):
        with patch.object(session, 'CONNECT_ATTEMPTS', 1), patch.object(session.time, 'sleep'):
            client = session.Session(host='tcp.example.test', dns_mode='doh', send_sni=False)
            with patch.object(client, '_open_tcp', side_effect=session.ResolutionError('test provider failure')):
                with self.assertRaisesRegex(session.SessionError, 'stage=dns_resolve'):
                    client.connection()
            with patch.object(client, '_open_tcp', side_effect=TimeoutError('test timeout')):
                with self.assertRaisesRegex(session.SessionError, 'stage=tcp_connect.*dns=doh.*sni=False'):
                    client.connection()
            with patch.object(client, '_open_tcp'), \
                    patch.object(session, 'connect_native', side_effect=ConnectionResetError('test reset')):
                with self.assertRaisesRegex(session.SessionError, 'stage=tls_handshake'):
                    client.connection()


class DohHttpRouteTests(unittest.TestCase):
    def test_explicit_http_proxy_works_without_environment_proxy(self):
        paths = queue.Queue()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.put(self.path)
                payload = b'{"Status":0,"Answer":[{"type":1,"data":"198.51.100.29"}]}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/dns-json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format, *args):
                pass

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        proxy = 'http://127.0.0.1:%d' % server.server_port
        try:
            # 只保留无关变量：重现IDE没有HTTP_PROXY环境变量的情形。
            with patch.dict(os.environ, {}, clear=True):
                response = send_doh_request('http://resolver.example.test/dns-query', proxy=proxy)
            self.assertIsInstance(response, requests.Response)
            self.assertEqual(response.json()['Answer'][0]['data'], '198.51.100.29')
            self.assertEqual(paths.get(timeout=1), 'http://resolver.example.test/dns-query')
            with patch.dict(os.environ, {'HTTP_PROXY': 'http://127.0.0.1:1', 'NO_PROXY': ''}, clear=True):
                direct = send_doh_request(proxy + '/direct-dns-query')
            self.assertEqual(direct.status_code, 200)
            self.assertEqual(paths.get(timeout=1), '/direct-dns-query')
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class SniCertificateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = Path(self.directory.name)
        now = datetime.now(timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Local TCP Test CA')])
        ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
              .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
              .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
              .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
              .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
              .sign(ca_key, hashes.SHA256()))
        server_key = ec.generate_private_key(ec.SECP256R1())
        server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'tcp.example.test')])
        leaf = (x509.CertificateBuilder().subject_name(server_name).issuer_name(ca_name)
                .public_key(server_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName('tcp.example.test')]), critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
        (self.path / 'ca.pem').write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        (self.path / 'server.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        (self.path / 'server.key').write_bytes(server_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def tearDown(self):
        self.directory.cleanup()

    def start_server(self):
        names = queue.Queue()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(self.path / 'server.pem', self.path / 'server.key')
        context.set_servername_callback(lambda connection, name, config: names.put(name))
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(3)

        def serve():
            with listener:
                raw, _ = listener.accept()
                raw.settimeout(3)
                try:
                    with context.wrap_socket(raw, server_side=True) as connection:
                        connection.recv(1)
                except (OSError, ssl.SSLError):
                    raw.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return listener.getsockname()[1], names, thread

    def test_native_hello_can_omit_sni_and_still_verify_correct_hostname(self):
        for send_sni in (True, False):
            with self.subTest(send_sni=send_sni):
                port, names, thread = self.start_server()
                raw = socket.create_connection(('127.0.0.1', port), timeout=3)
                connection = connect_native(raw, 'tcp.example.test', self.path / 'ca.pem', send_sni=send_sni)
                try:
                    self.assertEqual(connection.version, (3, 4))
                    self.assertEqual(names.get(timeout=1), 'tcp.example.test' if send_sni else None)
                finally:
                    connection.close()
                    raw.close()
                    thread.join(timeout=4)
                self.assertFalse(thread.is_alive())

    def test_omitting_sni_does_not_accept_wrong_certificate_hostname(self):
        port, names, thread = self.start_server()
        raw = socket.create_connection(('127.0.0.1', port), timeout=3)
        try:
            with self.assertRaises(TLSAuthenticationError):
                connect_native(raw, 'wrong.example.test', self.path / 'ca.pem', send_sni=False)
            self.assertIsNone(names.get(timeout=1))
        finally:
            raw.close()
            thread.join(timeout=4)
        self.assertFalse(thread.is_alive())


if __name__ == '__main__':
    unittest.main()
