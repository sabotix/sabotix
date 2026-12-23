"""RPT-03 test support: throwaway signing keys made per run, pyHanko validation, a loopback time stamp server.

No key is ever in the repository: every PKCS#12 here is generated with `cryptography` when a test asks for it (RSA or
EC key, a self-signed certificate or a small chain, a password). `validate` is pyHanko's own validation with the
test certificate as the only trust root and no network.
"""
import io
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

PASSWORD = 'Seal-Paßwort-ğüş 1'


def _now():
    return datetime.now(timezone.utc)


def _key(kind='rsa', bits=2048):
    if kind == 'rsa':
        return rsa.generate_private_key(public_exponent=65537, key_size=bits)
    if kind == 'ec':
        return ec.generate_private_key(ec.SECP256R1())
    if kind == 'ec-k256':
        return ec.generate_private_key(ec.SECP256K1())
    if kind == 'dsa':
        return dsa.generate_private_key(key_size=2048)
    if kind == 'ed25519':
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(kind)


def _usage(key_usage):
    if key_usage == 'none':
        return None
    sign = key_usage == 'sign'
    return x509.KeyUsage(digital_signature=sign, content_commitment=sign, key_encipherment=not sign,
                         data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                         encipher_only=False, decipher_only=False)


def make_certificate(key, *, cn='SecOps Test Seal Ağrı', org='Test Kurumu A.Ş.', issuer=None, issuer_key=None,
                     not_before=None, not_after=None, key_usage='sign', ca=False, eku=None):
    """A certificate for `key`: self-signed unless `issuer` (a certificate) and `issuer_key` are given. `eku` is a
    list of dotted object identifiers for an extended key usage extension (None: no extension)."""
    now = _now()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                         x509.NameAttribute(NameOID.COUNTRY_NAME, 'TR')])
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(issuer.subject if issuer is not None else subject)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(not_before or now - timedelta(days=1))
               .not_valid_after(not_after or now + timedelta(days=365)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        builder = builder.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                                      key_encipherment=False, data_encipherment=False,
                                                      key_agreement=False, key_cert_sign=True, crl_sign=True,
                                                      encipher_only=False, decipher_only=False), critical=True)
    else:
        usage = _usage(key_usage)
        if usage is not None:
            builder = builder.add_extension(usage, critical=True)
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(oid) for oid in eku]),
                                        critical=False)
    signing_key = issuer_key if issuer_key is not None else key
    algorithm = None if isinstance(signing_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(signing_key, algorithm)


def to_pkcs12(key, cert, password=PASSWORD, cas=None):
    encryption = (serialization.BestAvailableEncryption(password.encode('utf-8')) if password
                  else serialization.NoEncryption())
    return pkcs12.serialize_key_and_certificates(b'seal', key, cert, cas, encryption)


def make_signing_pkcs12(password=PASSWORD, *, key='rsa', bits=2048, not_before=None, not_after=None,
                        key_usage='sign', cn='SecOps Test Seal Ağrı', eku=None):
    """(PKCS#12 bytes, certificate) of a fresh key with a self-signed certificate."""
    private = _key(key, bits)
    cert = make_certificate(private, cn=cn, not_before=not_before, not_after=not_after, key_usage=key_usage, eku=eku)
    return to_pkcs12(private, cert, password), cert


def make_pkcs12_with_iterations(password=PASSWORD, *, kdf_rounds=None, mac_iterations=None):
    """(PKCS#12 bytes, certificate) whose PBKDF2 count is `kdf_rounds` (written by cryptography, so the file opens
    with the password) and/or whose MAC count is `mac_iterations` (patched into the structure afterwards: the MAC no
    longer verifies, which only matters to a reader that gets that far)."""
    private = _key('rsa')
    cert = make_certificate(private)
    builder = serialization.PrivateFormat.PKCS12.encryption_builder()
    if kdf_rounds is not None:
        builder = builder.kdf_rounds(kdf_rounds)
    encryption = (builder.key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256())
                  .build(password.encode('utf-8')))
    data = pkcs12.serialize_key_and_certificates(b'seal', private, cert, None, encryption)
    if mac_iterations is not None:
        from asn1crypto import pkcs12 as asn1_pkcs12
        pfx = asn1_pkcs12.Pfx.load(data, strict=True)
        pfx['mac_data']['iterations'] = mac_iterations
        data = pfx.dump(force=True)
    return data, cert


def make_signing_chain(password=PASSWORD):
    """(PKCS#12 bytes with the CA inside, leaf certificate, CA certificate)."""
    ca_key = _key('rsa')
    ca = make_certificate(ca_key, cn='SecOps Test Root CA', ca=True)
    leaf_key = _key('rsa')
    leaf = make_certificate(leaf_key, cn='SecOps Test Seal (chain)', issuer=ca, issuer_key=ca_key)
    return to_pkcs12(leaf_key, leaf, password, cas=[ca]), leaf, ca


def make_certificate_only_pkcs12(password=PASSWORD):
    """A PKCS#12 holding a certificate and no private key."""
    key = _key('rsa')
    cert = make_certificate(key)
    encryption = serialization.BestAvailableEncryption(password.encode('utf-8'))
    return pkcs12.serialize_key_and_certificates(b'seal', None, None, [cert], encryption)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def validate(pdf_bytes, cert, *, index=0):
    """pyHanko's validation status of signature `index`, trusting `cert` (a `cryptography` certificate) only."""
    from asn1crypto import x509 as asn1_x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext
    reader = PdfFileReader(io.BytesIO(pdf_bytes))
    signature = reader.embedded_signatures[index]
    context = ValidationContext(trust_roots=[asn1_x509.Certificate.load(der(cert))], allow_fetching=False)
    return signature, validate_pdf_signature(signature, context)


def dummy_timestamper():
    """pyHanko's in-process time stamp authority with its own throwaway key and certificate (for a B-T seal without
    a server). (timestamper, its certificate)."""
    from asn1crypto import keys as asn1_keys
    from asn1crypto import x509 as asn1_x509
    from cryptography.x509 import ExtendedKeyUsage
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from pyhanko.sign.timestamps import DummyTimeStamper
    key = _key('rsa')
    now = _now()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'SecOps Test TSA')])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(key, hashes.SHA256()))
    tsa_key = asn1_keys.PrivateKeyInfo.load(key.private_bytes(serialization.Encoding.DER,
                                                              serialization.PrivateFormat.PKCS8,
                                                              serialization.NoEncryption()))
    return DummyTimeStamper(tsa_cert=asn1_x509.Certificate.load(der(cert)), tsa_key=tsa_key), cert


def sign_without_checks(pdf_bytes, pkcs12_bytes, password=PASSWORD):
    """`pdf_bytes` signed by pyHanko directly with the PKCS#12 (a plain signature, no field box), so a certificate
    `load_signing_key` would refuse can still be put in front of `services.scan_report_signing.validate`."""
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    signer = signers.SimpleSigner.load_pkcs12_data(pkcs12_bytes, other_certs=(), passphrase=password.encode('utf-8'))
    out = io.BytesIO()
    signers.PdfSigner(signers.PdfSignatureMetadata(field_name='Plain'), signer).sign_pdf(
        IncrementalPdfFileWriter(io.BytesIO(pdf_bytes)), output=out)
    return out.getvalue()


def minimal_pdf():
    """A small two-page PDF drawn by xhtml2pdf, the library the reports use."""
    from xhtml2pdf import pisa
    out = io.BytesIO()
    pisa.CreatePDF(io.BytesIO('<html><head><meta charset="utf-8"></head><body><p>Kapak</p><pdf:nextpage/>'
                              '<p>2</p></body></html>'.encode('utf-8')), dest=out)
    return out.getvalue()


def seal_widget(pdf_bytes, page_index=0):
    """The signature widget on page `page_index` of `pdf_bytes` (pypdf object), or None."""
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(pdf_bytes))
    for annot in reader.pages[page_index].get('/Annots') or []:
        annot = annot.get_object()
        if annot.get('/FT') == '/Sig' or (annot.get('/Parent') and annot['/Parent'].get_object().get('/FT') == '/Sig'):
            return annot
    return None


def pdf_text(pdf_bytes):
    from pypdf import PdfReader
    return '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf_bytes)).pages)


class TsaServer:
    """A loopback RFC 3161 server (http, 127.0.0.1) answering with pyHanko's `DummyTimeStamper`. `mode`: `ok`,
    `redirect` (302 to `/elsewhere`), `unavailable` (503), `slow` (sleeps past the client's timeout), `garbage`
    (200 with the right media type and a body that is not a time stamp), `huge` (a body over the client's limit),
    `auth` (401 unless the Basic header is `user:pass`), `drip_headers`, `drip_body` and `stall_body` (see
    `_slow_answer`). `requests` records (path, headers) of every request."""

    def __init__(self, mode='ok', *, sleep=None):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.mode = mode
        self.sleep = sleep
        self.requests = []
        self.timestamper, self.cert = dummy_timestamper()
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _slow_answer(self, mode):
                """A hostile or broken server that never trips a per-operation timeout: `drip_headers` sends the
                answer's header one byte at a time, `drip_body` sends the right headers and then the body one byte at
                a time, `stall_body` sends the headers and a few bytes of the body and then goes silent. All stop
                after `server.sleep` seconds (default 8) or when the client hangs up."""
                import time as _time
                limit = _time.monotonic() + (server.sleep or 8)

                def put(data):
                    self.wfile.write(data)
                    self.wfile.flush()
                try:
                    head = b'HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\n'
                    if mode == 'drip_headers':
                        put(head[:1])
                        while _time.monotonic() < limit:
                            _time.sleep(0.3)
                            put(b'X')
                        return
                    put(head + b'Content-Length: 60000\r\n\r\n')
                    if mode == 'stall_body':
                        put(b'0' * 10)
                        _time.sleep(max(limit - _time.monotonic(), 0))
                        return
                    while _time.monotonic() < limit:
                        put(b'0')
                        _time.sleep(0.3)
                except OSError:
                    pass

            def do_POST(self):
                import base64 as _b64
                import time as _time
                from asn1crypto import tsp
                body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
                server.requests.append((self.path, dict(self.headers)))
                mode = server.mode
                if mode == 'redirect' and self.path != '/elsewhere':
                    self.send_response(302)
                    self.send_header('Location', '/elsewhere')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if mode == 'unavailable':
                    self.send_response(503)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if mode == 'auth' and self.headers.get('Authorization') != \
                        'Basic ' + _b64.b64encode(b'user:pass').decode('ascii'):
                    self.send_response(401)
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                if mode in ('drip_headers', 'drip_body', 'stall_body'):
                    self._slow_answer(mode)
                    return
                if mode == 'slow':
                    _time.sleep(server.sleep or 3)
                if mode == 'garbage':
                    payload = b'this is not a time stamp'
                elif mode == 'huge':
                    payload = b'0' * (70 * 1024)
                else:
                    payload = server.timestamper.request_tsa_response(tsp.TimeStampReq.load(body)).dump()
                try:
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/timestamp-reply')
                    self.send_header('Content-Length', str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        self._server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self._server.daemon_threads = True
        self.url = f'http://127.0.0.1:{self._server.server_address[1]}/tsa'
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
