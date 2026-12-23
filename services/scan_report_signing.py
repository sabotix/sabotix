"""services/scan_report_signing.py -- the electronic seal of the scan report PDFs (RPT-03, PAdES).

The organisation's own certificate (a PKCS#12 file, `.p12`/`.pfx`) seals every PDF scan report the queue makes. The
seal is a PAdES certification signature (`ETSI.CAdES.detached`, SHA-256, no changes allowed afterwards) with a
visible box on the cover page, bottom right. It proves that the file was issued by the holder of the certificate and
has not changed since; it is not a qualified electronic seal (internal plan RPT-03, 1.1).

Signing is on exactly when a key is installed (K1 a): no switch, no per-report option. The key is two write-only
`system_setting` rows, the PKCS#12 (base64) and its password, both `is_secret=True`, written only by
`install_signing_key` from the admin card (K2 a); either may instead come from the environment (a Kubernetes Secret),
which the database row overrides. The certificate's public summary is a third, open row (`CERT_INFO_KEY`): the card
and the report pages read it and never touch the key.

Rules this module keeps:

- Saving is checking (`load_signing_key`): a key this installation cannot open, or one that cannot sign (expired, not
  yet valid, wrong key usage, an algorithm Acrobat refuses), is refused with a reason code (`SigningKeyError.reason`)
  and nothing is written.
- No log line, error text, audit detail, row, page or JSON answer carries the key, its password, the base64 or the CMS
  bytes. An exception from cryptography or pyHanko goes to the log under a reference (`utils.errors`), and the person
  gets a fixed sentence. `SigningMaterial` keeps the key in a closure, so neither `repr` nor `vars()` shows it.
- The key is opened when a report is signed, in that process, in memory, and dropped when `sign` returns. It is never
  cached, in the process or in Valkey.
- The visible box is drawn with ReportLab in DejaVu Sans (pyHanko's own text stamp falls back to Courier without
  `uharfbuzz`, which cannot print Turkish) and handed to pyHanko as an in-memory page (`_InMemoryPdfPage`): no file
  on disk, nothing shared between pods.
"""
import base64
import binascii
import io
import json
import logging
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from flask_babel import gettext, lazy_gettext

from utils.errors import LocalizedError, N_

logger = logging.getLogger(__name__)

# --- constants (SET-02: nobody tunes these; plan section 4) -----------------------------------------------------------

#: The largest PKCS#12 file accepted (the GitHub App PEM limit, `integrations.http.PEM_MAX_LEN`).
SIGNING_PKCS12_MAX_BYTES = 64 * 1024
#: The longest password accepted (`integrations.http.SECRET_MAX_LEN`).
SIGNING_PASSWORD_MAX_LEN = 512
#: The card and the queue warn when the certificate expires within this many days.
SIGNING_CERT_WARN_DAYS = 30
#: The signature field and the visible box: page 1 (the cover), bottom right, above the cover's footer (A4, points).
SEAL_FIELD_NAME = 'ScanReportSeal'
SEAL_PAGE = 0
SEAL_BOX = (330, 52, 565, 118)
SIGNATURE_MD = 'sha256'
#: Room kept for the signature with a time stamp (bytes of CMS; the PDF holds twice as many hex digits). Given, it
#: spares pyHanko's size-estimating request: one time stamp request per report, not two (a paid TSA bills each).
SIGNATURE_RESERVED_BYTES_WITH_TSA = 32 * 1024
#: The most iterations a PKCS#12 file may ask of its key derivation (PBKDF2, PBES1) and its MAC. The counts are in the
#: file and are worked through before anything else is checked, on every report and every Test: a small file with a
#: huge count would keep a request thread or the queue busy. Real files use 2,048 to a few hundred thousand.
SIGNING_PKCS12_MAX_ITERATIONS = 1_000_000
#: When a certificate has an extended key usage extension it must name one of these (Acrobat refuses a signer whose
#: extension names none): any, e-mail protection, Microsoft Document Signing, Adobe Authentic Documents. A TLS server
#: certificate (serverAuth) is the usual wrong file.
SIGNING_EXTENDED_KEY_USAGES = ('2.5.29.37.0', '1.3.6.1.5.5.7.3.4', '1.3.6.1.4.1.311.10.3.12', '1.2.840.113583.1.1.5')
#: Accepted keys: RSA of at least 2048 bits, EC on P-256 or P-384 (what PAdES and Acrobat accept).
RSA_MIN_BITS = 2048
EC_CURVES = {'secp256r1': 'p256', 'secp384r1': 'p384'}

#: The `system_setting` rows. Written out so the SET-04 scan reads them off the source (setting_key_policy.OWN_EDITOR).
PKCS12_KEY = 'SCAN_REPORT_SIGNING_PKCS12'
PASSWORD_KEY = 'SCAN_REPORT_SIGNING_PASSWORD'
CERT_INFO_KEY = 'SCAN_REPORT_SIGNING_CERT_INFO'

#: One install or removal at a time across every pod (`licence_service.install_licence`'s transaction lock).
INSTALL_LOCK_NAME = 'scan_report_signing_key'
_INSTALL_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext(coalesce(current_schema(), '') || ':' || :name))"

#: Where the key came from.
SOURCE_DATABASE = 'database'
SOURCE_ENVIRONMENT = 'environment'

#: Where the password of an installed key came from (`install_signing_key`).
PASSWORD_TYPED = 'typed'
PASSWORD_ENVIRONMENT = 'environment'
PASSWORD_NONE = 'none'

# --- reasons ----------------------------------------------------------------------------------------------------------

EMPTY = 'empty'
TOO_LONG = 'too_long'
NOT_PKCS12 = 'not_pkcs12'
WRONG_PASSWORD = 'wrong_password'
PASSWORD_INVALID = 'password_invalid'
NO_PRIVATE_KEY = 'no_private_key'
NO_CERTIFICATE = 'no_certificate'
KEY_MISMATCH = 'key_mismatch'
UNSUPPORTED_KEY = 'unsupported_key'
EXPIRED = 'expired'
NOT_YET_VALID = 'not_yet_valid'
KEY_USAGE = 'key_usage'
EXTENDED_KEY_USAGE = 'extended_key_usage'
TOO_MANY_ITERATIONS = 'too_many_iterations'
#: Only at signing time: the stored base64 does not decode.
UNREADABLE = 'unreadable'

#: The reason in a few words, for the card's refusal and the test result.
REASON_TEXT = {
    EMPTY: lazy_gettext('no file was given'),
    TOO_LONG: lazy_gettext('the file is larger than 64 KB'),
    NOT_PKCS12: lazy_gettext('the file is not a PKCS#12 (.p12 or .pfx) file'),
    WRONG_PASSWORD: lazy_gettext('the password does not open the file'),
    PASSWORD_INVALID: lazy_gettext('the password is longer than 512 characters or contains control characters'),
    NO_PRIVATE_KEY: lazy_gettext('the file holds no private key'),
    NO_CERTIFICATE: lazy_gettext('the file holds no certificate'),
    KEY_MISMATCH: lazy_gettext('the certificate does not belong to the private key'),
    UNSUPPORTED_KEY: lazy_gettext('the key is not RSA of at least 2048 bits or EC on P-256 or P-384'),
    EXPIRED: lazy_gettext('the certificate has expired'),
    NOT_YET_VALID: lazy_gettext('the certificate is not valid yet'),
    KEY_USAGE: lazy_gettext('the certificate may not be used for signatures (key usage)'),
    EXTENDED_KEY_USAGE: lazy_gettext('the certificate is meant for another purpose, not for signing documents '
                                     '(extended key usage)'),
    TOO_MANY_ITERATIONS: lazy_gettext('the file asks for more than 1,000,000 key derivation rounds'),
    UNREADABLE: lazy_gettext('the stored key cannot be read'),
}

#: What a report the queue could not seal says (K5 a: it fails). One sentence per reason, so the page translates it.
REFUSAL_MSGIDS = {
    EMPTY: N_('The report could not be sealed: the signing key is empty.'),
    TOO_LONG: N_('The report could not be sealed: the signing key is larger than 64 KB.'),
    NOT_PKCS12: N_('The report could not be sealed: the signing key is not a PKCS#12 file.'),
    WRONG_PASSWORD: N_('The report could not be sealed: the password does not open the signing key.'),
    PASSWORD_INVALID: N_('The report could not be sealed: the password of the signing key is not usable.'),
    NO_PRIVATE_KEY: N_('The report could not be sealed: the signing key holds no private key.'),
    NO_CERTIFICATE: N_('The report could not be sealed: the signing key holds no certificate.'),
    KEY_MISMATCH: N_('The report could not be sealed: the certificate does not belong to the private key.'),
    UNSUPPORTED_KEY: N_('The report could not be sealed: the key type is not supported.'),
    EXPIRED: N_('The report could not be sealed: the signing certificate has expired.'),
    NOT_YET_VALID: N_('The report could not be sealed: the signing certificate is not valid yet.'),
    KEY_USAGE: N_('The report could not be sealed: the certificate may not be used for signatures.'),
    EXTENDED_KEY_USAGE: N_('The report could not be sealed: the certificate is meant for another purpose, not for '
                           'signing documents.'),
    TOO_MANY_ITERATIONS: N_('The report could not be sealed: the signing key asks for too much computation.'),
    UNREADABLE: N_('The report could not be sealed: the stored signing key cannot be read.'),
}


def reason_text(reason):
    """The reason code in a few words, in the request's language (a plain `str`)."""
    text = REASON_TEXT.get(reason)
    return str(text) if text is not None else gettext('the key cannot be used')


class SigningKeyError(ValueError):
    """The key cannot be used: `reason` is one of the codes above. The text is the code, never a part of the key."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class SigningRefused(LocalizedError):
    """A report that should be sealed and cannot be (K5 a: the queue fails it for good, with this sentence)."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(REFUSAL_MSGIDS.get(reason, N_('The report could not be sealed: the signing key cannot be '
                                                       'used.')))


# --- the key ----------------------------------------------------------------------------------------------------------

def _utc(now=None):
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)


def _iso(moment):
    return _utc(moment).replace(microsecond=0).isoformat() if moment is not None else None


def _name_part(name, oid):
    try:
        values = name.get_attributes_for_oid(oid)
    except Exception:
        return None
    return values[0].value if values else None


def _name(name):
    from cryptography.x509.oid import NameOID
    return {'cn': _name_part(name, NameOID.COMMON_NAME), 'o': _name_part(name, NameOID.ORGANIZATION_NAME),
            'c': _name_part(name, NameOID.COUNTRY_NAME)}


@dataclass(frozen=True)
class CertSummary:
    """What anything shows of a signing key: the certificate's public fields, never the key. The certificate is in
    every sealed PDF anyway."""

    subject: dict
    issuer: dict
    serial: str                 # hex, upper case
    not_before: str             # ISO, UTC
    not_after: str
    fingerprint_sha256: str     # of the certificate (DER), hex, lower case
    key_type: str               # 'rsa-2048', 'ec-p256'
    self_signed: bool
    chain_length: int
    warnings: tuple = ()        # 'no_key_usage'

    @property
    def subject_cn(self):
        return self.subject.get('cn') or self.subject.get('o') or self.serial

    def as_dict(self):
        return {'subject': dict(self.subject), 'issuer': dict(self.issuer), 'serial': self.serial,
                'not_before': self.not_before, 'not_after': self.not_after,
                'fingerprint_sha256': self.fingerprint_sha256, 'key_type': self.key_type,
                'self_signed': self.self_signed, 'chain_length': self.chain_length, 'warnings': list(self.warnings)}


class SigningMaterial:
    """An opened key: its `CertSummary` and a way to build pyHanko's signer. The PKCS#12 bytes and the password live
    only in the closure of `_signer`, so `repr`, `vars()` and a traceback's locals of this object show neither."""

    __slots__ = ('summary', 'source', '_signer')

    def __init__(self, summary, source, signer_factory):
        self.summary = summary
        self.source = source
        self._signer = signer_factory

    def signer(self):
        return self._signer()

    def __repr__(self):
        return f'<SigningMaterial {self.summary.fingerprint_sha256[:16]} from {self.source}>'


def _check_password(password):
    if password is None:
        return None
    if not isinstance(password, str) or len(password) > SIGNING_PASSWORD_MAX_LEN \
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in password):
        raise SigningKeyError(PASSWORD_INVALID)
    return password


def _algorithm_iterations(algorithm):
    """The iteration count an encryption algorithm names (PBES2 with PBKDF2 or scrypt, or PBES1), or None."""
    name = algorithm['algorithm'].native
    parameters = algorithm['parameters']
    if name == 'pbes2':
        derived = parameters['key_derivation_func']['parameters'].native
        if isinstance(derived, dict):
            return derived.get('iteration_count') or derived.get('cost_parameter')
        return None
    try:
        return parameters['iterations'].native
    except (KeyError, TypeError, ValueError):
        return None


def _pkcs12_iterations(data):
    """The largest key derivation or MAC iteration count in a PKCS#12 structure, read without the password; None when
    `data` is not a PKCS#12 structure at all (so a wrong password and a file that is not PKCS#12 get different
    reasons: cryptography raises the same `ValueError` for both). 0 when the file names no count."""
    try:
        from asn1crypto import pkcs12 as asn1_pkcs12
        pfx = asn1_pkcs12.Pfx.load(data, strict=True)
        if pfx['version'].native != 'v3' or pfx['auth_safe']['content_type'].native not in ('data', 'signed_data'):
            return None
        counts = []
        if pfx['mac_data'].native:
            counts.append(pfx['mac_data']['iterations'].native)
        if pfx['auth_safe']['content_type'].native == 'data':
            for info in asn1_pkcs12.AuthenticatedSafe.load(pfx['auth_safe']['content'].native):
                kind = info['content_type'].native
                if kind == 'encrypted_data':
                    counts.append(_algorithm_iterations(
                        info['content']['encrypted_content_info']['content_encryption_algorithm']))
                elif kind == 'data':
                    for bag in asn1_pkcs12.SafeContents.load(info['content'].native):
                        if bag['bag_id'].native == 'pkcs8_shrouded_key_bag':
                            counts.append(_algorithm_iterations(bag['bag_value']['encryption_algorithm']))
        return max([count for count in counts if isinstance(count, int)] or [0])
    except Exception:
        return None


def _key_type(key):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < RSA_MIN_BITS:
            raise SigningKeyError(UNSUPPORTED_KEY)
        return f'rsa-{key.key_size}'
    if isinstance(key, ec.EllipticCurvePrivateKey):
        curve = EC_CURVES.get(key.curve.name)
        if curve is None:
            raise SigningKeyError(UNSUPPORTED_KEY)
        return f'ec-{curve}'
    raise SigningKeyError(UNSUPPORTED_KEY)


def _public_der(public_key):
    from cryptography.hazmat.primitives import serialization
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_signing_key(pkcs12_bytes, password, *, now=None, source=SOURCE_DATABASE):
    """`SigningMaterial` for a PKCS#12 file and its password (str, or None for none); `SigningKeyError` when the file
    is empty, larger than `SIGNING_PKCS12_MAX_BYTES`, not PKCS#12, not opened by the password, or holds no usable key
    and certificate for a signature now (the reasons above). Nothing of the key reaches the exception."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import pkcs12

    if not isinstance(pkcs12_bytes, (bytes, bytearray)) or not pkcs12_bytes:
        raise SigningKeyError(EMPTY)
    data = bytes(pkcs12_bytes)
    if len(data) > SIGNING_PKCS12_MAX_BYTES:
        raise SigningKeyError(TOO_LONG)
    password = _check_password(password)
    iterations = _pkcs12_iterations(data)
    if iterations is None:
        raise SigningKeyError(NOT_PKCS12)
    if iterations > SIGNING_PKCS12_MAX_ITERATIONS:
        raise SigningKeyError(TOO_MANY_ITERATIONS)      # before the password is tried: that is the expensive step
    passphrase = password.encode('utf-8') if password else None
    try:
        key, cert, additional = pkcs12.load_key_and_certificates(data, passphrase)
    except Exception:
        # cryptography: "Invalid password or PKCS12 data". The structure was read above, so it is the password.
        raise SigningKeyError(WRONG_PASSWORD) from None
    if key is None:
        raise SigningKeyError(NO_PRIVATE_KEY)
    if cert is None:
        raise SigningKeyError(NO_CERTIFICATE)
    key_type = _key_type(key)
    if _public_der(key.public_key()) != _public_der(cert.public_key()):
        raise SigningKeyError(KEY_MISMATCH)
    moment = _utc(now)
    if cert.not_valid_after_utc <= moment:
        raise SigningKeyError(EXPIRED)
    if cert.not_valid_before_utc > moment:
        raise SigningKeyError(NOT_YET_VALID)
    warnings = []
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        warnings.append('no_key_usage')
    else:
        if not (usage.digital_signature or usage.content_commitment):
            raise SigningKeyError(KEY_USAGE)
    try:
        purposes = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        pass
    else:
        if not any(purpose.dotted_string in SIGNING_EXTENDED_KEY_USAGES for purpose in purposes):
            raise SigningKeyError(EXTENDED_KEY_USAGE)
    summary = CertSummary(
        subject=_name(cert.subject), issuer=_name(cert.issuer), serial=format(cert.serial_number, 'X'),
        not_before=_iso(cert.not_valid_before_utc), not_after=_iso(cert.not_valid_after_utc),
        fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(), key_type=key_type,
        self_signed=cert.subject == cert.issuer, chain_length=1 + len(additional or ()), warnings=tuple(warnings))

    def signer_factory():
        from pyhanko.sign.signers import SimpleSigner
        return SimpleSigner.load_pkcs12_data(data, other_certs=(), passphrase=passphrase)

    return SigningMaterial(summary, source, signer_factory)


# --- the stored rows --------------------------------------------------------------------------------------------------

def _row(session, key):
    from models import SystemSetting
    return session.get(SystemSetting, key, populate_existing=True)


def _stored(session, key):
    """(value, source) of a key: the database row, else the environment, else (None, None). The row's value as it is
    stored (SEC-24: a sealed one is not opened here): for whether a key is installed and where. `load_configured`
    opens."""
    row = _row(session, key)
    if row is not None and row.value is not None:
        return row.value, SOURCE_DATABASE
    value = os.environ.get(key)
    if value is not None:
        return value, SOURCE_ENVIRONMENT
    return None, None


def _opened(key, value):
    """SEC-24: a stored row's value in clear (a sealed one opened in memory). One that does not open is
    `SigningKeyError(UNREADABLE)`: the key is installed and cannot be used, so the report is not sealed and the card
    says so; it never falls back to the environment's key or password."""
    from services.secret_seal import SecretUnreadable
    from services.settings_service import open_stored
    try:
        return open_stored(key, value)
    except SecretUnreadable:
        pass                            # raised outside the handler: no chained exception
    raise SigningKeyError(UNREADABLE)


def _stored_many(session, keys):
    """`{key: (value, source)}` for `keys`, the database rows read in ONE statement and then, key by key, the
    environment. Two separate reads straddled a key rotation (the old file with the new password); one statement sees
    one snapshot. SEC-24: a row's value is as it is stored; `load_configured` opens it (`_opened`), the key first and
    the password only when a key is installed, so a leftover password row cannot fail an installation without a key."""
    from models import SystemSetting
    rows = {row_key: value for row_key, value in
            session.query(SystemSetting.key, SystemSetting.value).filter(SystemSetting.key.in_(tuple(keys)))}
    found = {}
    for key in keys:
        if rows.get(key) is not None:
            found[key] = (rows[key], SOURCE_DATABASE)
        elif os.environ.get(key) is not None:
            found[key] = (os.environ[key], SOURCE_ENVIRONMENT)
        else:
            found[key] = (None, None)
    return found


def _decode(text):
    if not isinstance(text, str) or not text.strip():
        raise SigningKeyError(EMPTY)
    try:
        return base64.b64decode(''.join(text.split()), validate=True)
    except (binascii.Error, ValueError):
        raise SigningKeyError(UNREADABLE) from None


def is_configured(session=None):
    """Whether a key is installed (database or environment): signing is on (K1 a). Reads no key."""
    from models import db
    session = session or db.session
    value, _source = _stored(session, PKCS12_KEY)
    return bool(value and value.strip())


def load_configured(session=None, *, now=None):
    """The installed key, opened: `SigningMaterial`, or None when no key is installed (signing off).
    `SigningKeyError` when one is installed and cannot sign now (expired, wrong password, unreadable)."""
    from models import db
    session = session or db.session
    stored = _stored_many(session, (PKCS12_KEY, PASSWORD_KEY))
    encoded, source = stored[PKCS12_KEY]
    if not encoded or not encoded.strip():
        return None
    password, password_source = stored[PASSWORD_KEY]
    # SEC-24: a sealed row is opened here, in memory. One that does not open is `SigningKeyError(UNREADABLE)`; the
    # environment's key or password is never used in its place.
    if source == SOURCE_DATABASE:
        encoded = _opened(PKCS12_KEY, encoded)
    if password and password_source == SOURCE_DATABASE:
        password = _opened(PASSWORD_KEY, password)
    return load_signing_key(_decode(encoded), password or None, now=now, source=source)


def _cert_info(session):
    row = _row(session, CERT_INFO_KEY)
    if row is None or not row.value:
        return None
    try:
        info = json.loads(row.value)
    except ValueError:
        return None
    return info if isinstance(info, dict) else None


def _open_with(data, typed_password, now):
    """Open an uploaded file: with the typed password; with an empty field, the environment's password, then none.
    (material, password source)."""
    if typed_password:
        return load_signing_key(data, typed_password, now=now), PASSWORD_TYPED
    env_password = os.environ.get(PASSWORD_KEY)
    if env_password:
        try:
            return load_signing_key(data, env_password, now=now), PASSWORD_ENVIRONMENT
        except SigningKeyError as exc:
            if exc.reason != WRONG_PASSWORD:
                raise
    return load_signing_key(data, None, now=now), PASSWORD_NONE


def _write(session, key, value, description, *, secret):
    from models import SystemSetting
    row = _row(session, key)
    if row is None:
        session.add(SystemSetting(key=key, value=value, description=description, is_secret=secret))
    else:
        row.value, row.description, row.is_secret = value, description, secret


def _delete(session, key):
    row = _row(session, key)
    if row is not None:
        session.delete(row)


def _describe(info):
    return (f"subject CN {info.get('subject', {}).get('cn') or '-'}, serial {info.get('serial')}, "
            f"fingerprint {info.get('fingerprint_sha256')}, valid until {info.get('not_after')}")


@dataclass(frozen=True)
class InstallResult:
    summary: CertSummary
    replaced: dict = None       # the previous certificate's info, when a database key was replaced
    password_source: str = PASSWORD_TYPED
    warnings: tuple = field(default=())


def install_signing_key(pkcs12_bytes, password, *, actor, session=None, now=None):
    """Check a PKCS#12 file and install it as the signing key (plan 3.2). Raises `SigningKeyError`, with nothing
    written, when the file cannot be opened or cannot sign.

    The password: the typed one; with an empty field, the environment's `SCAN_REPORT_SIGNING_PASSWORD`, then none. So
    every stored key is one this installation opens. A typed password is stored (write-only); with the environment's,
    the database row is removed so the environment's is read; with none, an empty row keeps an environment password
    from being tried.

    The two secret rows, the open certificate summary and the audit row (`scan_report_signing_key_installed`, or
    `_replaced` naming both fingerprints) are one transaction, under a transaction lock across pods. The detail names
    the certificate and says `***` for the key and the password.
    """
    from sqlalchemy import text
    from models import db
    from utils.audit import commit_audited_transaction, principal_label
    session = session or db.session
    moment = _utc(now)
    material, password_source = _open_with(pkcs12_bytes, password, moment)
    if password_source == PASSWORD_TYPED:
        from services.settings_service import SealedMarkerRefused, carries_sealed_marker
        if carries_sealed_marker(password):
            # SEC-24: stored, it would be taken for an encrypted value. The page refuses it first, with the sentence;
            # this is the stop behind it, before anything is written.
            raise SealedMarkerRefused(PASSWORD_KEY)
    summary = material.summary
    info = {**summary.as_dict(), 'installed_at': _iso(moment), 'installed_by': principal_label(actor),
            'password': password_source}
    try:
        session.execute(text(_INSTALL_LOCK_SQL), {'name': INSTALL_LOCK_NAME})
        previous = _cert_info(session) if _row(session, PKCS12_KEY) is not None else None
        _write(session, PKCS12_KEY, base64.b64encode(bytes(pkcs12_bytes)).decode('ascii'),
               'Scan report signing key (PKCS#12, base64; RPT-03)', secret=True)
        if password_source == PASSWORD_TYPED:
            _write(session, PASSWORD_KEY, password, 'Password of the scan report signing key (RPT-03)', secret=True)
        elif password_source == PASSWORD_NONE:
            _write(session, PASSWORD_KEY, '', 'Password of the scan report signing key (RPT-03)', secret=True)
        else:
            _delete(session, PASSWORD_KEY)
        _write(session, CERT_INFO_KEY, json.dumps(info, sort_keys=True),
               'Certificate of the scan report signing key (public; RPT-03)', secret=False)
        detail = (f'Scan report signing key installed: {_describe(info)}; '
                  f'{PKCS12_KEY}=***, {PASSWORD_KEY}=*** (password: {password_source}).')
        action = 'scan_report_signing_key_installed'
        if previous is not None:
            action = 'scan_report_signing_key_replaced'
            detail += f" It replaces fingerprint {previous.get('fingerprint_sha256')}."
        commit_audited_transaction(action, target_type='scan_report_signing_key',
                                   target_id=summary.fingerprint_sha256[:32], detail=detail, session=session,
                                   actor=actor)
    except BaseException:
        session.rollback()
        raise
    logger.info('[SCAN_REPORT_SIGN] signing key %s installed (%s).', summary.fingerprint_sha256[:16],
                'replaced' if previous is not None else 'new')
    return InstallResult(summary=summary, replaced=previous, password_source=password_source,
                         warnings=summary.warnings)


def remove_signing_key(*, actor, session=None):
    """Remove the database's signing key (its three rows) with its audit row, in one transaction under the lock.
    Returns the removed certificate's info, or None when the database held no key (nothing written). A key from the
    environment is not removed here: it is removed where it is set."""
    from sqlalchemy import text
    from models import db
    from utils.audit import commit_audited_transaction
    session = session or db.session
    try:
        session.execute(text(_INSTALL_LOCK_SQL), {'name': INSTALL_LOCK_NAME})
        if _row(session, PKCS12_KEY) is None:
            session.rollback()
            return None
        info = _cert_info(session) or {}
        for key in (PKCS12_KEY, PASSWORD_KEY, CERT_INFO_KEY):
            _delete(session, key)
        detail = (f"Scan report signing key removed: {_describe(info)}; {PKCS12_KEY}=***, {PASSWORD_KEY}=***. "
                  'Reports are no longer sealed.')
        commit_audited_transaction('scan_report_signing_key_removed', target_type='scan_report_signing_key',
                                   target_id=(info.get('fingerprint_sha256') or 'unknown')[:32], detail=detail,
                                   session=session, actor=actor)
    except BaseException:
        session.rollback()
        raise
    logger.info('[SCAN_REPORT_SIGN] signing key %s removed.', (info.get('fingerprint_sha256') or '')[:16])
    return info


def _days_left(not_after, now):
    try:
        end = datetime.fromisoformat(not_after)
    except (TypeError, ValueError):
        return None
    return (_utc(end) - _utc(now)).total_seconds() / 86400.0


def certificate_status(session=None, *, now=None):
    """What the card shows (plan 3.2): `{'configured', 'source', 'info', 'state', 'days_left', 'reason',
    'password_source', ...}`.

    `state` is `off` (no key), `ok`, `expiring` (within `SIGNING_CERT_WARN_DAYS`), `expired` or `unusable` (a key that
    cannot be opened: `reason`). The key is opened every time, the database's as well as the environment's: a key
    saved with the environment's password stops opening when that secret is rotated or removed, and every PDF report
    then fails for good (K5), so the card must not say On. (Opening is bounded: `SIGNING_PKCS12_MAX_ITERATIONS`.)
    `password_source` is `typed`, `environment` or `none`."""
    from models import db
    session = session or db.session
    moment = _utc(now)
    encoded, source = _stored(session, PKCS12_KEY)
    result = {'configured': bool(encoded and encoded.strip()), 'source': source, 'info': None, 'state': 'off',
              'days_left': None, 'reason': None, 'reason_text': None, 'warn_days': SIGNING_CERT_WARN_DAYS,
              'password_source': None}
    if not result['configured']:
        result['source'] = None
        return result
    stored_info = _cert_info(session) if source == SOURCE_DATABASE else None
    reason, material = None, None
    try:
        material = load_configured(session, now=moment)
    except SigningKeyError as exc:
        reason = exc.reason
    info = stored_info
    if material is not None:
        opened = material.summary.as_dict()
        if stored_info is not None and stored_info.get('fingerprint_sha256') == opened['fingerprint_sha256']:
            opened.update({key: stored_info[key] for key in ('installed_at', 'installed_by', 'password')
                           if key in stored_info})
        info = opened
    result['info'] = info
    if source == SOURCE_DATABASE:
        result['password_source'] = (stored_info or {}).get('password')
    else:
        result['password_source'] = PASSWORD_ENVIRONMENT if os.environ.get(PASSWORD_KEY) else PASSWORD_NONE
    days = _days_left((info or {}).get('not_after'), moment)
    result['days_left'] = int(days) if days is not None and days >= 0 else days
    if reason is not None:
        result.update(state=EXPIRED if reason == EXPIRED else 'unusable', reason=reason,
                      reason_text=reason_text(reason))
    elif days is not None and days <= 0:
        result['state'] = EXPIRED
    elif days is not None and days <= SIGNING_CERT_WARN_DAYS:
        result['state'] = 'expiring'
    else:
        result['state'] = 'ok'
    return result


# --- the visible seal -------------------------------------------------------------------------------------------------

_FONT = 'SecOpsSealDejaVu'
_FONT_BOLD = 'SecOpsSealDejaVuBold'


def _register_fonts():
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    registered = pdfmetrics.getRegisteredFontNames()
    if _FONT in registered and _FONT_BOLD in registered:
        return
    fonts_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'static', 'fonts')
    pdfmetrics.registerFont(TTFont(_FONT, os.path.join(fonts_dir, 'DejaVuSans.ttf')))
    pdfmetrics.registerFont(TTFont(_FONT_BOLD, os.path.join(fonts_dir, 'DejaVuSans-Bold.ttf')))


def pdf_fonts():
    """`(regular, bold)` names of the DejaVu Sans fonts the seal is drawn in, registered with ReportLab: for the other
    PDFs this installation draws with ReportLab (AUD-01's pack manifest and control mapping), so Turkish letters work
    the same way and no second copy of the fonts is registered."""
    _register_fonts()
    return _FONT, _FONT_BOLD


def _fit(text, font, size, width):
    """`text` cut with an ellipsis so it is at most `width` points wide."""
    from reportlab.pdfbase.pdfmetrics import stringWidth
    text = ' '.join(str(text or '').split())
    if stringWidth(text, font, size) <= width:
        return text
    while text and stringWidth(text + '…', font, size) > width:
        text = text[:-1]
    return text + '…'


def seal_lines(*, site_name, subject_cn, signed_at, report_no, verify_url, tsa_host=None):
    """The visible seal's title and lines, in the active locale (the caller sets the report's language)."""
    from services.locale_service import format_ldate
    lines = [site_name or '',
             gettext('Signed by: %(name)s', name=subject_cn or ''),
             gettext('Date: %(when)s UTC', when=format_ldate(_utc(signed_at).replace(tzinfo=None), 'yMMMdHm'))]
    if tsa_host:
        lines.append(gettext('Time stamp: %(host)s', host=tsa_host))
    lines.append(gettext('Report number: %(number)s', number=report_no or ''))
    lines.append(gettext('Verification: %(url)s', url=verify_url or ''))
    return gettext('ELECTRONIC SEAL'), lines


def draw_seal(title, lines):
    """The visible seal as a one-page PDF exactly the size of `SEAL_BOX`: a thin frame, the title, the lines, in
    DejaVu Sans (Turkish letters as vector text). Bytes in memory."""
    from reportlab.lib.colors import Color
    from reportlab.pdfgen import canvas
    _register_fonts()
    width, height = SEAL_BOX[2] - SEAL_BOX[0], SEAL_BOX[3] - SEAL_BOX[1]
    out = io.BytesIO()
    page = canvas.Canvas(out, pagesize=(width, height), pageCompression=1)
    page.setTitle('Seal')
    page.setFillColor(Color(1, 1, 1))
    page.setStrokeColor(Color(0.2, 0.33, 0.55))
    page.setLineWidth(0.8)
    page.rect(0.5, 0.5, width - 1, height - 1, stroke=1, fill=1)
    inner = width - 10
    page.setFillColor(Color(0.2, 0.33, 0.55))
    page.setFont(_FONT_BOLD, 7.5)
    page.drawString(5, height - 11, _fit(title, _FONT_BOLD, 7.5, inner))
    page.setFillColor(Color(0.12, 0.14, 0.18))
    size = 6.2 if len(lines) <= 5 else 5.8
    step = (height - 17) / max(len(lines), 1)
    y = height - 11 - step
    for line in lines:
        page.setFont(_FONT, size)
        page.drawString(5, y, _fit(line, _FONT, size, inner))
        y -= step
    page.showPage()
    page.save()
    return out.getvalue()


def _in_memory_page_class():
    from pyhanko.pdf_utils.content import BoxConstraints, ImportedPdfPage
    from pyhanko.pdf_utils.reader import PdfFileReader

    class _InMemoryPdfPage(ImportedPdfPage):
        """pyHanko's `ImportedPdfPage` reads a file by its name; this one reads bytes in memory (no disk)."""

        def __init__(self, data, page_ix=0):
            self.data = data
            super().__init__(None, page_ix)

        def render(self) -> bytes:
            writer = self._ensure_writer
            reader = PdfFileReader(io.BytesIO(self.data))
            xobj = writer.import_page_as_xobject(reader, page_ix=self.page_ix)
            name = b'/Import' + binascii.hexlify(uuid.uuid4().bytes)
            self.resources.xobject[name.decode('ascii')] = xobj
            x1, y1, x2, y2 = xobj.get_object()['/BBox']
            self.box = BoxConstraints(width=abs(x1 - x2), height=abs(y1 - y2))
            return name + b' Do'

    return _InMemoryPdfPage


# --- signing ----------------------------------------------------------------------------------------------------------

def document_seal(material, *, tsa_host=None):
    """`data['document']['seal']`: what the document control section prints of the seal (only while signing is on).

    Only what is known before the file is signed: the certificate, and that a time stamp will be requested from
    `tsa_host`. Not the level (B-B or B-T) and not that a time stamp exists: the PDF is written before the server has
    answered and cannot be corrected after it is sealed, so the outcome is for the signature panel and
    `n_scan_report.signature_info`."""
    summary = material.summary
    return {'subject_cn': summary.subject_cn, 'serial': summary.serial,
            'fingerprint_sha256': summary.fingerprint_sha256, 'tsa_host': tsa_host}


def sign(pdf, *, material, report_no, language, site_name, verify_url, now=None, timestamper=None, tsa_host=None,
         bytes_reserved=None):
    """Seal `pdf` (bytes) with `material`: (signed bytes, `signature_info`).

    A certification signature (no changes allowed), PAdES (`ETSI.CAdES.detached`), SHA-256, with the visible box on
    page 1 (`SEAL_BOX`), written as an incremental update (the original bytes stay a prefix). `timestamper` adds an
    RFC 3161 time stamp (B-T). pyHanko's and cryptography's exceptions propagate to the caller, which logs them under
    a reference."""
    from flask_babel import force_locale
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.pdf_utils.layout import AxisAlignment, InnerScaling, Margins, SimpleBoxLayoutRule
    from pyhanko.sign import fields, signers
    from pyhanko.sign.fields import MDPPerm, SigSeedSubFilter
    from pyhanko.stamp import StaticStampStyle

    moment = _utc(now)
    summary = material.summary
    with force_locale(language or 'en'):
        title, lines = seal_lines(site_name=site_name, subject_cn=summary.subject_cn, signed_at=moment,
                                  report_no=report_no, verify_url=verify_url, tsa_host=tsa_host)
    appearance = draw_seal(title, lines)
    style = StaticStampStyle(
        border_width=0, background=_in_memory_page_class()(appearance), background_opacity=1.0,
        background_layout=SimpleBoxLayoutRule(x_align=AxisAlignment.ALIGN_MID, y_align=AxisAlignment.ALIGN_MID,
                                              margins=Margins(0, 0, 0, 0),
                                              inner_content_scaling=InnerScaling.SHRINK_TO_FIT))
    meta = signers.PdfSignatureMetadata(
        field_name=SEAL_FIELD_NAME, md_algorithm=SIGNATURE_MD, reason=f'Scan report {report_no}',
        name=site_name or None, certify=True, docmdp_permissions=MDPPerm.NO_CHANGES,
        subfilter=SigSeedSubFilter.PADES, embed_validation_info=False, use_pades_lta=False)
    pdf_signer = signers.PdfSigner(
        meta, material.signer(), timestamper=timestamper, stamp_style=style,
        new_field_spec=fields.SigFieldSpec(SEAL_FIELD_NAME, on_page=SEAL_PAGE, box=SEAL_BOX))
    writer = IncrementalPdfFileWriter(io.BytesIO(bytes(pdf)), strict=False)
    out = io.BytesIO()
    pdf_signer.sign_pdf(writer, output=out, bytes_reserved=bytes_reserved)
    signed = out.getvalue()
    info = {'level': 'B-T' if timestamper is not None else 'B-B', 'field_name': SEAL_FIELD_NAME,
            'signed_at': _iso(moment), 'subject_cn': summary.subject_cn, 'serial': summary.serial,
            'fingerprint_sha256': summary.fingerprint_sha256, 'tsa': 'ok' if timestamper is not None else 'none',
            'tsa_host': tsa_host if timestamper is not None else None, 'md': SIGNATURE_MD, 'certify': True}
    return signed, info


def sign_if_configured(pdf, *, report, material, site_name, verify_url, now=None, timestamper=None, tsa_host=None):
    """`(bytes, signature_info)`: `pdf` sealed when `material` is a key and the report is a PDF; `(pdf, None)`
    unchanged otherwise (signing off, or a Word or CSV file: RPT-02, those are never sealed)."""
    if material is None or (getattr(report, 'format', None) or 'pdf') != 'pdf':
        return pdf, None
    return sign(pdf, material=material, report_no=getattr(report, 'report_no', None),
                language=getattr(report, 'language', None) or 'en', site_name=site_name, verify_url=verify_url,
                now=now, timestamper=timestamper, tsa_host=tsa_host)


# --- the time stamp server (plan 3.7) ---------------------------------------------------------------------------------

#: One socket operation (the connect, one read) waits this long (seconds).
TSA_TIMEOUT_SECONDS = 10
#: One time stamp request, from the first byte sent to the last byte read, ends after this long (seconds), whatever the
#: server does in between. `TSA_TIMEOUT_SECONDS` alone does not bound it: a server that sends one byte every 9 seconds
#: never trips a per-operation timeout. A seal asks the server once, and at most three times when the reserved room
#: was too small, so a seal waits for a time stamp at most three times this.
TSA_TOTAL_SECONDS = 30
#: The longest time stamp answer read; a longer one is refused (`too_large`).
TSA_MAX_RESPONSE_BYTES = 64 * 1024
TSA_READ_CHUNK_BYTES = 4096
TSA_URL_KEY = 'SCAN_REPORT_TSA_URL'
TSA_USERNAME_KEY = 'SCAN_REPORT_TSA_USERNAME'
TSA_PASSWORD_KEY = 'SCAN_REPORT_TSA_PASSWORD'

#: `signature_info.tsa` is `none`, `ok` or `failed:<one of these>`.
TSA_TIMEOUT, TSA_REFUSED, TSA_REDIRECT, TSA_BAD_RESPONSE, TSA_AUTH, TSA_TOO_LARGE = (
    'timeout', 'refused', 'redirect', 'bad_response', 'auth', 'too_large')
#: SEC-24: the stored password of the time stamp server does not open; no request was sent.
TSA_PASSWORD_UNREADABLE = 'password_unreadable'
TSA_REASON_TEXT = {
    TSA_TIMEOUT: lazy_gettext('the time stamp server did not answer in time'),
    TSA_REFUSED: lazy_gettext('the time stamp server could not be reached'),
    TSA_REDIRECT: lazy_gettext('the time stamp server answered with a redirect, which is not followed'),
    TSA_BAD_RESPONSE: lazy_gettext('the time stamp server did not answer with a time stamp'),
    TSA_AUTH: lazy_gettext('the time stamp server refused the user name or password'),
    TSA_TOO_LARGE: lazy_gettext('the time stamp answer was too large'),
    TSA_PASSWORD_UNREADABLE: lazy_gettext('the stored password of the time stamp server cannot be read'),
}


def tsa_reason_text(code):
    """A `signature_info.tsa` value (`failed:<code>`, or the code) in a few words, in the request's language."""
    code = str(code or '').split(':', 1)[-1]
    text = TSA_REASON_TEXT.get(code)
    return str(text) if text is not None else gettext('the time stamp server did not answer as expected')


def tsa_address_allowed(url):
    """Whether the time stamp server's address may be asked: the connection address check with http allowed (this
    feature only), run before every request and by the Test button, not only when the address is saved (a name can
    resolve elsewhere later). Tests of a loopback server patch this."""
    from services.integrations import netcheck
    return netcheck.check_admin_address(url, allow_http=True).ok


class _TsaFailure(Exception):
    """Raised inside the request's worker thread: `code` is one of the `TSA_*` codes. Only the waiting side records
    it, so an abandoned worker cannot overwrite the result the caller already has."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _SocketTracker:
    """The sockets one request opens, so that the waiting side can end the request when its deadline passes.

    Closing a socket does not wake a thread that is blocked reading it; `shutdown` does. Each socket is therefore
    followed by a duplicate descriptor of this tracker's own, which stays valid even after the request's thread has
    closed its descriptor (a number that may be reused for another socket by then)."""

    def __init__(self):
        import threading
        self._lock = threading.Lock()
        self._sockets = []
        self._closed = False

    def add(self, sock):
        import socket
        try:
            # fromfd duplicates the descriptor itself; this opens no connection of its own.
            twin = socket.fromfd(sock.fileno(), sock.family, sock.type, sock.proto)
        except (OSError, ValueError):
            return
        with self._lock:
            if self._closed:
                twin.close()
            else:
                self._sockets.append(twin)

    def interrupt(self):
        import socket
        with self._lock:
            sockets = list(self._sockets)
        for twin in sockets:
            try:
                twin.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        with self._lock:
            self._closed = True
            sockets, self._sockets = self._sockets, []
        for twin in sockets:
            twin.close()


def _tracked_adapter(tracker):
    """A `requests` adapter whose connections report every socket they open to `tracker` (the plain and the TLS
    ones, direct or through an http(s) proxy). Everything else is requests' own."""
    from requests.adapters import HTTPAdapter
    from urllib3.connection import HTTPConnection, HTTPSConnection
    from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

    class _Plain(HTTPConnection):
        def _new_conn(self):
            sock = super()._new_conn()
            tracker.add(sock)
            return sock

    class _Secure(HTTPSConnection):
        def _new_conn(self):
            sock = super()._new_conn()
            tracker.add(sock)
            return sock

    class _PlainPool(HTTPConnectionPool):
        ConnectionCls = _Plain

    class _SecurePool(HTTPSConnectionPool):
        ConnectionCls = _Secure

    def track(manager):
        manager.pool_classes_by_scheme = {'http': _PlainPool, 'https': _SecurePool}
        return manager

    class _Adapter(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            super().init_poolmanager(*args, **kwargs)
            track(self.poolmanager)

        def proxy_manager_for(self, proxy, **kwargs):
            manager = super().proxy_manager_for(proxy, **kwargs)
            return track(manager) if str(proxy).lower().startswith('http') else manager

    return _Adapter()


def _tsa_class():
    from asyncio import to_thread
    from asn1crypto import tsp
    from pyhanko.sign.timestamps import HTTPTimeStamper
    from pyhanko.sign.timestamps.common_utils import TimestampRequestError

    class _TimeStamper(HTTPTimeStamper):
        """pyHanko's HTTP time stamp client with the outbound rules (`intel_feed_client._new_session`): the pod's
        proxy and CA bundle (`trust_env`), TLS verification always on, no redirect followed (a 3xx is a failure and
        no second address is asked), an answer cut at `TSA_MAX_RESPONSE_BYTES`, and one wall-clock deadline
        (`total_seconds`) for the whole request. It sends the time stamp request and nothing else. Basic credentials
        go over https only and always through an `AuthBase`, so a `.netrc` is never read; an address with a user name
        in it is refused. `failure` names what went wrong."""

        total_seconds = TSA_TOTAL_SECONDS

        def __init__(self, url, *, username=None, password=None):
            from urllib.parse import urlsplit
            auth = (username, password or '') if username else None
            super().__init__(url, timeout=TSA_TIMEOUT_SECONDS, auth=auth)
            try:
                parts = urlsplit(url)
                self.host = parts.hostname
                self.secure = parts.scheme.lower() == 'https'
                self.has_userinfo = parts.username is not None or parts.password is not None or '@' in parts.netloc
            except ValueError:
                self.host, self.secure, self.has_userinfo = None, False, True
            self.failure = None
            #: A failure code set before any request (`configured_timestamper`): `_post` then fails with it and
            #: sends nothing.
            self.refused = None

        def __repr__(self):
            return f'<TimeStamper {self.host}>'

        def _new_session(self, tracker):
            """The one session of a time stamp request: the one place this module reaches another host (Connected
            features, `scan_report_tsa`)."""
            import requests
            session = requests.Session()
            session.trust_env = True
            session.verify = True
            session.get_redirect_target = lambda response: None
            session.max_redirects = 0
            adapter = _tracked_adapter(tracker)
            session.mount('http://', adapter)
            session.mount('https://', adapter)
            return session

        def _auth(self):
            """Always an `AuthBase`: requests reads `.netrc` (and a user name in the address) only when it has none."""
            from requests.auth import AuthBase, HTTPBasicAuth

            class _NoAuth(AuthBase):
                def __call__(self, request):
                    return request

            return HTTPBasicAuth(*self.auth) if self.auth is not None else _NoAuth()

        def _fail(self, code):
            self.failure = code
            raise TimestampRequestError(f'time stamp request failed: {code}')

        def _exchange(self, body, tracker):
            """The request, in its own thread (so the waiting side can end it): the time stamp answer, or
            `_TsaFailure`. Nothing here touches `self.failure`."""
            import time
            import requests
            import urllib3
            if self.has_userinfo or (self.auth is not None and not self.secure) or not tsa_address_allowed(self.url):
                raise _TsaFailure(TSA_REFUSED)       # a password never goes over plain http
            deadline = time.monotonic() + self.total_seconds
            session = self._new_session(tracker)
            try:
                try:
                    response = session.post(self.url, data=body, headers=self.request_headers(), auth=self._auth(),
                                            timeout=self.timeout, allow_redirects=False, stream=True)
                except requests.Timeout:
                    raise _TsaFailure(TSA_TIMEOUT) from None
                except (requests.RequestException, OSError):
                    raise _TsaFailure(TSA_REFUSED) from None
                with response:
                    if 300 <= response.status_code < 400:
                        raise _TsaFailure(TSA_REDIRECT)
                    if response.status_code in (401, 403):
                        raise _TsaFailure(TSA_AUTH)
                    if response.status_code != 200 or \
                            (response.headers.get('Content-Type') or '').split(';')[0].strip() \
                            != 'application/timestamp-reply':
                        raise _TsaFailure(TSA_BAD_RESPONSE)
                    content = bytearray()
                    try:
                        while True:
                            chunk = response.raw.read(TSA_READ_CHUNK_BYTES, decode_content=True)
                            if not chunk:
                                break
                            content += chunk
                            if len(content) > TSA_MAX_RESPONSE_BYTES:
                                raise _TsaFailure(TSA_TOO_LARGE)
                            if time.monotonic() > deadline:
                                raise _TsaFailure(TSA_TIMEOUT)
                    except _TsaFailure:
                        raise
                    except (urllib3.exceptions.TimeoutError, requests.Timeout, TimeoutError):
                        raise _TsaFailure(TSA_TIMEOUT) from None
                    except Exception:
                        raise _TsaFailure(TSA_REFUSED) from None
            finally:
                session.close()
            try:
                return tsp.TimeStampResp.load(bytes(content))
            except Exception:
                raise _TsaFailure(TSA_BAD_RESPONSE) from None

        def _post(self, body):
            """The time stamp answer, or `TimestampRequestError` with `failure` set. The request runs in a worker
            thread and this thread waits at most `total_seconds`: after that the sockets are shut down from here (which
            wakes the worker) and the result is `timeout`."""
            from concurrent.futures import ThreadPoolExecutor, wait
            if self.refused is not None:
                self._fail(self.refused)
            tracker = _SocketTracker()
            executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='scan-report-tsa')
            try:
                future = executor.submit(self._exchange, body, tracker)
                done, _pending = wait([future], timeout=self.total_seconds)
                if not done:
                    tracker.interrupt()
                    self._fail(TSA_TIMEOUT)
                try:
                    return future.result()
                except _TsaFailure as failure:
                    self._fail(failure.code)
                except Exception:
                    self._fail(TSA_REFUSED)          # a bug in the request code is a failed request, not a failed seal
            finally:
                executor.shutdown(wait=False)
                tracker.close()

        async def async_request_tsa_response(self, req):
            return await to_thread(self._post, req.dump())

    return _TimeStamper


def timestamper_for(url, *, username=None, password=None):
    """The time stamp client for `url` (http or https; with a user name, https only)."""
    return _tsa_class()(url, username=username or None, password=password or None)


def configured_timestamper(session=None):
    """(timestamper, host) for the time stamp server the settings name, or (None, None) when none is set."""
    from services.settings_service import SettingsService, read_secret
    settings = SettingsService()
    url = str(settings.get(TSA_URL_KEY) or '').strip()
    if not url:
        return None, None
    username = str(settings.get(TSA_USERNAME_KEY) or '').strip()
    password, password_unreadable = read_secret(settings, TSA_PASSWORD_KEY)
    timestamper = timestamper_for(url, username=username, password=password or '')
    if username and password_unreadable:
        # SEC-24: the request would carry the user name with an empty password. A stored password that cannot be read
        # is not "no password": nothing is sent, the report is sealed without a time stamp (as for any other time
        # stamp failure) and `signature_info.tsa` says why.
        timestamper.refused = TSA_PASSWORD_UNREADABLE
    return timestamper, timestamper.host


def _sign_with_tsa(pdf, *, material, report_no, language, site_name, verify_url, now, timestamper, tsa_host):
    """`sign` with the time stamp server; when the time stamp cannot be had, signed without one (K6 a: B-B) and
    `signature_info.tsa` is `failed:<code>`. A failure of the seal itself propagates."""
    from pyhanko.sign.timestamps.common_utils import TimestampRequestError
    if timestamper is None:
        return sign(pdf, material=material, report_no=report_no, language=language, site_name=site_name,
                    verify_url=verify_url, now=now)
    try:
        return sign(pdf, material=material, report_no=report_no, language=language, site_name=site_name,
                    verify_url=verify_url, now=now, timestamper=timestamper, tsa_host=tsa_host,
                    bytes_reserved=SIGNATURE_RESERVED_BYTES_WITH_TSA)
    except Exception as exc:
        code = getattr(timestamper, 'failure', None)
        if code is None and not _caused_by(exc, TimestampRequestError):
            # Not the time stamp server: most likely an unusually large token over the reserved room. Once more
            # with pyHanko's own estimate (it asks the server once more for a sample token).
            logger.warning('[SCAN_REPORT_TSA] report %s: sealing with a time stamp failed (%s); trying once with '
                           'an estimated size.', report_no, type(exc).__name__)
            try:
                return sign(pdf, material=material, report_no=report_no, language=language, site_name=site_name,
                            verify_url=verify_url, now=now, timestamper=timestamper, tsa_host=tsa_host)
            except Exception as again:
                code = getattr(timestamper, 'failure', None)
                if code is None and not _caused_by(again, TimestampRequestError):
                    raise
        code = code or TSA_BAD_RESPONSE
    logger.warning('[SCAN_REPORT_TSA] report %s: no time stamp from %s (%s); sealed without one.',
                   report_no, tsa_host, code)
    signed, info = sign(pdf, material=material, report_no=report_no, language=language, site_name=site_name,
                        verify_url=verify_url, now=now)
    info.update(tsa=f'failed:{code}', tsa_host=tsa_host)
    return signed, info


def _caused_by(exc, kind):
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, kind):
            return True
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return False


def report_site():
    """(site name, verification address) a seal prints: the same the PDF's document control prints."""
    from services.branding_service import BrandingService
    from services.settings_service import get_dashboard_url
    return (BrandingService.get_branding_context()['site_name'],
            f"{get_dashboard_url().rstrip('/')}/reports/scan/verify")


def seal_report(pdf, *, report, material, now=None, timestamper=None, tsa_host=None, site=None):
    """The queue's step (plan 3.3): `(bytes, signature_info)`, `pdf` sealed with `material` (and a time stamp when
    `timestamper` is set); `(pdf, None)` when `material` is None or the report is not a PDF.

    `site` is `report_site()`, read by the caller while its transaction is still open and rolled back before the
    render: left out, it is read here, which on a cache miss opens a transaction that stays idle for the whole time
    stamp exchange."""
    if material is None or (getattr(report, 'format', None) or 'pdf') != 'pdf':
        return pdf, None
    site_name, verify_url = site if site is not None else report_site()
    return _sign_with_tsa(pdf, material=material, report_no=getattr(report, 'report_no', None),
                          language=getattr(report, 'language', None) or 'en', site_name=site_name,
                          verify_url=verify_url, now=now, timestamper=timestamper, tsa_host=tsa_host)


def material_for_queue(*, now=None, session=None):
    """The installed key for the queue: `SigningMaterial`, None when signing is off, `SigningRefused` (K5 a: the
    report fails for good with the reason) when a key is installed and cannot sign."""
    try:
        return load_configured(session, now=now)
    except SigningKeyError as exc:
        raise SigningRefused(exc.reason) from None


# --- the test button (plan 3.9) ---------------------------------------------------------------------------------------

def _test_document(language):
    """A one-page A4 PDF drawn with ReportLab in memory: what the test signs."""
    from flask_babel import force_locale
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    _register_fonts()
    out = io.BytesIO()
    page = canvas.Canvas(out, pagesize=A4)
    with force_locale(language or 'en'):
        page.setFont(_FONT_BOLD, 14)
        page.drawString(56, 780, gettext('Electronic seal test'))
        page.setFont(_FONT, 10)
        page.drawString(56, 760, gettext('This page was sealed to test the signing key. It is not stored.'))
    page.showPage()
    page.save()
    return out.getvalue()


def validate(signed, certificate_der):
    """pyHanko's validation of the first signature of `signed`, with `certificate_der` as the only trust root and no
    network: the `PdfSignatureStatus`. `SigningKeyError(EXTENDED_KEY_USAGE)` when the certificate's extended key usage
    names no purpose that signs documents."""
    from asn1crypto import x509 as asn1_x509
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.sign.validation.settings import KeyUsageConstraints
    from pyhanko_certvalidator import ValidationContext
    from pyhanko_certvalidator.errors import InvalidCertificateError
    reader = PdfFileReader(io.BytesIO(signed))
    root = asn1_x509.Certificate.load(certificate_der)
    context = ValidationContext(trust_roots=[root], allow_fetching=False)
    # The same extended key usage rule as `load_signing_key` (a certificate without the extension passes): pyHanko's
    # default accepts any purpose, so the Test button would call a TLS certificate valid.
    # (pyHanko spells a purpose by the name asn1crypto knows for it, and pyHanko itself renames one of them.)
    purposes = {asn1_x509.KeyPurposeId(oid).native for oid in SIGNING_EXTENDED_KEY_USAGES}
    constraints = KeyUsageConstraints(extd_key_usage=purposes, explicit_extd_key_usage_required=False)
    status = validate_pdf_signature(reader.embedded_signatures[0], context, key_usage_settings=constraints)
    # pyHanko does not enforce the policy when the signer's certificate is itself the trust root (the test's own
    # case: the installed certificate is the only root), so the rule is applied here as well.
    try:
        constraints.validate(status.signing_cert)
    except InvalidCertificateError:
        raise SigningKeyError(EXTENDED_KEY_USAGE) from None
    return status


@dataclass(frozen=True)
class TestResult:
    ok: bool
    reason: str = None          # a `SigningKeyError` reason, or 'invalid' / 'error'
    subject_cn: str = None
    tsa: str = 'none'
    reference: str = None


def test_sign(*, actor, session=None, now=None, language='en', site_name=None, verify_url=None,
              timestamper_factory=None):
    """Seal a one-page PDF in memory with the installed key (and the time stamp server when one is set), validate it
    with pyHanko (the key's own certificate as the trust root), store nothing but the audit row
    (`scan_report_signing_key_tested`, with the result code). `TestResult`."""
    from models import db
    from utils.audit import log_action
    session = session or db.session
    moment = _utc(now)
    try:
        material = load_configured(session, now=moment)
    except SigningKeyError as exc:
        result = TestResult(ok=False, reason=exc.reason)
    else:
        if material is None:
            result = TestResult(ok=False, reason=EMPTY)
        else:
            result = _test_with(material, moment, language, site_name, verify_url, timestamper_factory)
    session.rollback()
    outcome = 'ok' if result.ok else f'failed:{result.reason}'
    log_action('scan_report_signing_key_tested', target_type='scan_report_signing_key',
               target_id=(result.subject_cn or '-')[:64],
               detail=f'Scan report signing key tested: {outcome}, time stamp {result.tsa}; no PDF was stored.'
               + (f' Reference {result.reference}.' if result.reference else ''), actor=actor)
    return result


def _test_with(material, moment, language, site_name, verify_url, timestamper_factory):
    from utils.errors import log_internal_error
    timestamper, tsa_host = (timestamper_factory() if timestamper_factory else (None, None))
    tsa = 'none'
    try:
        signed, info = _sign_with_tsa(_test_document(language), material=material, report_no='TEST',
                                      language=language, site_name=site_name, verify_url=verify_url, now=moment,
                                      timestamper=timestamper, tsa_host=tsa_host)
        tsa = info['tsa']
        certificate = _certificate_der(material)
        status = validate(signed, certificate)
    except SigningKeyError as exc:
        return TestResult(ok=False, reason=exc.reason, subject_cn=material.summary.subject_cn, tsa=tsa)
    except Exception as exc:
        reference = log_internal_error('SCAN_REPORT_SIGN', exc)
        return TestResult(ok=False, reason='error', subject_cn=material.summary.subject_cn, tsa=tsa,
                          reference=reference)
    ok = bool(status.intact and status.valid and status.trusted)
    return TestResult(ok=ok, reason=None if ok else 'invalid', subject_cn=material.summary.subject_cn, tsa=tsa)


def _certificate_der(material):
    """The signing certificate (DER), read from pyHanko's signer: public data."""
    return material.signer().signing_cert.dump()


def warn_days_left(session=None, *, now=None):
    """Days until the installed certificate expires when that is within `SIGNING_CERT_WARN_DAYS` (or already past),
    else None. For the queue's once-a-sweep warning; reads the open summary only."""
    status = certificate_status(session, now=now)
    if status['state'] in ('expiring', EXPIRED):
        return status
    return None


__all__ = ['SigningKeyError', 'SigningRefused', 'CertSummary', 'SigningMaterial', 'load_signing_key',
           'install_signing_key', 'remove_signing_key', 'load_configured', 'is_configured', 'certificate_status',
           'draw_seal', 'seal_lines', 'sign', 'sign_if_configured', 'document_seal', 'test_sign', 'validate']
