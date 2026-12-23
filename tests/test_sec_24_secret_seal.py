"""SEC-24 part A1: the sealed form of a secret setting (services/secret_seal.py).

Pins the stored format of the plan's section 2.2 with a second, independent reading of it (the HKDF labels, the
associated data and the layout are recomputed here from the plan's text), the outcomes of opening (`no_key`,
`unknown_key`, `damaged`, not sealed), the previous key, malformed keys, and that no exception, log line, `repr` or `str`
carries a plain value, a sealed value or key material. The last test walks the source tree: the cipher primitive is used
in services/secret_seal.py and nowhere else in the application (listed in tests/guard_set.txt).

No application, no database: the module needs only the environment. Keys and values here are made up.
"""
import base64
import logging
import os
import pickle
import re
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from services import secret_seal
from services.settings_service import SettingUnreadable

ROOT = Path(__file__).resolve().parent.parent

KEY_A = '0123456789abcdef' * 4          # made-up test keys, 64 hex characters each
KEY_B = 'fedcba9876543210' * 4
PLAIN = 'made-up-token-0000-not-real'
NAME = 'INTEGRATION_CONNECTION_7_SECRET'
OTHER_NAME = 'INTEGRATION_CONNECTION_9_SECRET'
STORED_FORMAT = re.compile(r'^sealed:v1:[0-9a-f]{8}:[A-Za-z0-9_-]+$')


def hkdf(master_hex, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(bytes.fromhex(master_hex))


def unpadded_b64decode(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


class _Records(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def lines(self):
        return [record.getMessage() for record in self.records]


class SealTestCase(unittest.TestCase):
    """Each test sets the keys it needs; the conftest's test key comes back after it."""

    def use_keys(self, current=None, previous=None):
        self.addCleanup(secret_seal.load_keys)          # runs last: after the environment is back
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(secret_seal.KEY_ENV, None)
        os.environ.pop(secret_seal.PREVIOUS_KEY_ENV, None)
        if current is not None:
            os.environ[secret_seal.KEY_ENV] = current
        if previous is not None:
            os.environ[secret_seal.PREVIOUS_KEY_ENV] = previous
        return secret_seal.load_keys()

    def capture_logs(self):
        logger = logging.getLogger('services.secret_seal')
        handler = _Records()
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        old_level = logger.level
        logger.setLevel(logging.DEBUG)
        self.addCleanup(logger.setLevel, old_level)
        return handler

    def reason_of(self, name, stored):
        with self.assertRaises(secret_seal.SecretUnreadable) as raised:
            secret_seal.open_value(name, stored)
        return raised.exception.reason

    def assert_carries_none_of(self, texts, secrets):
        for text in texts:
            for secret in secrets:
                self.assertNotIn(secret, text)

    def exception_texts(self, exc):
        """Everything an exception can show: its text, repr and arguments, and those of any exception chained to it."""
        texts = []
        while exc is not None:
            texts += [str(exc), repr(exc)] + [repr(arg) for arg in exc.args]
            exc = exc.__cause__ or exc.__context__
        return texts

    # -- the format ----------------------------------------------------------------------------------------------

    def test_the_stored_format_is_the_plans_exactly(self):
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        self.assertRegex(stored, STORED_FORMAT)
        self.assertNotIn('=', stored)
        _, version, kid, body = stored.split(':')
        self.assertEqual(version, 'v1')
        self.assertEqual(kid, hkdf(KEY_A, b'system_setting/v1/kid', 4).hex())
        self.assertEqual(kid, secret_seal.key_status().current_kid)
        blob = unpadded_b64decode(body)
        self.assertEqual(len(blob), 12 + len(PLAIN.encode('utf-8')) + 16)
        # A second implementation of section 2.2 opens it: AES-256-GCM, the derived key, nonce first, the row's AAD.
        aad = b'system_setting\x00v1\x00' + kid.encode('ascii') + b'\x00' + NAME.encode('utf-8')
        opened = AESGCM(hkdf(KEY_A, b'system_setting/v1/enc', 32)).decrypt(blob[:12], blob[12:], aad)
        self.assertEqual(opened.decode('utf-8'), PLAIN)

    def test_a_value_the_plan_describes_opens(self):
        """The other direction: a value built by hand from section 2.2 is opened by the module."""
        self.use_keys(KEY_A)
        kid = hkdf(KEY_A, b'system_setting/v1/kid', 4).hex()
        nonce = bytes(range(12))
        aad = b'system_setting\x00v1\x00' + kid.encode('ascii') + b'\x00' + NAME.encode('utf-8')
        body = AESGCM(hkdf(KEY_A, b'system_setting/v1/enc', 32)).encrypt(nonce, PLAIN.encode('utf-8'), aad)
        stored = f'sealed:v1:{kid}:' + base64.urlsafe_b64encode(nonce + body).rstrip(b'=').decode('ascii')
        self.assertEqual(secret_seal.open_value(NAME, stored), PLAIN)

    def test_sealing_twice_gives_two_texts_with_fresh_nonces_from_the_operating_system(self):
        self.use_keys(KEY_A)
        seen = []
        real_urandom = os.urandom   # taken before the patch: `secret_seal.os` is this same module

        def urandom(n):
            value = real_urandom(n)
            seen.append((n, value))
            return value

        with mock.patch.object(secret_seal.os, 'urandom', side_effect=urandom):
            first = secret_seal.seal(NAME, PLAIN)
            second = secret_seal.seal(NAME, PLAIN)
        self.assertNotEqual(first, second)
        self.assertEqual([n for n, _ in seen], [12, 12])
        self.assertEqual(unpadded_b64decode(first.split(':')[3])[:12], seen[0][1])
        self.assertEqual(unpadded_b64decode(second.split(':')[3])[:12], seen[1][1])
        self.assertEqual(secret_seal.open_value(NAME, first), PLAIN)
        self.assertEqual(secret_seal.open_value(NAME, second), PLAIN)

    def test_round_trip_of_unicode_and_a_large_value(self):
        self.use_keys(KEY_A)
        for plain in ('x', 'şifre-ğüı-made-up', 'A' * (64 * 1024)):
            self.assertEqual(secret_seal.open_value(NAME, secret_seal.seal(NAME, plain)), plain)

    def test_the_key_identifier_reveals_nothing_of_the_key(self):
        status = self.use_keys(KEY_A)
        self.assertRegex(status.current_kid, r'^[0-9a-f]{8}$')
        self.assertNotIn(status.current_kid, KEY_A)
        self.assertNotEqual(status.current_kid, hkdf(KEY_A, b'system_setting/v1/enc', 32)[:4].hex())
        self.assertNotEqual(self.use_keys(KEY_B).current_kid, status.current_kid)

    # -- the outcomes of opening ---------------------------------------------------------------------------------

    def test_another_row_name_is_damaged(self):
        self.use_keys(KEY_A)
        self.assertEqual(self.reason_of(OTHER_NAME, secret_seal.seal(NAME, PLAIN)), secret_seal.DAMAGED)

    def test_another_key_is_unknown_key(self):
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        self.use_keys(KEY_B)
        self.assertEqual(self.reason_of(NAME, stored), secret_seal.UNKNOWN_KEY)

    def test_no_key_is_no_key_and_nothing_is_sealed(self):
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        status = self.use_keys()
        self.assertEqual((status.current, status.previous), (secret_seal.KEY_ABSENT, secret_seal.KEY_ABSENT))
        self.assertFalse(status.can_seal)
        self.assertEqual(self.reason_of(NAME, stored), secret_seal.NO_KEY)
        with self.assertRaises(secret_seal.SecretKeyUnavailable):
            secret_seal.seal(NAME, PLAIN)

    def test_the_previous_key_opens_and_never_seals(self):
        self.use_keys(KEY_A)
        old = secret_seal.seal(NAME, PLAIN)
        status = self.use_keys(KEY_B, previous=KEY_A)
        self.assertEqual(status.previous, secret_seal.KEY_PRESENT)
        self.assertEqual(secret_seal.kid_of(old), status.previous_kid)
        self.assertEqual(secret_seal.open_value(NAME, old), PLAIN)
        new = secret_seal.seal(NAME, PLAIN)
        self.assertEqual(secret_seal.kid_of(new), status.current_kid)
        self.assertNotEqual(status.current_kid, status.previous_kid)
        # The previous key alone: values sealed with it open, and nothing can be sealed.
        status = self.use_keys(previous=KEY_A)
        self.assertFalse(status.can_seal)
        self.assertEqual(secret_seal.open_value(NAME, old), PLAIN)
        self.assertEqual(self.reason_of(NAME, new), secret_seal.UNKNOWN_KEY)

    def test_a_broken_sealed_value_is_damaged(self):
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        prefix, body = stored.rsplit(':', 1)
        flipped = body[:20] + ('A' if body[20] != 'A' else 'B') + body[21:]
        for broken in (f'{prefix}:{flipped}',                   # a changed byte: the tag fails
                       f'{prefix}:{body[:-4]}',                 # truncated
                       f'{prefix}:{body[:30]}',                 # shorter than nonce and tag
                       f'{prefix}:{body}=',                     # padding is not part of the format
                       stored + '\n',                           # a trailing newline
                       stored.replace('sealed:v1:', 'sealed:v1:X', 1),
                       stored.upper().replace('SEALED:V1:', 'sealed:v1:', 1),   # upper-case kid
                       'sealed:v1:',
                       'sealed:v1:0000000a:A'):                 # base64 of an impossible length
            with self.subTest(broken=broken[:24]):
                self.assertTrue(secret_seal.is_sealed(broken))
                self.assertEqual(self.reason_of(NAME, broken), secret_seal.DAMAGED)

    def test_a_value_without_the_marker_is_not_sealed_and_is_never_handed_back(self):
        self.use_keys(KEY_A)
        for stored in (PLAIN, '', None, b'sealed:v1:00000000:AAAA', ' sealed:v1:x', 'sealed', 'SEALED:v1:x',
                       'Sealed:v1:x'):
            with self.subTest(stored=stored):
                self.assertFalse(secret_seal.is_sealed(stored))
                with self.assertRaises(secret_seal.NotSealed) as raised:
                    secret_seal.open_value(NAME, stored)
                # 'sealed' is skipped: the word is part of the fixed sentence of the exception itself.
                if isinstance(stored, str) and stored and stored != 'sealed':
                    self.assert_carries_none_of(self.exception_texts(raised.exception), [stored])
        self.assertIsNone(secret_seal.kid_of(PLAIN))

    def test_any_value_with_the_marker_is_sealed_and_an_unknown_version_is_damaged(self):
        """`sealed:` is the marker for every version: a value this code cannot open is unreadable, never clear text
        (a rollback from a release that writes `sealed:v2:` must not send that text as a token)."""
        self.use_keys(KEY_A)
        v1 = secret_seal.seal(NAME, PLAIN)
        self.assertTrue(v1.startswith('sealed:v1:'))
        as_v2 = v1.replace('sealed:v1:', 'sealed:v2:', 1)
        for stored in (as_v2, 'sealed:v2:00000000:AAAA', 'sealed:', 'sealed:v1', 'sealed:v1' + v1[len('sealed:v1:'):],
                       'sealed:x'):
            with self.subTest(stored=stored[:12]):
                self.assertTrue(secret_seal.is_sealed(stored))
                self.assertIsNone(secret_seal.kid_of(stored))
                with self.assertRaises(secret_seal.SecretUnreadable) as raised:
                    secret_seal.open_value(NAME, stored)
                self.assertEqual(raised.exception.reason, secret_seal.DAMAGED)
                self.assert_carries_none_of(self.exception_texts(raised.exception), [stored, PLAIN])
        self.assertEqual(secret_seal.kid_of(v1), secret_seal.key_status().current_kid)

    def test_what_is_never_sealed(self):
        self.use_keys(KEY_A)
        for plain in ('', None, b'bytes', 7):
            with self.subTest(plain=plain), self.assertRaises(ValueError):
                secret_seal.seal(NAME, plain)
        for name in ('', None, 7):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    secret_seal.seal(name, PLAIN)
                with self.assertRaises(ValueError):
                    secret_seal.open_value(name, secret_seal.seal(NAME, PLAIN))

    def test_unreadable_is_a_setting_unreadable_with_the_name_and_reason_only(self):
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        with self.assertRaises(SettingUnreadable) as raised:
            secret_seal.open_value(OTHER_NAME, stored)
        exc = raised.exception
        self.assertIsInstance(exc, secret_seal.SecretUnreadable)
        self.assertEqual((exc.name, exc.reason, exc.args), (OTHER_NAME, 'damaged', (OTHER_NAME, 'damaged')))
        self.assertEqual(str(exc), f'{OTHER_NAME}: damaged')
        self.assertEqual(secret_seal.REASONS, {'no_key', 'unknown_key', 'damaged'})

    # -- malformed keys ------------------------------------------------------------------------------------------

    def test_a_malformed_key_counts_as_absent_with_its_own_log_line(self):
        logs = self.capture_logs()
        self.use_keys()
        absent_lines = logs.lines()
        self.assertTrue(absent_lines)
        for malformed in (KEY_A[:63], KEY_A + '0', 'g' * 64, KEY_A[:62] + ' 0'):
            with self.subTest(length=len(malformed)):
                del logs.records[:]
                status = self.use_keys(malformed)
                self.assertEqual(status.current, secret_seal.KEY_MALFORMED)
                self.assertIsNone(status.current_kid)
                self.assertFalse(status.can_seal)
                lines = logs.lines()
                self.assertTrue(any('SETTINGS_ENCRYPTION_KEY is malformed' in line for line in lines), lines)
                self.assertFalse(set(lines) & set(absent_lines))
                self.assert_carries_none_of(lines, [malformed, malformed[:16], malformed[-16:]])
                with self.assertRaises(secret_seal.SecretKeyUnavailable):
                    secret_seal.seal(NAME, PLAIN)
        # Absent means absent: a value sealed before opens as no_key, not as damaged.
        self.use_keys(KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        self.use_keys('g' * 64)
        self.assertEqual(self.reason_of(NAME, stored), secret_seal.NO_KEY)

    def test_a_malformed_previous_key_is_logged_under_its_own_name(self):
        logs = self.capture_logs()
        status = self.use_keys(KEY_A, previous=KEY_B[:63])
        self.assertEqual((status.current, status.previous), (secret_seal.KEY_PRESENT, secret_seal.KEY_MALFORMED))
        lines = logs.lines()
        self.assertTrue(any('SETTINGS_ENCRYPTION_KEY_PREVIOUS is malformed' in line for line in lines), lines)
        self.assert_carries_none_of(lines, [KEY_B[:63], KEY_B[:16], KEY_A[:16]])

    def test_case_and_surrounding_whitespace_of_the_key_do_not_matter(self):
        kid = self.use_keys(KEY_A).current_kid
        self.assertEqual(self.use_keys(KEY_A.upper()).current_kid, kid)
        self.assertEqual(self.use_keys(f' {KEY_A}\n').current_kid, kid)

    # -- nothing leaks -------------------------------------------------------------------------------------------

    def test_no_exception_log_line_repr_or_str_carries_a_value_or_key_material(self):
        logs = self.capture_logs()
        status = self.use_keys(KEY_B, previous=KEY_A)
        stored = secret_seal.seal(NAME, PLAIN)
        surrogate = 'made-up-\ud800-value'
        enc_a, enc_b = (hkdf(key, b'system_setting/v1/enc', 32).hex() for key in (KEY_A, KEY_B))
        body = stored.rsplit(':', 1)[1]
        forbidden = [PLAIN, stored, body, body[:16], KEY_A, KEY_B, KEY_A[:16], KEY_B[:16], enc_a, enc_b,
                     enc_a[:16], enc_b[:16], '\ud800', surrogate]
        not_utf8 = self._sealed_bytes_that_are_not_utf8(KEY_B)
        raised = []
        attempts = [
            lambda: secret_seal.open_value(OTHER_NAME, stored),                      # damaged
            lambda: secret_seal.open_value(NAME, stored[:-3]),                       # damaged, truncated
            lambda: secret_seal.open_value(NAME, not_utf8),                          # damaged after a valid tag
            lambda: secret_seal.open_value(NAME, PLAIN),                             # not sealed
            lambda: secret_seal.seal(NAME, surrogate),                               # not encodable
            lambda: secret_seal.seal(PLAIN, ''),                                     # refused
        ]
        for attempt in attempts:
            try:
                attempt()
            except Exception as exc:        # noqa: BLE001 - every exception is what is being inspected
                raised.append(exc)
        self.assertEqual(len(raised), len(attempts))
        self.use_keys(KEY_A[:63])
        try:
            secret_seal.seal(NAME, PLAIN)
        except secret_seal.SecretKeyUnavailable as exc:
            raised.append(exc)
        for exc in raised:
            self.assertIsNone(exc.__cause__)
            self.assertIsNone(exc.__context__)
            self.assert_carries_none_of(self.exception_texts(exc), forbidden)
        self.assert_carries_none_of(logs.lines(), forbidden + [KEY_A[:63]])
        self.assert_carries_none_of([repr(status), str(status)], forbidden)

    def _sealed_bytes_that_are_not_utf8(self, key_hex):
        """A correctly sealed value whose plain bytes are not UTF-8 (only the module's peer could make one)."""
        kid = hkdf(key_hex, b'system_setting/v1/kid', 4).hex()
        nonce = os.urandom(12)
        aad = b'system_setting\x00v1\x00' + kid.encode('ascii') + b'\x00' + NAME.encode('utf-8')
        body = AESGCM(hkdf(key_hex, b'system_setting/v1/enc', 32)).encrypt(nonce, b'made-up-\xff\xfe', aad)
        stored = f'sealed:v1:{kid}:' + base64.urlsafe_b64encode(nonce + body).rstrip(b'=').decode('ascii')
        self.assertEqual(self.reason_of(NAME, stored), secret_seal.DAMAGED)
        return stored

    def test_the_loaded_keys_show_only_their_identifiers(self):
        self.use_keys(KEY_A, previous=KEY_B)
        ring = secret_seal._keyring()
        texts = [repr(ring), str(ring)] + [repr(key) for key in ring.keys] + [str(key) for key in ring.keys]
        enc = [hkdf(key, b'system_setting/v1/enc', 32).hex() for key in (KEY_A, KEY_B)]
        self.assert_carries_none_of(texts, [KEY_A, KEY_B, KEY_A[:16], KEY_B[:16]] + enc + [e[:16] for e in enc])
        self.assertIn(ring.status.current_kid, repr(ring.keys[0]))
        for key in ring.keys:
            self.assertFalse(hasattr(key, '__dict__'))
            with self.assertRaises(TypeError):
                pickle.dumps(key)

    # -- the only place ------------------------------------------------------------------------------------------

    def test_the_cipher_primitive_is_used_only_in_secret_seal(self):
        """`AESGCM` (and the AEAD module it comes from) appears in services/secret_seal.py and in no other application
        file. tests/ is not walked: this file is the format's independent second reading."""
        from tests import settings_key_scan as scan
        own = (ROOT / 'services' / 'secret_seal.py').resolve()
        users = []
        for top in sorted(scan.python_roots(ROOT) - {'tests'}):
            path = ROOT / top
            for file in ([path] if path.is_file() else sorted(path.rglob('*.py'))):
                parts = file.relative_to(ROOT).parts
                if any(p.startswith('.') or p in ('site-packages', 'node_modules', '__pycache__') for p in parts):
                    continue
                text = file.read_text(encoding='utf-8', errors='replace')
                if 'AESGCM' in text or 'ciphers.aead' in text:
                    users.append(file.resolve())
        self.assertEqual(users, [own])

    def test_no_secret_is_read_with_a_default_that_is_not_a_constant(self):
        """`SettingsService.get(key, default)` answers `default` for a stored value that cannot be opened (it reads as
        "not set", without the environment). For a secret that is only right while the default is nothing: a default
        taken from the environment or from another setting (`get('X_SECRET', os.environ.get('X_SECRET'))`, which two
        readers had) would hand out another credential in place of the one that cannot be read. So every read of a
        secret name or family, on any receiver but `os.environ`, passes no default, None or ''. The application's roots
        are walked (`settings_key_scan.APP_ROOTS`)."""
        import ast
        from services import setting_key_policy as policy
        from tests import settings_key_scan as scan
        prefixes = tuple(template.split('{}')[0] for template in policy.SECRET_FAMILIES)

        def secret_name(node):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return policy.is_secret_key(node.value)
            if isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
                return str(node.values[0].value).startswith(prefixes)
            return False

        offenders = []
        for top in scan.APP_ROOTS:
            path = ROOT / top
            for file in ([path] if path.is_file() else sorted(path.rglob('*.py'))):
                tree = ast.parse(file.read_text(encoding='utf-8'), filename=str(file))
                for node in ast.walk(tree):
                    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                            and node.func.attr in ('get', 'get_secret', 'get_strict') and node.args):
                        continue
                    if ast.unparse(node.func.value) == 'os.environ' or not secret_name(node.args[0]):
                        continue
                    default = node.args[1] if len(node.args) > 1 else next(
                        (keyword.value for keyword in node.keywords if keyword.arg == 'default'), None)
                    if default is None or (isinstance(default, ast.Constant) and default.value in (None, '')):
                        continue
                    offenders.append(f'{file.relative_to(ROOT)}:{node.lineno}')
        self.assertEqual(offenders, [], 'A secret is read with a default that is not None or the empty string; a '
                                        'stored value that cannot be opened would read as that default.')


if __name__ == '__main__':
    unittest.main()
