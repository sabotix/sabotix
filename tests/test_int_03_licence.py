"""INT-03 part 1: the licence (services/licence_service.py; docs/intel-licence-format.md).

Checked here:
- a licence file signed by a key made in the test verifies and says whose it is, until when and what it grants; an
  unknown field or right is ignored;
- each refusal reason has a failing example, and the format document names every reason the service gives;
- a key's dates are held against the day the licence was issued, not today (K4): a licence signed by a key retired
  since still verifies, a key whose dates do not cover the issue day refuses it; a revoked key refuses at once;
- the trusted comment starts with `licence=` and names the licence, customer and not_after; a feed manifest is never a
  licence and a licence never a manifest, even with one key in both lists; the signature check is the feed's own core
  (services/minisign_core.py), and nothing of licence.json is read before it passes;
- the state table: not_installed, invalid, not_yet_valid, expired, inactive and active with the 14-day reminder, each
  with the day it began;
- `allows` by K1 = 2 (the SECOPS_LICENCE_REQUIRED flag) and K3 = 1 (two rights; others ignored);
- against PostgreSQL: installing stores the file and audits it in one transaction; the same licence again changes
  nothing; an older one and an expired one are not installed; revoking or dropping the key makes the installed licence
  invalid; installing drops the shared cache, which holds raw values only and saves the query.

No private key is stored: `FeedSigner` makes one per test (a licence key has the feed key's shape).
"""
import base64
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import intel_feed_keys, intel_feed_service as feed, licence_keys, licence_service as ls, minisign_core
from services.intel_feed_keys import FeedKey
from tests.intel_feed_support import FeedBuilder, FeedSigner, LicenceBuilder, kev_catalog, licence_file
from tests import sql_counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UTC = timezone.utc


def _now():
    return datetime.now(UTC).replace(microsecond=0)


def _key(signer, **dates):
    """The signer's key with other dates."""
    return FeedKey(key_id=signer.key_id, public_key=signer.key.public_key, **dates)


class _Case(unittest.TestCase):

    def setUp(self):
        self.signer = FeedSigner()

    def verify(self, data, **kwargs):
        kwargs.setdefault('keys', (self.signer.key,))
        return ls.verify_licence(data, **kwargs)

    def assertRejected(self, reason, data, **kwargs):
        with self.assertRaises(ls.LicenceRejected) as caught:
            self.verify(data, **kwargs)
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))
        return caught.exception


# ---------------------------------------------------------------------------
# Verification (sections 1-5)
# ---------------------------------------------------------------------------

class VerifyLicenceTestCase(_Case):

    def test_a_valid_licence_verifies(self):
        builder = LicenceBuilder()
        licence = self.verify(builder.file(self.signer))
        self.assertEqual((licence.licence_id, licence.customer_id, licence.customer_name),
                         ('LIC-2026-0007', 'acme', 'ACME A.Ş.'))
        self.assertEqual((licence.issued_at, licence.not_before, licence.not_after),
                         (builder.issued_at, builder.not_before, builder.not_after))
        self.assertEqual(licence.not_after.tzinfo, UTC)
        self.assertEqual(licence.rights, frozenset({'intel_feed', 'ai_review'}))
        self.assertTrue(licence.grants('ai_review') and licence.grants('intel_feed'))
        self.assertEqual(licence.key_id, self.signer.key_id)
        self.assertEqual(licence.trusted_comment,
                         f'licence=LIC-2026-0007 customer=acme not_after={builder.licence()["not_after"]}')
        self.assertEqual(licence.raw, LicenceBuilder.encode(builder.licence()))
        self.assertEqual(licence.summary(), {
            'licence_id': 'LIC-2026-0007', 'customer_id': 'acme', 'customer_name': 'ACME A.Ş.',
            'issued_at': builder.issued_at.isoformat(), 'not_before': builder.not_before.isoformat(),
            'not_after': builder.not_after.isoformat(), 'rights': ['ai_review', 'intel_feed'], 'ignored_rights': [],
            'key_id': self.signer.key_id})
        # A naive `now` is UTC.
        self.assertEqual(self.verify(builder.file(self.signer), now=_now().replace(tzinfo=None)).licence_id,
                         'LIC-2026-0007')

    def test_unknown_fields_and_rights_are_ignored(self):
        """K3 = 1: a right this release does not know grants nothing and refuses nothing."""
        builder = LicenceBuilder(rights=['intel_feed', 'scanner_images'])
        builder.overrides['future_field'] = {'anything': True}
        licence = self.verify(builder.file(self.signer, envelope={'note': 'for ACME'}))
        self.assertEqual(licence.rights, frozenset({'intel_feed'}))
        self.assertFalse(licence.grants('ai_review'))
        self.assertEqual(licence.summary()['ignored_rights'], ['scanner_images'])
        self.assertEqual(self.verify(LicenceBuilder(rights=[]).file(self.signer)).rights, frozenset())
        # A byte order mark an editor put before the envelope is not part of it.
        self.assertEqual(self.verify(b'\xef\xbb\xbf' + builder.file(self.signer)).licence_id, 'LIC-2026-0007')

    def test_an_expired_licence_verifies(self):
        """Expiry is a state, and a refusal only when installing."""
        issued = _now() - timedelta(days=400)
        builder = LicenceBuilder(issued_at=issued, not_after=issued + timedelta(days=30))
        self.assertLess(self.verify(builder.file(self.signer)).not_after, _now())

    def test_the_envelope_refusals(self):
        raw, signature = LicenceBuilder().signed(self.signer)
        good = licence_file(raw, signature)
        text = signature.decode()
        b64 = base64.b64encode(raw).decode()
        cases = {
            'empty': (b'', 'not_a_licence'),
            'not JSON': (b'not a licence', 'not_a_licence'),
            'not UTF-8': (b'\xff\xfe{}', 'not_a_licence'),
            'not an object': (b'[]', 'not_a_licence'),
            'a key twice': (good.replace(b'{', b'{"format": "secops-licence-file", ', 1), 'not_a_licence'),
            'NaN': (licence_file(raw, signature, overrides={'x': float('nan')}), 'not_a_licence'),
            'another format': (licence_file(raw, signature, overrides={'format': 'secops-licence'}), 'not_a_licence'),
            'no format': (licence_file(raw, signature, overrides={'format': None}), 'not_a_licence'),
            'no format_version': (licence_file(raw, signature, overrides={'format_version': None}), 'not_a_licence'),
            'format_version text': (licence_file(raw, signature, overrides={'format_version': '1'}),
                                    'not_a_licence'),
            'format_version 2': (licence_file(raw, signature, overrides={'format_version': 2}), 'format_version'),
            'no licence': (licence_file(raw, signature, overrides={'licence': None}), 'not_a_licence'),
            'licence not base64': (licence_file(raw, signature, overrides={'licence': '!!!!'}), 'not_a_licence'),
            'licence wrapped': (licence_file(raw, signature, overrides={'licence': b64[:40] + '\n' + b64[40:]}),
                                'not_a_licence'),
            'licence empty': (licence_file(raw, signature, overrides={'licence': ''}), 'not_a_licence'),
            'no signature': (licence_file(raw, signature, overrides={'signature': None}), 'not_a_licence'),
            'signature not text': (licence_file(raw, signature, overrides={'signature': text.split('\n')}),
                                   'not_a_licence'),
            'file over 64 KiB': (good + b' ' * ls.MAX_FILE_BYTES, 'too_large'),
            'licence over 16 KiB': (licence_file(b'{' + b' ' * ls.MAX_LICENCE_BYTES + b'}', signature), 'too_large'),
        }
        for label, (data, reason) in cases.items():
            with self.subTest(label):
                error = self.assertRejected(reason, data)
                self.assertNotIn(b64[:20], str(error))
        error = self.assertRejected('format_version', licence_file(raw, signature, overrides={'format_version': 2}))
        self.assertEqual(error.params, {'version': 2, 'supported': 1})

    def test_the_signature_refusals(self):
        builder = LicenceBuilder()
        raw, signature = builder.signed(self.signer)
        lines = signature.decode().split('\n')
        malformed = {
            'empty': '',
            'three lines': '\n'.join(lines[:3]),
            'no untrusted prefix': '\n'.join(['comment: x'] + lines[1:]),
            'no trusted prefix': '\n'.join(lines[:2] + ['comment: x'] + lines[3:]),
            'not base64': '\n'.join([lines[0], '!!!!'] + lines[2:]),
            'short global signature': '\n'.join(lines[:3] + [base64.b64encode(b'x' * 10).decode(), '']),
            'extra line': signature.decode() + 'more\n',
        }
        for label, text in malformed.items():
            with self.subTest(label):
                self.assertRejected('malformed_signature', licence_file(raw, text))
        unknown = '\n'.join([lines[0], base64.b64encode(b'XX' + base64.b64decode(lines[1])[2:]).decode()] + lines[2:])
        self.assertRejected('unsupported_algorithm', licence_file(raw, unknown))
        self.assertRejected('legacy_signature', builder.file(self.signer, algorithm='Ed'))
        # CRLF line ends read the same.
        self.assertEqual(self.verify(licence_file(raw, signature.replace(b'\n', b'\r\n'))).licence_id,
                         'LIC-2026-0007')

    def test_a_changed_byte_a_forgery_and_a_broken_comment_signature_are_refused(self):
        raw, signature = LicenceBuilder().signed(self.signer)
        changed = raw.replace(b'"acme"', b'"acmf"')
        self.assertNotEqual(changed, raw)
        error = self.assertRejected('bad_signature', licence_file(changed, signature))
        self.assertEqual(error.params, {'key_id': self.signer.key_id})
        # Another private key claiming the trusted key's id.
        forger = FeedSigner(key_id_bytes=self.signer.key_id_bytes)
        self.assertRejected('bad_signature', LicenceBuilder().file(forger))
        # The global signature, over the trusted comment.
        lines = signature.decode().split('\n')
        broken = bytearray(base64.b64decode(lines[3]))
        broken[0] ^= 0xFF
        lines[3] = base64.b64encode(bytes(broken)).decode()
        error = self.assertRejected('bad_signature', licence_file(raw, '\n'.join(lines)))
        self.assertIn('trusted comment', str(error))
        # A trusted comment changed after signing is caught by that global signature.
        lines = signature.decode().split('\n')
        lines[2] = lines[2].replace('customer=acme', 'customer=other')
        self.assertRejected('bad_signature', licence_file(raw, '\n'.join(lines)))

    def test_key_refusals(self):
        data = LicenceBuilder().file(self.signer)
        error = self.assertRejected('unknown_key', data, keys=(FeedSigner().key,))
        self.assertIn(self.signer.key_id, str(error))
        self.assertIn('Update the application', str(error))
        self.assertRejected('revoked_key', data, revoked_key_ids={self.signer.key_id.lower()})
        with mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.signer.key_id})):
            self.assertRejected('revoked_key', data)
        broken = FeedKey(key_id=self.signer.key_id, public_key=base64.b64encode(b'x' * 31).decode(),
                         valid_from=date(2020, 1, 1))
        with self.assertLogs('services.licence_service', level='ERROR'):
            self.assertRejected('unknown_key', data, keys=(broken,))

    def test_with_no_licence_key_every_licence_is_refused(self):
        """Until the licence key exists the list is empty: no licence can be installed (production today)."""
        self.assertEqual((licence_keys.LICENCE_KEYS, licence_keys.REVOKED_LICENCE_KEY_IDS), ((), frozenset()))
        with self.assertRaises(ls.LicenceRejected) as caught:
            ls.verify_licence(LicenceBuilder().file(self.signer))
        self.assertEqual(caught.exception.reason, 'unknown_key')

    def test_the_licence_keys_are_not_the_feed_keys(self):
        """K6 = A: a key in one list verifies only that list's document."""
        with mock.patch.object(intel_feed_keys, 'TRUSTED_KEYS', (self.signer.key,)):
            with self.assertRaises(ls.LicenceRejected) as caught:
                ls.verify_licence(LicenceBuilder().file(self.signer))
        self.assertEqual(caught.exception.reason, 'unknown_key')
        builder = FeedBuilder()
        builder.kev(kev_catalog(['CVE-2026-0001']))
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.signer.key,)):
            with self.assertRaises(feed.FeedRejected) as caught:
                feed.verify_manifest(*builder.signed(self.signer))
        self.assertEqual(caught.exception.reason, 'unknown_key')

    def test_bad_licence_fields(self):
        cases = {
            'format': [('format', None), ('format', 'secops-intel')],
            'format_version': [('format_version', '1'), ('format_version', True), ('format_version', None)],
            'licence_id': [('licence_id', ''), ('licence_id', '-LIC'), ('licence_id', 'LIC 1'),
                           ('licence_id', 'L' * 65), ('licence_id', 7), ('licence_id', 'LIC-1\n'),
                           ('licence_id', None)],
            'customer_id': [('customer_id', 'acme/x'), ('customer_id', 'acme\n'), ('customer_id', None)],
            'customer_name': [('customer_name', ''), ('customer_name', '   '), ('customer_name', 'x' * 201),
                              ('customer_name', 'ACME\nA.Ş.'), ('customer_name', 5), ('customer_name', None)],
            'issued_at': [('issued_at', '2026-10-01T09:00:00+03:00'), ('issued_at', '2026-10-01'),
                          ('issued_at', 'yesterday'), ('issued_at', None)],
            'not_before': [('not_before', '2026-10-01 00:00:00'), ('not_before', None)],
            'not_after': [('not_after', 1790000000), ('not_after', None)],
            'rights': [('rights', 'intel_feed'), ('rights', None), ('rights', ['intel_feed'] * 33), ('rights', [5]),
                       ('rights', ['']), ('rights', ['x' * 65]), ('rights', {'intel_feed': True})],
        }
        for field_name, changes in cases.items():
            for key, value in changes:
                with self.subTest(field=field_name, value=value):
                    builder = LicenceBuilder()
                    builder.overrides[key] = value          # None drops the field
                    # The fields are checked before the comment; a fixed one keeps a newline in a value out of the
                    # signature file's four lines.
                    error = self.assertRejected('bad_licence', builder.file(self.signer, comment='licence=x'))
                    self.assertEqual(error.params, {'field': field_name})
        # A licence that ends before it starts.
        builder = LicenceBuilder()
        builder.not_after = builder.not_before
        self.assertEqual(self.assertRejected('bad_licence', builder.file(self.signer)).params, {'field': 'not_after'})
        # licence.json's own format version.
        builder = LicenceBuilder()
        builder.overrides['format_version'] = 2
        self.assertEqual(self.assertRejected('format_version', builder.file(self.signer)).params,
                         {'version': 2, 'supported': 1})
        # Not JSON, a key twice, NaN: signed all the same, refused once the signature has verified.
        good = LicenceBuilder.encode(LicenceBuilder().licence())
        for label, raw in (('not JSON', b'not json'), ('a key twice', good.replace(b'{', b'{"licence_id": "X", ', 1)),
                           ('NaN', good.replace(b'"rights"', b'"x": NaN, "rights"', 1)), ('a list', b'[1]')):
            with self.subTest(label):
                error = self.assertRejected('bad_licence', licence_file(raw, self.signer.sign(raw, 'licence=x')))
                self.assertIn('not valid JSON', str(error))

    def test_nothing_of_licence_json_is_read_before_the_signature_verifies(self):
        raw, signature = LicenceBuilder().signed(self.signer)
        with mock.patch.object(ls, '_read_licence') as read:
            self.assertRejected('bad_signature', licence_file(raw + b' ', signature))
            self.assertRejected('unknown_key', licence_file(raw, signature), keys=())
        read.assert_not_called()

    def test_the_signature_is_checked_by_the_core_the_feed_uses(self):
        data = LicenceBuilder().file(self.signer)
        with mock.patch.object(minisign_core, 'verify', wraps=minisign_core.verify) as core, \
                mock.patch.object(minisign_core, 'parse_minisig', wraps=minisign_core.parse_minisig) as parse:
            self.verify(data)
        core.assert_called_once()
        parse.assert_called_once()
        # The same bytes parse to the same signature on both sides.
        _, signature = LicenceBuilder().signed(self.signer)
        self.assertEqual(feed.parse_minisig(signature), minisign_core.parse_minisig(signature))


class KeyWindowTestCase(_Case):
    """K4: the key must have been valid on the day the licence was issued, not today."""

    def test_a_licence_signed_before_its_key_was_retired_still_verifies(self):
        issued = _now() - timedelta(days=200)
        builder = LicenceBuilder(issued_at=issued)
        retired = _key(self.signer, valid_from=date(2020, 1, 1), valid_to=issued.date() + timedelta(days=30))
        self.assertLess(retired.valid_to, _now().date())
        self.assertEqual(self.verify(builder.file(self.signer), keys=(retired,)).issued_at, issued)
        # The last day of the key counts.
        last_day = _key(self.signer, valid_from=date(2020, 1, 1), valid_to=issued.date())
        self.assertEqual(self.verify(builder.file(self.signer), keys=(last_day,)).licence_id, 'LIC-2026-0007')
        # The feed's rule is today's: the same retired key no longer signs a manifest.
        manifest = FeedBuilder()
        manifest.kev(kev_catalog(['CVE-2026-0001']))
        with self.assertRaises(feed.FeedRejected) as caught:
            feed.verify_manifest(*manifest.signed(self.signer), keys=(retired,))
        self.assertEqual(caught.exception.reason, 'key_expired')

    def test_a_key_whose_dates_do_not_cover_the_issue_day_refuses_the_licence(self):
        issued = _now() - timedelta(days=20)
        data = LicenceBuilder(issued_at=issued).file(self.signer)
        later = _key(self.signer, valid_from=issued.date() + timedelta(days=1))      # valid today, not then
        self.assertTrue(later.usable_on(_now().date()))
        error = self.assertRejected('key_not_valid_at_issue', data, keys=(later,))
        self.assertEqual(error.params, {'licence_id': 'LIC-2026-0007', 'issued_at': issued.strftime(
            '%Y-%m-%dT%H:%M:%SZ'), 'key_id': self.signer.key_id})
        ended = _key(self.signer, valid_from=date(2020, 1, 1), valid_to=issued.date() - timedelta(days=1))
        self.assertRejected('key_not_valid_at_issue', data, keys=(ended,))
        # Of two entries for one key, one that covers the day is enough.
        self.assertEqual(self.verify(data, keys=(later, self.signer.key)).licence_id, 'LIC-2026-0007')

    def test_a_revoked_key_refuses_whatever_its_dates(self):
        data = LicenceBuilder(issued_at=_now() - timedelta(days=3)).file(self.signer)
        self.assertRejected('revoked_key', data, revoked_key_ids=frozenset({self.signer.key_id}))

    def test_a_licence_from_the_future_is_refused_and_a_day_of_skew_is_not(self):
        future = LicenceBuilder(issued_at=_now() + timedelta(hours=25))
        error = self.assertRejected('from_future', future.file(self.signer))
        self.assertIn('Check the server clock', str(error))
        near = LicenceBuilder(issued_at=_now() + timedelta(hours=23))
        self.assertEqual(self.verify(near.file(self.signer)).licence_id, 'LIC-2026-0007')


class TrustedCommentTestCase(_Case):

    def test_each_named_field_must_match(self):
        builder = LicenceBuilder()
        data = builder.licence()
        for field_name, comment in (
                ('licence', LicenceBuilder.trusted_comment(dict(data, licence_id='LIC-2026-0008'))),
                ('customer', LicenceBuilder.trusted_comment(dict(data, customer_id='other'))),
                ('not_after', LicenceBuilder.trusted_comment(dict(data, not_after='2099-01-01T00:00:00Z'))),
                ('not_after', f"licence={data['licence_id']} customer={data['customer_id']}")):
            with self.subTest(field=field_name, comment=comment):
                error = self.assertRejected('comment_mismatch', builder.file(self.signer, comment=comment))
                self.assertEqual(error.params, {'field': field_name})

    def test_it_must_start_with_licence(self):
        builder = LicenceBuilder()
        data = builder.licence()
        for comment in (f"customer={data['customer_id']} licence={data['licence_id']} not_after={data['not_after']}",
                        f"feed=secops-intel licence={data['licence_id']} customer={data['customer_id']} "
                        f"not_after={data['not_after']}",
                        f"licences={data['licence_id']}"):
            with self.subTest(comment=comment):
                error = self.assertRejected('comment_mismatch', builder.file(self.signer, comment=comment))
                self.assertEqual(error.params, {'field': 'licence'})

    def test_more_tokens_may_follow(self):
        builder = LicenceBuilder()
        comment = LicenceBuilder.trusted_comment(builder.licence()) + ' issuer=crm-7 licence=ignored'
        self.assertEqual(self.verify(builder.file(self.signer, comment=comment)).trusted_comment, comment)

    def test_a_manifest_is_never_a_licence_nor_a_licence_a_manifest(self):
        """Even with one key in both lists: the format field and the comment's first token keep them apart."""
        manifest = FeedBuilder()
        manifest.kev(kev_catalog(['CVE-2026-0001']))
        raw, signature = manifest.signed(self.signer)
        error = self.assertRejected('bad_licence', licence_file(raw, signature))
        self.assertEqual(error.params, {'field': 'format'})
        licence_raw, licence_signature = LicenceBuilder().signed(self.signer)
        with self.assertRaises(feed.FeedRejected) as caught:
            feed.verify_manifest(licence_raw, licence_signature, keys=(self.signer.key,))
        self.assertEqual(caught.exception.reason, 'wrong_feed')
        # licence.json with a feed-style comment is refused too.
        builder = LicenceBuilder()
        comment = 'feed=secops-intel sequence=1 kind=snapshot created=' + builder.licence()['issued_at']
        self.assertRejected('comment_mismatch', builder.file(self.signer, comment=comment))


class FormatDocumentTestCase(unittest.TestCase):

    def test_the_document_names_every_reason_the_service_gives(self):
        with open(os.path.join(ROOT, 'services', 'licence_service.py'), encoding='utf-8') as handle:
            reasons = set(re.findall(r"LicenceRejected\(\s*'([a-z_]+)'", handle.read()))
        with open(os.path.join(ROOT, 'docs', 'intel-licence-format.md'), encoding='utf-8') as handle:
            document = handle.read()
        self.assertEqual(reasons, {'not_a_licence', 'too_large', 'format_version', 'malformed_signature',
                                   'unsupported_algorithm', 'legacy_signature', 'unknown_key', 'revoked_key',
                                   'bad_signature', 'bad_licence', 'key_not_valid_at_issue', 'from_future',
                                   'comment_mismatch', 'expired', 'older_licence'})
        self.assertEqual({reason for reason in reasons if f'| `{reason}` |' not in document}, set())

    def test_the_states_and_rights_are_documented(self):
        with open(os.path.join(ROOT, 'docs', 'intel-licence-format.md'), encoding='utf-8') as handle:
            document = handle.read()
        self.assertEqual([state for state in ls.STATES if f'| `{state}` |' not in document], [])
        self.assertEqual([right for right in ls.RIGHTS if f'`{right}`' not in document], [])
        self.assertIn(ls.REQUIRED_ENV, document)


# ---------------------------------------------------------------------------
# State (section 7) and allows (K1 = 2, K3 = 1)
# ---------------------------------------------------------------------------

T_ISSUED = datetime(2026, 10, 1, 9, 0, tzinfo=UTC)
T_START = datetime(2026, 10, 1, tzinfo=UTC)
T_END = datetime(2027, 10, 1, tzinfo=UTC)


class _StateCase(_Case):

    def snapshot(self, *, reason=None, rights=('intel_feed', 'ai_review'), readable=True):
        builder = LicenceBuilder(issued_at=T_ISSUED, not_before=T_START, not_after=T_END, rights=rights)
        licence = self.verify(builder.file(self.signer), now=T_ISSUED)
        return {'version': 1, 'installed': True, 'reason': reason,
                'licence': licence.summary() if readable else None, 'installed_at': T_ISSUED.isoformat(),
                'source': 'upload', 'installed_by': 'Licence Admin'}

    @staticmethod
    def evaluate(snapshot, now, *, required=False, verdict=None):
        return ls._evaluate(snapshot, now=now, required=required, service_verdict=verdict)


class StateTableTestCase(_StateCase):

    def test_not_installed(self):
        state = self.evaluate({'version': 1, 'installed': False}, T_ISSUED)
        self.assertEqual((state['status'], state['in_force'], state['licence'], state['since']),
                         ('not_installed', False, None, None))
        self.assertTrue(self.evaluate({'version': 1, 'installed': False}, T_ISSUED, required=True)['in_force'])

    def test_active_and_the_fourteen_day_reminder(self):
        snapshot = self.snapshot()
        state = self.evaluate(snapshot, datetime(2027, 1, 1, tzinfo=UTC))
        self.assertEqual((state['status'], state['reason'], state['since'], state['expiring'], state['in_force']),
                         ('active', None, None, False, True))
        self.assertEqual(state['days_left'], (T_END - datetime(2027, 1, 1, tzinfo=UTC)).days)
        self.assertEqual((state['licence']['licence_id'], state['licence']['not_after'], state['licence']['rights']),
                         ('LIC-2026-0007', T_END, frozenset({'intel_feed', 'ai_review'})))
        self.assertEqual((state['installed_at'], state['installed_source'], state['installed_by']),
                         (T_ISSUED, 'upload', 'Licence Admin'))
        reminder = self.evaluate(snapshot, T_END - timedelta(days=14))
        self.assertEqual((reminder['status'], reminder['expiring'], reminder['days_left']), ('active', True, 14))
        self.assertFalse(self.evaluate(snapshot, T_END - timedelta(days=14, seconds=1))['expiring'])
        self.assertEqual(self.evaluate(snapshot, T_END - timedelta(seconds=1))['days_left'], 0)

    def test_not_yet_valid_with_a_day_of_tolerance(self):
        snapshot = self.snapshot()
        early = self.evaluate(snapshot, T_START - timedelta(hours=24, seconds=1))
        self.assertEqual((early['status'], early['since'], early['expiring']), ('not_yet_valid', T_START, False))
        self.assertEqual(self.evaluate(snapshot, T_START - timedelta(hours=24))['status'], 'active')

    def test_expired_at_not_after_without_grace(self):
        snapshot = self.snapshot()
        state = self.evaluate(snapshot, T_END)
        self.assertEqual((state['status'], state['since'], state['days_left']), ('expired', T_END, None))
        self.assertEqual(self.evaluate(snapshot, T_END - timedelta(seconds=1))['status'], 'active')

    def test_invalid_names_the_reason_and_the_licence(self):
        state = self.evaluate(self.snapshot(reason='revoked_key'), T_ISSUED)
        self.assertEqual((state['status'], state['reason'], state['licence']['licence_id']),
                         ('invalid', 'revoked_key', 'LIC-2026-0007'))
        unreadable = self.evaluate(self.snapshot(reason='not_a_licence', readable=False), T_ISSUED)
        self.assertEqual((unreadable['status'], unreadable['reason'], unreadable['licence']),
                         ('invalid', 'not_a_licence', None))

    def test_inactive_from_the_feed_services_402(self):
        snapshot = self.snapshot()
        now = datetime(2027, 1, 1, tzinfo=UTC)
        state = self.evaluate(snapshot, now, verdict={'status': 'inactive', 'reason': 'unpaid', 'since': '2026-12-01'})
        self.assertEqual((state['status'], state['reason'], state['since'], state['expiring']),
                         ('inactive', 'unpaid', datetime(2026, 12, 1, tzinfo=UTC), False))
        self.assertIsNotNone(state['days_left'])
        # Only a known reason is kept; the day may be a date, and may be missing.
        state = self.evaluate(snapshot, now, verdict={'reason': '<b>call us</b>', 'since': date(2026, 12, 2)})
        self.assertEqual((state['status'], state['reason'], state['since']),
                         ('inactive', None, datetime(2026, 12, 2, tzinfo=UTC)))
        self.assertEqual(self.evaluate(snapshot, now, verdict={})['since'], None)
        # The offline facts come first.
        self.assertEqual(self.evaluate(snapshot, T_END, verdict={'reason': 'unpaid'})['status'], 'expired')
        self.assertEqual(self.evaluate(self.snapshot(reason='revoked_key'), now,
                                       verdict={'reason': 'unpaid'})['status'], 'invalid')

    def test_every_state_is_reached(self):
        snapshot, now = self.snapshot(), datetime(2027, 1, 1, tzinfo=UTC)
        reached = {self.evaluate({'installed': False}, now)['status'],
                   self.evaluate(self.snapshot(reason='revoked_key'), now)['status'],
                   self.evaluate(snapshot, T_START - timedelta(days=2))['status'],
                   self.evaluate(snapshot, T_END)['status'],
                   self.evaluate(snapshot, now, verdict={'reason': 'unpaid'})['status'],
                   self.evaluate(snapshot, now)['status']}
        self.assertEqual(reached, set(ls.STATES))


class AllowsTestCase(_StateCase):
    """K1 = 2: an installed licence decides; without one, the deployment flag does. K3 = 1: two rights."""

    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(ls.REQUIRED_ENV, None)

    def allows(self, right, snapshot, *, flag=None, now=None, verdict=None):
        if flag is None:
            os.environ.pop(ls.REQUIRED_ENV, None)
        else:
            os.environ[ls.REQUIRED_ENV] = flag
        with mock.patch.object(ls, '_snapshot', return_value=snapshot):
            return ls.allows(right, now=now or datetime(2027, 1, 1, tzinfo=UTC), service_verdict=verdict)

    def test_no_licence_and_no_flag_allows_as_before(self):
        for flag in (None, 'false', '0', 'no', 'off', ''):
            for right in ls.RIGHTS:
                with self.subTest(flag=flag, right=right):
                    self.assertTrue(self.allows(right, {'version': 1, 'installed': False}, flag=flag))

    def test_no_licence_with_the_flag_on_denies(self):
        for flag in ('true', 'TRUE', '1', 'yes', 'on'):
            for right in ls.RIGHTS:
                with self.subTest(flag=flag, right=right):
                    self.assertFalse(self.allows(right, {'version': 1, 'installed': False}, flag=flag))
        os.environ[ls.REQUIRED_ENV] = 'true'
        self.assertTrue(ls.licence_required())

    def test_an_active_licence_allows_what_it_grants_whatever_the_flag(self):
        both, feed_only = self.snapshot(), self.snapshot(rights=('intel_feed',))
        for flag in (None, 'true'):
            with self.subTest(flag=flag):
                self.assertTrue(self.allows('intel_feed', both, flag=flag))
                self.assertTrue(self.allows('ai_review', both, flag=flag))
                self.assertTrue(self.allows('intel_feed', feed_only, flag=flag))
                self.assertFalse(self.allows('ai_review', feed_only, flag=flag))

    def test_an_unknown_right_in_the_licence_grants_nothing(self):
        snapshot = self.snapshot(rights=('scanner_images', 'AI_REVIEW'))
        self.assertEqual(snapshot['licence']['ignored_rights'], ['AI_REVIEW', 'scanner_images'])
        for right in ls.RIGHTS:
            self.assertFalse(self.allows(right, snapshot))

    def test_an_installed_licence_that_is_not_active_denies_even_without_the_flag(self):
        snapshot = self.snapshot()
        for label, kwargs in (('expired', {'now': T_END}), ('not yet valid', {'now': T_START - timedelta(days=2)}),
                              ('inactive', {'verdict': {'reason': 'unpaid'}})):
            for right in ls.RIGHTS:
                with self.subTest(label, right=right):
                    self.assertFalse(self.allows(right, snapshot, **kwargs))
        for right in ls.RIGHTS:
            self.assertFalse(self.allows(right, self.snapshot(reason='revoked_key')))
            self.assertFalse(self.allows(right, self.snapshot(reason='not_a_licence', readable=False)))

    def test_an_unknown_right_is_a_programming_error(self):
        with self.assertRaises(ValueError):
            self.allows('ai-review', {'version': 1, 'installed': False})

    def test_licence_status_carries_the_flag(self):
        with mock.patch.object(ls, '_snapshot', return_value={'version': 1, 'installed': False}):
            os.environ[ls.REQUIRED_ENV] = 'yes'
            self.assertEqual({key: ls.licence_status()[key] for key in ('status', 'required', 'in_force')},
                             {'status': 'not_installed', 'required': True, 'in_force': True})
            os.environ.pop(ls.REQUIRED_ENV)
            self.assertEqual(ls.licence_status()['in_force'], False)


# ---------------------------------------------------------------------------
# Installing, the stored licence and the cache (PostgreSQL)
# ---------------------------------------------------------------------------

class _DatabaseCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from tests import pg_support
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.signer = FeedSigner()
        keys = mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.signer.key,))
        keys.start()
        self.addCleanup(keys.stop)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop(ls.REQUIRED_ENV, None)
        self._clean()

    def tearDown(self):
        ls.invalidate_cache()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def _clean(self):
        from models import AuditLog, SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=ls.SETTING_KEY).delete()
        self.db.session.query(AuditLog).filter(AuditLog.action.like('intel_licence_%')).delete(
            synchronize_session=False)
        self.db.session.commit()
        ls.invalidate_cache()

    def admin(self):
        from models import User
        from utils.audit import human_actor
        user = self.db.session.get(User, 'int03-licence-admin')
        if user is None:
            user = User(id='int03-licence-admin', name='Licence Admin', email='licence-admin@example.com')
            user.role = 'admin'
            self.db.session.add(user)
            self.db.session.commit()
        return human_actor(user)

    @staticmethod
    def system():
        from utils.audit import system_actor
        return system_actor('intel_feed_fetch')

    def install(self, data, *, source='upload', actor=None, **kwargs):
        return ls.install_licence(data, source=source, actor=actor or self.admin(), **kwargs)

    def row(self):
        from models import SystemSetting
        self.db.session.expire_all()
        return self.db.session.get(SystemSetting, ls.SETTING_KEY)

    def audits(self, action):
        from models import AuditLog
        return self.db.session.query(AuditLog).filter_by(action=action).order_by(AuditLog.id).all()

    def assertRejectedInstall(self, reason, data, **kwargs):
        with self.assertRaises(ls.LicenceRejected) as caught:
            self.install(data, **kwargs)
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))
        return caught.exception


class InstallTestCase(_DatabaseCase):

    def test_a_licence_is_installed_audited_and_active(self):
        data = LicenceBuilder().file(self.signer)
        result = self.install(data)
        self.assertEqual((result.status, result.previous, result.licence.licence_id),
                         (ls.INSTALLED, None, 'LIC-2026-0007'))
        row = self.row()
        record = json.loads(row.value)
        self.assertEqual(set(record), {'file', 'installed_at', 'source', 'installed_by'})
        self.assertEqual(record['file'].encode('utf-8'), data)
        self.assertEqual((record['source'], record['installed_by'], row.is_secret), ('upload', 'Licence Admin', False))
        [audit] = self.audits('intel_licence_installed')
        self.assertEqual((audit.target_type, audit.target_id, audit.user_id),
                         ('intel_licence', 'LIC-2026-0007', 'int03-licence-admin'))
        for text in ('LIC-2026-0007 for customer acme (ACME A.Ş.)', 'rights: ai_review, intel_feed',
                     f'key {self.signer.key_id}', 'installed from upload'):
            self.assertIn(text, audit.detail)
        state = ls.licence_status()
        self.assertEqual((state['status'], state['licence']['licence_id'], state['installed_source'],
                          state['installed_by']), ('active', 'LIC-2026-0007', 'upload', 'Licence Admin'))
        self.assertTrue(ls.allows('ai_review') and ls.allows('intel_feed'))

    def test_the_same_licence_again_changes_nothing(self):
        builder = LicenceBuilder()
        self.install(builder.file(self.signer))
        before = self.row().value
        # The same licence from the renewal, and signed again with another untrusted comment: the same licence.
        raw = LicenceBuilder.encode(builder.licence())
        again = licence_file(raw, self.signer.sign(raw, LicenceBuilder.trusted_comment(builder.licence()),
                                                   untrusted_comment='signed again'))
        for data in (builder.file(self.signer), again):
            with self.subTest(same=data == builder.file(self.signer)):
                result = self.install(data, source='feed_service', actor=self.system())
                self.assertEqual((result.status, result.previous['licence_id']), (ls.UNCHANGED, 'LIC-2026-0007'))
        self.assertEqual(self.row().value, before)
        self.assertEqual((len(self.audits('intel_licence_installed')), self.audits('intel_licence_renewed')), (1, []))

    def test_a_newer_licence_replaces_the_installed_one_and_says_so(self):
        now = _now()
        self.install(LicenceBuilder(issued_at=now - timedelta(days=10)).file(self.signer))
        newer = LicenceBuilder(licence_id='LIC-2026-0100', customer_id='acme-holding', issued_at=now - timedelta(hours=1),
                               rights=['intel_feed'])
        result = self.install(newer.file(self.signer), source='feed_service', actor=self.system())
        self.assertEqual((result.status, result.previous['licence_id']), (ls.INSTALLED, 'LIC-2026-0007'))
        self.assertEqual(json.loads(self.row().value)['source'], 'feed_service')
        [audit] = self.audits('intel_licence_renewed')
        self.assertEqual((audit.target_id, audit.actor_type, audit.user_name),
                         ('LIC-2026-0100', 'system', 'intel_feed_fetch'))
        self.assertIn(f"It replaces LIC-2026-0007 (issued {(now - timedelta(days=10)).strftime('%Y-%m-%dT%H:%M:%SZ')})",
                      audit.detail)
        self.assertIn('The customer changes from acme to acme-holding.', audit.detail)
        state = ls.licence_status()
        self.assertEqual((state['status'], state['licence']['licence_id']), ('active', 'LIC-2026-0100'))
        self.assertEqual((ls.allows('intel_feed'), ls.allows('ai_review')), (True, False))

    def test_an_older_licence_is_not_installed(self):
        now = _now()
        self.install(LicenceBuilder(licence_id='LIC-NEW', issued_at=now - timedelta(hours=1)).file(self.signer))
        before = self.row().value
        older = LicenceBuilder(licence_id='LIC-OLD', issued_at=now - timedelta(days=30))
        error = self.assertRejectedInstall('older_licence', older.file(self.signer))
        self.assertEqual((error.params['licence_id'], error.params['installed_id']), ('LIC-OLD', 'LIC-NEW'))
        # Issued at the same moment but another licence: not newer either.
        same_time = LicenceBuilder(licence_id='LIC-OTHER', issued_at=now - timedelta(hours=1))
        self.assertRejectedInstall('older_licence', same_time.file(self.signer))
        self.assertEqual(self.row().value, before)
        self.assertEqual(len(self.audits('intel_licence_installed')), 1)

    def test_an_older_licence_is_refused_even_when_the_installed_one_no_longer_verifies(self):
        """An old licence never wins back what a newer one took away: not after a revocation either."""
        now = _now()
        other = FeedSigner()
        newer = LicenceBuilder(licence_id='LIC-NEW', issued_at=now - timedelta(hours=1), rights=['intel_feed'])
        self.install(newer.file(self.signer), keys=(self.signer.key, other.key))
        older = LicenceBuilder(licence_id='LIC-OLD', issued_at=now - timedelta(days=30)).file(other)
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (self.signer.key, other.key)), \
                mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.signer.key_id})):
            self.assertEqual(ls.licence_status()['status'], 'invalid')
            self.assertRejectedInstall('older_licence', older)
        self.assertIn('LIC-NEW', self.row().value)

    def test_an_expired_licence_is_not_installed(self):
        issued = _now() - timedelta(days=400)
        data = LicenceBuilder(issued_at=issued, not_after=issued + timedelta(days=365)).file(self.signer)
        self.assertEqual(ls.verify_licence(data).licence_id, 'LIC-2026-0007')     # it verifies; it is only over
        error = self.assertRejectedInstall('expired', data)
        self.assertIn('expired at', str(error))
        # At not_after exactly: no grace.
        fresh = LicenceBuilder()
        self.assertRejectedInstall('expired', fresh.file(self.signer), now=fresh.not_after)
        self.assertIsNone(self.row())
        self.assertEqual(self.audits('intel_licence_installed'), [])

    def test_a_refused_licence_changes_nothing(self):
        raw, signature = LicenceBuilder().signed(self.signer)
        self.assertRejectedInstall('bad_signature', licence_file(raw + b' ', signature))
        self.assertRejectedInstall('unknown_key', LicenceBuilder().file(FeedSigner()))
        with self.assertRaises(ValueError):
            self.install(LicenceBuilder().file(self.signer), source='email')
        self.assertIsNone(self.row())
        self.assertEqual(ls.licence_status()['status'], 'not_installed')

    def test_a_refusal_is_english_in_str_and_turkish_on_a_turkish_page(self):
        from flask_babel import force_locale
        error = self.assertRejectedInstall('unknown_key', LicenceBuilder().file(FeedSigner()))
        self.assertTrue(str(error).startswith('The licence is signed with key '))
        with self.app.test_request_context(), force_locale('tr'):
            self.assertTrue(error.user_message().startswith('Lisans, uygulamanın bu sürümünün tanımadığı '),
                            error.user_message())

    def test_the_row_and_its_audit_entry_are_one_transaction(self):
        from sqlalchemy import event
        from models import AuditLog

        def refuse(*_):
            raise RuntimeError('the audit insert failed')

        event.listen(AuditLog, 'before_insert', refuse)
        try:
            with self.assertRaises(RuntimeError):
                self.install(LicenceBuilder().file(self.signer))
        finally:
            event.remove(AuditLog, 'before_insert', refuse)
        self.assertIsNone(self.row())
        self.assertEqual(ls.licence_status()['status'], 'not_installed')
        # The session is usable again, and the lock is not held: the next install goes through.
        self.assertEqual(self.install(LicenceBuilder().file(self.signer)).status, ls.INSTALLED)

    def test_an_unreadable_row_is_an_invalid_licence_until_a_licence_replaces_it(self):
        from models import SystemSetting
        self.db.session.add(SystemSetting(key=ls.SETTING_KEY, value='not a record'))
        self.db.session.commit()
        state = ls.licence_status()
        self.assertEqual((state['status'], state['reason'], state['licence']), ('invalid', 'not_a_licence', None))
        self.assertFalse(ls.allows('ai_review'))
        result = self.install(LicenceBuilder().file(self.signer))
        self.assertEqual((result.status, result.previous), (ls.INSTALLED, None))
        self.assertEqual(ls.licence_status()['status'], 'active')
        # An emptied row is no licence.
        self.row().value = ''
        self.db.session.commit()
        ls.invalidate_cache()
        self.assertEqual(ls.licence_status()['status'], 'not_installed')

    def test_the_state_follows_the_time(self):
        builder = LicenceBuilder()
        self.install(builder.file(self.signer))
        self.assertEqual(ls.licence_status(now=builder.not_after)['status'], 'expired')
        reminder = ls.licence_status(now=builder.not_after - timedelta(days=13))
        self.assertEqual((reminder['status'], reminder['expiring']), ('active', True))
        self.assertFalse(ls.allows('ai_review', now=builder.not_after))
        os.environ[ls.REQUIRED_ENV] = 'true'
        self.assertTrue(ls.allows('ai_review'))


class RevocationTestCase(_DatabaseCase):

    def test_revoking_the_key_makes_the_installed_licence_invalid(self):
        self.install(LicenceBuilder().file(self.signer))
        self.assertTrue(ls.allows('ai_review'))
        with mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.signer.key_id})):
            state = ls.licence_status()
            self.assertEqual((state['status'], state['reason'], state['licence']['licence_id'],
                              state['licence']['key_id']), ('invalid', 'revoked_key', 'LIC-2026-0007',
                                                            self.signer.key_id))
            self.assertFalse(ls.allows('ai_review') or ls.allows('intel_feed'))
        # A release that drops the key altogether.
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', ()):
            self.assertEqual((ls.licence_status()['status'], ls.licence_status()['reason']),
                             ('invalid', 'unknown_key'))
        self.assertEqual(ls.licence_status()['status'], 'active')

    def test_a_key_retired_after_the_licence_was_issued_keeps_it_active(self):
        issued = _now() - timedelta(days=100)
        self.install(LicenceBuilder(issued_at=issued).file(self.signer))
        retired = _key(self.signer, valid_from=date(2020, 1, 1), valid_to=issued.date() + timedelta(days=10))
        with mock.patch.object(licence_keys, 'LICENCE_KEYS', (retired,)):
            self.assertEqual(ls.licence_status()['status'], 'active')


class CacheTestCase(_DatabaseCase):

    def cached(self):
        return self.app.config['CACHE'].get(ls.CACHE_KEY)

    def test_installing_drops_the_cache(self):
        self.assertEqual(ls.licence_status()['status'], 'not_installed')
        self.assertEqual(self.cached()['installed'], False)
        self.install(LicenceBuilder().file(self.signer))
        self.assertIsNone(self.cached())
        self.assertEqual(ls.licence_status()['status'], 'active')
        # Later reads come from the cache: a row changed behind its back is not seen until it is dropped.
        from models import SystemSetting
        self.db.session.query(SystemSetting).filter_by(key=ls.SETTING_KEY).delete()
        self.db.session.commit()
        self.assertEqual(ls.licence_status()['status'], 'active')
        ls.invalidate_cache()
        self.assertEqual(ls.licence_status()['status'], 'not_installed')

    def test_the_cache_holds_raw_values_only(self):
        builder = LicenceBuilder(rights=['intel_feed', 'ai_review', 'scanner_images'])
        self.install(builder.file(self.signer))
        ls.licence_status()
        cached = self.cached()

        def walk(value, path='cached'):
            self.assertIn(type(value), (dict, list, str, int, bool, type(None)), path)
            if isinstance(value, dict):
                for key, item in value.items():
                    self.assertIs(type(key), str, path)
                    walk(item, f'{path}.{key}')
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    walk(item, f'{path}[{index}]')

        walk(cached)
        self.assertEqual((cached['installed'], cached['reason'], cached['licence']['licence_id'],
                          cached['licence']['not_after'], cached['licence']['ignored_rights']),
                         (True, None, 'LIC-2026-0007', builder.not_after.isoformat(), ['scanner_images']))
        self.assertNotIn('file', cached)             # the licence file itself stays in the database

    def test_a_filled_cache_saves_the_query(self):
        self.install(LicenceBuilder().file(self.signer))
        ls.licence_status()
        with sql_counter.statements(self.db.engine) as statements:
            for _ in range(3):
                self.assertTrue(ls.allows('ai_review'))
        self.assertEqual(statements, [])

    def test_a_release_with_other_keys_does_not_read_the_old_entry(self):
        """The entry names the key lists it was checked with: a release that revokes the key sees it at once."""
        self.install(LicenceBuilder().file(self.signer))
        self.assertEqual(ls.licence_status()['status'], 'active')
        with mock.patch.object(licence_keys, 'REVOKED_LICENCE_KEY_IDS', frozenset({self.signer.key_id})):
            self.assertEqual(ls.licence_status()['status'], 'invalid')

    def test_no_cache_means_a_read_every_time(self):
        self.install(LicenceBuilder().file(self.signer))
        with mock.patch.dict(self.app.config, {'CACHE': None}):
            self.assertEqual(ls.licence_status()['status'], 'active')
            ls.invalidate_cache()          # nothing to drop, and no error

    def test_a_cache_that_fails_is_not_the_licences_problem(self):
        self.install(LicenceBuilder().file(self.signer))
        broken = mock.Mock()
        broken.get.side_effect = broken.set.side_effect = broken.delete.side_effect = ConnectionError('valkey down')
        with mock.patch.dict(self.app.config, {'CACHE': broken}), self.assertLogs('services.licence_service',
                                                                                  level='WARNING'):
            self.assertEqual(ls.licence_status()['status'], 'active')
            ls.invalidate_cache()


if __name__ == '__main__':
    unittest.main()
