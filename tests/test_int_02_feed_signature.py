"""INT-02 parts 1-2: the intel feed's signature and manifest rules (docs/intel-feed-format.md, sections 2 and 5-7).

Checked here:
- a snapshot and a delta package, signed by a key made in the test, pass every rule;
- each rule has a failing example: a changed byte, a missing `.minisig`, a legacy `Ed` signature, format_version 2,
  an expired manifest, one from the future, a trusted comment that does not match, no attribution file, and more;
- keys: with no trusted key everything is refused (production today), unknown / revoked / expired / not yet valid
  keys are refused, a forged signature and a broken global signature are refused, and the rotation overlap works;
- a manifest signed by the real `minisign -S -H` verifies (tests/fixtures/intel_feed/minisign_interop/; skipped,
  with the reason, until that fixture exists);
- the format document names every reason the verifier can give.

No private key is stored: `FeedSigner` generates one per test.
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

from services import intel_feed_keys, intel_feed_service as feed
from tests.intel_feed_support import FeedBuilder, FeedSigner, epss_csv, kev_catalog, osv_record, osv_zip

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTEROP = os.path.join(ROOT, 'tests', 'fixtures', 'intel_feed', 'minisign_interop')
INTEROP_FILES = ('manifest.json', 'manifest.json.minisig', 'minisign.pub')


def _snapshot(sequence=1):
    builder = FeedBuilder(sequence=sequence)
    builder.kev(kev_catalog(['CVE-2026-0001', 'CVE-2026-0002']))
    builder.osv('Maven', osv_zip([osv_record('GHSA-aaaa-bbbb-cccc', 'CVE-2026-0003', 'Maven', 'g:a', '1.2')]))
    builder.epss(epss_csv([('CVE-2026-0001', 0.4)]))
    builder.osv_scanner()
    return builder


class _Case(unittest.TestCase):

    def setUp(self):
        self.signer = FeedSigner()

    def verify(self, manifest, signature, **kwargs):
        kwargs.setdefault('keys', (self.signer.key,))
        return feed.verify_manifest(manifest, signature, **kwargs)

    def assertRejected(self, reason, manifest, signature, **kwargs):
        with self.assertRaises(feed.FeedRejected) as caught:
            self.verify(manifest, signature, **kwargs)
        self.assertEqual(caught.exception.reason, reason, str(caught.exception))
        return caught.exception


class PackageFormatTestCase(_Case):

    def test_a_snapshot_bundle_passes_every_rule(self):
        builder = _snapshot(sequence=7)
        with feed.BundleBlobSource(builder.bundle(self.signer)) as bundle:
            manifest = feed.verify_bundle(bundle, keys=(self.signer.key,))
        self.assertEqual((manifest.sequence, manifest.kind, manifest.base_sequence, manifest.snapshot_sequence),
                         (7, 'snapshot', None, 7))
        self.assertEqual(manifest.key_id, self.signer.key_id)
        self.assertEqual(manifest.attribution, 'attribution.json')
        self.assertEqual(set(manifest.sections), {'kev', 'osv', 'epss', 'osv-scanner'})
        kev = manifest.files['kev/known_exploited_vulnerabilities.json']
        self.assertEqual((len(kev.sha256), kev.media_type), (64, 'application/json'))
        self.assertEqual(manifest.created_at.tzinfo, timezone.utc)

    def test_a_delta_bundle_passes_and_names_its_snapshot(self):
        builder = FeedBuilder(sequence=12, kind='delta', base_sequence=10)
        builder.kev(kev_catalog(['CVE-2026-0001']))
        builder.osv('npm', osv_zip([osv_record('GHSA-dddd-eeee-ffff', 'CVE-2026-0009', 'npm', 'left-pad', '2.0')]))
        with feed.BundleBlobSource(builder.bundle(self.signer)) as bundle:
            manifest = feed.verify_bundle(bundle, keys=(self.signer.key,))
        self.assertEqual((manifest.kind, manifest.base_sequence, manifest.snapshot_sequence), ('delta', 10, 10))
        self.assertEqual(manifest.sections['osv']['kind'], 'delta')

    def test_parse_minisig_reads_the_four_lines(self):
        raw, signature = _snapshot().signed(self.signer)
        parsed = feed.parse_minisig(signature)
        self.assertEqual((parsed.algorithm, parsed.key_id), ('ED', self.signer.key_id))
        self.assertTrue(parsed.trusted_comment.startswith('feed=secops-intel sequence=1 kind=snapshot created='))
        self.assertEqual((len(parsed.signature), len(parsed.global_signature)), (64, 64))
        self.assertEqual(parsed.untrusted_comment, 'signature from minisign secret key')
        # CRLF line ends and no final newline read the same.
        crlf = signature.replace(b'\n', b'\r\n').rstrip(b'\r\n')
        self.assertEqual(feed.parse_minisig(crlf), parsed)

    def test_unknown_fields_and_sections_are_accepted(self):
        """K3: additive changes do not raise the format version."""
        builder = _snapshot()
        builder.section('future-thing', {'kind': 'full', 'files': ['attribution.json']})
        builder.overrides['future_field'] = {'anything': True}
        raw, signature = builder.signed(self.signer)
        manifest = self.verify(raw, signature)
        self.assertIn('future-thing', manifest.sections)


class ManifestRulesTestCase(_Case):
    """Section 7: each rule, one failing example. Nothing past the signature is looked at before it verifies."""

    def test_a_changed_byte_is_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        changed = raw.replace(b'"sequence": 1', b'"sequence": 9')
        self.assertNotEqual(changed, raw)
        self.assertRejected('bad_signature', changed, signature)

    def test_a_package_without_its_signature_is_refused(self):
        with feed.BundleBlobSource(_snapshot().bundle(self.signer, include_signature=False)) as bundle:
            with self.assertRaises(feed.FeedRejected) as caught:
                feed.verify_bundle(bundle, keys=(self.signer.key,))
        self.assertEqual(caught.exception.reason, 'missing_signature')
        raw, _ = _snapshot().signed(self.signer)
        self.assertRejected('missing_signature', raw, b'')
        self.assertRejected('missing_signature', raw, None)

    def test_a_legacy_Ed_signature_is_refused(self):
        raw, signature = _snapshot().signed(self.signer, algorithm='Ed')
        self.assertEqual(feed.parse_minisig(signature).algorithm, 'Ed')
        self.assertRejected('legacy_signature', raw, signature)

    def test_format_version_2_is_refused(self):
        builder = _snapshot()
        builder.overrides['format_version'] = 2
        error = self.assertRejected('format_version', *builder.signed(self.signer))
        self.assertEqual(error.params, {'version': 2, 'supported': 1})

    def test_an_expired_manifest_is_refused(self):
        builder = FeedBuilder(created_at=datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=61))
        builder.kev(kev_catalog(['CVE-2026-0001']))
        self.assertRejected('expired', *builder.signed(self.signer))

    def test_a_manifest_from_the_future_is_refused(self):
        builder = FeedBuilder(created_at=datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=25))
        builder.kev(kev_catalog(['CVE-2026-0001']))
        self.assertRejected('from_future', *builder.signed(self.signer))
        # A clock a few hours behind the producer's is tolerated.
        builder = FeedBuilder(created_at=datetime.now(timezone.utc).replace(microsecond=0) + timedelta(hours=23))
        builder.kev(kev_catalog(['CVE-2026-0001']))
        self.assertEqual(self.verify(*builder.signed(self.signer)).sequence, 1)

    def test_a_trusted_comment_that_does_not_match_is_refused(self):
        builder = _snapshot(sequence=3)
        data = builder.manifest()
        for field_name, comment in (
                ('sequence', FeedBuilder.trusted_comment(dict(data, sequence=4))),
                ('kind', FeedBuilder.trusted_comment(dict(data, kind='delta'))),
                ('created', FeedBuilder.trusted_comment(dict(data, created_at='2026-01-01T00:00:00Z'))),
                ('feed', 'sequence=3 kind=snapshot created=' + data['created_at'])):
            with self.subTest(field=field_name):
                error = self.assertRejected('comment_mismatch', *builder.signed(self.signer, data=data,
                                                                                comment=comment))
                self.assertEqual(error.params, {'field': field_name})

    def test_a_manifest_without_an_attribution_file_is_refused(self):
        builder = _snapshot()
        builder.overrides['attribution'] = None
        self.assertRejected('attribution', *builder.signed(self.signer))
        builder = _snapshot()
        builder.overrides['attribution'] = 'ATTRIBUTION.txt'           # not in files
        self.assertRejected('attribution', *builder.signed(self.signer))

    def test_a_lifetime_over_60_days_is_refused(self):
        builder = FeedBuilder(lifetime=timedelta(days=61))
        builder.kev(kev_catalog(['CVE-2026-0001']))
        error = self.assertRejected('bad_manifest', *builder.signed(self.signer))
        self.assertEqual(error.params, {'field': 'not_after'})

    def test_malformed_fields_are_refused(self):
        cases = {
            'feed': ('wrong_feed', {'feed': 'someone-else'}),
            'sequence 0': ('bad_manifest', {'sequence': 0}),
            'sequence text': ('bad_manifest', {'sequence': '5'}),
            'kind': ('bad_manifest', {'kind': 'weekly'}),
            'snapshot with a base': ('bad_manifest', {'base_sequence': 1}),
            'created_at not UTC': ('bad_manifest', {'created_at': '2026-09-30T08:00:00+03:00'}),
            'sections': ('bad_manifest', {'sections': []}),
            'files': ('bad_manifest', {'files': {}}),
        }
        for label, (reason, overrides) in cases.items():
            with self.subTest(label):
                builder = _snapshot(sequence=2)
                builder.overrides.update(overrides)
                data = builder.manifest()
                comment = FeedBuilder.trusted_comment(dict(data, feed=data.get('feed'), kind=data.get('kind')))
                self.assertRejected(reason, *builder.signed(self.signer, data=data, comment=comment))

    def test_a_delta_needs_a_base_before_itself(self):
        for base in (None, 5, 6, True):
            with self.subTest(base=base):
                builder = FeedBuilder(sequence=5, kind='delta', base_sequence=base)
                builder.kev(kev_catalog(['CVE-2026-0001']))
                self.assertRejected('bad_manifest', *builder.signed(self.signer))

    def test_bad_file_entries_are_refused(self):
        for label, change in (('digest', {'sha256': 'A' * 64}), ('short digest', {'sha256': 'a' * 63}),
                              ('size', {'size': -1}), ('path', {'path': '../etc/passwd'}),
                              ('absolute path', {'path': '/kev.json'})):
            with self.subTest(label):
                builder = _snapshot()
                data = builder.manifest()
                data['files'][0] = dict(data['files'][0], **change)
                error = self.assertRejected('bad_manifest', *builder.signed(self.signer, data=data))
                self.assertTrue(error.params['field'].startswith('files[0]'))

    def test_duplicate_keys_and_non_json_are_refused(self):
        builder = _snapshot()
        raw, _ = builder.signed(self.signer)
        duplicated = raw.replace(b'{', b'{"sequence": 99, ', 1)
        self.assertRejected('bad_manifest', duplicated, self.signer.sign(duplicated, FeedBuilder.trusted_comment(
            builder.manifest())))
        garbage = b'not json at all'
        self.assertRejected('bad_manifest', garbage, self.signer.sign(garbage, 'feed=secops-intel'))

    def test_malformed_signature_files_are_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        lines = signature.decode().split('\n')
        broken = {
            'three lines': '\n'.join(lines[:3]),
            'no untrusted prefix': '\n'.join(['comment: x'] + lines[1:]),
            'no trusted prefix': '\n'.join(lines[:2] + ['comment: x'] + lines[3:]),
            'not base64': '\n'.join([lines[0], '!!!!'] + lines[2:]),
            'short signature line': '\n'.join([lines[0], base64.b64encode(b'ED' + b'x' * 20).decode()] + lines[2:]),
            'short global signature': '\n'.join(lines[:3] + [base64.b64encode(b'x' * 10).decode(), '']),
            'extra line': signature.decode() + 'more\n',
        }
        for label, text in broken.items():
            with self.subTest(label):
                self.assertRejected('malformed_signature', raw, text.encode())
        unknown = '\n'.join([lines[0], base64.b64encode(b'XX' + base64.b64decode(lines[1])[2:]).decode()] + lines[2:])
        self.assertRejected('unsupported_algorithm', raw, unknown.encode())

    def test_nothing_is_read_before_the_signature_verifies(self):
        """A bad signature is refused before the JSON is parsed: the parse function is never reached."""
        raw, signature = _snapshot().signed(self.signer)
        with mock.patch.object(feed, '_checked_manifest') as checked, mock.patch.object(feed.json, 'loads') as loads:
            self.assertRejected('bad_signature', raw + b' ', signature)
        checked.assert_not_called()
        loads.assert_not_called()


class KeysTestCase(_Case):

    def test_with_no_trusted_key_every_manifest_is_refused(self):
        """Until the production key exists the list is empty, and the feed fails closed."""
        self.assertEqual(intel_feed_keys.TRUSTED_KEYS, ())
        raw, signature = _snapshot().signed(self.signer)
        with self.assertRaises(feed.FeedRejected) as caught:
            feed.verify_manifest(raw, signature)
        self.assertEqual(caught.exception.reason, 'unknown_key')
        self.assertIn(self.signer.key_id, str(caught.exception))

    def test_an_unknown_key_is_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        self.assertRejected('unknown_key', raw, signature, keys=(FeedSigner().key,))

    def test_a_revoked_key_is_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        self.assertRejected('revoked_key', raw, signature, revoked_key_ids={self.signer.key_id.lower()})
        with mock.patch.object(intel_feed_keys, 'REVOKED_KEY_IDS', frozenset({self.signer.key_id})):
            self.assertRejected('revoked_key', raw, signature)

    def test_an_expired_or_not_yet_valid_key_is_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        today = datetime.now(timezone.utc).date()
        expired = intel_feed_keys.FeedKey(key_id=self.signer.key_id, public_key=self.signer.key.public_key,
                                          valid_from=date(2020, 1, 1), valid_to=today - timedelta(days=1))
        self.assertRejected('key_expired', raw, signature, keys=(expired,))
        future = intel_feed_keys.FeedKey(key_id=self.signer.key_id, public_key=self.signer.key.public_key,
                                         valid_from=today + timedelta(days=1))
        self.assertRejected('key_not_yet_valid', raw, signature, keys=(future,))

    def test_a_forged_signature_is_refused(self):
        """Another private key claiming the trusted key's id: the Ed25519 check (InvalidSignature) refuses it."""
        forger = FeedSigner(key_id_bytes=self.signer.key_id_bytes)
        self.assertEqual(forger.key_id, self.signer.key_id)
        raw, signature = _snapshot().signed(forger)
        self.assertRejected('bad_signature', raw, signature)

    def test_a_broken_global_signature_is_refused(self):
        raw, signature = _snapshot().signed(self.signer)
        lines = signature.decode().split('\n')
        broken = bytearray(base64.b64decode(lines[3]))
        broken[0] ^= 0xFF
        lines[3] = base64.b64encode(bytes(broken)).decode()
        error = self.assertRejected('bad_signature', raw, '\n'.join(lines).encode())
        self.assertIn('trusted comment', str(error))

    def test_old_and_new_key_both_verify_during_the_overlap(self):
        """K5 = A: the release adding a new key gives the old one 180 more days."""
        today = datetime.now(timezone.utc).date()
        new = FeedSigner(valid_from=today)
        old = FeedSigner(valid_to=today + timedelta(days=intel_feed_keys.KEY_OVERLAP_DAYS))
        keys = (old.key, new.key)
        for signer in (old, new):
            raw, signature = _snapshot().signed(signer)
            self.assertEqual(feed.verify_manifest(raw, signature, keys=keys).key_id, signer.key_id)

    def test_a_minisign_public_key_file_becomes_a_feed_key(self):
        key = intel_feed_keys.key_from_minisign_public_key(self.signer.public_key_file(), valid_from=date(2026, 10, 1),
                                                           note='feed 2026-10')
        self.assertEqual((key.key_id, key.public_key, key.note), (self.signer.key_id, self.signer.key.public_key,
                                                                  'feed 2026-10'))
        for bad in ('', 'untrusted comment: x\n', 'untrusted comment: x\nnot-base64!\n',
                    'untrusted comment: x\n' + base64.b64encode(b'Ed' + b'x' * 20).decode() + '\n'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                intel_feed_keys.key_from_minisign_public_key(bad, valid_from=date(2026, 10, 1))

    def test_key_ids_are_written_as_minisign_prints_them(self):
        self.assertEqual(intel_feed_keys.key_id_hex(bytes([1, 2, 3, 4, 5, 6, 7, 0])), '0007060504030201')
        self.assertEqual(intel_feed_keys.normalize_key_id('7060504030201'), '0007060504030201')
        self.assertIsNone(intel_feed_keys.normalize_key_id('not hex'))


@unittest.skipUnless(all(os.path.exists(os.path.join(INTEROP, name)) for name in INTEROP_FILES),
                     'no real-minisign fixture yet: tests/fixtures/intel_feed/minisign_interop/ needs manifest.json, '
                     'manifest.json.minisig and minisign.pub made with `minisign -G` / `minisign -S -H` (see its '
                     'README.md); minisign was not installed where INT-02 was written')
class MinisignInteropTestCase(unittest.TestCase):
    """A manifest signed by the real minisign verifies, and a changed byte does not."""

    def setUp(self):
        def read(name):
            with open(os.path.join(INTEROP, name), 'rb') as handle:
                return handle.read()
        self.manifest, self.signature = read('manifest.json'), read('manifest.json.minisig')
        self.public_file = read('minisign.pub').decode('utf-8')
        self.key = intel_feed_keys.key_from_minisign_public_key(self.public_file, valid_from=date(2000, 1, 1))
        created = json.loads(self.manifest)['created_at']
        self.now = datetime.fromisoformat(created.replace('Z', '+00:00')) + timedelta(minutes=1)

    def test_the_real_minisign_signature_verifies(self):
        manifest = feed.verify_manifest(self.manifest, self.signature, keys=(self.key,), now=self.now)
        self.assertEqual(manifest.key_id, self.key.key_id)
        self.assertEqual(feed.parse_minisig(self.signature).algorithm, 'ED')

    def test_the_key_id_matches_the_one_minisign_printed(self):
        comment = self.public_file.splitlines()[0]
        match = re.search(r'minisign public key ([0-9A-Fa-f]+)', comment)
        if match is None:
            self.skipTest('the .pub comment does not carry the key id')
        self.assertEqual(intel_feed_keys.normalize_key_id(match.group(1)), self.key.key_id)

    def test_a_changed_byte_does_not_verify(self):
        changed = self.manifest.replace(b'secops-intel', b'secops-intem', 1)
        with self.assertRaises(feed.FeedRejected) as caught:
            feed.verify_manifest(changed, self.signature, keys=(self.key,), now=self.now)
        self.assertEqual(caught.exception.reason, 'bad_signature')


class FormatDocumentTestCase(unittest.TestCase):
    """docs/intel-feed-format.md is the contract INT-03, INT-05, INT-07 and INT-08 build against."""

    def test_the_document_names_every_reason_the_service_gives(self):
        with open(os.path.join(ROOT, 'services', 'intel_feed_service.py'), encoding='utf-8') as handle:
            reasons = set(re.findall(r"FeedRejected\('([a-z_]+)'", handle.read()))
        with open(os.path.join(ROOT, 'docs', 'intel-feed-format.md'), encoding='utf-8') as handle:
            document = handle.read()
        self.assertGreater(len(reasons), 10)
        self.assertEqual({reason for reason in reasons if f'`{reason}`' not in document}, set())


if __name__ == '__main__':
    unittest.main()
