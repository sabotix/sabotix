"""REG-CA-01 part 1: a registry profile's own corporate CA.

Plan: internal plan REG-CA-01 (decisions K1 a, K2 a, K3 b).

- A CA is checked when the profile is saved: PEM certificates only, no private key, valid now, a CA (a self-signed
  certificate is its own anchor). The sentences are fixed; the PEM is in no flash and no audit row.
- A check against a server signed by that CA passes with the CA and fails with a TLS sentence without it.
- The form has no "verify TLS" switch: a save always verifies; a profile saved with it off earlier shows a badge until
  it is saved again.
- The audit row says `ca_bundle: set/changed/cleared`, never what the CA holds.
"""
import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from services.integrations.http import PEM_MAX_LEN
from services.package_registry_service import (
    RegistryTarget,
    check_registry_target,
    registry_ca_problem,
    registry_ca_summary,
)
from tests.intel_feed_http_support import FeedServer, make_certificates
from tests.manual_scan_test_utils import ManualScanTestBase

PREFIX = '/simple/'
SIMPLE_PAGE = b'<a href="../../files/konggro-0.2.14.tar.gz">konggro-0.2.14.tar.gz</a>'


def _certificate(common_name, *, issuer=None, ca=True, days_before=1, days_after=365):
    """A PEM certificate for `common_name`, signed by its own key; `issuer` only names the issuer (it is not a chain)."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]) if issuer else subject
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_name).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=days_before)).not_valid_after(now + timedelta(days=days_after)))
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode('ascii')


def _der_fingerprint(pem):
    certificate = x509.load_pem_x509_certificate(pem.encode('ascii'))
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


class CaValidationTests(unittest.TestCase):

    def test_no_ca_is_no_problem(self):
        for empty in (None, '', '   \n'):
            self.assertIsNone(registry_ca_problem(empty))
        self.assertEqual(registry_ca_summary(None), [])

    def test_a_ca_certificate_and_a_chain_are_accepted(self):
        root = _certificate('Corp Root CA')
        intermediate = _certificate('Corp Issuing CA', issuer='Corp Root CA')
        self.assertIsNone(registry_ca_problem(root))
        self.assertIsNone(registry_ca_problem(root + '\n' + intermediate))

    def test_a_self_signed_server_certificate_is_its_own_anchor(self):
        self.assertIsNone(registry_ca_problem(_certificate('nexus.corp.local', ca=None)))
        self.assertIsNone(registry_ca_problem(_certificate('nexus.corp.local', ca=False)))

    def test_a_private_key_is_refused_without_echoing_it(self):
        with tempfile.TemporaryDirectory(prefix='regca-key-') as directory:
            ca_file, _cert, key_file = make_certificates(Path(directory))
            key = Path(key_file).read_text(encoding='utf-8')
            problem = registry_ca_problem(Path(ca_file).read_text(encoding='utf-8') + '\n' + key)
        self.assertEqual(problem, 'Paste a certificate here, not a private key.')
        self.assertNotIn('PRIVATE', problem.replace('private key', ''))

    def test_text_that_is_not_pem_certificates_is_refused(self):
        for text in ('not a certificate', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'):
            self.assertEqual(registry_ca_problem(text), 'The CA is not a list of PEM certificates.', text)

    def test_a_ca_over_the_size_limit_is_refused(self):
        problem = registry_ca_problem(_certificate('Corp Root CA') + '\n#' + 'x' * PEM_MAX_LEN)
        self.assertEqual(problem, 'The CA is longer than 64 KiB.')

    def test_an_expired_or_not_yet_valid_certificate_is_refused_by_name(self):
        expired = _certificate('Old Corp CA', days_before=30, days_after=-1)
        future = _certificate('Future Corp CA', days_before=-5, days_after=100)
        self.assertEqual(registry_ca_problem(expired), 'The CA certificate "Old Corp CA" has expired.')
        self.assertEqual(registry_ca_problem(future), 'The CA certificate "Future Corp CA" is not valid yet.')
        # one bad certificate in a bundle refuses the bundle
        self.assertIn('Old Corp CA', registry_ca_problem(_certificate('Corp Root CA') + expired))

    def test_a_certificate_that_is_not_a_ca_and_not_self_signed_is_refused(self):
        for ca in (False, None):
            problem = registry_ca_problem(_certificate('leaf.corp.local', issuer='Corp Issuing CA', ca=ca))
            self.assertIn('"leaf.corp.local" is not a CA certificate', problem)

    def test_the_summary_names_each_certificate(self):
        root = _certificate('Corp Root CA', days_after=3650)
        soon = _certificate('Corp Issuing CA', issuer='Corp Root CA', days_after=10)
        summary = registry_ca_summary(root + '\n' + soon)
        self.assertEqual([entry['subject'] for entry in summary], ['Corp Root CA', 'Corp Issuing CA'])
        self.assertEqual(summary[1]['issuer'], 'Corp Root CA')
        self.assertEqual(summary[0]['fingerprint'], _der_fingerprint(root)[:16])
        self.assertEqual(len(summary[0]['fingerprint']), 16)
        self.assertEqual(summary[0]['not_after'], (datetime.now(timezone.utc) + timedelta(days=3650)).date())
        self.assertEqual([entry['expiring'] for entry in summary], [False, True])
        self.assertEqual([entry['expired'] for entry in summary], [False, False])
        self.assertEqual(registry_ca_summary('garbage'), [])


class CaReachesTheRequestTests(unittest.TestCase):
    """A check against a server signed by the test CA passes with the CA and fails without it."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory(prefix='regca-https-')
        self.addCleanup(holder.cleanup)
        ca_file, cert_file, key_file = make_certificates(Path(holder.name))
        self.pem = Path(ca_file).read_text(encoding='utf-8')
        self.server = FeedServer(key=None, prefix=PREFIX, tls=(cert_file, key_file))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.server.put('konggro/', SIMPLE_PAGE)
        # an explicit `verify` path wins over these, but a developer's own bundle must not make "without" pass
        environment = {'REQUESTS_CA_BUNDLE': '', 'CURL_CA_BUNDLE': '', 'NO_PROXY': '127.0.0.1,localhost',
                       'no_proxy': '127.0.0.1,localhost'}
        patcher = patch.dict('os.environ', environment)
        patcher.start()
        self.addCleanup(patcher.stop)

    def target(self, **overrides):
        values = dict(profile_id=1, name='corp', ecosystem='pypi', protocol='pypi_simple', base_url=self.server.url,
                      headers={}, auth=None, verify_tls=True, timeout=5)
        values.update(overrides)
        return RegistryTarget(**values)

    def test_the_check_passes_with_the_ca(self):
        result = check_registry_target(self.target(ca_bundle_pem=self.pem), 'konggro', '0.2.11')
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.latest_version, '0.2.14')

    def test_the_check_fails_without_the_ca_with_a_fixed_sentence(self):
        result = check_registry_target(self.target(), 'konggro', '0.2.11')
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, 'tls')
        self.assertEqual(result.error, 'TLS certificate verification failed for PyPI registry.')

    def test_another_ca_does_not_verify_the_server(self):
        result = check_registry_target(self.target(ca_bundle_pem=_certificate('Other Corp CA')), 'konggro', '0.2.11')
        self.assertFalse(result.ok)
        self.assertEqual(result.error_code, 'tls')

    def test_the_ca_is_a_file_and_never_in_the_target_text(self):
        target = self.target(ca_bundle_pem=self.pem)
        self.assertEqual(Path(target.verify).read_text(encoding='utf-8'), self.pem)
        self.assertNotIn('BEGIN CERTIFICATE', repr(target))
        self.assertIs(self.target().verify, True)

    def test_an_unreadable_stored_ca_never_means_an_unverified_request(self):
        self.assertIs(self.target(ca_bundle_pem='garbage').verify, True)


class ProfileSaveTests(ManualScanTestBase):

    URL = 'https://nexus.corp.example/repository/pypi/simple/'

    def setUp(self):
        super().setUp()
        self.admin = self.make_user('admin-regca', role='admin')
        self.pem = _certificate('Corp Root CA', days_after=3650)

    def save(self, **extra):
        data = {'name': 'Nexus', 'ecosystem': 'pypi', 'protocol': 'pypi_simple', 'base_url': self.URL,
                'auth_type': 'none', 'timeout_seconds': '10', 'enabled': '1'}
        data.update(extra)
        data = {key: value for key, value in data.items() if value is not None}
        self.login(self.admin.id)
        with patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True):
            response = self.client.post('/config/package-registries/save', data=data)
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as session:
            return [tuple(flashed) for flashed in session.pop('_flashes', [])]

    def profile(self):
        from models import db
        from models.native import NativePackageRegistry
        db.session.expire_all()
        return db.session.query(NativePackageRegistry).filter_by(name='Nexus').one_or_none()

    def audit_details(self):
        from models import db
        from models.dashboard import AuditLog
        rows = db.session.query(AuditLog).filter(AuditLog.target_type == 'package_registry').order_by(AuditLog.id).all()
        return [row.detail for row in rows]

    def test_the_ca_is_stored_and_the_audit_row_says_set_changed_cleared_only(self):
        self.assertEqual(self.save(ca_bundle_pem=self.pem), [('success', "Registry profile 'Nexus' saved.")])
        profile = self.profile()
        self.assertEqual(profile.ca_bundle_pem, self.pem.strip())
        self.assertTrue(profile.verify_tls)
        other = _certificate('Corp Other CA', days_after=3650)
        self.save(profile_id=str(profile.id), ca_bundle_pem=other)
        self.save(profile_id=str(profile.id), ca_bundle_pem=other)          # no change: nothing to say
        self.save(profile_id=str(profile.id), ca_bundle_pem='')
        self.assertIsNone(self.profile().ca_bundle_pem)
        details = self.audit_details()
        self.assertEqual(len(details), 4)
        self.assertTrue(details[0].endswith('Nexus (pypi_simple); ca_bundle: set'))
        self.assertTrue(details[1].endswith('ca_bundle: changed'))
        self.assertNotIn('ca_bundle', details[2])
        self.assertTrue(details[3].endswith('ca_bundle: cleared'))
        joined = json.dumps(details)
        for text in ('BEGIN CERTIFICATE', _der_fingerprint(self.pem)[:16], 'Corp Root CA'):
            self.assertNotIn(text, joined)

    def test_a_ca_that_cannot_be_used_is_refused_with_a_fixed_sentence_and_nothing_is_saved(self):
        with tempfile.TemporaryDirectory(prefix='regca-save-') as directory:
            _ca, _cert, key_file = make_certificates(Path(directory))
            key = Path(key_file).read_text(encoding='utf-8')
        cases = {
            'not pem at all': 'The CA is not a list of PEM certificates.',
            key: 'Paste a certificate here, not a private key.',
            _certificate('Old Corp CA', days_before=30, days_after=-1): 'The CA certificate "Old Corp CA" has expired.',
        }
        for text, sentence in cases.items():
            flashes = self.save(ca_bundle_pem=text)
            self.assertEqual(flashes, [('danger', sentence)])
            self.assertIsNone(self.profile())
            self.assertNotIn('BEGIN', ' '.join(message for _category, message in flashes))

    def test_the_page_summarises_the_ca(self):
        self.save(ca_bundle_pem=self.pem)
        body = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertIn('Corp Root CA', body)
        self.assertIn(_der_fingerprint(self.pem)[:16], body)
        self.assertIn((datetime.now(timezone.utc) + timedelta(days=3650)).date().isoformat(), body)
        self.assertNotIn('TLS verification off (legacy)', body)
        self.assertNotIn('name="verify_tls"', body)
        self.assertIn('name="ca_bundle_pem"', body)

    def test_the_form_says_the_ca_needs_a_current_scan_image(self):
        # REG-CA-01 part 4: one fixed sentence under the Corporate CA field, in the add form and in every edit form.
        note = 'The build sandbox and image scans use this CA only with a current scan image.'
        self.save(ca_bundle_pem=self.pem)
        body = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertGreaterEqual(body.count(note), 2)

    def test_a_ca_close_to_its_end_carries_a_warning(self):
        self.save(ca_bundle_pem=_certificate('Corp Root CA', days_after=10))
        body = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertIn('Expires in 9 days', body)

    def test_a_legacy_profile_with_verification_off_has_a_badge_until_it_is_saved_again(self):
        from models import db
        self.save()
        profile = self.profile()
        profile.verify_tls = False
        db.session.commit()
        body = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertIn('TLS verification off (legacy)', body)
        self.assertIn('TLS verification is turned off for this profile', body)
        # saved again (the form has no switch): it verifies, and the row says so
        self.assertEqual(self.save(profile_id=str(profile.id))[0][0], 'success')
        self.assertTrue(self.profile().verify_tls)
        self.assertIn('verify_tls: false -> true', self.audit_details()[-1])
        body = self.client.get('/config/package-registries').get_data(as_text=True)
        self.assertNotIn('TLS verification off (legacy)', body)

    def test_a_posted_verify_switch_is_ignored(self):
        self.save(verify_tls='0')
        self.assertTrue(self.profile().verify_tls)


class MigrationTests(ManualScanTestBase):

    def test_248_adds_the_nullable_column_and_runs_again_without_effect(self):
        from sqlalchemy import text

        from models import db
        from services.migration_service import _migrate_248_package_registry_ca_bundle as migrate
        db.session.remove()
        with db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_package_registry DROP COLUMN ca_bundle_pem'))
        self.assertTrue(migrate(self.app))
        self.assertFalse(migrate(self.app))
        with db.engine.connect() as conn:
            row = conn.execute(text("SELECT data_type, is_nullable, column_default FROM information_schema.columns "
                                    "WHERE table_schema = current_schema() AND table_name = 'n_package_registry' "
                                    "AND column_name = 'ca_bundle_pem'")).one()
        self.assertEqual(tuple(row), ('text', 'YES', None))


if __name__ == '__main__':
    unittest.main()
