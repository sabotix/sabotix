import os
import tempfile
import unittest
from datetime import date
from unittest.mock import patch

import requests

from models import SystemSetting
from models.dashboard import User
from models.native import (
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativePackageRegistry,
    NativePackageRegistryRoute,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeScanTool,
    NativeTest,
)
from services.package_registry_service import (
    RegistryCatalog,
    RegistryTarget,
    check_registry_targets,
    registry_route_candidate,
    registry_route_matches,
)
from services.registry_clients import (
    RegistryCheckResult,
    check_maven_repository,
    check_npm_registry,
    check_nuget_v3,
    check_pypi_simple,
)

from tests import pg_support


class _Response:
    def __init__(self, status_code=200, *, text='', content=None, json_data=None):
        self.status_code = status_code
        self.text = text
        self.content = content if content is not None else text.encode()
        self._json_data = json_data or {}

    def json(self):
        return self._json_data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f'{self.status_code} error')


class GenericRegistryClientTests(unittest.TestCase):
    @patch('services.registry_clients.requests.get')
    def test_pypi_simple_reads_versions_from_standard_file_links(self, mock_get):
        mock_get.return_value = _Response(text='''
            <a href="../../files/konggro-0.2.11-py3-none-any.whl">old</a>
            <a href="../../files/konggro-0.2.14.tar.gz">latest</a>
            <a data-yanked="bad" href="../../files/konggro-9.0.0.tar.gz">yanked</a>
        ''')

        result = check_pypi_simple(
            'https://nexus.example/repository/pypi/simple/', 'konggro', '0.2.11'
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, '0.2.14')
        self.assertEqual(
            mock_get.call_args.args[0],
            'https://nexus.example/repository/pypi/simple/konggro/',
        )

    @patch('services.registry_clients.requests.get')
    def test_npm_registry_supports_scoped_packages_and_versions_fallback(self, mock_get):
        mock_get.return_value = _Response(json_data={
            'versions': {'1.0.0': {}, '1.2.0': {}},
            'dist-tags': {},
        })

        result = check_npm_registry(
            'https://artifactory.example/api/npm/npm-local/', '@example/ui', '1.0.0'
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, '1.2.0')
        self.assertTrue(mock_get.call_args.args[0].endswith('@example%2Fui'))

    @patch('services.registry_clients.requests.get')
    def test_maven_uses_versions_when_release_and_latest_are_absent(self, mock_get):
        mock_get.return_value = _Response(content=b'''
            <metadata><versioning><versions>
              <version>1.0.0-20260604.055402-35</version>
              <version>1.0.1</version>
            </versions></versioning></metadata>
        ''')

        result = check_maven_repository(
            'https://repo.example/maven/',
            'com.example.northwind',
            'shared-logging-logback-opentelemetry',
            '1.0.0-20260604.055402-35',
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, '1.0.1')
        self.assertIn(
            'com/example/northwind/shared-logging-logback-opentelemetry/maven-metadata.xml',
            mock_get.call_args.args[0],
        )

    @patch('services.registry_clients.requests.get')
    def test_nuget_v3_discovers_flat_container_from_service_index(self, mock_get):
        mock_get.side_effect = [
            _Response(json_data={'resources': [{
                '@type': 'PackageBaseAddress/3.0.0',
                '@id': 'https://nuget.example/flat/',
            }]}),
            _Response(json_data={'versions': ['1.0.0', '1.1.0']}),
        ]

        result = check_nuget_v3(
            'https://nuget.example/v3/index.json', 'Example.Core', '1.0.0'
        )

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, '1.1.0')
        self.assertEqual(mock_get.call_args_list[1].args[0], 'https://nuget.example/flat/example.core/index.json')

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.package_registry_service.check_registry_targets')
    def test_explicit_next_policy_can_fall_back_to_public_source(
        self, custom_check, public_check
    ):
        from services.no_fix_auto_ra_service import _run_registry_check_values
        custom_check.return_value = RegistryCheckResult(
            False, None, 'missing privately', 'not_found'
        )
        public_check.return_value = RegistryCheckResult(True, '2.0.0')
        target = RegistryTarget(
            profile_id=1,
            name='proxy',
            ecosystem='npm',
            protocol='npm_registry',
            base_url='https://registry.example/',
            headers={},
            auth=None,
            verify_tls=True,
            timeout=10,
            allow_not_found_fallback=True,
        )

        result = _run_registry_check_values('npm', 'pkg', '1.0.0', [target])

        self.assertTrue(result.ok)
        self.assertEqual(result.latest_version, '2.0.0')
        public_check.assert_called_once_with('npm', 'pkg', '1.0.0')

    @patch('services.no_fix_auto_ra_service._check_registry')
    @patch('services.package_registry_service.check_registry_targets')
    def test_authoritative_private_route_never_falls_back_to_public(
        self, custom_check, public_check
    ):
        from services.no_fix_auto_ra_service import _run_registry_check_values
        custom_check.return_value = RegistryCheckResult(
            False, None, 'missing privately', 'not_found'
        )
        target = RegistryTarget(
            profile_id=1,
            name='private',
            ecosystem='pypi',
            protocol='pypi_simple',
            base_url='https://registry.example/',
            headers={},
            auth=None,
            verify_tls=True,
            timeout=10,
            allow_not_found_fallback=False,
        )

        result = _run_registry_check_values('pypi', 'internal-pkg', '1.0.0', [target])

        self.assertFalse(result.ok)
        public_check.assert_not_called()


class RegistryCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._fd, cls._path = tempfile.mkstemp(suffix='_package_registry.db')
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        os.environ['VALKEY_URL'] = ''
        os.environ['REDIS_URL'] = ''
        os.environ['CACHE_REDIS_URL'] = ''
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        cls.db = db
        portfolio = NativeProduct(name='Registry Portfolio')
        cls.db.session.add(portfolio)
        cls.db.session.flush()
        cls.project = NativeProject(name='Registry Project', prod_type_id=portfolio.id)
        cls.admin = User(id='registry-admin', name='Registry Admin', email='registry@example.com')
        cls.admin.role = 'admin'
        cls.db.session.add_all([cls.project, cls.admin])
        cls.db.session.flush()
        # n_no_fix_auto_ra.finding_id is a real foreign key, so the rows these
        # tests exercise need real findings to hang from.
        env = NativeEnvironment(name='dev', product_id=cls.project.id)
        tool = NativeScanTool(name='Registry Scan')
        cls.db.session.add_all([env, tool])
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id,
                              scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.commit()

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()
        os.close(cls._fd)
        if os.path.exists(cls._path):
            os.unlink(cls._path)

    def setUp(self):
        self.client = self.app.test_client()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativePackageRegistryRoute).delete()
        self.db.session.query(NativePackageRegistry).delete()
        self.db.session.query(SystemSetting).filter(
            SystemSetting.key.like('PACKAGE_REGISTRY_%')
        ).delete(synchronize_session=False)
        self.db.session.commit()

    def _finding(self, title):
        finding = NativeFinding(test_id=self.test.id, title=title,
                                severity='High', date=date.today())
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def _profile(self, name, ecosystem='pypi', protocol='pypi_simple', **kwargs):
        values = {
            'name': name,
            'ecosystem': ecosystem,
            'protocol': protocol,
            'base_url': f'https://{name}.example/repository/',
            'auth_type': 'none',
            'verify_tls': True,
            'timeout_seconds': 10,
            'enabled': True,
        }
        values.update(kwargs)
        profile = NativePackageRegistry(**values)
        self.db.session.add(profile)
        self.db.session.flush()
        return profile

    def _login(self):
        with self.client.session_transaction() as session:
            session['_user_id'] = self.admin.id
            session['_fresh'] = True

    def test_catalog_prefers_project_exact_route_and_resolves_secret_header(self):
        global_profile = self._profile('global')
        private_profile = self._profile(
            'private', auth_type='header', auth_header='Private-Token',
            secret_setting_key='PACKAGE_REGISTRY_TEST_SECRET',
        )
        self.db.session.add(SystemSetting(
            key='PACKAGE_REGISTRY_TEST_SECRET', value='secret-value', is_secret=True
        ))
        self.db.session.add_all([
            NativePackageRegistryRoute(
                name='global', registry_id=global_profile.id, ecosystem='pypi',
                match_type='default', pattern='', priority=10,
                fallback_policy='authoritative', enabled=True,
            ),
            NativePackageRegistryRoute(
                name='project exact', registry_id=private_profile.id,
                project_id=self.project.id, ecosystem='pypi', match_type='exact',
                pattern='konggro', priority=100, fallback_policy='authoritative', enabled=True,
            ),
        ])
        self.db.session.commit()

        targets = RegistryCatalog(self.db.session).resolve(
            'pypi', 'KONGGRO', project_id=self.project.id
        )

        self.assertEqual([target.profile_id for target in targets], [private_profile.id])
        self.assertEqual(targets[0].headers, {'Private-Token': 'secret-value'})

    def test_next_policy_falls_through_only_for_definitive_not_found(self):
        first = self._profile('first')
        second = self._profile('second')
        targets = [
            RegistryCatalog(self.db.session)._target(first, allow_fallback=True),
            RegistryCatalog(self.db.session)._target(second, allow_fallback=False),
        ]
        with patch('services.package_registry_service.check_registry_target') as check:
            check.side_effect = [
                RegistryCheckResult(False, None, 'missing', 'not_found'),
                RegistryCheckResult(True, '2.0.0'),
            ]
            result = check_registry_targets(targets, 'pkg', '1.0.0')
        self.assertTrue(result.ok)
        self.assertEqual(result.registry_profile_id, second.id)

        with patch('services.package_registry_service.check_registry_target') as check:
            check.return_value = RegistryCheckResult(False, None, 'timeout', 'network')
            result = check_registry_targets(targets, 'pkg', '1.0.0')
        self.assertFalse(result.ok)
        self.assertEqual(check.call_count, 1)

    def test_maven_prefix_route_does_not_invent_groupid_for_bare_artifact(self):
        """Regression: a prefix route like 'com.example.northwind:' must NOT
        blindly prepend itself to every bare artifact name. That caused 100
        findings to query a private registry with wrong coordinates instead
        of falling through to Maven Central lookup."""
        profile = self._profile('northwind', ecosystem='maven', protocol='maven_layout')
        route = NativePackageRegistryRoute(
            name='Northwind Maven', registry_id=profile.id, ecosystem='maven',
            match_type='prefix', pattern='com.example.northwind:', priority=100,
            fallback_policy='authoritative', enabled=True,
        )
        self.db.session.add(route)
        self.db.session.commit()

        # A bare artifact name must NOT be claimed by the prefix route.
        self.assertIsNone(
            registry_route_candidate(route, 'spring-core'),
        )
        self.assertIsNone(
            registry_route_candidate(route, 'shared-logging-logback-opentelemetry'),
        )
        # resolve_unknown must also return (None, None) so the pipeline
        # falls through to find_maven_group / probe logic.
        self.assertEqual(
            RegistryCatalog(self.db.session).resolve_unknown(
                'spring-core'
            ),
            (None, None),
        )

    def test_maven_exact_route_still_resolves_bare_artifact(self):
        """An exact route carrying the full coordinate can still resolve a
        bare artifact name to its canonical groupId:artifactId."""
        profile = self._profile('northwind', ecosystem='maven', protocol='maven_layout')
        route = NativePackageRegistryRoute(
            name='Northwind shared-logging', registry_id=profile.id, ecosystem='maven',
            match_type='exact', pattern='com.example.northwind:shared-logging',
            priority=100, fallback_policy='authoritative', enabled=True,
        )
        self.db.session.add(route)
        self.db.session.commit()

        self.assertEqual(
            registry_route_candidate(route, 'shared-logging'),
            'com.example.northwind:shared-logging',
        )
        self.assertEqual(
            RegistryCatalog(self.db.session).resolve_unknown('shared-logging'),
            ('maven', 'com.example.northwind:shared-logging'),
        )

    def test_maven_prefix_route_matches_fully_qualified_coordinate(self):
        """A prefix route still correctly matches a package that already
        carries its full groupId:artifactId coordinate."""
        profile = self._profile('northwind', ecosystem='maven', protocol='maven_layout')
        route = NativePackageRegistryRoute(
            name='Northwind Maven', registry_id=profile.id, ecosystem='maven',
            match_type='prefix', pattern='com.example.northwind:', priority=100,
            fallback_policy='authoritative', enabled=True,
        )
        self.db.session.add(route)
        self.db.session.commit()

        # Fully-qualified coordinate that genuinely belongs to the namespace.
        self.assertEqual(
            registry_route_candidate(route, 'com.example.northwind:shared-logging'),
            'com.example.northwind:shared-logging',
        )
        # A coordinate from a different namespace must not match.
        self.assertIsNone(
            registry_route_candidate(route, 'org.springframework:spring-core'),
        )

    def test_migration_107_fully_invalidates_only_unaccepted_prefix_rows(self):
        from services.migration_service import _migrate_107_reset_misrouted_maven_prefix_nofix

        profile = self._profile('private-maven', ecosystem='maven', protocol='maven_layout')
        route = NativePackageRegistryRoute(
            name='Internal Maven', registry_id=profile.id, ecosystem='maven',
            match_type='prefix', pattern='com.example.internal:', priority=100,
            fallback_policy='authoritative', enabled=True,
        )
        self.db.session.add(route)
        self.db.session.flush()
        acceptance = NativeRiskAcceptance(name='Accepted internal library')
        self.db.session.add(acceptance)
        self.db.session.flush()
        stale_finding = self._finding('stale spring-core')
        accepted_finding = self._finding('accepted real-library')
        unchecked_finding = self._finding('pending pdfbox')

        stale = NativeNoFixAutoRA(
            finding_id=stale_finding.id, ecosystem='maven',
            package_name='com.example.internal:spring-core', installed_version='7.0.7',
            status='check_failed', registry_profile_id=profile.id,
            last_check_error='Package not found in Maven registry',
            outcome='check_failed', outcome_reason='not found', outcome_evidence='{}',
            decision_inputs='old', failure_streak=3, revalidation_passes=2,
            identity_version=4,
        )
        accepted = NativeNoFixAutoRA(
            finding_id=accepted_finding.id, ecosystem='maven',
            package_name='com.example.internal:real-library', installed_version='1.0.0',
            status='active', registry_profile_id=profile.id,
            risk_acceptance_id=acceptance.id,
        )
        not_yet_checked = NativeNoFixAutoRA(
            finding_id=unchecked_finding.id, ecosystem='maven',
            package_name='com.example.internal:pdfbox', installed_version='3.0.0',
            status='pending', registry_profile_id=None,
        )
        self.db.session.add_all([stale, accepted, not_yet_checked])
        self.db.session.commit()

        _migrate_107_reset_misrouted_maven_prefix_nofix(self.app)

        self.db.session.refresh(stale)
        self.db.session.refresh(accepted)
        self.db.session.refresh(not_yet_checked)
        self.assertEqual((stale.ecosystem, stale.package_name, stale.status),
                         ('unknown', 'spring-core', 'pending'))
        self.assertIsNone(stale.registry_profile_id)
        self.assertIsNone(stale.outcome)
        self.assertIsNone(stale.outcome_evidence)
        self.assertIsNone(stale.decision_inputs)
        self.assertIsNone(stale.last_check_error)
        self.assertEqual(stale.failure_streak, 0)
        self.assertEqual(stale.revalidation_passes, 0)
        self.assertEqual(stale.identity_version, 5)
        self.assertEqual(
            (not_yet_checked.ecosystem, not_yet_checked.package_name,
             not_yet_checked.status),
            ('unknown', 'pdfbox', 'pending'),
        )
        self.assertEqual(accepted.package_name, 'com.example.internal:real-library')
        self.assertEqual(accepted.status, 'active')

    @patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True)
    def test_admin_can_create_generic_registry_and_route(self, _safe):
        self._login()
        response = self.client.post('/config/package-registries/save', data={
            'name': 'Internal npm',
            'ecosystem': 'npm',
            'protocol': 'npm_registry',
            'base_url': 'https://nexus.example/repository/npm/',
            'auth_type': 'bearer',
            'secret': 'token-value',
            'verify_tls': '1',
            'timeout_seconds': '10',
            'enabled': '1',
        })
        self.assertEqual(response.status_code, 302)
        profile = self.db.session.query(NativePackageRegistry).filter_by(name='Internal npm').one()
        secret = self.db.session.get(SystemSetting, profile.secret_setting_key)
        self.assertTrue(secret.is_secret)
        self.assertEqual(secret.value, 'token-value')

        response = self.client.post('/config/package-registry-routes/save', data={
            'name': 'Example npm scope',
            'registry_id': profile.id,
            'match_type': 'prefix',
            'pattern': '@example/',
            'priority': '200',
            'fallback_policy': 'authoritative',
            'enabled': '1',
        })
        self.assertEqual(response.status_code, 302)
        route = self.db.session.query(NativePackageRegistryRoute).one()
        self.assertTrue(registry_route_matches(route, '@example/design-system'))
        self.assertFalse(registry_route_matches(route, '@other/design-system'))

        page = self.client.get('/config/package-registries')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Internal npm', page.data)
        self.assertNotIn(b'token-value', page.data)

    @patch('services.package_registry_service._resolved_addresses_are_safe', return_value=True)
    def test_a_profile_cannot_be_named_like_a_content_source(self, _safe):
        """ADV-15 step e follow-up: the content check stores a profile's name as where a file list came from, and
        `public` and `feed:<snapshot>` are how it says the public registry and the intel feed
        (services/content_source_service.py). A profile with either name would pose as one of them, so the save refuses
        it, in any case, and changes nothing."""
        self._login()

        def save(name, **extra):
            data = {'name': name, 'ecosystem': 'npm', 'protocol': 'npm_registry', 'auth_type': 'none',
                    'base_url': 'https://nexus.example/repository/npm/', 'timeout_seconds': '10', 'enabled': '1'}
            data.update(extra)
            self.assertEqual(self.client.post('/config/package-registries/save', data=data).status_code, 302)
            with self.client.session_transaction() as session:
                return [tuple(flashed) for flashed in session.pop('_flashes', [])]

        refused = ("A registry profile cannot be named 'public' or start with 'feed:': the content check uses those "
                   "names for the public registry and the intel feed.")
        for name in ('public', 'Public', 'PUBLIC', ' public ', 'feed:', 'feed:nexus', 'Feed:nexus'):
            with self.subTest(refused=name):
                self.assertEqual(save(name), [('danger', refused)])
                self.assertEqual(self.db.session.query(NativePackageRegistry).count(), 0)

        # Names that only resemble them are names like any other.
        for name in ('public-mirror', 'my public', 'feed', 'feedback'):
            with self.subTest(saved=name):
                self.assertEqual(save(name), [('success', f"Registry profile '{name}' saved.")])
                self.assertEqual(self.db.session.query(NativePackageRegistry).filter_by(name=name).count(), 1)

        # A profile that exists cannot be renamed to one, and keeps its name.
        profile_id = self.db.session.query(NativePackageRegistry.id).filter_by(name='feedback').scalar()
        self.assertEqual(save('feed:feedback', profile_id=profile_id), [('danger', refused)])
        self.db.session.rollback()          # the refused request left its edit in this test's one session
        self.assertEqual(self.db.session.get(NativePackageRegistry, profile_id).name, 'feedback')


    def test_a_profiles_ca_reaches_its_target_as_a_file_for_requests(self):
        """REG-CA-01 part 1: the catalog carries the profile's PEM into the target, and `verify` is a per-process file
        holding it (`integrations.http.ca_bundle_file`); a profile with no CA verifies against the system store."""
        import tempfile
        from pathlib import Path
        from tests.intel_feed_http_support import make_certificates
        with tempfile.TemporaryDirectory(prefix='regca-catalog-') as directory:
            pem = Path(make_certificates(Path(directory))[0]).read_text(encoding='utf-8')
        with_ca = self._profile('with-ca', ca_bundle_pem=pem)
        without = self._profile('without-ca')
        self.db.session.commit()
        catalog = RegistryCatalog(self.db.session)
        target = catalog.target_for_profile(with_ca.id)
        self.assertIsNone(target.config_error)
        self.assertEqual(target.ca_bundle_pem, pem)
        self.assertEqual(Path(target.verify).read_text(encoding='utf-8'), pem)
        self.assertNotIn('BEGIN CERTIFICATE', repr(target))
        plain = catalog.target_for_profile(without.id)
        self.assertIs(plain.verify, True)
        self.assertNotEqual(target.cache_identity, plain.cache_identity)

    def test_an_expired_stored_ca_makes_the_target_a_configuration_error_not_an_unverified_request(self):
        import tempfile
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Old Corp CA')])
        now = datetime.now(timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                       .serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(days=30)).not_valid_after(now - timedelta(days=1))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .sign(key, hashes.SHA256()))
        pem = certificate.public_bytes(serialization.Encoding.PEM).decode('ascii')
        profile = self._profile('old-ca', ca_bundle_pem=pem)
        self.db.session.commit()
        target = RegistryCatalog(self.db.session).target_for_profile(profile.id)
        self.assertIn('has expired', target.config_error)
        self.assertNotIn('BEGIN CERTIFICATE', target.config_error)
        self.assertEqual(check_registry_targets([target], 'pkg', '1.0.0').error_code, 'configuration')


if __name__ == '__main__':
    unittest.main()
