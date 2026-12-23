"""INT-09 part 3: the No-Fix check in feed mode -- the version source is the intel feed's `package-versions` lists.

No test reaches a network: while a feed-mode test runs, every `requests` call and `urllib.request.urlopen` raises.

Checked here:
- feed mode (`INTEL_FEED_ENABLED` on with an address and a licence key) reads, in order, the customer's registry profile
  (unchanged: asked first, and its "not found" with a `next` policy falls through to the feed), then
  `n_package_versions`, never the public registry;
- a package in the table with nothing newer is a confirmed no-fix and is accepted; a newer release is "needs review";
- a package the table lacks is `not_in_feed`: the check fails, nothing is accepted, and the No-Fix page says why;
- a list older than seven days, or with no read time, decides nothing (`unknown`);
- a patched version is proved published from the list (and "not in the list" is not a proof);
- the probes (`_probe_registries_for_ecosystem`, `_probe_maven_group_for_ecosystem`, `http_exists`) read the lists too;
- the daily sweep runs its feed-mode checks and probes in the calling thread (no app context in a worker);
- with the feed off nothing changes: the public registry client is asked, the table is not read;
- the pure parts: `feed_version_source.check`/`version_exists`/`maven_group`, the classifier's age rule, the
  `no_fix_registries` row, and the producer's name rule against the application's.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from models.dashboard import AuditLog, FindingClassification, SystemSetting
from models.native import (NativeEnvironment, NativeFinding, NativeNoFixAutoRA, NativePackageRegistry,
                           NativePackageRegistryRoute, NativePackageVersions, NativeProduct, NativeProject,
                           NativeRiskAcceptance, NativeScanTool, NativeTest)
from services import feed_version_source, no_fix_outcome as nfo
from services.findings_service import FindingsService
from services.no_fix_auto_ra_service import (_perform_no_fix_check, _probe_maven_group_for_ecosystem,
                                             _probe_registries_for_ecosystem, _public_version_exists,
                                             get_no_fix_auto_ra_summary, run_no_fix_daily_job)
from services.registry_clients import RegistryCheckResult
from tests import pg_support

NOW = datetime.now(timezone.utc)
FEED_SETTINGS = {'INTEL_FEED_ENABLED': 'true', 'INTEL_FEED_URL': 'https://feed.example.invalid',
                 'INTEL_FEED_LICENCE_KEY': 'not-a-real-key'}


def _no_network(*args, **kwargs):
    raise AssertionError('a feed-mode test reached the network')


class _FeedModeCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        for name in ('VALKEY_URL', 'REDIS_URL', 'CACHE_REDIS_URL'):
            os.environ[name] = ''
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db
        cls.db = db
        product_type = NativeProduct(name='Type A')
        db.session.add(product_type)
        db.session.flush()
        project = NativeProject(name='Prod A', prod_type_id=product_type.id)
        db.session.add(project)
        db.session.flush()
        environment = NativeEnvironment(name='dev', product_id=project.id)
        db.session.add(environment)
        db.session.flush()
        tool = NativeScanTool(name='Trivy Scan')
        db.session.add(tool)
        db.session.flush()
        cls.test = NativeTest(environment_id=environment.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(cls.test)
        db.session.commit()
        cls.project_id = project.id
        cls.test_id = cls.test.id
        cls.findings_service = FindingsService(db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.advisory = lambda *a, **kw: self.advisory_for(*a, **kw)
        self.advisory_for = self.no_fix_advisory
        for target in ('services.advisory_evidence_service.collect_advisory_evidence',):
            patcher = patch(target, side_effect=lambda *a, **kw: self.advisory_for(*a, **kw))
            patcher.start()
            self.addCleanup(patcher.stop)
        self.requests = []
        for target in ('requests.sessions.Session.request', 'urllib.request.urlopen'):
            patcher = patch(target, side_effect=self._blocked)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _blocked(self, *args, **kwargs):
        self.requests.append(args)
        raise AssertionError('a feed-mode test reached the network')

    def tearDown(self):
        self.db.session.rollback()
        tables = ', '.join(model.__table__.name for model in (
            NativeFinding, NativeNoFixAutoRA, NativePackageRegistryRoute, NativePackageRegistry,
            NativeRiskAcceptance, FindingClassification, AuditLog, NativePackageVersions))
        self.db.session.execute(text(f'TRUNCATE {tables} CASCADE'))
        self.db.session.query(SystemSetting).filter(SystemSetting.key.like('INTEL_FEED_%')).delete(
            synchronize_session=False)
        self.db.session.commit()
        self.db.session.expunge_all()
        type(self).test = self.db.session.get(NativeTest, self.test_id)

    # -- helpers ------------------------------------------------------------------------------------------------

    def feed_on(self):
        for key, value in FEED_SETTINGS.items():
            self.db.session.merge(SystemSetting(key=key, value=value))
        self.db.session.commit()
        self.assertTrue(feed_version_source.feed_mode())

    def listed(self, ecosystem, package, versions, *, as_of=None, source='feed:9'):
        self.db.session.add(NativePackageVersions(
            ecosystem=ecosystem, package=package, versions=list(versions), source=source,
            as_of=(as_of if as_of is not None else (NOW - timedelta(hours=3))).replace(tzinfo=None)))
        self.db.session.commit()

    def finding(self, **kwargs):
        defaults = {'test_id': self.test_id, 'title': 'Vulnerability in reportlab', 'severity': 'High', 'active': True,
                    'component_name': 'reportlab', 'component_version': '4.5.1', 'tags': ['sca'], 'mitigation': '',
                    'risk_level': 'high', 'cve': 'CVE-2024-0001', 'date': date.today(), 'risk_accepted': False}
        defaults.update(kwargs)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def tracking(self, finding, *, ecosystem='pypi', package='reportlab', version='4.5.1'):
        row = NativeNoFixAutoRA(finding_id=finding.id, ecosystem=ecosystem, package_name=package,
                                installed_version=version, status='pending')
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def check(self, row):
        _perform_no_fix_check(self.db.session, row, self.findings_service)
        self.db.session.refresh(row)
        return row

    GITHUB_ECOSYSTEM = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}

    def advisory_entry(self, ecosystem, package, patched=None, vulnerable='>= 0'):
        return {'source': 'github_advisory_database', 'lookup_status': 'found', 'package_match': True,
                'advisory_ids': ['GHSA-test'], 'advisory_urls': [], 'machine_verified_package_mismatch': False,
                'fetched_at': datetime.now(timezone.utc).isoformat(),
                'affected_packages': [{'ecosystem': self.GITHUB_ECOSYSTEM.get(ecosystem, ecosystem), 'name': package,
                                       'vulnerable_version_range': vulnerable, 'first_patched_version': patched}]}

    def no_fix_advisory(self, cve=None, ecosystem=None, package_name=None, **kwargs):
        return self.advisory_entry(ecosystem, package_name)

    def with_patch(self, patched):
        self.advisory_for = lambda cve=None, ecosystem=None, package_name=None, **kw: self.advisory_entry(
            ecosystem, package_name, patched=patched, vulnerable=f'< {patched}')


class FeedModeCheckTestCase(_FeedModeCase):

    def test_a_package_in_the_table_with_nothing_newer_is_accepted_without_a_request(self):
        self.feed_on()
        self.listed('pypi', 'reportlab', ['4.0.0', '4.5.0', '4.5.1'])
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('active', nfo.CONFIRMED_NO_FIX))
        self.assertIsNotNone(row.risk_acceptance_id)
        self.assertEqual(self.requests, [])
        import json
        evidence = json.loads(row.outcome_evidence)
        self.assertEqual((evidence['registry_name'], evidence['registry_source']), ('Intel feed', 'feed:9'))
        self.assertIsNotNone(evidence['registry_fetched_at'])
        self.assertLess(evidence['registry_age_seconds'], 24 * 3600)
        self.assertIsNone(row.registry_profile_id)

    def test_a_newer_release_in_the_table_needs_review_and_accepts_nothing(self):
        self.feed_on()
        self.listed('pypi', 'reportlab', ['4.5.1', '4.6.0', '5.0.0rc1'])
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('needs_review', nfo.NEWER_RELEASE_NEEDS_REVIEW))
        self.assertIn('4.6.0', row.outcome_reason)
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(self.requests, [])

    def test_a_package_outside_the_table_fails_closed_with_a_reason_the_page_shows(self):
        self.feed_on()
        self.listed('pypi', 'another-package', ['1.0'])
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('check_failed', nfo.CHECK_FAILED))
        self.assertIsNone(row.risk_acceptance_id)
        self.assertIn('no version list for this package', row.last_check_error)
        self.assertEqual(self.requests, [])
        summary = get_no_fix_auto_ra_summary(self.db.session)
        self.assertTrue(summary['feed_mode'])
        shown = summary['check_failed_rows'][0]
        self.assertEqual((shown['check_error_code'], shown['via_feed']), ('not_in_feed', True))

    def test_an_empty_table_is_not_in_feed_either(self):
        self.feed_on()
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('check_failed', nfo.CHECK_FAILED))
        self.assertIsNone(row.risk_acceptance_id)

    def test_a_list_older_than_seven_days_decides_nothing(self):
        self.feed_on()
        self.listed('pypi', 'reportlab', ['4.5.1'], as_of=NOW - timedelta(days=8))
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('needs_review', nfo.UNKNOWN))
        self.assertIn('past the 168h limit', row.outcome_reason)
        self.assertIsNone(row.risk_acceptance_id)

    def test_a_list_with_no_read_time_decides_nothing(self):
        self.feed_on()
        self.db.session.add(NativePackageVersions(ecosystem='pypi', package='reportlab', versions=['4.5.1'],
                                                  source='feed:9', as_of=None))
        self.db.session.commit()
        row = self.check(self.tracking(self.finding()))
        self.assertEqual(row.outcome, nfo.UNKNOWN)
        self.assertIn('no read time', row.outcome_reason)
        self.assertIsNone(row.risk_acceptance_id)

    def test_a_package_is_looked_up_by_its_canonical_name(self):
        self.feed_on()
        self.listed('pypi', 'django-rest-framework', ['3.14.0'])
        finding = self.finding(component_name='Django_REST.framework', component_version='3.14.0')
        row = self.check(self.tracking(finding, package='Django_REST.framework', version='3.14.0'))
        self.assertEqual(row.outcome, nfo.CONFIRMED_NO_FIX)

    def test_the_published_fix_is_proved_by_the_list(self):
        self.feed_on()
        self.listed('pypi', 'reportlab', ['4.5.1', '4.5.2'])
        self.with_patch('4.5.2')
        row = self.check(self.tracking(self.finding()))
        self.assertEqual(row.outcome, nfo.CONFIRMED_FIX_AVAILABLE)
        self.assertEqual(row.status, 'fix_available')
        import json
        self.assertEqual(json.loads(row.outcome_evidence)['publication_proof'], {'4.5.2': 'registry_version_exists'})
        self.assertEqual(self.requests, [])

    def test_a_fix_the_list_lacks_is_not_proved_published(self):
        self.feed_on()
        self.listed('pypi', 'reportlab', ['4.5.1'])
        self.with_patch('4.5.2')
        row = self.check(self.tracking(self.finding()))
        self.assertEqual(row.outcome, nfo.NEWER_RELEASE_NEEDS_REVIEW)
        self.assertIn('could not be confirmed as published', row.outcome_reason)
        self.assertEqual(self.requests, [])


class CustomerRegistryTestCase(_FeedModeCase):
    """The customer's registry profile is asked first, as before; the feed replaces the public registry only."""

    def route(self, fallback_policy):
        profile = NativePackageRegistry(name='Internal PyPI', ecosystem='pypi', protocol='pypi_simple',
                                        base_url='https://packages.example/simple/', auth_type='none', verify_tls=True,
                                        timeout_seconds=10, enabled=True)
        self.db.session.add(profile)
        self.db.session.flush()
        self.db.session.add(NativePackageRegistryRoute(
            name='private source', registry_id=profile.id, project_id=self.project_id, ecosystem='pypi',
            match_type='exact', pattern='reportlab', priority=100, fallback_policy=fallback_policy, enabled=True))
        self.db.session.commit()
        return profile

    @patch('services.package_registry_service.check_pypi_simple')
    def test_a_matching_profile_answers_and_the_table_is_not_read(self, private):
        self.feed_on()
        private.return_value = RegistryCheckResult(ok=True, latest_version=None)
        profile = self.route('authoritative')
        with patch.object(feed_version_source, 'lookup', side_effect=AssertionError('the table was read')):
            row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.registry_profile_id), ('active', profile.id))
        private.assert_called_once()

    @patch('services.package_registry_service.check_pypi_simple')
    def test_a_profile_that_does_not_have_the_package_falls_through_to_the_table_not_the_public_registry(self, private):
        self.feed_on()
        private.return_value = RegistryCheckResult(ok=False, latest_version=None, error='not found',
                                                   error_code='not_found')
        self.route('next')
        self.listed('pypi', 'reportlab', ['4.5.1'])
        row = self.check(self.tracking(self.finding()))
        self.assertEqual((row.status, row.outcome), ('active', nfo.CONFIRMED_NO_FIX))
        private.assert_called_once()
        self.assertEqual(self.requests, [])

    @patch('services.package_registry_service.check_pypi_simple')
    def test_with_the_feed_off_the_public_registry_is_what_follows_the_profile(self, private):
        private.return_value = RegistryCheckResult(ok=False, latest_version=None, error='not found',
                                                   error_code='not_found')
        self.route('next')
        self.listed('pypi', 'reportlab', ['9.9.9'])               # in the table, and must not be read
        with patch('services.no_fix_auto_ra_service._check_registry',
                   return_value=RegistryCheckResult(ok=True, latest_version=None)) as public:
            row = self.check(self.tracking(self.finding()))
        public.assert_called_once()
        self.assertEqual(row.status, 'active')
        import json
        self.assertIsNone(json.loads(row.outcome_evidence)['registry_source'])


class FeedOffTestCase(_FeedModeCase):

    def test_with_the_feed_off_the_public_client_is_asked_and_the_table_is_not_read(self):
        self.listed('pypi', 'reportlab', ['4.5.1', '9.0.0'])      # a newer release the registry does not have
        self.assertFalse(feed_version_source.feed_mode())
        with patch('services.no_fix_auto_ra_service._check_registry',
                   return_value=RegistryCheckResult(ok=True, latest_version=None)) as public, \
                patch.object(feed_version_source, 'lookup', side_effect=AssertionError('the table was read')):
            row = self.check(self.tracking(self.finding()))
        public.assert_called_once_with('pypi', 'reportlab', '4.5.1')
        self.assertEqual((row.status, row.outcome), ('active', nfo.CONFIRMED_NO_FIX))

    def test_a_switch_on_without_an_address_and_a_key_is_not_feed_mode(self):
        self.db.session.merge(SystemSetting(key='INTEL_FEED_ENABLED', value='true'))
        self.db.session.commit()
        self.assertFalse(feed_version_source.feed_mode())

    def test_the_publication_proof_asks_the_public_registry_with_the_feed_off(self):
        with patch('services.registry_clients.pypi_version_exists', return_value=True) as exists:
            self.assertTrue(_public_version_exists('pypi', 'reportlab', '4.5.2'))
        exists.assert_called_once_with('reportlab', '4.5.2')


class ProbeTestCase(_FeedModeCase):

    def test_a_probe_resolves_the_one_ecosystem_whose_list_holds_the_version(self):
        self.feed_on()
        self.listed('npm', 'left-pad', ['1.0.0', '1.3.0'])
        self.listed('pypi', 'requests', ['2.31.0'])               # the PyPI side is loaded, and lacks left-pad
        self.listed('nuget', 'newtonsoft.json', ['13.0.1'])
        self.assertEqual(_probe_registries_for_ecosystem('left-pad', '1.3.0', feed=True), ('npm', 'left-pad'))
        self.assertEqual(_probe_registries_for_ecosystem('newtonsoft.json', '13.0.1', feed=True),
                         ('nuget', 'newtonsoft.json'))
        self.assertEqual(self.requests, [])

    def test_a_probe_never_guesses_on_a_collision_or_a_version_the_list_lacks(self):
        self.feed_on()
        self.listed('npm', 'shared', ['1.0.0'])
        self.listed('pypi', 'shared', ['1.0.0'])
        self.listed('nuget', 'other', ['1.0.0'])
        self.assertEqual(_probe_registries_for_ecosystem('shared', '1.0.0', feed=True), (None, None))
        self.assertEqual(_probe_registries_for_ecosystem('shared', '2.0.0', feed=True), (None, None))

    def test_a_probe_gives_up_while_a_registry_has_no_list_at_all(self):
        self.feed_on()
        self.listed('npm', 'left-pad', ['1.0.0'])                  # no PyPI list and no NuGet list applied
        self.assertEqual(_probe_registries_for_ecosystem('left-pad', '1.0.0', feed=True), (None, None))

    def test_the_maven_group_is_the_one_the_lists_hold(self):
        self.feed_on()
        self.listed('maven', 'org.example:lib', ['1.2.0'])
        self.listed('maven', 'org.other:lib', ['9.9.9'])
        self.listed('maven', 'org.example:library', ['1.2.0'])
        self.assertEqual(_probe_maven_group_for_ecosystem('lib', '1.2.0', feed=True), ('maven', 'org.example:lib'))
        self.assertEqual(_probe_maven_group_for_ecosystem('lib', '3.0.0', feed=True), (None, None))
        self.listed('maven', 'org.third:lib', ['1.2.0'])
        self.assertEqual(_probe_maven_group_for_ecosystem('lib', '1.2.0', feed=True), (None, None))
        self.assertEqual(self.requests, [])

    def test_http_exists_makes_no_public_request_in_feed_mode_but_still_asks_a_customer_registry(self):
        from services.advisory_content_service import RouteClosed, http_exists
        self.feed_on()
        # INT-09 review F6: the refusal is a RouteClosed (nothing to store as a failed read), not an answer.
        with self.assertRaises(RouteClosed):
            http_exists('https://repo1.maven.org/maven2/g/a/1/a-1.zip')
        self.assertEqual(self.requests, [])

        class Target:
            # REG-CA-01: a real RegistryTarget also carries `verify` (its CA bundle path, or True), which the probe reads.
            headers, auth, verify_tls, timeout, base_url = {}, None, True, 5, 'https://nexus.example/'
            verify = True
        with patch('requests.head') as head:
            head.return_value.status_code = 200
            self.assertTrue(http_exists('https://nexus.example/g/a/1/a-1.zip', target=Target()))
        head.assert_called_once()

    def test_http_exists_asks_the_public_registry_with_the_feed_off(self):
        from services.advisory_content_service import http_exists
        with patch('requests.head') as head:
            head.return_value.status_code = 404
            self.assertFalse(http_exists('https://repo1.maven.org/maven2/g/a/1/a-1.zip'))
        head.assert_called_once()

    def test_the_publication_proof_reads_the_list_in_feed_mode(self):
        self.feed_on()
        self.listed('npm', 'left-pad', ['1.0.0'])
        self.assertTrue(_public_version_exists('npm', 'left-pad', '1.0.0'))
        self.assertFalse(_public_version_exists('npm', 'left-pad', '2.0.0'))
        self.assertFalse(_public_version_exists('npm', 'not-listed', '1.0.0'))
        self.listed('maven', 'org.example:lib', ['1.2.0'])
        self.assertTrue(_public_version_exists('maven', 'org.example:lib', '1.2.0'))


class DailyJobTestCase(_FeedModeCase):

    def test_the_daily_sweep_checks_in_its_own_thread_and_reaches_no_registry(self):
        self.feed_on()
        self.listed('pypi', 'requests', ['2.25.0'])
        finding = self.finding(component_name='requests', component_version='2.25.0', file_path='requirements.txt')
        threads = []
        real = feed_version_source.check

        def recording(*args, **kwargs):
            import threading
            threads.append(threading.current_thread())
            return real(*args, **kwargs)

        with patch.object(feed_version_source, 'check', side_effect=recording):
            run_no_fix_daily_job(self.app)
        import threading
        self.assertTrue(threads)
        self.assertTrue(all(thread is threading.main_thread() or thread is threading.current_thread()
                            for thread in threads))
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=finding.id).one()
        self.assertEqual((row.status, row.package_name, row.ecosystem), ('active', 'requests', 'pypi'))
        self.assertEqual(self.requests, [])

    def test_the_sweep_gives_an_unlisted_package_no_acceptance(self):
        self.feed_on()
        finding = self.finding(component_name='requests', component_version='2.25.0', file_path='requirements.txt')
        run_no_fix_daily_job(self.app)
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=finding.id).one()
        self.assertEqual(row.status, 'check_failed')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(self.requests, [])


class OutboundRowTestCase(_FeedModeCase):

    def row(self):
        from services import outbound_registry
        from services.settings_service import SettingsService
        return next(row for row in outbound_registry.evaluate(SettingsService()) if row['key'] == 'no_fix_registries')

    def test_the_row_is_on_with_the_switch_and_off_in_feed_mode(self):
        self.db.session.merge(SystemSetting(key='NO_FIX_AUTO_RA_ENABLED', value='true'))
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'on')
        self.feed_on()
        self.assertEqual(self.row()['state'], 'off')
        self.assertIn('package-versions section', str(self.row()['purpose']))

    def test_the_row_is_off_without_the_switch_in_either_mode(self):
        self.db.session.merge(SystemSetting(key='NO_FIX_AUTO_RA_ENABLED', value='false'))
        self.db.session.commit()
        self.assertEqual(self.row()['state'], 'off')
        self.feed_on()
        self.assertEqual(self.row()['state'], 'off')

    def tearDown(self):
        self.db.session.query(SystemSetting).filter_by(key='NO_FIX_AUTO_RA_ENABLED').delete()
        super().tearDown()


class DashboardTestCase(_FeedModeCase):

    def test_the_page_names_the_feed_and_words_a_missing_package_for_the_person(self):
        from tests.test_no_fix_auto_ra_service import TestNoFixAutoRAService          # noqa: F401  (fixture parity)
        self.feed_on()
        self.listed('pypi', 'other', ['1.0'])
        self.check(self.tracking(self.finding()))
        from flask import render_template
        with self.app.test_request_context('/'):
            html = render_template('config/no_fix_auto_ra_dashboard.html',
                                   summary=get_no_fix_auto_ra_summary(self.db.session), enabled=True)
        self.assertIn('data-no-fix-feed-note', html)
        self.assertIn('data-not-in-feed', html)
        self.assertIn('Intel feed', html)
        self.assertNotIn('Public default', html)

    def test_the_note_is_absent_with_the_feed_off(self):
        from flask import render_template
        with self.app.test_request_context('/'):
            html = render_template('config/no_fix_auto_ra_dashboard.html',
                                   summary=get_no_fix_auto_ra_summary(self.db.session), enabled=True)
        self.assertNotIn('data-no-fix-feed-note', html)


# ---------------------------------------------------------------------------
# The pure parts (no database)
# ---------------------------------------------------------------------------

class _Result:
    def __init__(self, *, fetched_at=None, source='feed:1', latest='1.0.0', ok=True):
        self.ok, self.latest_version, self.source, self.fetched_at = ok, latest, source, fetched_at
        self.registry_name, self.registry_profile_id, self.error, self.error_code = 'Intel feed', None, None, None


def _advisory(fresh=True):
    return {'source': 'github_advisory_database', 'lookup_status': 'found', 'package_match': True,
            'advisory_ids': ['GHSA-x'], 'advisory_urls': [], 'fetched_at': datetime.now(timezone.utc).isoformat(),
            'affected_packages': [{'ecosystem': 'pip', 'name': 'reportlab', 'vulnerable_version_range': '>= 0',
                                   'first_patched_version': None}]}


class ClassifierTestCase(unittest.TestCase):

    def classify(self, result):
        return nfo.classify(registry_result=result, advisory=_advisory(), ecosystem='pypi', package_name='reportlab',
                            installed_version='1.0.0')

    def test_a_list_read_a_day_ago_is_fine(self):
        outcome, _reason, evidence = self.classify(_Result(fetched_at=datetime.now(timezone.utc) - timedelta(days=1)))
        self.assertEqual(outcome, nfo.CONFIRMED_NO_FIX)
        self.assertEqual(evidence['registry_source'], 'feed:1')
        self.assertTrue(86000 < evidence['registry_age_seconds'] < 87000)

    def test_the_seven_day_edge(self):
        inside = self.classify(_Result(fetched_at=datetime.now(timezone.utc) - timedelta(days=7) + timedelta(minutes=5)))
        outside = self.classify(_Result(fetched_at=datetime.now(timezone.utc) - timedelta(days=7, minutes=5)))
        self.assertEqual((inside[0], outside[0]), (nfo.CONFIRMED_NO_FIX, nfo.UNKNOWN))

    def test_a_naive_time_is_read_as_utc(self):
        stamp = (datetime.now(timezone.utc) - timedelta(hours=2)).replace(tzinfo=None)
        self.assertEqual(self.classify(_Result(fetched_at=stamp))[0], nfo.CONFIRMED_NO_FIX)

    def test_an_answer_with_no_source_is_not_judged_by_this_rule(self):
        self.assertEqual(self.classify(_Result(source=None))[0], nfo.CONFIRMED_NO_FIX)

    def test_a_source_with_no_read_time_decides_nothing(self):
        self.assertEqual(self.classify(_Result(fetched_at=None))[0], nfo.UNKNOWN)

    def test_a_failed_answer_is_a_failed_check_first(self):
        failed = _Result(ok=False, fetched_at=None)
        failed.error = 'x'
        self.assertEqual(self.classify(failed)[0], nfo.CHECK_FAILED)


if __name__ == '__main__':
    unittest.main()
