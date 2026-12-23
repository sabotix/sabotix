"""DOCS-INFRA-04: the fictional portfolio the user guide's screenshots are taken from (tests/userdocs/seed.py).

Pinned here: the numbers (what the plan promised and the screenshots show), that nothing in it is real (every address
is example.com, every CVE is in the made-up CVE-2026-9xxxx range, the default brand is the one on screen), that the
what's-new window and the page hints are out of the way, that no API token is stored in the clear, that a second seed
without a reset and a seed outside the disposable database are refused, and that reset + seed again gives the same
numbers. Also the capture harness's sign-in as one of the five people (`/auth/dev_login?as=<role>`).
"""
import re
import unittest
from unittest import mock

import flask_babel
from sqlalchemy import inspect, text

from tests import pg_support
from tests.userdocs import seed

EXPECTED = {
    'products': 2, 'projects': 4, 'environments': 6, 'streams': 10, 'findings': 80,
    'by_severity': {'Critical': 8, 'High': 22, 'Medium': 30, 'Low': 16, 'Info': 4},
    'active_findings': 58, 'false_positive_findings': 3, 'vuln_intel': 5, 'kev': 1, 'risk_acceptances': 8,
    'false_positives': 3, 'teams': 1, 'users': 5, 'manual_scan_jobs': 1, 'scan_reports': 1, 'issue_links': 2,
    'api_tokens': 1,
    # DOCS-SHOT wire 2: the pages of the retaken shots have something to list.
    'issue_bindings': 1, 'issue_rules': 3, 'review_cases': 7, 'dast_routes': 3, 'ai_reviews': 1,
    'advisory_intel': 3,
    'scheduled_job_runs': 1,
    # NOFIX-REV-01 re-shoot: twelve tracking rows (five acceptances in force, a rejected one, one row per other state).
    'no_fix_rows': 12,
    'scan_definitions': 3,
    'dependency_updates': 11,
}

#: Tables the seed writes into (system_setting only for the keys in seed.SETTINGS).
WRITTEN = ('dashboard_user', 'n_app_user', 'n_product_type', 'n_product', 'n_environment', 'n_test', 'n_finding',
           'issue_link', 'n_risk_acceptance', 'n_false_positive', 'n_notification_config', 'n_team',
           'manual_scan_job', 'n_scan_report', 'api_token', 'n_vuln_intel',
           'n_integration_connection', 'n_issue_tracker_binding', 'n_issue_rule', 'n_review_case', 'n_dast_route',
           'ai_review', 'n_advisory_intel', 'n_finding_advisory_verdict', 'scheduled_job_run', 'n_no_fix_auto_ra', 'scan_definition',
           'scan_definition_revision', 'n_scan_component', 'manual_scan_report', 'manual_scan_log_archive',
           'n_package_registry')
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})')
URL = re.compile(r'https?://([A-Za-z0-9.-]+)')


def fresh_app():
    pg_support.reset_schema()
    from app import create_app
    return create_app()


class SeedTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.app = fresh_app()
        cls.app.debug = True
        seed.install_sign_in(cls.app)
        cls.first = seed.seed(cls.app)
        from models import db
        cls.db = db

    def setUp(self):
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(self.db.session.remove)

    # -- the numbers -----------------------------------------------------------------------------------------

    def test_the_counts_are_what_the_plan_promised(self):
        self.assertEqual(self.first, EXPECTED)

    def test_the_ids_a_shot_can_rely_on_are_fixed(self):
        from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeVulnIntel
        first = self.db.session.get(NativeFinding, 1)
        self.assertEqual((first.title, first.severity, first.active), ('CVE-2026-90001 in lodash 4.17.11', 'Critical', True))
        self.assertEqual(self.db.session.get(NativeVulnIntel, first.cve).kev_listed, True)
        self.assertEqual([p.name for p in self.db.session.query(NativeProduct).order_by(NativeProduct.id)],
                         ['Atlas', 'Orion'])
        self.assertEqual([p.name for p in self.db.session.query(NativeProject).order_by(NativeProject.id)],
                         ['atlas-web', 'atlas-api', 'orion-mobile', 'orion-batch'])
        self.assertEqual(sorted(e.id for e in self.db.session.query(NativeEnvironment)), [1, 2, 3, 4, 5, 6])
        self.assertEqual(self.db.session.query(NativeFinding).count(), 80)
        self.assertEqual(self.db.session.query(db_max(NativeFinding.id)).scalar(), 80)

    def test_the_sequences_moved_past_the_fixed_ids(self):
        # the next finding an import would write must not collide with the seeded 1..80
        number = self.db.session.execute(text("SELECT nextval(pg_get_serial_sequence('n_finding', 'id'))")).scalar()
        self.assertGreater(number, 80)

    def test_job_health_has_the_successful_cpe_registry_note(self):
        from models.dashboard import ScheduledJobRun
        run = self.db.session.query(ScheduledJobRun).one()
        self.assertEqual((run.job_name, run.status, run.items_processed), ('cpe_check_sweep', 'success', 24))
        self.assertEqual(run.info_note, 'registry reads not ok: 3 HTTP 401, 1 version list unreadable')
        self.assertIsNone(run.failure_text)

    def test_the_status_mix_gives_every_chip_something_to_show(self):
        from models.native import NativeFinding, NativeRiskAcceptance
        count = lambda *conditions: self.db.session.query(NativeFinding).filter(*conditions).count()  # noqa: E731
        self.assertEqual(count(NativeFinding.mitigated.isnot(None)), 9)
        self.assertEqual(count(NativeFinding.false_p.is_(True)), 3)
        self.assertEqual(count(NativeFinding.duplicate.is_(True), NativeFinding.duplicate_of_id.isnot(None)), 3)
        self.assertEqual(count(NativeFinding.risk_accepted.is_(True)), 7)   # 2 manual + 5 awaiting-fix
        statuses = sorted(r.status for r in self.db.session.query(NativeRiskAcceptance))
        self.assertEqual(statuses, ['approved'] * 6 + ['pending', 'rejected'])
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).filter_by(status='pending').one().findings[0].active,
                         True)

    def test_every_tile_of_the_awaiting_fix_page_has_a_number(self):
        """NOFIX-REV-01 re-shoot: the monitoring page's tiles and the finding page's evidence block are not empty."""
        from models.native import NativeNoFixAutoRA
        from services.no_fix_auto_ra_service import get_no_fix_auto_ra_summary
        summary = get_no_fix_auto_ra_summary(self.db.session)
        self.assertEqual(summary['without_evidence']['total'], 2)
        self.assertEqual(summary['undecided']['total'], 2)
        for status in ('active', 'pending', 'fix_available', 'check_failed', 'no_ecosystem_match', 'reopened'):
            self.assertGreaterEqual(summary['counts'][status], 1, status)
        with_evidence = self.db.session.query(NativeNoFixAutoRA).filter(
            NativeNoFixAutoRA.status == 'active', NativeNoFixAutoRA.last_success_at.isnot(None)).count()
        self.assertEqual(with_evidence, 3)

    def test_priority_comes_from_the_scoring_code_not_from_the_seed(self):
        from models.native import NativeFinding
        self.assertEqual(self.db.session.query(NativeFinding).filter(NativeFinding.priority.is_(None)).count(), 0)
        self.assertEqual(self.db.session.get(NativeFinding, 1).risk_level, 'urgent')   # KEV forces it

    # -- nothing real ------------------------------------------------------------------------------------------

    def _written_text(self):
        inspector = inspect(self.db.engine)
        for table in WRITTEN:
            columns = [c['name'] for c in inspector.get_columns(table) if 'CHAR' in str(c['type']).upper()
                       or 'TEXT' in str(c['type']).upper()]
            for row in self.db.session.execute(text(f'SELECT {", ".join(columns)} FROM {table}')).fetchall():
                for column, value in zip(columns, row):
                    if isinstance(value, str):
                        yield table, column, value
        for key in seed.SETTINGS:
            value = self.db.session.execute(text('SELECT value FROM system_setting WHERE key = :k'),
                                            {'k': key}).scalar()
            yield 'system_setting', key, value or ''

    def test_every_address_is_example_com(self):
        found = 0
        for table, column, value in self._written_text():
            for domain in EMAIL.findall(value):
                found += 1
                self.assertTrue(domain == 'example.com' or domain.endswith('.example.com'),
                                f'{table}.{column} holds an address on {domain}')
            for host in URL.findall(value):
                if column == 'refs':
                    continue
                self.assertTrue(host.endswith('example.com'), f'{table}.{column} holds a link to {host}')
        self.assertGreater(found, 10)

    def test_every_user_email_is_example_com(self):
        from models.dashboard import User
        from models.native import NativeAppUser
        emails = [u.email for u in self.db.session.query(User)] + [u.email for u in self.db.session.query(NativeAppUser)]
        self.assertEqual(len(emails), 9)
        self.assertTrue(all(email.endswith('@example.com') for email in emails), emails)

    def test_every_cve_is_in_the_made_up_range(self):
        from models.native import NativeFinding, NativeVulnIntel
        cves = {f.cve for f in self.db.session.query(NativeFinding) if f.cve} | \
               {i.cve for i in self.db.session.query(NativeVulnIntel)}
        self.assertTrue(cves)
        self.assertTrue(all(re.fullmatch(r'CVE-2026-9\d{4}', cve) for cve in cves), sorted(cves))

    def test_no_two_findings_share_a_cve_and_every_intel_row_has_a_finding(self):
        from models.native import NativeFinding, NativeVulnIntel
        cves = [f.cve for f in self.db.session.query(NativeFinding) if f.cve]
        self.assertEqual(len(cves), 54)
        self.assertEqual(len(set(cves)), len(cves), 'two findings carry the same CVE id')
        for row in self.db.session.query(NativeVulnIntel):
            self.assertEqual(cves.count(row.cve), 1, row.cve)
        self.assertEqual([f.cve for f in self.db.session.query(NativeFinding).join(
            NativeVulnIntel, NativeVulnIntel.cve == NativeFinding.cve).filter(NativeVulnIntel.kev_listed.is_(True))],
            ['CVE-2026-90001'])

    def test_every_project_has_twelve_weeks_of_history_ending_at_its_open_findings(self):
        from models.dashboard import ProductSnapshot, SyncSnapshot
        from models.native import NativeFinding
        self.assertEqual(self.db.session.query(SyncSnapshot).count(), 12)
        self.assertEqual(self.db.session.query(ProductSnapshot).count(), 48)
        latest = self.db.session.query(SyncSnapshot).order_by(SyncSnapshot.timestamp.desc()).first()
        rows = self.db.session.query(ProductSnapshot).filter_by(snapshot_id=latest.id).all()
        self.assertEqual(sum(r.active for r in rows), self.db.session.query(NativeFinding).filter(
            NativeFinding.active.is_(True)).count())

    def test_the_brand_is_the_default_one(self):
        import os
        from services.branding_service import DEFAULT_SITE_NAME, BrandingService
        self.assertFalse(os.environ.get('SITE_NAME'))
        self.assertEqual(BrandingService.get_branding_context()['site_name'], DEFAULT_SITE_NAME)

    def test_the_window_and_the_hints_stay_out_of_the_picture(self):
        from models.dashboard import User
        from utils.helpers import get_app_version
        for user in self.db.session.query(User):
            self.assertEqual(user.whats_new_dismissed_version, get_app_version())
            self.assertIs(user.hints_enabled, False)
        values = {key: self.db.session.execute(text('SELECT value FROM system_setting WHERE key = :k'),
                                               {'k': key}).scalar() for key in ('HINTS_ENABLED', 'DEFAULT_LOCALE')}
        self.assertEqual(values, {'HINTS_ENABLED': 'false', 'DEFAULT_LOCALE': 'en'})

    def test_no_api_token_is_stored_in_the_clear(self):
        from models.dashboard import ApiToken
        token = self.db.session.query(ApiToken).one()
        self.assertEqual((len(token.token_hash), len(token.token_prefix)), (64, 12))
        for _table, _column, value in self._written_text():
            self.assertIsNone(re.search(r'sec_live_[0-9a-f]{13,}', value))

    # -- the pages of the retaken shots (DOCS-SHOT wire 2) ---------------------------------------------------------

    def _page(self, role, path, **headers):
        client = self.app.test_client()
        client.get(f'/auth/dev_login?as={role}')
        flask_babel.refresh()
        answer = client.get(path, headers=headers)
        self.assertEqual(answer.status_code, 200, path)
        return answer.get_data(as_text=True)

    def test_scans_are_configured_so_the_setup_band_stays_away(self):
        from services import scan_runner_service as runner
        self.assertEqual(runner.configuration_issues(), [])
        for path in ('/scans/run', '/scans/1'):
            with self.subTest(path=path):
                self.assertNotIn('Scans need configuration', self._page('user_maintainer', path))

    def test_the_issue_form_and_the_settings_window_see_a_bound_target(self):
        from models.native import NativeIssueTrackerBinding
        binding = self.db.session.query(NativeIssueTrackerBinding).one()
        self.assertEqual((binding.project_id, binding.connection_id, binding.target_ref, binding.enabled),
                         (1, 1, 'atlas/atlas-web', True))
        form = self._page('sec_admin', '/finding/2')
        self.assertIn('data-issue-target-state="binding"', form)
        self.assertIn('Bound target', form)
        self.assertNotIn('No issue tracker target is bound', form)
        settings = self._page('admin', '/project/1')
        self.assertIn('data-issue-binding-section', settings)
        self.assertNotIn('No target is bound to this project', settings)

    def test_the_issue_rules_list_has_one_rule_of_each_kind(self):
        page = self._page('sec_admin', '/issue-rules/')
        self.assertEqual(page.count('data-rule-row='), 3)
        self.assertIn('1 live · 1 dry run · 1 off', page)
        self.assertNotIn('Automatic issues are switched off', page)

    def test_the_review_queue_lists_seven_cases_and_one_is_overdue(self):
        page = self._page('sec_admin', '/review-queue')
        self.assertEqual(page.count('data-bs-target="#resolve-'), 7)
        for label in ('AI could not decide (2)', 'AI review failed (1)', 'False positive re-review due (2)',
                      'Verification evidence changed (2)'):
            self.assertIn(label, page)
        self.assertEqual(page.count('text-danger fw-semibold'), 1)

    def test_the_dast_routing_rules_tab_lists_three_rules(self):
        page = self._page('sec_admin', '/product/1/dast-routing?tab=rules')
        for host in ('shop.example.com', 'api.example.com'):
            self.assertIn(host, page)
        self.assertIn('/v2/payments', page)

    def test_finding_one_has_a_finished_ai_review_and_a_local_advisory_verdict(self):
        from models.dashboard import AIReview
        from models.native import NativeFindingAdvisoryVerdict
        review = self.db.session.query(AIReview).one()
        self.assertEqual((review.finding_id, review.verdict, review.assessment, review.confidence,
                          review.machine_verified),
                         (1, 'flagged', 'false_positive', 0.98, True))
        verdict = self.db.session.get(NativeFindingAdvisoryVerdict, 1)
        self.assertEqual((verdict.verdict, verdict.advisory_ids, verdict.package_name),
                         ('mismatch', ['GHSA-9v10-4qr1-s3wx'], 'lodash'))
        page = self._page('user_maintainer', '/finding/1')
        for text_value in ('AI: Likely false positive', '98% confidence',
                           'The local advisory names minimist, while the scanner reported lodash for this CVE.',
                           'Machine verified against advisory data.', 'Package Mismatch', 'minimist'):
            self.assertIn(text_value, page)

    def test_two_cves_sit_on_the_wrong_package_and_the_judge_says_so(self):
        from models import db
        from services.derived_finding_service import relocated_risk_groups
        rows = relocated_risk_groups(db.session, None)
        self.assertEqual(sorted((row['package'], row['version'], row['derived_status'], row['finding_count'])
                                for row in rows),
                         [('minimist', '1.2.0', 'would_create', 1), ('urllib3', '1.24.1', 'would_create', 1)])
        page = self._page('sec_admin', '/advisory/relocated-risk')
        self.assertIn('minimist', page)
        self.assertIn('urllib3', page)

    def test_dependency_updates_are_tracked_and_listed(self):
        page = self._page('sec_admin', '/renovate')
        self.assertNotIn('Renovate tracking is off', page)
        self.assertEqual(page.count('class="mr-row"'), 11)
        self.assertIn('Update dependency lodash to v4.17.21', page)
        from routes import renovate
        self.assertEqual(seed.DEPENDENCY_UPDATES_KEY, renovate.RENOVATE_CACHE_KEY)
        self.assertEqual({row['bot'] for row in seed.dependency_updates_cached(self.app)}, {'renovate'})

    def test_the_components_overview_and_the_scan_definitions_list_have_rows(self):
        from models.native import NativeScanComponent
        self.assertGreater(self.db.session.query(NativeScanComponent).count(), 20)
        page = self._page('sec_admin', '/components/search')
        self.assertIn('data-overview-row', page)
        self.assertIn('lodash', page)
        listing = self._page('sec_admin', '/project/1/scan-definitions')
        self.assertEqual(listing.count('data-definition-row'), 2)
        self.assertIn('data-inherited-row', listing)
        self.assertIn('weekly-sca', listing)

    def test_every_new_row_is_about_a_finding_that_exists_and_carries_nothing_real(self):
        from models.native import NativeAdvisoryIntel, NativeFinding, NativeReviewCase
        cves = {f.cve for f in self.db.session.query(NativeFinding)}
        for row in self.db.session.query(NativeAdvisoryIntel):
            self.assertIn(row.cve, cves)
            self.assertTrue(row.advisory_url.startswith('https://advisories.example.com/'))
            self.assertRegex(row.advisory_id, r'^GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}$')
            self.assertRegex(row.advisory_id, r'[01]')     # '0' and '1' are not in GitHub's id alphabet: never a real one
        self.assertEqual(self.db.session.query(NativeFinding).count(), 80)
        for case in self.db.session.query(NativeReviewCase):
            self.assertIsNotNone(self.db.session.get(NativeFinding, case.finding_id))
            self.assertTrue(case.is_open)

    # -- the guards ---------------------------------------------------------------------------------------------

    def test_a_second_seed_without_a_reset_is_refused(self):
        with self.assertRaises(seed.SeedError):
            seed.seed(self.app)

    def test_a_database_that_is_not_the_disposable_one_is_refused(self):
        with mock.patch.object(seed.pg_support, '_assert_disposable',
                               side_effect=pg_support.UnsafeTestDatabase('not the test database')):
            with self.assertRaises(pg_support.UnsafeTestDatabase):
                seed._guard(self.db)

    def test_a_schema_that_is_not_a_test_schema_is_refused(self):
        answer = mock.Mock()
        answer.scalar.return_value = 'public'
        with mock.patch.object(self.db.session, 'execute', return_value=answer):
            with self.assertRaises(seed.SeedError):
                seed._guard(self.db)

    # -- the capture harness's way in ------------------------------------------------------------------------

    def test_each_person_can_sign_in_and_open_the_findings(self):
        for role in seed.ROLES:
            with self.subTest(role=role):
                client = self.app.test_client()
                answer = client.get(f'/auth/dev_login?as={role}')
                self.assertEqual((answer.status_code, answer.headers.get('X-Docs-Shots-Role')), (302, role))
                self.assertEqual(client.get('/findings').status_code, 200)

    def test_an_unknown_person_is_a_404(self):
        self.assertEqual(self.app.test_client().get('/auth/dev_login?as=nobody').status_code, 404)

    def test_without_a_role_the_applications_own_view_answers(self):
        from flask import Flask
        stub = Flask('stub')
        stub.debug = True
        stub.add_url_rule('/auth/dev_login', 'auth.dev_login', lambda: 'the application own view')
        seed.install_sign_in(stub)
        answer = stub.test_client().get('/auth/dev_login')
        self.assertEqual((answer.get_data(as_text=True), answer.headers.get('X-Docs-Shots-Role')),
                         ('the application own view', None))

    def test_outside_debug_mode_the_wrapper_says_404(self):
        self.app.debug = False
        self.addCleanup(setattr, self.app, 'debug', True)
        self.assertEqual(self.app.test_client().get('/auth/dev_login?as=admin').status_code, 404)

    def test_a_signed_out_visitor_gets_the_language_the_capture_asks_for(self):
        client = self.app.test_client()
        for asked in ('en', 'tr'):
            with self.subTest(asked=asked):
                flask_babel.refresh()           # the class holds one app context open, which caches the locale on g
                answer = client.get('/auth/login', headers={seed.LOCALE_HEADER: asked})
                self.assertEqual((answer.status_code, answer.headers.get(seed.LOCALE_HEADER)), (200, asked))
                self.assertIn(f'<html lang="{asked}"', answer.get_data(as_text=True))
        plain = client.get('/auth/login')
        self.assertEqual((plain.status_code, plain.headers.get(seed.LOCALE_HEADER)), (200, None))

    def test_a_signed_in_person_keeps_their_own_language_and_the_header_is_ignored_outside_debug(self):
        client = self.app.test_client()
        client.get('/auth/dev_login?as=admin')
        answer = client.get('/findings', headers={seed.LOCALE_HEADER: 'tr'})
        self.assertIsNone(answer.headers.get(seed.LOCALE_HEADER))
        self.app.debug = False
        self.addCleanup(setattr, self.app, 'debug', True)
        answer = self.app.test_client().get('/auth/login', headers={seed.LOCALE_HEADER: 'tr'})
        self.assertIsNone(answer.headers.get(seed.LOCALE_HEADER))

    def test_the_five_people_hold_the_access_the_guide_describes(self):
        from models.dashboard import User
        from models.native import NativeProject
        from services import access_service
        ids = {p.name: p.id for p in self.db.session.query(NativeProject)}
        with self.app.test_request_context():
            levels = {}
            for key in seed.ROLES:
                user = self.db.session.get(User, seed.USERS[key][0])
                levels[key] = {name: access_service.get_all_project_access_levels(user).get(pid)
                               for name, pid in ids.items()}
        self.assertEqual(levels['admin'], dict.fromkeys(ids, 'owner'))
        self.assertEqual(levels['po'], dict.fromkeys(ids, 'owner'))
        # an application user reads every project as a viewer; a grant raises that, never lowers it
        self.assertEqual(levels['user_maintainer'], {'atlas-web': 'maintainer', 'atlas-api': 'maintainer',
                                                     'orion-mobile': 'viewer', 'orion-batch': 'viewer'})
        self.assertEqual(set(levels['user_viewer'].values()), {'viewer'})


class SeedAgainTestCase(unittest.TestCase):
    """Last on purpose: it resets the schema the other class used."""

    def test_reset_and_seed_again_gives_the_same_numbers(self):
        first = seed.seed(fresh_app())
        self.assertEqual(seed.seed(fresh_app()), first)
        self.assertEqual(first, EXPECTED)


def db_max(column):
    from sqlalchemy import func
    return func.max(column)


if __name__ == '__main__':
    unittest.main()
