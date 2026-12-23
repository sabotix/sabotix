"""ADV-27 -- a dismissed SCA finding whose real risk is tracked by other findings says so, and three wrong signals
that finding 240328 showed are fixed.

240328: Dependency-Check, `@angular/cli` 18.2.21, CVE-2026-32635. The advisory (GHSA-g93w-mfhg-p222) names
`@angular/compiler` and `@angular/core`. ADV-13 closed it as a false positive. The project's compiler and core 18.2.14
are tracked by four open findings in the same environment: two in the Trivy test carrying `cve`, two in the same
Dependency-Check test carrying only `resolved_cve`.

1. ADV-09's sibling match reads `resolved_cve` (and only that) as the sibling's CVE when its `cve` is blank.
2. The finding page and the dismissal note name the findings that track the risk; the "only record" box is for the
   finding nothing tracks.
3. The npm evidence says what was checked (the finding's own tarball for `node_modules/<package>/`): no "?" and no
   "not compared".

Plan: internal plan ADV-27. No migration.
"""
import os
import re
import sys
import unittest
from datetime import date, datetime, timezone
from types import SimpleNamespace

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

CVE = 'CVE-2026-32635'
GHSA = 'GHSA-g93w-mfhg-p222'
CLI = '@angular/cli'
COMPILER = '@angular/compiler'
CORE = '@angular/core'
ONLY_RECORD = "This finding is the CVE's only record here."

_TABLES = ('n_note', 'n_finding_advisory_verdict', 'n_false_positive_finding', 'n_false_positive',
           'n_finding_lifecycle_event', 'n_finding_observation', 'n_no_fix_auto_ra', 'n_review_case',
           'n_risk_acceptance_finding', 'finding_classification', 'issue_link', 'ai_review_job', 'ai_review',
           'n_finding', 'n_advisory_intel', 'scheduled_job_claim', 'audit_log')


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Case(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from models import db, User
        from models.native import (NativeAppUser, NativeEnvironment, NativeProduct, NativeProject, NativeScanTool,
                                   NativeTest)
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        with cls.app.app_context():
            run_migrations(cls.app)
            admin = User(id='adv27-admin', name='Admin 27', email='adv27-admin@example.com')
            admin.role = 'admin'
            db.session.add(admin)
            db.session.flush()
            db.session.add(NativeAppUser(email=admin.email, first_name='Admin', last_name='', username=admin.id))
            portfolio = NativeProduct(name='portal-adv27')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='portal-frontend-adv27', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            dev_env = NativeEnvironment(name='Development', product_id=project.id)
            other_env = NativeEnvironment(name='Production', product_id=project.id)
            trivy = NativeScanTool(name='Trivy ADV27')
            depcheck = NativeScanTool(name='Dependency Check ADV27')
            db.session.add_all([dev_env, other_env, trivy, depcheck])
            db.session.flush()
            trivy_test = NativeTest(title='Trivy Code Scan', environment_id=dev_env.id, scan_tool_id=trivy.id,
                                    scan_date=date.today())
            dc_test = NativeTest(title='OWASP Dependency Check', environment_id=dev_env.id,
                                 scan_tool_id=depcheck.id, scan_date=date.today())
            other_test = NativeTest(title='Trivy Prod', environment_id=other_env.id, scan_tool_id=trivy.id,
                                    scan_date=date.today())
            db.session.add_all([trivy_test, dc_test, other_test])
            db.session.commit()
            cls.trivy_test_id, cls.dc_test_id, cls.other_test_id = trivy_test.id, dc_test.id, other_test.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = 'adv27-admin'
            sess['_fresh'] = True

    def tearDown(self):
        self.db.session.rollback()
        for table in _TABLES:
            self.db.session.execute(text(f'DELETE FROM {table}'))
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers -------------------------------------------------------------

    def _finding(self, test_id, name, version, *, cve=None, resolved_cve=None, advisory_id=None, open_=True):
        from models.native import NativeFinding
        f = NativeFinding(
            title=f'{name} {version} {cve or resolved_cve or ""}', severity='High', active=open_,
            mitigated=None if open_ else datetime(2026, 9, 1), false_p=False, duplicate=False, out_of_scope=False,
            risk_accepted=False, component_name=name, component_version=version, cve=cve,
            resolved_cve=resolved_cve, advisory_id=advisory_id, file_path='package-lock.json', test_id=test_id,
            date=date.today(), risk_level='medium', tags=['ecosystem:npm'])
        self.db.session.add(f)
        self.db.session.flush()
        return f

    def _advisory(self):
        from models.native import NativeAdvisoryIntel
        for package in (COMPILER, CORE):
            self.db.session.add(NativeAdvisoryIntel(
                advisory_id=GHSA, cve=CVE, ecosystem='npm', package_name=package, first_patched_version='19.2.20',
                vulnerable_version_range='<= 18.2.14', source='osv'))
        self.db.session.flush()

    def _status(self, finding):
        from services.advisory_verdict_service import evaluate_single_finding
        return evaluate_single_finding(finding, self.db.session)


class ResolvedCveSiblingTestCase(_Case):
    """Point 1: ADV-09's sibling match accepts `resolved_cve`, and only that."""

    def _case(self, **sibling):
        cli = self._finding(self.dc_test_id, CLI, '18.2.21', cve=CVE)
        sib = self._finding(self.dc_test_id, COMPILER, '18.2.14', **sibling)
        self._advisory()
        self.db.session.commit()
        return cli, sib

    def test_an_open_sibling_carrying_the_cve_in_resolved_cve_is_relocated_risk(self):
        cli, sib = self._case(resolved_cve=CVE, advisory_id=GHSA)
        res = self._status(cli)
        self.assertEqual(res['verdict'], 'mismatch')
        self.assertEqual(res['named_package_status']['state'], 'relocated')
        self.assertEqual(res['relocated_to_finding_ids'], [sib.id])

    def test_resolved_cve_is_compared_case_insensitively(self):
        cli, sib = self._case(resolved_cve=CVE.lower())
        res = self._status(cli)
        self.assertEqual(res['named_package_status']['state'], 'relocated')
        self.assertEqual(res['relocated_to_finding_ids'], [sib.id])

    def test_a_closed_sibling_with_resolved_cve_is_decided_elsewhere_with_its_id(self):
        cli, sib = self._case(resolved_cve=CVE, open_=False)
        status = self._status(cli)['named_package_status']
        self.assertEqual(status['state'], 'decided_elsewhere')
        self.assertEqual(status['finding_ids'], [sib.id])

    def test_the_advisory_id_alone_is_not_the_siblings_cve(self):
        cli, sib = self._case(advisory_id=GHSA)
        status = self._status(cli)['named_package_status']
        self.assertEqual(status['state'], 'affected_untracked')
        self.assertEqual(status['finding_ids'], [])

    def test_another_resolved_cve_is_not_this_cve(self):
        cli, sib = self._case(resolved_cve='CVE-2026-69151', advisory_id='GHSA-jj27-h5hq-8x99')
        self.assertEqual(self._status(cli)['named_package_status']['state'], 'affected_untracked')

    def test_a_sibling_with_its_own_cve_is_still_matched_on_that_cve(self):
        cli, sib = self._case(cve=CVE)
        self.assertEqual(self._status(cli)['named_package_status']['state'], 'relocated')

    def test_a_scanner_cve_wins_over_resolved_cve(self):
        """Same rule as `finding_identity_keys`: `resolved_cve` is read only while the scanner's `cve` is blank."""
        cli, sib = self._case(cve='CVE-2026-69151', resolved_cve=CVE)
        self.assertEqual(self._status(cli)['named_package_status']['state'], 'affected_untracked')


class TrackersTestCase(_Case):
    """Point 2: the helper, the page and the dismissal note."""

    def _dismissed(self):
        """240328: closed by ADV-13, with the stored (pre-fix) ADV-09 state `affected_untracked`."""
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict
        cli = self._finding(self.dc_test_id, CLI, '18.2.21', cve=CVE)
        cli.active = False
        cli.false_p = True
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=cli.id, ecosystem='npm', package_name=CLI, cve=CVE, verdict='mismatch',
            advisory_ids=[GHSA], advisory_data_as_of=_now(),
            advisory_packages=[{'ecosystem': 'npm', 'canonical_ecosystem': 'npm', 'name': p,
                                'first_patched_version': '19.2.20', 'vulnerable_version_range': '<= 18.2.14'}
                               for p in (COMPILER, CORE)],
            named_package_status={
                'state': 'affected_untracked', 'cve': CVE, 'finding_ids': [],
                'packages': [{'name': COMPILER, 'version': '18.2.14', 'affected': True, 'fixed_in': ['19.2.20'],
                              'finding_ids': []},
                             {'name': CORE, 'version': '18.2.14', 'affected': True, 'fixed_in': ['19.2.20'],
                              'finding_ids': []}]},
            content_result='absent', auto_action='dismissed_fp', auto_action_at=_now(),
            content_evidence=[{'advisory_package': p, 'outcome': 'disjoint', 'finding_entries': 147, 'shared': 0,
                               'shared_sample': [], 'finding_source': 'public'} for p in (COMPILER, CORE)]))
        self.db.session.commit()
        return self.db.session.get(NativeFinding, cli.id)

    def _html(self, finding):
        page = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(page.status_code, 200)
        return page.get_data(as_text=True)

    def _box(self, html):
        start = html.index('Relocated risk (same test)')
        return html[start:html.index('id="advisoryContentCheck"', start)]

    def test_the_helper_lists_open_trackers_same_environment_first(self):
        from services import advisory_content_service as acs
        cli = self._dismissed()
        elsewhere = self._finding(self.other_test_id, COMPILER, '18.2.14', cve=CVE)
        trivy_core = self._finding(self.trivy_test_id, CORE, '18.2.14', cve=CVE)
        dc_compiler = self._finding(self.dc_test_id, COMPILER, '18.2.14', resolved_cve=CVE, advisory_id=GHSA)
        closed = self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve=CVE, open_=False)
        other_cve = self._finding(self.trivy_test_id, CORE, '18.2.14', cve='CVE-2026-69151')
        self.db.session.commit()
        verdict = cli.advisory_verdict
        rows = acs.tracking_findings(self.db.session, cli, verdict)
        self.assertEqual([r['id'] for r in rows],
                         [trivy_core.id, dc_compiler.id, elsewhere.id, closed.id])
        self.assertEqual([r['open'] for r in rows], [True, True, True, False])
        self.assertEqual([r['same_environment'] for r in rows], [True, True, False, True])
        self.assertNotIn(other_cve.id, [r['id'] for r in rows])
        self.assertEqual(rows[0]['package'], CORE)
        self.assertEqual(rows[0]['version'], '18.2.14')

    def test_the_helper_is_empty_when_nothing_tracks_the_cve(self):
        from services import advisory_content_service as acs
        cli = self._dismissed()
        self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve='CVE-2026-69151')
        self.db.session.commit()
        self.assertEqual(acs.tracking_findings(self.db.session, cli, cli.advisory_verdict), [])

    def test_adv13_scope_is_unchanged_the_cve_tracked_in_the_project_still_lets_it_close(self):
        from services import advisory_content_service as acs
        cli = self._dismissed()
        self._finding(self.other_test_id, COMPILER, '18.2.14', cve=CVE)
        self.db.session.commit()
        self.assertEqual(acs.untracked_advisory_risk(self.db.session, cli, cli.advisory_verdict), [])

    def test_the_page_names_the_trackers_and_hides_the_only_record_box(self):
        cli = self._dismissed()
        t1 = self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve=CVE)
        t2 = self._finding(self.trivy_test_id, CORE, '18.2.14', cve=CVE)
        d1 = self._finding(self.dc_test_id, COMPILER, '18.2.14', resolved_cve=CVE, advisory_id=GHSA)
        far = self._finding(self.other_test_id, CORE, '18.2.14', cve=CVE)
        self.db.session.commit()
        box = self._box(self._html(cli))
        self.assertNotIn(ONLY_RECORD, box)
        self.assertIn('data-tracked-by', box)
        self.assertIn('Tracked by', box)
        links = re.findall(r'href="/finding/(\d+)"', box)
        self.assertEqual([int(i) for i in links], [t1.id, t2.id, d1.id, far.id])

    def test_only_closed_trackers_are_named_as_closed_and_the_box_stays_hidden(self):
        cli = self._dismissed()
        closed = self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve=CVE, open_=False)
        self.db.session.commit()
        box = self._box(self._html(cli))
        self.assertNotIn(ONLY_RECORD, box)
        self.assertNotIn('Tracked by', box)
        self.assertIn(f'href="/finding/{closed.id}"', box)
        self.assertIn('is closed or accepted', box)

    def test_nothing_tracking_it_keeps_the_only_record_box(self):
        cli = self._dismissed()
        self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve='CVE-2026-69151')
        self.db.session.commit()
        box = self._box(self._html(cli))
        self.assertIn(ONLY_RECORD, box)
        self.assertNotIn('data-tracked-by', box)

    def test_the_dismissal_note_names_the_trackers(self):
        from services import advisory_content_service as acs
        cli = self._dismissed()
        t1 = self._finding(self.trivy_test_id, COMPILER, '18.2.14', cve=CVE)
        d1 = self._finding(self.dc_test_id, CORE, '18.2.14', resolved_cve=CVE, advisory_id=GHSA)
        far = self._finding(self.other_test_id, CORE, '18.2.14', cve=CVE)
        self.db.session.commit()
        note = acs._dismissal_note(self.db.session, cli, cli.advisory_verdict)
        line = next(l for l in note.splitlines() if l.startswith('Tracked by'))
        self.assertEqual([int(i) for i in re.findall(r'#(\d+)', line)], [t1.id, d1.id, far.id])

    def test_the_dismissal_note_has_no_tracker_line_without_trackers(self):
        from services import advisory_content_service as acs
        cli = self._dismissed()
        self.assertNotIn('Tracked by', acs._dismissal_note(self.db.session, cli, cli.advisory_verdict))


class NpmEvidenceWordingTestCase(_Case):
    """Point 3: the npm check rests on the finding's own tarball; say that, not a file count that was never made."""

    EVIDENCE = [{'advisory_package': p, 'outcome': 'disjoint', 'finding_entries': 147, 'shared': 0,
                 'shared_sample': [], 'finding_source': 'public'} for p in (COMPILER, CORE)]

    def test_the_note_says_what_was_checked(self):
        from services import advisory_content_service as acs
        finding = SimpleNamespace(id=1, test_id=None, cve=CVE, component_name=CLI, component_version='18.2.21',
                                  resolved_cve=None, advisory_id=None, file_path='x', tags=[])
        verdict = SimpleNamespace(package_name=CLI, content_evidence=self.EVIDENCE, advisory_ids=[GHSA], cve=CVE,
                                  advisory_packages=[])
        note = acs._dismissal_note(self.db.session, finding, verdict)
        self.assertIn("@angular/cli 18.2.21's published package does not bundle @angular/compiler", note)
        self.assertIn("@angular/cli 18.2.21's published package does not bundle @angular/core", note)
        self.assertIn('147 files', note)
        self.assertNotIn('?', note)
        self.assertNotIn('code files', note)

    def test_maven_wording_is_unchanged(self):
        from services import advisory_content_service as acs
        finding = SimpleNamespace(id=1, test_id=None, cve=CVE, component_name='netty-codec-mqtt',
                                  component_version='4.1.132.Final', resolved_cve=None, advisory_id=None, file_path='x', tags=[])
        verdict = SimpleNamespace(package_name='netty-codec-mqtt', advisory_ids=[], cve=CVE, advisory_packages=[],
                                  content_evidence=[{'advisory_package': 'io.netty:netty-resolver-dns',
                                                     'advisory_version': '4.1.100', 'outcome': 'disjoint',
                                                     'shared': 0, 'advisory_entries': 91, 'finding_entries': 40}])
        note = acs._dismissal_note(self.db.session, finding, verdict)
        self.assertIn('0 of its 91 code files are in this artifact of 40.', note)

    def _card(self, evidence, **more):
        verdict = {'verdict': 'mismatch', 'advisory_ids': [GHSA], 'advisory_data_as_of': None,
                   'advisory_packages': [{'name': COMPILER}, {'name': CORE}], 'named_package_status': None,
                   'human_action': None, 'human_action_at': None, 'content_result': 'absent',
                   'content_evidence': evidence, 'auto_action': None, 'auto_action_at': None}
        verdict.update(more)
        finding = SimpleNamespace(id=1, component_name=CLI, component_version='18.2.21', cve=CVE,
                                  file_path='package-lock.json')
        with self.app.test_request_context('/'):
            return self.app.jinja_env.from_string(
                "{% import 'partials/components.html' as ui %}"
                "{{ ui.identity_block(finding, 'package', advisory_verdict=v) }}"
            ).render(finding=finding, v=verdict)

    def _pairs(self, html):
        start = html.index('data-content-pair')
        return html[start:html.index('</ul>', start)]

    def test_the_page_line_names_the_check_not_a_missing_count(self):
        part = self._pairs(self._card(self.EVIDENCE))
        self.assertNotIn('not compared', part)
        self.assertNotIn('?', part)
        self.assertIn('not bundled inside this artifact', part)
        self.assertIn('147 files checked for', part)
        self.assertIn('node_modules/@angular/compiler/', part)
        self.assertIn('node_modules/@angular/core/', part)

    def test_a_bundled_npm_pair_says_where_the_copy_is(self):
        part = self._pairs(self._card([{'advisory_package': COMPILER, 'outcome': 'bundled', 'finding_entries': 90,
                                        'shared': 12, 'shared_sample': [], 'finding_source': 'public'}],
                                      content_result='carries_code'))
        self.assertIn('bundled inside this artifact (12 files under', part)
        self.assertNotIn('not compared', part)

    def test_a_pair_that_was_not_compared_keeps_its_words(self):
        part = self._pairs(self._card([{'advisory_package': COMPILER, 'outcome': 'unsupported'}],
                                      content_result='undecided'))
        self.assertIn('not compared', part)


if __name__ == '__main__':
    unittest.main()
