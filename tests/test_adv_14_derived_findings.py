"""ADV-14 phases 2 and 3: the relocated-risk view and the derived finding's dry run.

The fixture is the production case of 2026-10-04 in small: one CVE, the package the advisory names (litellm) at two
versions in three scans (three environments), and the scanner's findings of the CVE on two derivative packages
(litellm-enterprise, litellm-proxy-extras) in each scan. Production measured 3 derived findings per scan, 2 per
project.

- the view lists one row per (scan, package, version, CVE), scoped like /reports/issues: admin everything, a member
  their projects, a user with no grant nothing (an empty scope is not "no restriction");
- the dry run counts 3 derived findings, 2 per project, and the wrong findings that point at them; the RETRO-01 kind
  previews them and, while the switch is off, refuses to apply (phase 5 tests are in test_adv_14_phase5.py);
- the uid, the dedup (a second run creates nothing; a closed derived finding is not re-created), and the switch:
  off creates nothing;
- K4: `unknown` and a stale advisory derive nothing;
- the derived finding's own stream, mitigation and tag keep scanner imports, No-Fix and AI auto-triage away;
- migration 198 runs twice safely.
"""
import json
import os
import re
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from html import unescape
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from app import create_app
from models import db, User
from models.native import (
    NativeAdvisoryIntel, NativeAppUser, NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict,
    NativeProduct, NativeProject, NativeProjectMember, NativeScanTool, NativeTest,
)
from services import derived_finding_service as derived
from services.advisory_verdict_service import recompute_advisory_verdicts
from services.migration_service import run_migrations
from tests import pg_support

CVE = 'CVE-2026-12773'
OTHER_CVE = 'CVE-2026-40001'
GHSA = 'GHSA-4jcj-7x88-m979'

_CLEANUP = ('n_note', 'n_finding_advisory_verdict', 'n_false_positive_finding', 'n_false_positive',
            'n_lifecycle_outbox', 'n_finding_lifecycle_event', 'n_finding_observation', 'n_no_fix_auto_ra',
            'n_review_case', 'n_risk_acceptance_finding', 'finding_classification', 'issue_link', 'ai_review_job',
            'ai_review', 'retro_run_item', 'retro_run', 'n_finding', 'n_advisory_intel', 'n_vuln_intel',
            'scheduled_job_claim', 'audit_log')


class _On:
    """Settings with the derived-findings switch on."""
    def get(self, key, default=None):
        return 'true' if key == derived.SETTING_KEY else default


class DerivedFindingsTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)
            for uid, role in (('adm14', 'admin'), ('dev14', 'user'), ('out14', 'user'), ('none14', 'user')):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                db.session.add(user)
                db.session.flush()
                db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
            portfolio = NativeProduct(name='fabrikam-adv14')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='fabrikam-backend-adv14', prod_type_id=portfolio.id)
            other = NativeProject(name='other-adv14', prod_type_id=portfolio.id)
            db.session.add_all([project, other])
            db.session.flush()
            db.session.add(NativeProjectMember(product_id=project.id, user_id='dev14', access_level='developer'))
            db.session.add(NativeProjectMember(product_id=other.id, user_id='out14', access_level='developer'))
            envs = [NativeEnvironment(name=name, product_id=project.id)
                    for name in ('Tag Release', 'Branch main', 'Nightly')]
            tool = NativeScanTool(name='Dependency Check ADV14')
            db.session.add_all(envs + [tool])
            db.session.flush()
            tests = [NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                     for env in envs]
            db.session.add_all(tests)
            db.session.commit()
            cls.project_id, cls.other_id = project.id, other.id
            cls.env_ids = [env.id for env in envs]
            cls.test_ids = [test.id for test in tests]
            cls.tool_id = tool.id
            db.session.remove()

    def setUp(self):
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        db.session.rollback()
        for table in _CLEANUP:
            db.session.execute(text(f'DELETE FROM {table}'))
        # The derived stream (tests that switch creation on) and any extra scan a test added.
        db.session.execute(text('DELETE FROM n_test WHERE NOT (id = ANY(:keep))'), {'keep': list(self.test_ids)})
        db.session.execute(text("DELETE FROM n_scan_tool WHERE name = :n"), {'n': derived.DERIVED_TOOL_NAME})
        db.session.commit()
        db.session.remove()
        self.ctx.pop()

    # -- fixture ------------------------------------------------------------------------------------------------------

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _finding(self, test_id, name, version, cve, *, on=None, severity='High'):
        f = NativeFinding(
            title=f'{name}:{version} - {cve}', severity=severity, active=True, mitigated=None, false_p=False,
            duplicate=False, out_of_scope=False, risk_accepted=False, component_name=name, component_version=version,
            cve=cve, file_path='requirements.txt', test_id=test_id, date=on or date.today(),
            tags=['sca', 'ecosystem:pypi'], unique_id_from_tool=f'requirements.txt|{name}|{cve}')
        db.session.add(f)
        db.session.flush()
        return f

    def _advisory(self, updated_at=None):
        row = NativeAdvisoryIntel(advisory_id=GHSA, cve=CVE, ecosystem='pypi', package_name='litellm',
                                  first_patched_version='1.84.0', vulnerable_version_range='<1.84.0', source='osv',
                                  advisory_url=f'https://github.com/advisories/{GHSA}')
        if updated_at is not None:
            row.updated_at = updated_at
        db.session.add(row)
        db.session.flush()
        return row

    def _production_shape(self, litellm_versions=('1.61.15', '1.83.14', '1.83.14'), old=None):
        """Three scans; in each, litellm (another CVE only) and the CVE on its two derivative packages."""
        wrong = []
        for index, (test_id, version) in enumerate(zip(self.test_ids, litellm_versions)):
            self._finding(test_id, 'litellm', version, OTHER_CVE)
            on = old if (old is not None and index == 0) else None
            wrong.append(self._finding(test_id, 'litellm-enterprise', '0.1.7', CVE, on=on))
            wrong.append(self._finding(test_id, 'litellm-proxy-extras', '0.4.26', CVE, severity='Critical'))
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        return wrong

    # -- the verdicts the fixture produces ----------------------------------------------------------------------------

    def test_fixture_is_the_production_shape(self):
        wrong = self._production_shape()
        states = {v.finding_id: (v.verdict, v.named_package_status['state'])
                  for v in db.session.query(NativeFindingAdvisoryVerdict).filter(
                      NativeFindingAdvisoryVerdict.finding_id.in_([f.id for f in wrong]))}
        self.assertEqual(set(states.values()), {('mismatch', 'affected_untracked')})
        self.assertEqual(len(states), 6)

    # -- phase 3: the dry run -----------------------------------------------------------------------------------------

    def test_dry_run_counts_on_the_production_shape(self):
        old = date.today() - timedelta(days=400)
        self._production_shape(old=old)
        summary = derived.dry_run_summary(db.session)
        self.assertEqual(summary['wrong_findings'], 6)
        self.assertEqual(summary['covered'], 6)
        self.assertEqual(summary['refused'], {})
        self.assertEqual(summary['derived_new'], 3)
        self.assertEqual(summary['derived_existing'], 0)
        self.assertEqual(summary['per_scan'], 3)
        self.assertEqual(summary['per_project'], 2)
        self.assertFalse(summary['enabled'])
        self.assertEqual(summary['kev'], 0)
        self.assertEqual(len(summary['sample']), 3)
        self.assertEqual({(r['package'], r['version'], r['key'], r['wrong_findings']) for r in summary['sample']},
                         {('litellm', '1.61.15', CVE, 2), ('litellm', '1.83.14', CVE, 2)})
        # K5: the scan whose wrong finding is 400 days old gives the one derived finding born past its deadline.
        from services.sla_service import SLAService
        if SLAService.get_sla_days('Critical', self.project_id) is not None:
            self.assertEqual(summary['born_in_breach'], 1)
        # Nothing was written: no derived finding, no derived stream.
        self.assertEqual(db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).count(), 0)
        self.assertIsNone(db.session.query(NativeScanTool).filter_by(name=derived.DERIVED_TOOL_NAME).first())
        print('\nADV-14 dry run on the fixture:', json.dumps(summary, default=str, sort_keys=True))

    def test_two_scans_of_one_environment_share_one_derived_finding(self):
        self._production_shape()
        extra = NativeTest(title='SCA service-b', environment_id=self.env_ids[1], scan_tool_id=self.tool_id,
                           scan_date=date.today())
        db.session.add(extra)
        db.session.flush()
        self._finding(extra.id, 'litellm', '1.83.14', OTHER_CVE)
        self._finding(extra.id, 'litellm-enterprise', '0.1.7', CVE)
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        summary = derived.dry_run_summary(db.session)
        self.assertEqual(summary['wrong_findings'], 7)
        self.assertEqual(summary['per_scan'], 4)
        self.assertEqual(summary['derived_new'], 3)
        target = next(t for t in derived.evaluate(db.session)['targets'].values()
                      if t['environment_id'] == self.env_ids[1])
        self.assertEqual(len(target['source_finding_ids']), 3)
        self.assertEqual(target['source_test_ids'], {self.test_ids[1], extra.id})

    def test_unknown_state_derives_nothing(self):
        """K4: litellm in the scan with no version: ADV-09 says `unknown`, and unknown is not permission."""
        self._production_shape(litellm_versions=('', '', ''))
        summary = derived.dry_run_summary(db.session)
        self.assertEqual(summary['wrong_findings'], 6)
        self.assertEqual(summary['covered'], 0)
        self.assertEqual(summary['derived_new'], 0)
        self.assertEqual(summary['refused'], {derived.REASON_STATE_UNKNOWN: 6})

    def test_stale_advisory_derives_nothing(self):
        self._production_shape()
        old = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=10)
        db.session.query(NativeFindingAdvisoryVerdict).update({'advisory_data_as_of': old})
        db.session.commit()
        summary = derived.dry_run_summary(db.session)
        self.assertEqual(summary['derived_new'], 0)
        self.assertEqual(summary['refused'], {derived.REASON_ADVISORY_STALE: 6})

    def test_gates_for_ecosystem_and_disagreeing_comparators(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        verdict = SimpleNamespace(cve=CVE, advisory_data_as_of=now, advisory_packages=[
            {'ecosystem': 'PyPI', 'name': 'litellm', 'vulnerable_version_range': '>=2.0,<3.0',
             'first_patched_version': '3.0'}])
        status = {'state': 'affected_untracked'}
        self.assertEqual(derived._finding_gate(verdict, status, 'go', now), derived.REASON_ECOSYSTEM)
        self.assertIsNone(derived._finding_gate(verdict, status, 'pypi', now))
        # ADV-09 said affected, ADV-13's comparator says 1.5 is outside >=2.0,<3.0: no derived finding.
        self.assertEqual(derived._pointer_gate(verdict, 'pypi', {'name': 'litellm', 'version': '1.5', 'affected': True}),
                         derived.REASON_VERSIONS_DISAGREE)
        self.assertIsNone(derived._pointer_gate(verdict, 'pypi', {'name': 'litellm', 'version': '2.5',
                                                                   'affected': True}))
        self.assertEqual(derived._pointer_gate(verdict, 'pypi', {'name': 'litellm', 'version': '2.5',
                                                                   'affected': None}),
                         derived.REASON_VERSION_UNKNOWN)

    # -- identity and dedup -------------------------------------------------------------------------------------------

    def test_uid_and_hash(self):
        self.assertEqual(derived.derived_uid('cve-2026-12773', 'PyPI', 'LiteLLM', ' 1.83.14 '),
                         'derived:advisory|CVE-2026-12773|pypi|litellm|1.83.14')
        self.assertEqual(derived.derived_uid('CVE-1', 'Maven', 'org.springframework:Spring-Expression', '6.2.18'),
                         'derived:advisory|CVE-1|maven|org.springframework:spring-expression|6.2.18')
        uid = derived.derived_uid(CVE, 'pypi', 'litellm', '1.83.14')
        self.assertEqual(derived.derived_hash(uid), derived.derived_hash(uid))
        self.assertEqual(len(derived.derived_hash(uid)), 64)
        self.assertEqual(derived.relevant_fix('pypi', '1.83.14', ['1.84.0']), '1.84.0')
        self.assertEqual(derived.relevant_fix('pypi', '1.2.3', ['2.0.1', '1.2.5']), '1.2.5')
        self.assertIsNone(derived.relevant_fix('pypi', '3.0', ['1.2.5', '2.0.1']))

    def test_switch_off_creates_nothing(self):
        self._production_shape()
        before = db.session.query(NativeFinding).count()
        result = derived.create_derived_findings(db.session)
        self.assertEqual(result, {'enabled': False, 'created': 0, 'existing': 0, 'finding_ids': []})
        self.assertEqual(db.session.query(NativeFinding).count(), before)
        self.assertIsNone(db.session.query(NativeScanTool).filter_by(name=derived.DERIVED_TOOL_NAME).first())
        self.assertEqual(db.session.query(NativeTest).filter_by(title=derived.DERIVED_TEST_TITLE).count(), 0)

    def test_switch_on_creates_one_per_environment_and_dedups(self):
        from models.dashboard import AuditLog
        from models.native import NativeFindingLifecycleEvent, NativeLifecycleOutbox
        old = date.today() - timedelta(days=30)
        wrong = self._production_shape(old=old)
        result = derived.create_derived_findings(db.session, settings=_On())
        self.assertTrue(result['enabled'])
        self.assertEqual(result['created'], 3)
        rows = (db.session.query(NativeFinding).filter(NativeFinding.derived_kind == derived.DERIVED_KIND_ADVISORY)
                .order_by(NativeFinding.id).all())
        self.assertEqual(len(rows), 3)
        first = next(f for f in rows if f.test.environment_id == self.env_ids[0])
        self.assertEqual(first.unique_id_from_tool, f'derived:advisory|{CVE}|pypi|litellm|1.61.15')
        self.assertEqual(first.hash_code, derived.derived_hash(first.unique_id_from_tool))
        self.assertEqual(first.title, f'litellm 1.61.15 - {CVE}')
        self.assertEqual(first.severity, 'Critical')                        # the highest of its wrong findings
        self.assertEqual(first.date, old)                                    # K5
        self.assertEqual(first.mitigation, 'Upgrade litellm to 1.84.0 or later.')
        self.assertIn(derived.DERIVED_TAG, first.tags)
        self.assertIn('ecosystem:pypi', first.tags)
        self.assertFalse(first.is_manual)
        self.assertEqual(first.cve, CVE)
        self.assertEqual(first.derived_from_finding_ids, sorted(f.id for f in wrong[:2]))
        self.assertIn(f'https://github.com/advisories/{GHSA}', first.refs)
        self.assertEqual(first.test.title, derived.DERIVED_TEST_TITLE)
        self.assertEqual(first.test.scan_tool.name, derived.DERIVED_TOOL_NAME)
        self.assertFalse(first.test.scan_tool.import_enabled)
        from services.sla_service import SLAService
        days = SLAService.get_sla_days('Critical', self.project_id)
        if days is not None:
            self.assertLessEqual(first.sla_expiration_date, old + timedelta(days=days))
        # K8: the lifecycle event names no destination; the audit row is the system actor's.
        events = db.session.query(NativeFindingLifecycleEvent).filter_by(finding_id=first.id).all()
        self.assertEqual([e.event_type for e in events], ['derived_created'])
        self.assertEqual(db.session.query(NativeLifecycleOutbox).filter_by(aggregate_id=first.id).count(), 0)
        audit = db.session.query(AuditLog).filter_by(action='derived_finding_created').all()
        self.assertEqual(len(audit), 3)
        self.assertEqual({a.user_email for a in audit}, {derived.SYSTEM_ACTOR_EMAIL})
        # Phase 5: the wrong findings' verdicts were recomputed with the creation, so they read `relocated` and are
        # no candidates any more. A second run creates nothing.
        states = {v.named_package_status['state'] for v in db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.finding_id.in_([f.id for f in wrong]))}
        self.assertEqual(states, {'relocated'})
        again = derived.create_derived_findings(db.session, settings=_On())
        self.assertEqual((again['created'], again['existing']), (0, 0))
        summary = derived.dry_run_summary(db.session)
        self.assertEqual((summary['wrong_findings'], summary['derived_new']), (0, 0))
        # On a stored status from before (the verdicts not recomputed yet), the dry run says "already derived".
        db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.finding_id.in_([f.id for f in wrong])).update(
            {'named_package_status': {'state': 'affected_untracked', 'cve': CVE, 'packages': [
                {'name': 'litellm', 'version': v, 'affected': True, 'fixed_in': ['1.84.0'], 'finding_ids': []}
                for v in ('1.61.15',)], 'finding_ids': []}}, synchronize_session=False)
        db.session.commit()
        summary = derived.dry_run_summary(db.session)
        self.assertEqual(summary['derived_new'], 0)
        self.assertEqual(summary['refused'].get(derived.REASON_ALREADY_DERIVED), 2)
        # A closed derived finding is not opened again.
        first.active, first.mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self.assertEqual(derived.create_derived_findings(db.session, settings=_On())['created'], 0)

    def test_no_scanner_import_stream_reaches_a_derived_finding(self):
        from services.dedup_service import DedupService
        self._production_shape()
        derived.create_derived_findings(db.session, settings=_On())
        stream = (db.session.query(NativeFinding.id)
                  .join(NativeTest, NativeTest.id == NativeFinding.test_id)
                  .filter(*DedupService.scan_stream_filters(self.env_ids[0], self.tool_id, 'SCA', None)))
        derived_ids = {fid for (fid,) in db.session.query(NativeFinding.id).filter(
            NativeFinding.derived_kind.isnot(None))}
        self.assertEqual(len(derived_ids), 3)
        self.assertFalse(derived_ids & {fid for (fid,) in stream})

    # -- No-Fix and AI auto-triage leave a derived finding alone (K7) ------------------------------------------------

    def test_no_fix_refuses_a_derived_finding(self):
        from services.no_fix_auto_ra_service import is_no_fix_eligible
        self._production_shape()
        derived.create_derived_findings(db.session, settings=_On())
        finding = db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).first()
        eligible, reason, _detail = is_no_fix_eligible(finding, session=db.session)
        self.assertFalse(eligible)
        self.assertIn('Derived', reason)
        # The tag alone is enough, whatever the mitigation says.
        finding.mitigation = ''
        finding.derived_kind = None
        self.assertFalse(is_no_fix_eligible(finding, session=db.session)[0])
        db.session.rollback()

    def test_ai_auto_triage_sweep_skips_a_derived_finding(self):
        from models.dashboard import AIReviewJob
        from services import ai_review_service as ai
        self._production_shape()
        derived.create_derived_findings(db.session, settings=_On())
        derived_id = db.session.query(NativeFinding.id).filter(NativeFinding.derived_kind.isnot(None)).first()[0]
        scanner_id = db.session.query(NativeFinding.id).filter(NativeFinding.component_name == 'litellm-enterprise'
                                                               ).first()[0]
        self.assertEqual(ai._derived_finding_ids([derived_id, scanner_id]), {derived_id})
        saved = {k: self.app.config.get(k) for k in ('DOJO_SERVICE', 'GITLAB_SERVICE')}
        self.app.config['DOJO_SERVICE'] = saved['DOJO_SERVICE'] or mock.MagicMock()
        self.app.config['GITLAB_SERVICE'] = saved['GITLAB_SERVICE'] or mock.MagicMock()
        try:
            with mock.patch.object(ai, 'should_trigger_ai_review', return_value=True), \
                    mock.patch.object(ai, 'recover_orphaned_pending_reviews'), \
                    mock.patch.object(ai, 'finding_ids_ai_scope_allowed',
                                      side_effect=lambda ids, session=None: set(ids)):
                ai.run_ai_review_catchup_sweep(self.app)
        finally:
            self.app.config.update(saved)
        queued = {fid for (fid,) in db.session.query(AIReviewJob.finding_id)}
        self.assertIn(scanner_id, queued)
        self.assertNotIn(derived_id, queued)

    # -- the RETRO-01 kind: preview only -----------------------------------------------------------------------------

    def test_retro_kind_previews_and_refuses_apply(self):
        from services import retro_service
        self._production_shape()
        admin = db.session.get(User, 'adm14')
        run = retro_service.preview('advisory_derived', admin)
        self.assertEqual(run.candidate_count, 6)
        self.assertEqual(run.eligible_count, 6)
        metrics = json.loads(run.metrics_json)
        self.assertEqual((metrics['derived_new'], metrics['per_scan'], metrics['per_project']), (3, 3, 2))
        sample = json.loads(run.sample_json)
        self.assertEqual(len(sample), 6)
        self.assertTrue(all(row['derived'] for row in sample))
        with self.assertRaises(retro_service.RetroRefused) as refused:
            retro_service.start_apply(run.id, admin, '6')
        self.assertEqual(refused.exception.code, 'preview_only')
        self._login('adm14')
        page = self.client.get('/config/retroactive-actions/').get_data(as_text=True)
        self.assertIn('data-retro-kind="advisory_derived"', page)
        self.assertIn('data-retro-preview-only', page)
        self.assertNotIn(f'/config/retroactive-actions/runs/{run.id}/apply', page)
        # Phase 5: the preview fingerprints the switch, and with it off the kind stays preview only.
        self.assertEqual(json.loads(run.settings_snapshot_json), {derived.SETTING_KEY: None})
        self.assertIn('Settings → Advisory', page)

    def test_the_switch_is_registered_admin_only_and_off(self):
        """Phase 5 registered the switch (it was a KNOWN_GAPS entry while nothing called the write path)."""
        from services import setting_key_policy, setting_registry as registry
        spec = registry.spec_for(derived.SETTING_KEY)
        self.assertIsNotNone(spec)
        self.assertEqual((spec.type, spec.default, spec.edit_role, spec.confirm), ('bool', False, 'admin', True))
        self.assertNotIn(derived.SETTING_KEY, setting_key_policy.KNOWN_GAPS)
        self._login('adm14')
        page = self.client.get('/config/settings/advisory').get_data(as_text=True)
        self.assertIn(derived.SETTING_KEY, page)
        self.assertFalse(derived.derived_enabled())

    def test_adv13_effect_lifts_untracked_risk(self):
        """The wrong findings ADV-13 holds for untracked risk would close once the derived findings exist (K6)."""
        self._production_shape()
        db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.verdict == 'mismatch').update({'content_result': 'absent'})
        db.session.commit()
        effect = derived.dry_run_summary(db.session)['adv13']
        self.assertEqual(effect['findings'], 6)
        self.assertEqual(effect['before'], {'risk_untracked': 6})
        self.assertEqual(effect['after'], {'would_close': 6})
        self.assertEqual(effect['changed'], 6)

    # -- phase 2: the view and its scope -----------------------------------------------------------------------------

    def _rows(self, uid, query=''):
        self._login(uid)
        response = self.client.get(f'/advisory/relocated-risk{query}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_view_rows_and_scope(self):
        self._production_shape()
        admin = self._rows('adm14')
        self.assertEqual(admin.count('data-relocated-row'), 3)
        self.assertEqual(admin.count('data-derived-status="would_create"'), 3)
        self.assertIn('litellm-proxy-extras', admin)
        self.assertIn('data-status-band="derived-preview"', admin)
        member = self._rows('dev14')
        self.assertEqual(member.count('data-relocated-row'), 3)
        self.assertNotIn('data-status-band="derived-preview"', member)
        # A grant on another project only, and no grant at all: nothing.
        self.assertEqual(self._rows('out14').count('data-relocated-row'), 0)
        self.assertEqual(self._rows('none14').count('data-relocated-row'), 0)
        # The project filter narrows, never widens.
        self.assertEqual(self._rows('dev14', f'?product_id={self.project_id}').count('data-relocated-row'), 3)
        self.assertEqual(self._rows('out14', f'?product_id={self.project_id}').count('data-relocated-row'), 0)
        self.assertEqual(self._rows('adm14', f'?product_id={self.other_id}').count('data-relocated-row'), 0)

    def test_the_old_project_id_name_is_ignored(self):
        """ALIAS-CLEANUP-01: `project_id` is no longer read; `product_id` is the only Project filter."""
        self._production_shape()
        everything = self._rows('adm14').count('data-relocated-row')
        self.assertEqual(everything, 3)
        # an old-name filter that would have narrowed to nothing changes nothing
        self.assertEqual(self._rows('adm14', f'?project_id={self.other_id}').count('data-relocated-row'), everything)
        self.assertEqual(self._rows('adm14', f'?project_id={self.project_id}').count('data-relocated-row'), everything)
        # and it no longer clashes with product_id
        self._login('adm14')
        mixed = self.client.get(f'/advisory/relocated-risk?product_id={self.project_id}&project_id={self.other_id}')
        self.assertEqual(mixed.status_code, 200)

    def test_empty_scope_reads_nothing(self):
        self._production_shape()
        self.assertEqual(derived.relocated_risk_groups(db.session, []), [])
        self.assertEqual(derived.candidate_finding_ids(db.session, scope=[]), [])
        self.assertEqual(len(derived.relocated_risk_groups(db.session, None)), 3)
        self.assertEqual(len(derived.relocated_risk_groups(db.session, [self.other_id])), 0)
        rows = derived.relocated_risk_groups(db.session, [self.project_id])
        self.assertEqual({(r['test_id'], r['version'], r['finding_count']) for r in rows},
                         {(self.test_ids[0], '1.61.15', 2), (self.test_ids[1], '1.83.14', 2),
                          (self.test_ids[2], '1.83.14', 2)})

    def test_view_shows_an_existing_derived_finding(self):
        """Phase 5: once they exist, the wrong findings read `relocated` and leave the first table; the derived
        findings are in the second one, for every viewer in scope, with Withdraw for an admin only."""
        self._production_shape()
        derived.create_derived_findings(db.session, settings=_On())
        page = self._rows('adm14')
        self.assertEqual(page.count('data-relocated-row'), 0)
        self.assertEqual(page.count('data-derived-row'), 3)
        self.assertEqual(page.count('data-derived-state="open"'), 3)
        self.assertEqual(page.count('data-withdraw-one'), 3)
        self.assertIn('data-withdraw-all', page)
        member = self._rows('dev14')
        self.assertEqual(member.count('data-derived-row'), 3)
        self.assertNotIn('data-withdraw-one', member)
        self.assertEqual(self._rows('out14').count('data-derived-row'), 0)

    # -- DERIVED-WITHDRAW-01: individual and selected withdrawal -------------------------------------------------------

    def _created_derived_ids(self):
        self._production_shape()
        derived.create_derived_findings(db.session, settings=_On())
        return [fid for (fid,) in db.session.query(NativeFinding.id).filter(
            NativeFinding.derived_kind == derived.DERIVED_KIND_ADVISORY).order_by(NativeFinding.id)]

    def _flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _category, message in sess.get('_flashes', [])]

    def test_withdraw_selected_changes_only_two_of_three_and_audits_each(self):
        from models.dashboard import AuditLog
        ids = self._created_derived_ids()
        self._login('adm14')
        response = self.client.post('/advisory/relocated-risk/withdraw', data={
            'scope': 'selected', 'finding_id': [str(ids[0]), str(ids[2])]})
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        for fid in ids:
            finding = db.session.get(NativeFinding, fid)
            self.assertEqual(finding.derived_kind, derived.DERIVED_KIND_ADVISORY if fid == ids[1]
                             else derived.DERIVED_KIND_WITHDRAWN)
            self.assertEqual(finding.out_of_scope, fid != ids[1])
        audits = db.session.query(AuditLog).filter_by(action='derived_finding_withdrawn').all()
        self.assertEqual({int(row.target_id) for row in audits}, {ids[0], ids[2]})
        self.assertEqual({row.user_email for row in audits}, {'adm14@example.com'})
        self.assertEqual(db.session.query(AuditLog).filter_by(action='derived_findings_withdrawn').count(), 2)
        self.assertIn('Withdrew 2 derived finding(s).', self._flashes())

    def test_selected_rejects_scanner_unknown_malformed_and_withdrawn_ids(self):
        ids = self._created_derived_ids()
        scanner = db.session.query(NativeFinding).filter(NativeFinding.derived_kind.is_(None)).first()
        scanner_id = scanner.id
        self._login('adm14')
        derived.withdraw_derived_findings(db.session, db.session.get(User, 'adm14'), finding_id=ids[2])
        response = self.client.post('/advisory/relocated-risk/withdraw', data={
            'finding_id': [str(ids[0]), str(ids[0]), str(scanner_id), '999999999', 'bad', str(ids[2]), '9' * 50]})
        self.assertEqual(response.status_code, 302)
        self.assertIn('Withdrew 1 derived finding(s); 5 could not be withdrawn.', self._flashes())
        db.session.expire_all()
        self.assertTrue(db.session.get(NativeFinding, scanner_id).active)
        self.assertIsNone(db.session.get(NativeFinding, scanner_id).derived_kind)
        self.assertEqual(db.session.get(NativeFinding, ids[1]).derived_kind, derived.DERIVED_KIND_ADVISORY)
        # An invalid individual id also refuses; it never falls back to Withdraw all.
        self.client.post('/advisory/relocated-risk/withdraw', data={'finding_id': 'bad', 'scope': 'all'})
        self.assertEqual(db.session.get(NativeFinding, ids[1]).derived_kind, derived.DERIVED_KIND_ADVISORY)

    def test_empty_selection_refused_and_non_admin_cannot_withdraw(self):
        ids = self._created_derived_ids()
        self._login('adm14')
        self.client.post('/advisory/relocated-risk/withdraw', data={'scope': 'selected'})
        self.assertIn('Choose a derived finding to withdraw.', self._flashes())
        member = self._rows('dev14')
        self.assertNotRegex(member, r'<button\b[^>]*\bdata-withdraw-selected\b')
        self.assertNotRegex(member, r'<input\b[^>]*\bdata-select-derived(?:-all)?\b')
        for role in ('user', 'sec_admin'):
            user = db.session.get(User, 'dev14')
            user.role = role
            db.session.commit()
            try:
                self._login('dev14')
                refused = self.client.post('/advisory/relocated-risk/withdraw', data={'finding_id': ids[:2]})
                self.assertEqual(refused.status_code, 403)
                page = self.client.get(f'/finding/{ids[0]}').get_data(as_text=True)
                self.assertNotIn('data-derived-withdraw', page)
            finally:
                user.role = 'user'
                db.session.commit()
        db.session.expire_all()
        self.assertTrue(all(db.session.get(NativeFinding, fid).derived_kind == derived.DERIVED_KIND_ADVISORY
                            for fid in ids))

    def test_finding_page_action_for_each_live_kind_only_and_safe_return(self):
        ids = self._created_derived_ids()
        self._login('adm14')
        for kind in derived.LIVE_KINDS:
            finding = db.session.get(NativeFinding, ids[0])
            finding.derived_kind = kind
            db.session.commit()
            page = self.client.get(f'/finding/{ids[0]}')
            self.assertEqual(page.status_code, 200)
            html = page.get_data(as_text=True)
            self.assertIn('data-derived-withdraw', html)
            self.assertIn(f'/advisory/relocated-risk?finding_id={ids[0]}#derivedFindings', html)
            self.assertIn(f'name="next" value="/finding/{ids[0]}"', html)
            table = self._rows('adm14', f'?finding_id={ids[0]}')
            confirm = re.search(r'data-confirm-message="([^"]+)"', html[html.index('data-derived-withdraw'):])[1]
            self.assertIn(f'data-confirm-message="{confirm}"', table)
        response = self.client.post('/advisory/relocated-risk/withdraw', data={
            'finding_id': ids[0], 'next': f'/finding/{ids[0]}'})
        self.assertEqual(response.location, f'/finding/{ids[0]}')
        self.assertNotIn('data-derived-withdraw', self.client.get(f'/finding/{ids[0]}').get_data(as_text=True))
        scanner_id = db.session.query(NativeFinding.id).filter(NativeFinding.derived_kind.is_(None)).first()[0]
        self.assertNotIn('data-derived-withdraw', self.client.get(f'/finding/{scanner_id}').get_data(as_text=True))
        for target in ('https://evil.example', '//evil.example', '/\\evil.example'):
            response = self.client.post('/advisory/relocated-risk/withdraw', data={
                'finding_id': 'bad', 'next': target})
            self.assertEqual(response.location, '/advisory/relocated-risk')

    def test_finding_filter_and_table_checkboxes_preserve_scope(self):
        ids = self._created_derived_ids()
        page = self._rows('adm14', f'?finding_id={ids[1]}')
        self.assertEqual(page.count('data-derived-row'), 1)
        self.assertIn(f'data-derived-id="{ids[1]}"', page)
        self.assertIn('data-select-derived-all', page)
        # A real POST form owns each checked value, including with JavaScript disabled.
        self.assertRegex(page, rf'name="finding_id" value="{ids[1]}"\s+form="withdrawSelected"')
        self.assertIn('id="withdrawSelected"', page)
        self.assertEqual(self._rows('out14', f'?finding_id={ids[1]}').count('data-derived-row'), 0)
        self.assertEqual(self._rows('adm14', f'?finding_id={ids[1]}&product_id={self.other_id}')
                         .count('data-derived-row'), 0)
        self.assertEqual(self._rows('adm14', '?finding_id=999999999').count('data-derived-row'), 0)
        self.assertEqual(self.client.get('/advisory/relocated-risk?finding_id=bad').status_code, 400)

    def test_withdraw_all_count_is_global_and_excludes_inventory(self):
        ids = self._created_derived_ids()
        db.session.get(NativeFinding, ids[1]).derived_kind = derived.DERIVED_KIND_ABSENT
        db.session.get(NativeFinding, ids[2]).derived_kind = derived.DERIVED_KIND_INVENTORY
        db.session.commit()
        # The chosen Project has no derived rows; the count and all action still span the installation.
        page = self._rows('adm14', f'?product_id={self.other_id}&finding_id={ids[0]}')
        self.assertEqual(page.count('data-derived-row'), 0)
        self.assertIn('data-withdraw-all', page)
        self.assertIn('Withdraw all 2 relocation-derived findings across every Project', unescape(page))
        self.client.post('/advisory/relocated-risk/withdraw', data={'scope': 'all', 'product_id': self.other_id})
        db.session.expire_all()
        self.assertEqual(db.session.get(NativeFinding, ids[0]).derived_kind, derived.DERIVED_KIND_WITHDRAWN)
        self.assertEqual(db.session.get(NativeFinding, ids[1]).derived_kind, derived.DERIVED_KIND_ABSENT_WITHDRAWN)
        self.assertEqual(db.session.get(NativeFinding, ids[2]).derived_kind, derived.DERIVED_KIND_INVENTORY)

    def test_dry_run_panel_links_the_view(self):
        self._login('adm14')
        page = self.client.get('/findings?preset=advisory_mismatch').get_data(as_text=True)
        self.assertIn('/advisory/relocated-risk', page)


class Migration198TestCase(unittest.TestCase):
    """Two nullable columns, metadata only; a second run (and a schema built from the model) is a no-op."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        run_migrations(self.app)

    def tearDown(self):
        db.session.remove()
        self.ctx.pop()

    def _columns(self):
        return {name: nullable for name, nullable in db.session.execute(text(
            "SELECT column_name, is_nullable FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'n_finding' "
            "AND column_name IN ('derived_kind', 'derived_from_finding_ids')"))}

    def test_recorded_and_runs_twice(self):
        from services.migration_service import _migrate_198_add_finding_derived_columns, _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertIn('198_add_finding_derived_columns', names)
        self.assertGreater(names.index('198_add_finding_derived_columns'),
                           names.index('196_widen_advisory_ecosystems_default'))
        recorded = db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                      {'n': '198_add_finding_derived_columns'}).scalar()
        self.assertEqual(recorded, 1)
        db.session.commit()
        # From scratch: drop what create_all() built, then run it twice.
        db.session.execute(text('ALTER TABLE n_finding DROP COLUMN derived_kind, DROP COLUMN derived_from_finding_ids'))
        db.session.commit()
        self.assertEqual(self._columns(), {})
        _migrate_198_add_finding_derived_columns(self.app)
        _migrate_198_add_finding_derived_columns(self.app)
        self.assertEqual(self._columns(), {'derived_kind': 'YES', 'derived_from_finding_ids': 'YES'})
        db.session.remove()


if __name__ == '__main__':
    unittest.main()
