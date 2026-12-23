"""ADV-25: kernel CVEs Trivy reports on linux-libc-dev in a container image, closed as false positives.

Plan: internal plan ADV-25 (user decision 2026-10-04: option (d), K1-K7).

- one rule (`kernel_header_fp_service.decide`) with a reason code for every refusal, used by the live pass and by the
  RETRO-01 kind `kernel_header_fp`;
- closing goes through `mark_false_positive` as the rule's system actor, with a fixed, sourced justification;
- the retroactive run applies the previewed count and undoes it; an undone closure is never closed again;
- a person's reopen is sticky; a CVE that enters KEV, or a kernel package in the same scan, reopens; turning the
  switch off reopens what was closed before it went off (K5); KEV/urgent findings get one note (K6);
- nothing changes while the switch is off and nothing is closed; the nightly step claims its day and records job_run.
"""
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

KIND = 'kernel_header_fp'
KEY = 'OS_KERNEL_HEADER_AUTO_FP_ENABLED'
IMAGE = 'registry.example/driftwood/dataquality:1.4.2 (ubuntu 24.04)'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        cls.client = cls.app.test_client()
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeProjectMember,
                                       NativeScanTool, NativeTest)
            for uid, role, locale in (('k25_admin', 'admin', None), ('k25_person', 'admin', None),
                                      ('k25_tr', 'admin', 'tr')):
                user = User(id=uid, name=uid, email=f'{uid}@test.com')
                user.role = role
                user.locale = locale
                db.session.add(user)
            portfolio = NativeProduct(name='K25Portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='k25-dataquality', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Development', product_id=project.id)
            db.session.add(env)
            trivy = NativeScanTool.query.filter_by(name='Trivy Scan').first() or NativeScanTool(name='Trivy Scan')
            grype = NativeScanTool(name='Anchore Grype')
            db.session.add_all([trivy, grype])
            db.session.flush()
            tests = {}
            for name, tool in (('image', trivy), ('other_tool', grype), ('kernel', trivy)):
                test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                db.session.add(test)
                db.session.flush()
                tests[name] = test.id
            for uid in ('k25_admin', 'k25_person', 'k25_tr'):
                db.session.add(NativeProjectMember(product_id=project.id, user_id=uid, access_level='admin'))
            db.session.commit()
            cls.tests = tests
            db.session.remove()

    def setUp(self):
        from models import db, User
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        with db.engine.begin() as conn:
            for table in ('retro_run_item', 'retro_run', 'ai_review', 'n_finding_advisory_verdict',
                          'n_false_positive_finding', 'n_false_positive', 'n_finding_lifecycle_event', 'n_note',
                          'n_finding', 'n_vuln_intel'):
                conn.execute(text(f'DELETE FROM {table}'))
            conn.execute(text("DELETE FROM system_setting WHERE key = :k"), {'k': KEY})
            conn.execute(text("DELETE FROM audit_log WHERE target_id = :k OR action LIKE 'kernel_header%'"),
                         {'k': KEY})
            conn.execute(text("DELETE FROM scheduled_job_claim WHERE job_name = 'kernel_header_auto_fp_job'"))
            conn.execute(text("DELETE FROM scheduled_job_run WHERE job_name LIKE '%kernel_header%'"))
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.admin = db.session.get(User, 'k25_admin')
        self.person = db.session.get(User, 'k25_person')
        from services import kernel_header_fp_service as rule
        from services import retro_service
        self.rule = rule
        self.retro = retro_service

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures -----------------------------------------------------------------------------------------------------

    def _finding(self, test='image', cve='CVE-2025-21700', component='linux-libc-dev', file_path=IMAGE,
                 tags=('trivy', 'os-package'), severity='Medium', risk_level='medium', **extra):
        from models.native import NativeFinding
        values = dict(test_id=self.tests[test], title=f'{component} - {cve}', severity=severity, date=date.today(),
                      active=True, false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False,
                      risk_level=risk_level, component_name=component, component_version='6.8.0-101.101',
                      file_path=file_path, cve=cve, mitigation='6.8.0-117.117', tags=list(tags))
        values.update(extra)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _kev(self, cve):
        from models.native import NativeVulnIntel
        self.db.session.add(NativeVulnIntel(cve=cve, kev_listed=True, epss_score=0.5))
        self.db.session.commit()

    def _fresh(self, finding):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding.id)

    def _is_open(self, finding):
        return self.rule._is_open(self.db.session, finding.id)

    def _switch(self, on):
        self.settings.set(KEY, 'true' if on else 'false')

    def _pass(self, ids=None):
        return self.rule.run_kernel_header_pass(self.db.session, ids, settings=self.settings)

    def _decide(self, finding):
        return self.rule.decide(self.db.session, self._fresh(finding), {})

    def _person_reopens(self, finding):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        ok, error = transition_finding_status(self.db.session, finding.id, 'false_p', False,
                                              actor=human_actor(self.person), actor_email=self.person.email,
                                              actor_name=self.person.name, reason='Not convinced.', commit=True)
        self.assertTrue(ok, error)

    def _apply(self, run):
        from models.retro import RetroRun
        self.retro.start_apply(run.id, self.admin, confirm_count=run.eligible_count)
        self.retro.execute_apply(self.app, run.id)
        self.db.session.expire_all()
        return self.db.session.get(RetroRun, run.id)


class DecideTest(_Base):

    def test_the_rules_case_is_eligible(self):
        self.assertEqual(self._decide(self._finding()), (True, None))

    def test_a_registry_with_a_port_and_a_digest_is_an_image(self):
        for target in ('registry.local:5000/team/app:1 (debian 13.1)',
                       'app@sha256:' + 'a' * 64 + ' (debian 13.1)', 'busybox (alpine 3.20.3)'):
            with self.subTest(target):
                self.assertTrue(self.rule.is_image_target(target))
        for target in ('/ (ubuntu 24.04)', './rootfs (debian 12)', 'k8s/Deployment/app', 'app:1',
                       'Python', 'requirements.txt'):
            with self.subTest(target):
                self.assertFalse(self.rule.is_image_target(target))

    def test_every_refusal_has_its_reason_code(self):
        from models.dashboard import AIReview
        from models.native import NativeFindingAdvisoryVerdict, NativeFindingLifecycleEvent
        rule = self.rule
        cases = {}
        cases[rule.REASON_NOT_OPEN] = self._finding(active=False, mitigated=_now())
        cases[rule.REASON_PACKAGE_NAME] = self._finding(component='Linux-Libc-Dev')
        cases[rule.REASON_NO_CVE] = self._finding(cve='')
        cases[rule.REASON_NOT_TRIVY] = self._finding(test='other_tool', tags=('os-package',))
        cases[rule.REASON_NOT_IMAGE] = self._finding(file_path='/ (ubuntu 24.04)')
        self._finding(test='kernel', component='linux-image-6.8.0-101-generic', cve='CVE-2025-21701')
        cases[rule.REASON_KERNEL_IN_TEST] = self._finding(test='kernel')
        self._kev('CVE-2026-31431')
        cases[rule.REASON_KEV_OR_URGENT] = self._finding(cve='CVE-2026-31431')
        urgent = self._finding(cve='CVE-2025-30000', risk_level='urgent')
        cases[rule.REASON_HUMAN_ASSESSMENT] = assessed = self._finding()
        self.db.session.add(AIReview(finding_id=assessed.id, status_type='AUTO_TRIAGE', user_email='x@test.com',
                                     verdict='flagged', human_assessment='correct'))
        cases[rule.REASON_HUMAN_ACTION] = acted = self._finding()
        self.db.session.add(NativeFindingAdvisoryVerdict(finding_id=acted.id, verdict='no_advisory_source',
                                                         human_action='disagree'))
        cases[rule.REASON_FP_WITHDRAWN] = withdrawn = self._finding()
        self.db.session.add(NativeFindingLifecycleEvent(finding_id=withdrawn.id, event_type='reopened',
                                                        old_state='false_positive', new_state='active',
                                                        actor_email='someone@test.com', created_at=_now()))
        self.db.session.commit()
        for reason, finding in cases.items():
            with self.subTest(reason):
                self.assertEqual(self._decide(finding), (False, reason))
        self.assertEqual(self._decide(urgent), (False, rule.REASON_KEV_OR_URGENT))
        self.assertEqual(self.rule.decide(self.db.session, None), (False, rule.REASON_GONE))

        # The preview counts the same reasons (an open finding only: the candidates are robust-active).
        eligible = self._finding()
        run = self.retro.preview(KIND, self.admin)
        reasons = json.loads(run.reasons_json)
        expected = {code: 1 for code in cases if code != rule.REASON_NOT_OPEN}
        expected[rule.REASON_KEV_OR_URGENT] = 2
        self.assertEqual(reasons, expected)
        self.assertEqual(run.eligible_count, 1)
        self.assertEqual([row['id'] for row in json.loads(run.sample_json)], [eligible.id])
        self.assertTrue(self._is_open(eligible), 'a preview changes nothing')

    def test_an_unreadable_intel_lookup_closes_nothing(self):
        finding = self._finding()
        with patch('services.threat_intel_service._lookup_intel_row', return_value=(None, True)):
            self.assertEqual(self._decide(finding), (False, self.rule.REASON_INTEL_UNAVAILABLE))

    def test_the_preview_says_how_many_of_each_severity_it_closes(self):
        self._finding(severity='Critical')
        self._finding(severity='Critical')
        self._finding(severity='High')
        run = self.retro.preview(KIND, self.admin)
        kind = self.retro.get_kind(KIND)
        self.assertEqual(json.loads(run.metrics_json), {'by_severity': {'Critical': 2, 'High': 1}})
        with self.app.test_request_context('/'):
            self.assertEqual(kind.metric_lines(json.loads(run.metrics_json)), ['By severity: Critical: 2, High: 1'])


class RetroRunTest(_Base):

    def test_apply_closes_with_the_justification_and_undo_reopens_for_good(self):
        from models.dashboard import AuditLog
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeFindingLifecycleEvent,
                                   NativeNote)
        finding = self._finding()
        run = self.retro.preview(KIND, self.admin)
        self.assertEqual(run.eligible_count, 1)
        run = self._apply(run)
        self.assertEqual((run.applied_count, run.skipped_count, run.failed_count), (1, 0, 0))
        closed = self._fresh(finding)
        self.assertTrue(closed.false_p)
        self.assertFalse(closed.active)

        bundle = (self.db.session.query(NativeFalsePositive)
                  .join(NativeFalsePositiveFinding, NativeFalsePositiveFinding.false_positive_id == NativeFalsePositive.id)
                  .filter(NativeFalsePositiveFinding.finding_id == finding.id).one())
        self.assertEqual(bundle.name, f'{self.rule.FP_NAME_PREFIX}, finding #{finding.id}')
        self.assertEqual(bundle.justification, f'{self.rule.NOTE_PREFIX}: {self.rule.JUSTIFICATION}')
        self.assertEqual(bundle.created_by.email, self.rule.SYSTEM_ACTOR_EMAIL)
        event = (self.db.session.query(NativeFindingLifecycleEvent)
                 .filter_by(finding_id=finding.id, event_type='false_positive').one())
        self.assertEqual((event.actor_email, event.decision_ref), (self.rule.SYSTEM_ACTOR_EMAIL, f'fp:{bundle.id}'))
        note = self.db.session.query(NativeNote).filter_by(finding_id=finding.id).one()
        self.assertIn('linux-libc-dev', note.entry)
        audit = self.db.session.query(AuditLog).filter_by(action='kernel_header_auto_fp').one()
        self.assertEqual((audit.target_id, audit.user_name, audit.actor_type),
                         (str(finding.id), self.rule.SYSTEM_ACTOR_NAME, 'system'))
        self.assertIn(f'retroactive run #{run.id}', audit.detail)
        self.assertIn(self.admin.email, audit.detail)
        self.assertEqual(set(self.rule.rule_closures(self.db.session)), {finding.id})

        self.retro.start_undo(run.id, self.admin)
        self.retro.execute_undo(self.app, run.id)
        self.assertTrue(self._is_open(finding), 'undo puts the finding back among the open ones')
        self.assertEqual(self.rule.rule_closures(self.db.session), {})
        self.assertEqual(self._decide(finding), (False, self.rule.REASON_RUN_UNDONE))

        # With the switch on, the nightly pass does not close it again.
        self._switch(True)
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['refused']), (0, {self.rule.REASON_RUN_UNDONE: 1}))
        self.assertTrue(self._is_open(finding))

    def test_undo_skips_a_finding_a_person_reopened_since(self):
        finding = self._finding()
        run = self._apply(self.retro.preview(KIND, self.admin))
        self._person_reopens(finding)
        self.retro.start_undo(run.id, self.admin)
        self.retro.execute_undo(self.app, run.id)
        self.db.session.expire_all()
        self.assertEqual(self.retro.get_kind(KIND).key, KIND)
        from models.retro import RetroRun
        run = self.db.session.get(RetroRun, run.id)
        self.assertEqual((run.undone_count, run.undo_skipped_count), (0, 1))

    def test_the_retroactive_run_works_with_the_switch_off_and_its_closures_stay(self):
        finding = self._finding()
        self._apply(self.retro.preview(KIND, self.admin))
        self.assertFalse(self.rule.rule_enabled(self.settings))
        stats = self._pass()
        self.assertEqual(stats['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)


class LivePassTest(_Base):

    def test_nothing_changes_while_the_switch_is_off(self):
        finding = self._finding()
        self._kev('CVE-2026-31431')
        kev = self._finding(cve='CVE-2026-31431')
        self.assertFalse(self.rule.pass_needed(self.db.session, self.settings))
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['noted'], stats['reopened']), (0, 0, {}))
        self.assertTrue(self._is_open(finding))
        self.assertFalse(self.rule.has_kev_note(self.db.session, kev.id))

    def test_the_live_pass_closes_and_notes_a_kev_finding_once(self):
        from models.native import NativeNote
        self._switch(True)
        finding = self._finding()
        self._kev('CVE-2026-31431')
        kev = self._finding(cve='CVE-2026-31431', severity='High')
        stats = self._pass()
        self.assertEqual((stats['closed'], stats['noted']), (1, 1))
        self.assertTrue(self._fresh(finding).false_p)
        self.assertTrue(self._is_open(kev), 'KEV stays open')
        self._pass()
        notes = self.db.session.query(NativeNote).filter_by(finding_id=kev.id).all()
        self.assertEqual(len(notes), 1, 'one note, however many passes')
        self.assertTrue(notes[0].entry.startswith(self.rule.KEV_NOTE_MARKER))
        self.assertIn('host', notes[0].entry)
        self.assertIn('AF_ALG', notes[0].entry)
        self.assertFalse(self._fresh(kev).under_review, 'the note changes no status')

    def test_a_person_who_reopens_it_keeps_it_open(self):
        self._switch(True)
        finding = self._finding()
        self._pass()
        self.assertTrue(self._fresh(finding).false_p)
        self._person_reopens(finding)
        stats = self._pass()
        self.assertEqual(stats['refused'], {self.rule.REASON_FP_WITHDRAWN: 1})
        self.assertTrue(self._is_open(finding))

    def test_a_cve_that_enters_kev_later_reopens(self):
        from models.native import NativeFindingLifecycleEvent
        self._switch(True)
        finding = self._finding(cve='CVE-2026-31431')
        self._pass()
        self.assertTrue(self._fresh(finding).false_p)
        self._kev('CVE-2026-31431')
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_KEV_OR_URGENT: 1})
        self.assertEqual(stats['noted'], 1, 'reopened, then noted in the same pass')
        self.assertTrue(self._is_open(finding))
        event = (self.db.session.query(NativeFindingLifecycleEvent)
                 .filter_by(finding_id=finding.id, event_type='reopened').one())
        self.assertEqual(event.actor_email, self.rule.SYSTEM_ACTOR_EMAIL)
        self.assertIn('KEV', event.reason)
        self.assertEqual(self.rule.rule_closures(self.db.session), {})

    def test_a_kev_cve_reopens_even_with_the_switch_off(self):
        finding = self._finding(cve='CVE-2026-31431')
        self._apply(self.retro.preview(KIND, self.admin))
        self._kev('CVE-2026-31431')
        self.assertTrue(self.rule.pass_needed(self.db.session, self.settings))
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_KEV_OR_URGENT: 1})
        self.assertTrue(self._is_open(finding))

    def test_a_kernel_package_that_appears_in_the_scan_reopens(self):
        self._switch(True)
        finding = self._finding(test='kernel')
        self._pass()
        self.assertTrue(self._fresh(finding).false_p)
        self._finding(test='kernel', component='linux-modules-6.8.0-101-generic', cve='CVE-2025-21702')
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_KERNEL_IN_TEST: 1})
        self.assertTrue(self._is_open(finding))

    def test_turning_the_switch_off_reopens_what_it_closed(self):
        self._switch(True)
        finding = self._finding()
        self._pass()
        self.assertTrue(self._fresh(finding).false_p)
        self._switch(False)
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_SWITCHED_OFF: 1})
        self.assertEqual(stats['closed'], 0)
        self.assertTrue(self._is_open(finding))
        # Not sticky: the rule's own reopening is not a person's decision.
        self.assertEqual(self._decide(finding), (True, None))

    def test_a_reset_to_the_default_counts_as_turning_it_off(self):
        from services import setting_registry
        from utils.audit import human_actor
        self._switch(True)
        finding = self._finding()
        self._pass()
        self.assertTrue(setting_registry.reset(KEY, 'admin', actor=human_actor(self.admin)))
        stats = self._pass()
        self.assertEqual(stats['reopened'], {self.rule.REOPEN_SWITCHED_OFF: 1})
        self.assertTrue(self._is_open(finding))

    def test_closures_made_after_the_switch_went_off_stay(self):
        self._switch(True)
        self._switch(False)
        finding = self._finding()
        self._apply(self.retro.preview(KIND, self.admin))
        stats = self._pass()
        self.assertEqual(stats['reopened'], {})
        self.assertTrue(self._fresh(finding).false_p)

    def test_the_justification_names_its_sources(self):
        for source in ('packages.debian.org/trixie/linux-libc-dev', 'packages.ubuntu.com/noble/linux-libc-dev',
                       'aquasecurity/trivy/discussions/6562', 'aquasecurity/trivy/issues/9292',
                       'anchore/grype/pull/1787'):
            self.assertIn(source, self.rule.JUSTIFICATION)
        self.assertIn("host's kernel", self.rule.JUSTIFICATION)

    def test_an_import_starts_no_thread_while_there_is_nothing_to_do(self):
        finding = self._finding()
        with patch('threading.Thread') as thread:
            self.rule.trigger_kernel_header_check(self.app, [finding.id])
        thread.assert_not_called()
        self._switch(True)
        with patch('threading.Thread') as thread:
            self.rule.trigger_kernel_header_check(self.app, [finding.id])
        thread.assert_called_once()

    def test_the_post_import_pass_is_limited_to_the_imported_findings(self):
        self._switch(True)
        imported, other = self._finding(), self._finding(cve='CVE-2025-21703')
        stats = self._pass([imported.id])
        self.assertEqual(stats['closed'], 1)
        self.assertTrue(self._fresh(imported).false_p)
        self.assertTrue(self._is_open(other))


class SweepTest(_Base):

    def _runs(self):
        from models import ScheduledJobRun
        return self.db.session.query(ScheduledJobRun).filter_by(job_name='kernel_header_auto_fp').all()

    def _claim(self):
        from models.dashboard import ScheduledJobClaim
        return self.db.session.query(ScheduledJobClaim).filter_by(job_name='kernel_header_auto_fp_job').first()

    def test_the_sweep_claims_its_day_once_and_records_a_run(self):
        self._switch(True)
        finding = self._finding()
        first = self.rule.run_kernel_header_sweep(self.app)
        second = self.rule.run_kernel_header_sweep(self.app)
        self.assertEqual(first['closed'], 1)
        self.assertIsNone(second, "a second worker loses today's claim")
        self.db.session.expire_all()
        self.assertTrue(self._fresh(finding).false_p)
        runs = self._runs()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].status, 'success')
        self.assertEqual(self._claim().last_run_date, datetime.now(timezone.utc).date())

    def test_the_sweep_does_nothing_while_off_and_nothing_is_closed(self):
        self._finding()
        self.assertIsNone(self.rule.run_kernel_header_sweep(self.app))
        self.assertEqual(self._runs(), [])
        self.assertIsNone(self._claim(), 'no claim taken on a day with nothing to do')

    def test_the_step_runs_in_the_chain_after_the_advisory_steps(self):
        from services import intel_chain_service as chain
        steps = chain.INTEL_CHAIN_STEPS
        # ADV-29's cross-ecosystem step sits between the advisory steps and this one (it reads the same sweeps' rows).
        self.assertLess(steps.index('advisory_intel_fetch'), steps.index('kernel_header_auto_fp'))
        self.assertEqual(steps.index('kernel_header_auto_fp'), steps.index('cross_ecosystem_auto_fp') + 1)
        with patch('services.kernel_header_fp_service.run_kernel_header_sweep') as sweep:
            chain.run_kernel_header_auto_fp(self.app)
        sweep.assert_called_once_with(self.app)

    def test_job_health_knows_the_job(self):
        from services import job_health_service as health
        from services import schedule
        self.assertIn('kernel_header_auto_fp', health.KNOWN_DAILY_JOBS)
        self.assertIn('kernel_header_auto_fp', health.CONDITIONAL_JOBS)
        self.assertIn('kernel_header_auto_fp', schedule.TIMETABLE['intel_chain_job'].runs)


class SettingAndPageTest(_Base):

    def test_the_switch_is_registered_off_admin_only_and_confirmed(self):
        from services import setting_registry as registry
        spec = registry.spec_for(KEY)
        self.assertEqual((spec.default, spec.edit_role, spec.confirm, spec.group),
                         (False, 'admin', True, registry.ADVISORY_CONTENT_PAGE))
        keys = [s.key for s in registry.specs_in(registry.ADVISORY_CONTENT_PAGE)]
        # Below ADV-13's switch; ADV-14's derived-findings switch may sit between them (0.8.2 train).
        self.assertGreater(keys.index(KEY), keys.index('ADV_CONTENT_AUTO_DISMISS_ENABLED'))

    def test_the_confirmation_names_the_numbers(self):
        with self.app.test_request_context('/'):
            self.assertIn('not known', self.rule.switch_confirmation('true'))
            self._finding()
            self._finding(cve='CVE-2025-21703')
            self.retro.preview(KIND, self.admin)
            self.assertIn('found 2 open findings', self.rule.switch_confirmation('true'))
            self.assertIn('0 findings', self.rule.switch_confirmation('false'))

    def _page(self, finding, user_id):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user_id
            sess['_fresh'] = True
        resp = self.client.get(f'/finding/{finding.id}')
        self.assertEqual(resp.status_code, 200)
        return resp.data.decode('utf-8')

    def test_the_finding_page_shows_the_rules_justification(self):
        finding = self._finding()
        self._apply(self.retro.preview(KIND, self.admin))
        html = self._page(finding, 'k25_admin')
        self.assertIn('data-kernel-header-rule', html)
        self.assertIn('data-kernel-header-justification', html)
        self.assertIn('aquasecurity/trivy/issues/9292', html)
        other = self._finding(cve='CVE-2025-21703', active=False, false_p=True)
        self.assertNotIn('data-kernel-header-rule', self._page(other, 'k25_admin'))

    def test_the_new_text_is_turkish_for_a_turkish_user(self):
        finding = self._finding()
        self._apply(self.retro.preview(KIND, self.admin))
        html = self._page(finding, 'k25_tr')
        self.assertIn('data-kernel-header-rule', html)
        self.assertNotIn('Marked false positive by the rule for kernel CVEs', html)
        self.assertNotIn('Why: the full justification and its sources', html)

    def test_every_new_label_has_turkish(self):
        from flask_babel import force_locale
        from services import retro_kernel_header_fp as kind_module
        from services import setting_registry as registry
        from services.whats_new import ENTRIES
        spec = registry.spec_for(KEY)
        entry = next(e for e in ENTRIES if e.link_endpoint == 'config_retro.index' and e.version == '0.8.2')
        kind = kind_module.KernelHeaderFpKind()
        texts = [spec.label, spec.help, spec.warning, entry.title, entry.body, kind.title(), kind.live_mode(),
                 *kind_module.REASON_LABELS.values()]
        with self.app.test_request_context('/'):
            english = [str(t) for t in texts]
            with force_locale('tr'):
                turkish = [str(t) for t in texts]
                self.assertNotEqual(self.rule.switch_confirmation('false'),
                                    '0 findings this rule marked false positive will be reopened by the next '
                                    'nightly run.')
                self.assertNotIn('By severity', kind.metric_lines({'by_severity': {'High': 1}})[0])
        for en, tr in zip(english, turkish):
            with self.subTest(en):
                self.assertNotEqual(en, tr)


if __name__ == '__main__':
    unittest.main()
