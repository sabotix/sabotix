"""ADV-14 phase 5: creating derived findings for real, their lifecycle, withdrawing them, and migration 199.

The fixture is phase 3's production shape in small (one CVE; litellm at 1.61.15, 1.83.14, 1.83.14 in three scans of
three environments; the scanner's findings of the CVE on litellm-enterprise and litellm-proxy-extras in each scan).

- the three creating paths share `open_target` and the partial unique index: a row the index refuses is reused;
- with derived findings, the wrong findings read `relocated` and ADV-13's dry run moves from `risk_untracked` to
  `would_close` (closing them still needs ADV-13's own switch);
- the lifecycle reads the scan stream: an upgrade closes, the version back reopens the same row, an advisory range
  that no longer covers the version closes, the scanner reporting the CVE on the package itself leaves one open row,
  and the wrong findings closing closes nothing;
- the nightly job claims its day once, runs between the verdict and content sweeps, does nothing while off and has
  nothing of its own, and with the switch off still runs the lifecycle and creates nothing;
- Withdraw (admin, CSRF, audit) is the RETRO undo too; RETRO apply opens them while the switch is on;
- v2 and v3 refuse the derived stream; the ADV-05 export says "tracked"; a second import of the same Dependency-Check
  report leaves the derived finding and the wrong findings alone.
"""
import io
import json
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from app import create_app
from models import db, User
from models.native import (
    NativeAdvisoryIntel, NativeAppUser, NativeEnvironment, NativeFinding, NativeFindingAdvisoryVerdict, NativeNote,
    NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
from services import derived_finding_service as derived
from services.advisory_verdict_service import recompute_advisory_verdicts
from services.migration_service import run_migrations
from tests import pg_support

CVE = 'CVE-2026-12773'
OTHER_CVE = 'CVE-2026-40001'
GHSA = 'GHSA-4jcj-7x88-m979'

_CLEANUP = ('n_scan_component', 'n_note', 'n_finding_advisory_verdict', 'n_false_positive_finding', 'n_false_positive',
            'n_lifecycle_outbox', 'n_finding_lifecycle_event', 'n_finding_observation', 'n_no_fix_auto_ra',
            'n_review_case', 'n_risk_acceptance_finding', 'finding_classification', 'issue_link', 'ai_review_job',
            'ai_review', 'retro_run_item', 'retro_run', 'n_finding', 'n_advisory_intel', 'n_vuln_intel',
            'scheduled_job_claim', 'scheduled_job_run', 'audit_log')


class _Settings:
    """Settings with the given keys switched on."""
    def __init__(self, *keys):
        self.keys = set(keys)

    def get(self, key, default=None):
        return 'true' if key in self.keys else default


ON = _Settings(derived.SETTING_KEY)


class Phase5TestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        cls.app.config['WTF_CSRF_ENABLED'] = False
        with cls.app.app_context():
            run_migrations(cls.app)
            for uid, role in (('adm5', 'admin'), ('sec5', 'sec_admin')):
                user = User(id=uid, name=uid, email=f'{uid}@example.com')
                user.role = role
                db.session.add(user)
                db.session.flush()
                db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
            portfolio = NativeProduct(name='fabrikam-p5')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name='fabrikam-backend-p5', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            envs = [NativeEnvironment(name=name, product_id=project.id)
                    for name in ('Tag Release', 'Branch main', 'Nightly')]
            tool = NativeScanTool(name='Dependency Check P5')
            db.session.add_all(envs + [tool])
            db.session.flush()
            tests = [NativeTest(title='SCA', environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
                     for env in envs]
            db.session.add_all(tests)
            db.session.commit()
            cls.portfolio_name, cls.project_name = portfolio.name, project.name
            cls.project_id = project.id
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
        db.session.execute(text('DELETE FROM n_test WHERE NOT (id = ANY(:keep))'), {'keep': list(self.test_ids)})
        db.session.execute(text("DELETE FROM n_scan_tool WHERE name = :n"), {'n': derived.DERIVED_TOOL_NAME})
        db.session.execute(text("DELETE FROM system_setting WHERE key = :k"), {'k': derived.SETTING_KEY})
        db.session.commit()
        db.session.remove()
        self.ctx.pop()

    # -- fixture ------------------------------------------------------------------------------------------------------

    def _login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def _finding(self, test_id, name, version, cve, *, severity='High'):
        f = NativeFinding(
            title=f'{name}:{version} - {cve}', severity=severity, active=True, mitigated=None, false_p=False,
            duplicate=False, out_of_scope=False, risk_accepted=False, component_name=name, component_version=version,
            cve=cve, file_path='requirements.txt', test_id=test_id, date=date.today(),
            tags=['sca', 'ecosystem:pypi'], unique_id_from_tool=f'requirements.txt|{name}|{version}|{cve}')
        db.session.add(f)
        db.session.flush()
        return f

    def _advisory(self, *, fixed='1.84.0', vulnerable='<1.84.0'):
        row = db.session.query(NativeAdvisoryIntel).filter_by(advisory_id=GHSA).first()
        if row is None:
            row = NativeAdvisoryIntel(advisory_id=GHSA, cve=CVE, ecosystem='pypi', package_name='litellm',
                                      source='osv', advisory_url=f'https://github.com/advisories/{GHSA}')
            db.session.add(row)
        row.first_patched_version, row.vulnerable_version_range = fixed, vulnerable
        row.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.flush()
        return row

    def _production_shape(self):
        """Returns (wrong findings, the litellm findings per scan)."""
        wrong, real = [], []
        for test_id, version in zip(self.test_ids, ('1.61.15', '1.83.14', '1.83.14')):
            real.append(self._finding(test_id, 'litellm', version, OTHER_CVE))
            wrong.append(self._finding(test_id, 'litellm-enterprise', '0.1.7', CVE))
            wrong.append(self._finding(test_id, 'litellm-proxy-extras', '0.4.26', CVE, severity='Critical'))
        self._advisory()
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        return wrong, real

    def _derived(self, env_index=None):
        query = (db.session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
                 .filter(NativeFinding.derived_kind.in_(derived.DERIVED_KINDS)))
        if env_index is not None:
            query = query.filter(NativeTest.environment_id == self.env_ids[env_index])
        return query.order_by(NativeFinding.id).all()

    def _states(self, findings):
        return {v.finding_id: v.named_package_status['state'] for v in db.session.query(NativeFindingAdvisoryVerdict)
                .filter(NativeFindingAdvisoryVerdict.finding_id.in_([f.id for f in findings]))}

    def _switch_on(self):
        from services.settings_service import SettingsService
        SettingsService().set(derived.SETTING_KEY, 'true')
        db.session.commit()

    def _inventory(self, env_index, packages, *, stale=False):
        from services.scan_component_service import store_scan_components
        test = NativeTest(title='Inventory', environment_id=self.env_ids[env_index], scan_tool_id=self.tool_id,
                          scan_date=date.today() - timedelta(days=100) if stale else date.today())
        db.session.add(test)
        db.session.flush()
        self.assertEqual(store_scan_components(db.session, test.id, 1,
                         [('pypi', '', name, version) for name, version in packages]), len(packages))
        db.session.commit()
        return test

    def test_A1_silence_without_inventory_keeps_risk_and_card_shows_unknown(self):
        from services.derived_finding_view_service import finding_card
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        decision, detail = derived.lifecycle_decision(db.session, target)
        self.assertEqual((decision, detail.get('why')), (derived.LIFECYCLE_KEEP, 'presence_unknown'))
        self.assertEqual(derived.lifecycle_pass(db.session)['mitigated'], 0)
        card = finding_card(db.session, target)
        self.assertTrue(card['presence_unknown'])
        from flask import render_template
        with self.app.test_request_context():
            html = render_template('partials/derived_finding_card.html', card=card, finding=target,
                                   can_withdraw_derived=False)
        self.assertIn('data-derived-presence-unknown', html)
        self.assertIn('Current package presence could not be confirmed.', html)
        self.assertTrue(target.active)

    def test_A3_stale_inventory_is_unknown_but_fresh_absence_closes(self):
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        self._inventory(0, [('other-package', '1.0')], stale=True)
        self.assertEqual(derived.lifecycle_decision(db.session, target)[1]['why'], 'presence_unknown')
        self.assertEqual(derived.lifecycle_pass(db.session)['mitigated'], 0)
        self._inventory(0, [('other-package', '1.0')])
        self.assertEqual(derived.lifecycle_pass(db.session)['mitigated'], 1)

    def test_A4_inventory_reopens_an_old_package_gone_closure_on_the_same_row(self):
        from services.finding_state_service import transition_finding_status
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        ok, error = transition_finding_status(db.session, target.id, 'active', False, actor=derived._actor(),
                    actor_email=derived.SYSTEM_ACTOR_EMAIL, actor_name=derived.SYSTEM_ACTOR_NAME,
                    reason='The package left the scan.')
        self.assertTrue(ok, error)
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)
        self._inventory(0, [('litellm', target.component_version)])
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 1)
        self.assertEqual(len(self._derived()), 3)
        self.assertTrue(target.active)

    def test_A5_opening_gate_accepts_unknown_but_rejects_a_replacement_version(self):
        _wrong, real = self._production_shape()
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        real[1].active, real[1].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        self._finding(self.test_ids[1], 'litellm', '1.84.0', OTHER_CVE)
        db.session.commit()
        # The stored pointers still name the formerly observed affected versions.
        result = derived.create_derived_findings(db.session, settings=ON)
        self.assertEqual(result['created'], 2)
        self.assertEqual(len(self._derived(0)), 1)
        self.assertEqual(len(self._derived(1)), 0)

    def _inventory_tracking_content_closure(self):
        from services import inventory_match_service as inv, advisory_content_service as acs
        self._finding(self.test_ids[0], 'litellm', '1.61.15', OTHER_CVE)
        wrong = self._finding(self.test_ids[0], 'litellm-enterprise', '0.1.7', CVE)
        self._advisory()
        self._inventory(0, [('litellm', '1.61.15')])
        result = inv.create_findings(db.session, settings=_Settings(inv.SETTING_KEY))
        self.assertEqual(result['created'], 1)
        recompute_advisory_verdicts(session=db.session)
        verdict = db.session.get(NativeFindingAdvisoryVerdict, wrong.id)
        verdict.content_result = 'absent'
        db.session.commit()
        self.assertEqual(acs.apply_content_dismissals(db.session,
                         settings=_Settings('ADV_CONTENT_AUTO_DISMISS_ENABLED'))['dismissed'], 1)
        return wrong, self._derived(0)[0]

    def test_B1_inventory_withdrawal_reopens_its_dependent_closure_as_system(self):
        from models.dashboard import AuditLog
        from services import advisory_content_service as acs
        wrong, target = self._inventory_tracking_content_closure()
        result = derived.withdraw_derived_findings(db.session, db.session.get(User, 'adm5'), finding_id=target.id)
        self.assertEqual(result['withdrawn'], 1)
        self.assertTrue(wrong.active)
        self.assertFalse(wrong.false_p)
        self.assertEqual(db.session.get(NativeFindingAdvisoryVerdict, wrong.id).auto_action, acs.AUTO_REOPENED)
        audit = db.session.query(AuditLog).filter_by(action='derived_withdrawal_reopened',
                                                   target_id=str(wrong.id)).one()
        self.assertEqual(audit.user_email, derived.SYSTEM_ACTOR_EMAIL)
        self.assertTrue(acs.untracked_advisory_risk(db.session, wrong,
                        db.session.get(NativeFindingAdvisoryVerdict, wrong.id)))

    def test_B2_another_tracking_finding_keeps_the_content_closure_closed(self):
        wrong, target = self._inventory_tracking_content_closure()
        other_test = derived.derived_test(db.session, self.env_ids[1])
        other = NativeFinding(test_id=other_test.id, title='Other tracker', severity='High', active=True,
                              component_name='litellm', component_version='1.61.15', cve=CVE,
                              derived_kind=derived.DERIVED_KIND_ADVISORY, tags=['derived', 'sca', 'ecosystem:pypi'])
        db.session.add(other)
        db.session.commit()
        derived.withdraw_derived_findings(db.session, db.session.get(User, 'adm5'), finding_id=target.id)
        self.assertTrue(wrong.false_p)
        self.assertFalse(wrong.active)

    def _duplicate_then_scanner_closed(self, *, inventory=True, manual=False):
        from services.finding_state_service import transition_finding_status
        self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        scanner = self._finding(self.test_ids[0], 'litellm', target.component_version, CVE)
        db.session.commit()
        self.assertEqual(derived.lifecycle_pass(db.session)['duplicate'], 1)
        if manual:
            from utils.audit import human_actor
            person = db.session.get(User, 'adm5')
            ok, error = transition_finding_status(db.session, scanner.id, 'active', False, actor=human_actor(person),
                        actor_email=person.email, actor_name=person.name)
            self.assertTrue(ok, error)
        else:
            scanner.active, scanner.mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
            db.session.commit()
        if inventory:
            self._inventory(0, [('litellm', target.component_version)])
        return target, scanner

    def test_C1_duplicate_reopens_with_inventory_on_same_row_and_drops_link(self):
        from models.dashboard import AuditLog
        target, scanner = self._duplicate_then_scanner_closed()
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 1)
        self.assertFalse(target.duplicate)
        self.assertIsNone(target.duplicate_of_id)
        self.assertIsNone(target.duplicate_detected_at)
        self.assertTrue(target.active)
        self.assertEqual(len(self._derived()), 3)
        note = db.session.query(NativeNote).filter_by(finding_id=target.id).order_by(NativeNote.id.desc()).first()
        self.assertIn(f'The scanner closed finding #{scanner.id}', note.entry)
        self.assertEqual(db.session.query(AuditLog).filter_by(action='status_change',
                         target_id=str(target.id), user_email=derived.SYSTEM_ACTOR_EMAIL).count(), 2)

    def test_C2_stream_presence_without_inventory_never_reopens_duplicate(self):
        target, _ = self._duplicate_then_scanner_closed(inventory=False)
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)
        self.assertTrue(target.duplicate)

    def test_C3_manual_scanner_closure_is_not_overridden(self):
        target, _ = self._duplicate_then_scanner_closed(manual=True)
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)
        self.assertTrue(target.duplicate)

    def test_C4_person_reopened_then_closed_the_derived_finding_is_not_overridden(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        target, _ = self._duplicate_then_scanner_closed()
        person = db.session.get(User, 'adm5')
        for status, value in [('duplicate', False), ('active', False)]:
            ok, error = transition_finding_status(db.session, target.id, status, value, actor=human_actor(person),
                        actor_email=person.email, actor_name=person.name)
            self.assertTrue(ok, error)
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)
        self.assertFalse(target.active)

    # -- the 234-shaped fixture: relocated, and ADV-13's dry run ------------------------------------------------------

    def test_wrong_findings_flip_to_relocated_and_adv13_would_close(self):
        from services import advisory_content_service as acs
        wrong, _real = self._production_shape()
        self.assertEqual(set(self._states(wrong).values()), {'affected_untracked'})
        db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.verdict == 'mismatch').update({'content_result': 'absent'})
        db.session.commit()
        before = acs.dry_run_summary(db.session)
        self.assertEqual((before['would_close'], before['left_to_people']), (0, {'risk_untracked': 6}))
        result = derived.create_derived_findings(db.session, settings=ON)
        self.assertEqual(result['created'], 3)
        states = self._states(wrong)
        self.assertEqual(set(states.values()), {'relocated'})
        verdict = db.session.get(NativeFindingAdvisoryVerdict, wrong[0].id)
        self.assertEqual(verdict.relocated_to_finding_ids, [self._derived(0)[0].id])
        after = acs.dry_run_summary(db.session)
        self.assertEqual((after['would_close'], after['left_to_people']), (6, {}))
        # ADV-13 closes nothing on its own: its switch is off.
        self.assertTrue(acs.apply_content_dismissals(db.session).get('disabled'))
        self.assertEqual(db.session.query(NativeFinding).filter(NativeFinding.false_p.is_(True)).count(), 0)

    def test_a_derived_finding_of_another_version_does_not_relocate(self):
        """K3: the derived finding tracks a version this scan holds, not the package."""
        wrong, _real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        extra = NativeTest(title='SCA other', environment_id=self.env_ids[0], scan_tool_id=self.tool_id,
                           scan_date=date.today())
        db.session.add(extra)
        db.session.flush()
        self._finding(extra.id, 'litellm', '1.70.0', OTHER_CVE)
        other_wrong = self._finding(extra.id, 'litellm-enterprise', '0.1.9', CVE)
        db.session.commit()
        recompute_advisory_verdicts(session=db.session, finding_ids=[other_wrong.id])
        self.assertEqual(self._states([other_wrong]), {other_wrong.id: 'affected_untracked'})

    # -- one row per uid, whichever path ------------------------------------------------------------------------------

    def test_the_index_refuses_a_second_row_and_open_target_reuses_it(self):
        from sqlalchemy.exc import IntegrityError
        self._production_shape()
        target = next(t for t in derived.evaluate(db.session)['targets'].values()
                      if t['environment_id'] == self.env_ids[0])
        derived.create_derived_findings(db.session, settings=ON)
        first = self._derived(0)[0]
        twin = NativeFinding(test_id=first.test_id, title='twin', severity='High',
                             unique_id_from_tool=first.unique_id_from_tool, derived_kind=derived.DERIVED_KIND_ADVISORY)
        db.session.add(twin)
        with self.assertRaises(IntegrityError):
            db.session.flush()
        db.session.rollback()
        # A writer that missed the existing row (no lock) gets the unique violation and reuses the row.
        existing = derived._derived_in_test(db.session, first.test_id, first.unique_id_from_tool)
        with mock.patch.object(derived, '_derived_in_test', side_effect=[None, existing]):
            row, created, entry = derived.open_target(db.session, target)
        self.assertEqual((row.id, created, entry), (first.id, False, None))
        db.session.commit()
        self.assertEqual(len(self._derived()), 3)

    # -- the lifecycle -----------------------------------------------------------------------------------------------

    def test_upgrade_closes_with_a_note_and_the_version_back_reopens_the_same_row(self):
        from models.dashboard import AuditLog
        wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        # The next import of env 0's stream has litellm 1.84.0: it closed 1.61.15 (mitigated by the import).
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        self._finding(self.test_ids[0], 'litellm', '1.84.0', 'CVE-2026-40002')
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual((stats['mitigated'], stats['kept'], stats['failed']), (1, 2, 0))
        db.session.refresh(target)
        self.assertFalse(target.active)
        self.assertIsNotNone(target.mitigated)
        note = db.session.query(NativeNote).filter_by(finding_id=target.id).one()
        self.assertIn('litellm 1.84.0', note.entry)
        audit = db.session.query(AuditLog).filter_by(action='status_change', target_id=str(target.id)).one()
        self.assertEqual(audit.user_email, derived.SYSTEM_ACTOR_EMAIL)
        # Its wrong findings now read decided elsewhere (the verdicts follow at the nightly job's refresh).
        derived.refresh_verdicts(db.session, stats['wrong_findings'])
        self.assertEqual(set(self._states(wrong[:2]).values()), {'decided_elsewhere'})
        # The version comes back: the same row reopens, no second row.
        real[0].active, real[0].mitigated = True, None
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual(stats['reopened'], 1)
        db.session.refresh(target)
        self.assertTrue(target.active)
        self.assertIsNone(target.mitigated)
        self.assertEqual(len(self._derived()), 3)

    def test_a_fresh_inventory_proving_the_package_absent_closes(self):
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        real[1].active, real[1].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        self._inventory(1, [('other-package', '1.0')])
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual(stats['mitigated'], 1)
        note = db.session.query(NativeNote).filter_by(finding_id=self._derived(1)[0].id).one()
        self.assertIn('The component inventory no longer lists the package', note.entry)

    def test_a_person_closing_the_real_package_finding_keeps_it(self):
        """A finding a person closed (false positive) still says the package is in the scan."""
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        real[0].false_p, real[0].active = True, False
        db.session.commit()
        self.assertEqual(derived.lifecycle_pass(db.session)['mitigated'], 0)

    def test_an_advisory_range_that_no_longer_covers_the_version_closes(self):
        self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        self._advisory(fixed='1.50.0', vulnerable='<1.50.0')
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual(stats['mitigated'], 3)
        # Stale advisory data decides nothing: a fresh range back in, but stale, does not reopen.
        self._advisory()
        db.session.query(NativeAdvisoryIntel).update(
            {'updated_at': datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=10)})
        db.session.commit()
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)

    def test_the_scanner_reporting_the_cve_on_the_package_leaves_one_open_row(self):
        self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        scanner = self._finding(self.test_ids[0], 'litellm', '1.61.15', CVE)
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual(stats['duplicate'], 1)
        db.session.refresh(target)
        self.assertTrue(target.duplicate)
        self.assertEqual(target.duplicate_of_id, scanner.id)
        open_rows = (db.session.query(NativeFinding).join(NativeTest, NativeTest.id == NativeFinding.test_id)
                     .filter(NativeTest.environment_id == self.env_ids[0], NativeFinding.cve == CVE,
                             NativeFinding.component_name == 'litellm', NativeFinding.active.is_(True)).all())
        self.assertEqual([f.id for f in open_rows], [scanner.id])
        # A duplicate closure is not reopened by the lifecycle, even when the scanner's row goes.
        scanner.active, scanner.mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self.assertEqual(derived.lifecycle_pass(db.session)['reopened'], 0)

    def test_the_wrong_findings_closing_closes_nothing(self):
        wrong, _real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        for finding in wrong:
            finding.false_p, finding.active = True, False
        db.session.commit()
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual((stats['kept'], stats['mitigated'], stats['duplicate']), (3, 0, 0))

    def test_a_person_reopening_is_not_closed_again(self):
        from services.finding_state_service import transition_finding_status
        from utils.audit import human_actor
        _wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        target = self._derived(0)[0]
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self._inventory(0, [('other-package', '1.0')])
        derived.lifecycle_pass(db.session)
        admin = db.session.get(User, 'adm5')
        ok, _err = transition_finding_status(db.session, target.id, 'active', True, actor=human_actor(admin),
                                             actor_email=admin.email, actor_name=admin.name, reason='still there')
        self.assertTrue(ok)
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual((stats['held_by_person'], stats['mitigated']), (1, 0))

    # -- the nightly job ----------------------------------------------------------------------------------------------

    def _job_runs(self):
        from models import ScheduledJobRun
        return db.session.query(ScheduledJobRun).filter_by(job_name=derived.SWEEP_JOB_NAME).count()

    def test_off_and_nothing_of_its_own_records_nothing(self):
        from models import ScheduledJobClaim
        self._production_shape()
        self.assertIsNone(derived.run_derived_sweep(self.app))
        self.assertEqual(self._job_runs(), 0)
        self.assertIsNone(db.session.query(ScheduledJobClaim).filter_by(job_name=derived.SWEEP_JOB_NAME).first())
        self.assertEqual(self._derived(), [])

    def test_claims_its_day_once_and_creates_while_on(self):
        self._production_shape()
        self._switch_on()
        first = derived.run_derived_sweep(self.app)
        self.assertEqual(first['created']['created'], 3)
        self.assertIsNone(derived.run_derived_sweep(self.app))      # a second worker, the same day
        self.assertEqual(self._job_runs(), 1)
        self.assertEqual(len(self._derived()), 3)

    def test_switched_off_it_runs_the_lifecycle_of_its_own_and_creates_nothing(self):
        wrong, real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        real[0].active, real[0].mitigated = False, datetime.now(timezone.utc).replace(tzinfo=None)
        # A new wrong finding in another scan that would get a derived finding while on.
        extra = NativeTest(title='SCA b', environment_id=self.env_ids[1], scan_tool_id=self.tool_id,
                           scan_date=date.today())
        db.session.add(extra)
        db.session.flush()
        self._finding(extra.id, 'litellm', '1.79.3', OTHER_CVE)
        new_wrong = self._finding(extra.id, 'litellm-enterprise', '0.1.7', CVE)
        db.session.commit()
        recompute_advisory_verdicts(session=db.session, finding_ids=[new_wrong.id])
        scanner_rows_before = {f.id: (f.active, f.mitigated) for f in db.session.query(NativeFinding).filter(
            NativeFinding.derived_kind.is_(None))}
        self._inventory(0, [('other-package', '1.0')])
        result = derived.run_derived_sweep(self.app)
        self.assertEqual(result['created']['created'], 0)
        self.assertEqual(result['lifecycle']['mitigated'], 1)
        self.assertEqual(len(self._derived()), 3)
        db.session.expire_all()
        self.assertEqual({f.id: (f.active, f.mitigated) for f in db.session.query(NativeFinding).filter(
            NativeFinding.derived_kind.is_(None))}, scanner_rows_before)

    def test_it_runs_between_the_verdict_and_content_sweeps(self):
        from services import intel_chain_service
        order = []
        with mock.patch('services.advisory_verdict_service.run_advisory_verdict_sweep',
                        side_effect=lambda app: order.append('verdict')), \
                mock.patch('services.derived_finding_service.run_derived_sweep',
                           side_effect=lambda app: order.append('derived')), \
                mock.patch('services.advisory_content_service.run_advisory_content_sweep',
                           side_effect=lambda app: order.append('content')):
            intel_chain_service._run_advisory_sweeps(self.app)
        self.assertEqual(order, ['verdict', 'derived', 'content'])

    def test_registered_in_job_health_and_the_timetable(self):
        from services import job_health_service as health
        from services.schedule import TIMETABLE
        self.assertIn(derived.SWEEP_JOB_NAME, health.KNOWN_DAILY_JOBS)
        self.assertIn(derived.SWEEP_JOB_NAME, health.CONDITIONAL_JOBS)
        self.assertNotIn(derived.SWEEP_JOB_NAME, health.JOB_EXPECTED_INTERVAL_SECONDS)
        runs = TIMETABLE['intel_chain_job'].runs
        self.assertEqual(runs.index(derived.SWEEP_JOB_NAME), runs.index('advisory_verdict_sweep') + 1)
        self.assertEqual(runs.index('advisory_content_sweep'), runs.index(derived.SWEEP_JOB_NAME) + 1)

    # -- the import trigger ------------------------------------------------------------------------------------------

    def _run_trigger(self, finding_ids):
        """The verdict thread, run in this thread."""
        from services import advisory_verdict_service as avs

        class _Inline:
            def __init__(self, target=None, daemon=None, **_kw):
                self.target = target

            def start(self):
                self.target()

        with mock.patch.object(avs.threading, 'Thread', _Inline), \
                mock.patch('services.advisory_content_service.content_pass_needed', return_value=False):
            avs.trigger_advisory_verdict_evaluation(self.app, finding_ids)
        db.session.expire_all()

    def test_the_import_trigger_obeys_its_gate(self):
        wrong, _real = self._production_shape()
        with mock.patch('services.derived_finding_service.create_derived_findings') as create:
            self._run_trigger([f.id for f in wrong])
        create.assert_not_called()
        self._switch_on()
        self._run_trigger([f.id for f in wrong[:2]])
        self.assertEqual(len(self._derived()), 1)
        self.assertEqual(len(self._derived(0)), 1)

    # -- withdrawing --------------------------------------------------------------------------------------------------

    def test_withdraw_is_admin_only_audited_and_sticky(self):
        from models.dashboard import AuditLog
        wrong, _real = self._production_shape()
        derived.create_derived_findings(db.session, settings=ON)
        one = self._derived(0)[0]
        self._login('sec5')
        self.client.post('/advisory/relocated-risk/withdraw', data={'scope': 'all'})
        db.session.expire_all()
        self.assertEqual({f.derived_kind for f in self._derived()}, {derived.DERIVED_KIND_ADVISORY})
        # CSRF is enforced on the form.
        self._login('adm5')
        self.app.config['WTF_CSRF_ENABLED'] = True
        try:
            refused = self.client.post('/advisory/relocated-risk/withdraw', data={'finding_id': one.id})
        finally:
            self.app.config['WTF_CSRF_ENABLED'] = False
        self.assertEqual(refused.status_code, 400)
        response = self.client.post('/advisory/relocated-risk/withdraw', data={'finding_id': one.id})
        self.assertEqual(response.status_code, 302)
        db.session.expire_all()
        one = db.session.get(NativeFinding, one.id)
        self.assertEqual(one.derived_kind, derived.DERIVED_KIND_WITHDRAWN)
        self.assertTrue(one.out_of_scope)
        self.assertFalse(one.active)
        self.assertIn('Withdrawn by adm5@example.com', db.session.query(NativeNote).filter_by(finding_id=one.id)
                      .one().entry)
        self.assertEqual(db.session.query(AuditLog).filter_by(action='derived_finding_withdrawn').one().user_email,
                         'adm5@example.com')
        self.assertIn('Withdrew 1 derived finding(s) (#', db.session.query(AuditLog).filter_by(
            action='derived_findings_withdrawn').one().detail)
        # Its wrong findings are the CVE's only record again, and nothing opens it again.
        self.assertEqual(set(self._states(wrong[:2]).values()), {'affected_untracked'})
        self.assertEqual(derived.create_derived_findings(db.session, settings=ON)['created'], 0)
        evaluation = derived.evaluate(db.session)
        self.assertEqual({e['reason'] for e in evaluation['findings']}, {derived.REASON_WITHDRAWN})
        self.assertEqual(derived.lifecycle_pass(db.session)['checked'], 2)
        page = self.client.get('/advisory/relocated-risk').get_data(as_text=True)
        self.assertEqual(page.count('data-derived-state="withdrawn"'), 1)
        self.assertEqual(page.count('data-derived-status="withdrawn"'), 1)   # one row: (scan, package, version, CVE)

    def test_withdraw_reopens_what_the_content_check_closed_because_of_it(self):
        from services import advisory_content_service as acs
        wrong, _real = self._production_shape()
        db.session.query(NativeFindingAdvisoryVerdict).filter(
            NativeFindingAdvisoryVerdict.verdict == 'mismatch').update({'content_result': 'absent'})
        db.session.commit()
        derived.create_derived_findings(db.session, settings=ON)
        dismissed = acs.apply_content_dismissals(db.session,
                                                 settings=_Settings('ADV_CONTENT_AUTO_DISMISS_ENABLED'))
        self.assertEqual(dismissed['dismissed'], 6)
        admin = db.session.get(User, 'adm5')
        # ADV-13 tracks a CVE per project: while another environment's derived finding carries it on litellm, the
        # content check's closures stand (its own rule, unchanged here).
        result = derived.withdraw_derived_findings(db.session, admin, finding_id=self._derived(0)[0].id)
        self.assertEqual(result['withdrawn'], 1)
        db.session.expire_all()
        self.assertTrue(all(db.session.get(NativeFinding, f.id).false_p for f in wrong))
        # With every derived finding withdrawn the risk is untracked again, and the closures are reopened.
        self.assertEqual(derived.withdraw_derived_findings(db.session, admin)['withdrawn'], 2)
        db.session.expire_all()
        reopened = [db.session.get(NativeFinding, f.id) for f in wrong]
        self.assertTrue(all(f.active and not f.false_p for f in reopened))
        verdicts = [db.session.get(NativeFindingAdvisoryVerdict, f.id) for f in wrong]
        self.assertEqual({v.auto_action for v in verdicts}, {acs.AUTO_REOPENED})
        self.assertEqual({v.human_action for v in verdicts}, {None})       # not a person's disagreement
        self.assertEqual(set(self._states(wrong).values()), {'affected_untracked'})

    # -- RETRO apply and undo -----------------------------------------------------------------------------------------

    def test_retro_apply_opens_them_and_undo_withdraws_them(self):
        from services import retro_service
        wrong, _real = self._production_shape()
        admin = db.session.get(User, 'adm5')
        off = retro_service.preview('advisory_derived', admin)
        with self.assertRaises(retro_service.RetroRefused) as refused:
            retro_service.start_apply(off.id, admin, '6')
        self.assertEqual(refused.exception.code, 'preview_only')
        self._switch_on()
        run = retro_service.preview('advisory_derived', admin)
        self.assertEqual(run.eligible_count, 6)
        # The nightly path opened env 0's meanwhile: the apply reuses nothing twice.
        derived.create_derived_findings(db.session, settings=ON, finding_ids=[wrong[0].id])
        retro_service.start_apply(run.id, admin, '6')
        retro_service.execute_apply(self.app, run.id)
        db.session.expire_all()
        run = db.session.get(retro_service.RetroRun, run.id)
        self.assertEqual((run.status, run.applied_count, run.skipped_count, run.failed_count), ('applied', 4, 2, 0))
        self.assertEqual(len(self._derived()), 3)
        self.assertEqual(set(self._states(wrong).values()), {'relocated'})
        retro_service.start_undo(run.id, admin)
        retro_service.execute_undo(self.app, run.id)
        db.session.expire_all()
        kinds = {f.test.environment_id: f.derived_kind for f in self._derived()}
        self.assertEqual(kinds[self.env_ids[0]], derived.DERIVED_KIND_ADVISORY)   # not this run's
        self.assertEqual({kinds[self.env_ids[1]], kinds[self.env_ids[2]]}, {derived.DERIVED_KIND_WITHDRAWN})
        self.assertEqual(set(self._states(wrong[2:]).values()), {'affected_untracked'})

    # -- the setting --------------------------------------------------------------------------------------------------

    def test_the_confirmation_states_the_dry_run(self):
        self._production_shape()
        with self.app.test_request_context():
            on = derived.enable_confirmation('true')
            self.assertIn('3 derived findings', on)
            self.assertIn('6 findings on the wrong package', on)
            self.assertIn('for a package the content check found in no scan of the project', on)   # ADV-28 part 7
            derived.create_derived_findings(db.session, settings=ON)
            self.assertIn('The 3 existing ones stay', derived.enable_confirmation('false'))

    # -- imports, export, a second import ------------------------------------------------------------------------------

    def test_v2_and_v3_refuse_the_derived_stream(self):
        from services.import_service import ImportService, ScanValidationError
        from services.import_v3_service import V3ImportError, resolve_target
        before = db.session.query(NativeProject).count()
        for scan_type, title in ((derived.DERIVED_TOOL_NAME, 'SCA'), ('derived-(advisory relocation)', None),
                                 ('Dependency Check Scan', ' derived  FINDINGS ')):
            with self.assertRaises(ScanValidationError):
                ImportService(db.session).import_scan(
                    product_name='p5-new', project_name='web', environment_name='dev', scan_type=scan_type,
                    file_obj=io.BytesIO(b'{}'), filename='r.json', test_title=title)
        db.session.rollback()
        self.assertEqual(db.session.query(NativeProject).count(), before)
        req = SimpleNamespace(product_name=self.portfolio_name, project_name=self.project_name,
                              environment='Tag Release', scan_type='Dependency Check Scan',
                              test_title='Derived findings', service=None, repository_url=None, file=None)
        with self.assertRaises(V3ImportError) as refused:
            resolve_target(db.session, req)
        self.assertEqual((refused.exception.status, refused.exception.body().get('field')), (422, 'test_title'))

    def test_the_export_note_says_tracked(self):
        from services.suppression_service import (
            generate_dependency_check_suppression_xml, get_pypi_mismatch_rules_for_project)
        self._production_shape()
        rules = get_pypi_mismatch_rules_for_project(self.project_id)
        self.assertTrue(rules)
        self.assertTrue(all(rule['findings_without_named_package'] for rule in rules))
        derived.create_derived_findings(db.session, settings=ON)
        rules = get_pypi_mismatch_rules_for_project(self.project_id)
        derived_ids = sorted(f.id for f in self._derived())
        for rule in rules:
            self.assertEqual(rule['findings_without_named_package'], [])
            self.assertEqual(rule['derived_finding_ids'], derived_ids)
        xml = generate_dependency_check_suppression_xml(self.project_id)[0]
        self.assertIn("Every source finding's risk is tracked on the named package.", xml)


def _dc_report(litellm_version):
    """A Dependency-Check JSON report: litellm with another CVE, and the CVE on its two derivative packages."""
    def dep(name, version, cves):
        return {'fileName': f'{name}:{version}', 'filePath': f'/app/requirements.txt?/{name}:{version}',
                'packages': [{'id': f'pkg:pypi/{name}@{version}'}],
                'vulnerabilities': [{'name': cve, 'severity': 'HIGH', 'source': 'NVD', 'description': cve}
                                    for cve in cves]}
    deps = [dep('litellm', litellm_version, [OTHER_CVE]), dep('litellm-enterprise', '0.1.7', [CVE]),
            dep('litellm-proxy-extras', '0.4.26', [CVE])]
    return io.BytesIO(json.dumps({'reportSchema': '1.1', 'dependencies': deps}).encode())


class SecondImportTestCase(unittest.TestCase):
    """The plan's acceptance test: the same Dependency-Check report imported again leaves the derived finding and the
    wrong findings alone; an upgrade import closes the derived finding through the lifecycle."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        run_migrations(self.app)
        self.build = 0

    def _import(self, litellm_version):
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='p5-import', project_name='web', environment_name='dev',
                      scan_type='Dependency Check Scan', file_obj=_dc_report(litellm_version), filename='dc.json',
                      service='web', test_title='OWASP Dependency Check', build_id=str(self.build))
        with mock.patch('services.advisory_verdict_service.trigger_advisory_verdict_evaluation'), \
                mock.patch('services.ai_review_service.trigger_batch_ai_review'), \
                mock.patch('services.notification_service.NotificationService.schedule_scan_notification'):
            service = ImportService(db.session)
            if self.build == 1:
                service.import_scan(**common)
            else:
                service.reimport_scan(close_old_findings=True, **common)
        db.session.commit()

    def _open(self, name):
        from services.findings_service import FindingsService
        return sorted(f.id for f in db.session.query(NativeFinding).filter(
            NativeFinding.component_name == name, FindingsService._robust_active_filter()))

    def test_second_import_leaves_it_alone_and_an_upgrade_closes_it(self):
        self._import('1.83.14')
        db.session.add(NativeAdvisoryIntel(advisory_id=GHSA, cve=CVE, ecosystem='pypi', package_name='litellm',
                                           first_patched_version='1.84.0', vulnerable_version_range='<1.84.0',
                                           source='osv', updated_at=datetime.now(timezone.utc).replace(tzinfo=None)))
        db.session.commit()
        recompute_advisory_verdicts(session=db.session)
        self.assertEqual(derived.create_derived_findings(db.session, settings=ON)['created'], 1)
        made = db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).one()
        wrong = self._open('litellm-enterprise') + self._open('litellm-proxy-extras')
        self.assertEqual(len(wrong), 2)
        self._import('1.83.14')
        db.session.expire_all()
        made = db.session.get(NativeFinding, made.id)
        self.assertTrue(made.active)
        self.assertEqual(self._open('litellm-enterprise') + self._open('litellm-proxy-extras'), wrong)
        self.assertEqual(db.session.query(NativeFinding).filter(NativeFinding.derived_kind.isnot(None)).count(), 1)
        self.assertEqual(derived.lifecycle_pass(db.session)['kept'], 1)
        # The upgrade: litellm 1.84.0, the wrong packages unchanged.
        self._import('1.84.0')
        stats = derived.lifecycle_pass(db.session)
        self.assertEqual(stats['mitigated'], 1)
        self.assertFalse(db.session.get(NativeFinding, made.id).active)


class Migration199TestCase(unittest.TestCase):
    """The partial unique index: built, valid, safe to run again; an invalid leftover is rebuilt; duplicates refuse."""

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        run_migrations(self.app)

    def _index(self):
        from services.migration_service import M199_INDEX
        return db.session.execute(text(
            "SELECT i.indisvalid, i.indisunique, pg_get_indexdef(i.indexrelid) FROM pg_index i "
            "WHERE i.indexrelid = to_regclass(:name)"), {'name': M199_INDEX}).first()

    def _two_rows(self):
        product = NativeProject(name='m199')
        db.session.add(product)
        db.session.flush()
        env = NativeEnvironment(name='e', product_id=product.id)
        tool = NativeScanTool(name='m199 tool')
        db.session.add_all([env, tool])
        db.session.flush()
        test = NativeTest(title='Derived findings', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(test)
        db.session.flush()
        rows = [NativeFinding(test_id=test.id, title='d', severity='High', unique_id_from_tool='derived:advisory|x',
                              derived_kind=derived.DERIVED_KIND_ADVISORY) for _ in range(2)]
        db.session.add_all(rows)
        db.session.commit()
        return rows

    def test_recorded_valid_and_runs_again(self):
        from services.migration_service import _migrate_199_derived_finding_unique_index, _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.index('199_derived_finding_unique_index'),
                         names.index('198_add_finding_derived_columns') + 1)
        self.assertEqual(db.session.execute(text("SELECT count(*) FROM migration_history WHERE name = :n"),
                                            {'n': '199_derived_finding_unique_index'}).scalar(), 1)
        valid, unique, definition = self._index()
        self.assertTrue(valid and unique)
        self.assertIn('(test_id, unique_id_from_tool) WHERE (derived_kind IS NOT NULL)', definition)
        db.session.commit()
        _migrate_199_derived_finding_unique_index(self.app)
        _migrate_199_derived_finding_unique_index(self.app)
        self.assertEqual(self._index()[:2], (True, True))

    def test_an_invalid_leftover_is_rebuilt_and_duplicates_refuse(self):
        from services.migration_service import M199_INDEX, MigrationRefused, _migrate_199_derived_finding_unique_index
        db.session.execute(text(f'DROP INDEX {M199_INDEX}'))
        db.session.commit()
        rows = self._two_rows()
        # An interrupted concurrent build: it fails on the duplicates and leaves an INVALID index behind.
        with db.engine.connect().execution_options(isolation_level='AUTOCOMMIT') as conn:
            with self.assertRaises(Exception):
                conn.execute(text(f'CREATE UNIQUE INDEX CONCURRENTLY {M199_INDEX} ON n_finding '
                                  f'(test_id, unique_id_from_tool) WHERE derived_kind IS NOT NULL'))
        self.assertIs(self._index()[0], False)
        db.session.commit()
        with self.assertRaises(MigrationRefused):
            _migrate_199_derived_finding_unique_index(self.app)
        self.assertIs(self._index()[0], False)
        db.session.delete(db.session.get(NativeFinding, rows[1].id))
        db.session.commit()
        _migrate_199_derived_finding_unique_index(self.app)
        self.assertEqual(self._index()[:2], (True, True))


if __name__ == '__main__':
    unittest.main()
