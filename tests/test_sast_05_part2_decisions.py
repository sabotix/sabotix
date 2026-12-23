"""SAST-05 part 2: the previous decision on the same code line, offered to people; and "not the same finding".

Part 1 carries a false positive only when it cannot be the wrong finding. What it leaves is an open finding beside a
decided one with the same identity in the same stream; the finding page offers that decision (organizer, 2026-09-30):
- a false positive, applied in one click through the normal path, as a new decision whose justification names the
  earlier finding;
- a risk acceptance, only as a pre-filled request: the request goes through the normal approval, never skipped.
A person can reject a move part 1 made: the false positive is withdrawn (a bundle other findings share keeps them),
and the finding is never carried to again under that identity.
"""
import os
import re
import sys
import unittest
from datetime import date, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import pg_support
from tests.test_sast_05_triage_survives_code_move import LINE, _fvdl, _sarif, _vuln


@patch("services.notification_service.NotificationService.schedule_scan_notification")
@patch("services.ai_review_service.trigger_batch_ai_review")
@patch("routes.projects.trigger_finding_sync")
class DecisionsTestCase(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["SESSION_PROTECTION"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        from models.dashboard import User
        from models.native import NativeProject
        self.db = _db
        self.db.session.add(NativeProject(name='sast05b-project', dedup_enabled=True))
        self.admin = User(id='s5-admin', name='Admin', email='admin@s5.test'); self.admin.role = 'admin'
        self.viewer = User(id='s5-viewer', name='Viewer', email='viewer@s5.test'); self.viewer.role = 'user'
        self.db.session.add_all([self.admin, self.viewer])
        self.db.session.commit()
        self.client = self.app.test_client()
        self.build = 0

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ----------------------------------------------------------------------------------------------------

    def _import(self, payload, *, scan_type='Fortify Scan', filename='scan.fvdl', test_title='Fortify SAST'):
        import io
        from services.import_service import ImportService
        self.build += 1
        common = dict(product_name='sast05b-project', project_name='api', environment_name='main',
                      scan_type=scan_type, service='api', branch_tag='main', test_title=test_title,
                      build_id=str(self.build))
        svc = ImportService(self.db.session)
        if self.build > 1:
            svc.reimport_scan(file_obj=io.BytesIO(payload), filename=filename, close_old_findings=True, **common)
        else:
            svc.import_scan(file_obj=io.BytesIO(payload), filename=filename, **common)
        self.db.session.expire_all()

    def _sarif_import(self, *rows):
        self._import(_sarif(*rows), scan_type='SARIF', filename='r.sarif', test_title='Semgrep')

    def _findings(self):
        from models.native import NativeFinding
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def _get(self, finding_id):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.get(NativeFinding, finding_id)

    def _mark_fp(self, finding, name='Framework escapes it'):
        from services.false_positive_service import mark_false_positive
        from utils.audit import system_actor
        self.assertTrue(mark_false_positive(finding.id, actor=system_actor('SAST-05 test'), actor_email='t@s5.test',
                                            actor_name='Tester', justification='jsonify escapes output',
                                            fp_name=name))
        self.db.session.expire_all()

    def _accept_risk(self, finding, *, expires=None):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name='Internal only', proof='Only reachable from the admin VPN',
                                  security_recommendation='VPN and SSO in front', expiration_date=expires,
                                  status='approved')
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        finding = self._get(finding.id)
        finding.risk_accepted = True
        finding.active = False
        self.db.session.commit()
        return ra

    def _login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def _page(self, finding_id, user=None):
        self._login(user or self.admin)
        resp = self.client.get(f'/finding/{finding_id}')
        self.assertEqual(resp.status_code, 200)
        return resp.get_data(as_text=True)

    def _post(self, url, data=None, user=None):
        self._login(user or self.admin)
        return self.client.post(url, data=data or {})

    def _assert_refused(self, resp):
        """The project-access decorator refuses a viewer before the route runs: "Access denied", back home."""
        self.assertEqual(resp.status_code, 302)
        with self.client.session_transaction() as sess:
            messages = ' '.join(m for _, m in sess.get('_flashes', []))
        self.assertIn('Access denied', messages)

    def _audits(self, action):
        from models.dashboard import AuditLog
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).all()

    def _relocated_fp(self):
        """232375 -> 232587: a false positive the import moved to line 420."""
        self._import(_fvdl(_vuln('I-1', 415)))
        fp, = self._findings()
        self._mark_fp(fp)
        self._import(_fvdl(_vuln('I-2', 420)))
        moved, = self._findings()
        self.assertEqual((moved.id, moved.line, moved.false_p), (fp.id, 420, True))
        return moved

    # -- the previous-decision card -----------------------------------------------------------------------------

    def test_a_risk_acceptance_is_offered_as_a_prefilled_request(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        old, = self._findings()
        expiry = date.today() + timedelta(days=60)
        self._accept_risk(old, expires=expiry)
        self._import(_fvdl(_vuln('I-2', 420)))              # RA is never carried: a new open finding
        _, new = self._findings()
        self.assertTrue(new.active)
        html = self._page(new.id)
        self.assertIn('data-sast-previous-decision', html)
        self.assertIn(f'data-source-id="{old.id}"', html)
        self.assertIn('data-ra-prefill="1"', html)
        self.assertIn(f'data-expiration-date="{expiry.isoformat()}"', html)
        self.assertIn(f'Same rule, file and code line as finding #{old.id}: Only reachable from the admin VPN', html)
        self.assertNotIn('Mark false positive as', html)
        # Nothing is requested, let alone approved, by showing the card.
        from models.native import NativeRiskAcceptanceFinding
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).filter_by(finding_id=new.id).count(), 0)

    def test_an_expired_acceptance_is_not_offered(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        old, = self._findings()
        self._accept_risk(old, expires=date.today() - timedelta(days=1))
        self._import(_fvdl(_vuln('I-2', 420)))
        _, new = self._findings()
        self.assertNotIn('data-sast-previous-decision', self._page(new.id))

    def test_an_ambiguous_false_positive_is_offered_and_applied_as_a_new_decision(self, *_):
        # The same line twice in one file: part 1 carries neither; the card offers both, and says so.
        self._sarif_import((415, LINE), (547, LINE))
        first, second = self._findings()
        self._mark_fp(first)
        self._mark_fp(second)
        self._sarif_import((420, LINE), (552, LINE))
        new = [f for f in self._findings() if f.id not in (first.id, second.id)]
        target = min(new, key=lambda f: f.line)
        html = self._page(target.id)
        self.assertIn('2 earlier findings share this code line', html)
        self.assertEqual(sorted(int(i) for i in re.findall(r'data-suggestion="fp" data-source-id="(\d+)"', html)),
                         sorted([first.id, second.id]))

        resp = self._post(f'/finding/{target.id}/sast-previous-decision/fp', {'source_id': first.id})
        self.assertEqual(resp.status_code, 302)
        target = self._get(target.id)
        self.assertTrue(target.false_p)
        from services.finding_state_service import live_false_positive_bundles
        new_bundle, = live_false_positive_bundles(self.db.session, target.id)
        old_bundle, = live_false_positive_bundles(self.db.session, first.id)
        self.assertNotEqual(new_bundle.id, old_bundle.id)        # a decision of its own
        self.assertEqual(new_bundle.name, old_bundle.name)
        self.assertIn(f'finding #{first.id}', new_bundle.justification)
        self.assertTrue(self._get(first.id).false_p)
        self.assertEqual(len(self._audits('sast_previous_decision_applied')), 1)

    def test_the_source_is_checked_again_when_applied(self, *_):
        self._sarif_import((415, LINE))
        old, = self._findings()
        self._mark_fp(old)
        self._sarif_import((415, LINE), (600, LINE))             # the old one still reported: no carry
        _, new = self._findings()
        other_project_finding = new.id                            # not a decided twin of itself
        resp = self._post(f'/finding/{new.id}/sast-previous-decision/fp', {'source_id': other_project_finding})
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(self._get(new.id).false_p)
        self._post(f'/finding/{new.id}/sast-previous-decision/fp', {'source_id': old.id})
        self.assertTrue(self._get(new.id).false_p)

    def test_a_viewer_cannot_apply(self, *_):
        self._sarif_import((415, LINE), (547, LINE))
        first, second = self._findings()
        self._mark_fp(first)
        self._mark_fp(second)
        self._sarif_import((420, LINE), (552, LINE))
        new = [f for f in self._findings() if f.id not in (first.id, second.id)][0]
        resp = self._post(f'/finding/{new.id}/sast-previous-decision/fp', {'source_id': first.id}, user=self.viewer)
        self._assert_refused(resp)
        self.assertFalse(self._get(new.id).false_p)

    # -- "not the same finding" -----------------------------------------------------------------------------------

    def test_rejecting_a_move_withdraws_the_false_positive_and_opens_the_finding(self, *_):
        moved = self._relocated_fp()
        from services.finding_state_service import live_false_positive_bundles
        bundle, = live_false_positive_bundles(self.db.session, moved.id)
        self.assertIn('Not the same finding', self._page(moved.id))

        resp = self._post(f'/finding/{moved.id}/sast-relocation/reject')
        self.assertEqual(resp.status_code, 302)
        finding = self._get(moved.id)
        self.assertFalse(finding.false_p)
        self.assertTrue(finding.active)
        self.assertEqual(finding.sast_relocation_blocked, finding.sast_identity)
        self.assertEqual(live_false_positive_bundles(self.db.session, finding.id), [])
        from models.native import NativeFalsePositive, NativeNote
        self.assertIsNotNone(self.db.session.get(NativeFalsePositive, bundle.id).retired_at)
        audit, = self._audits('sast_relocation_rejected')
        self.assertEqual(audit.target_id, str(finding.id))
        notes = [n.entry for n in self.db.session.query(NativeNote).filter_by(finding_id=finding.id)]
        self.assertTrue(any('Relocation rejected' in n for n in notes))
        html = self._page(finding.id)
        self.assertIn('data-relocation-rejected', html)
        self.assertNotIn('Not the same finding', html)

    def test_a_rejected_move_is_never_made_again_under_that_identity(self, *_):
        moved = self._relocated_fp()
        self._post(f'/finding/{moved.id}/sast-relocation/reject')
        self._mark_fp(self._get(moved.id))                       # a person marks it false positive again
        self._import(_fvdl(_vuln('I-3', 430)))                   # and the line moves once more
        findings = self._findings()
        self.assertEqual(len(findings), 2)
        blocked, new = findings
        self.assertEqual((blocked.id, blocked.line, blocked.false_p), (moved.id, 420, True))
        self.assertEqual((new.line, new.active, new.false_p), (430, True, False))
        self.assertEqual(len(self._audits('sast_finding_relocated')), 1)
        # The decision is still offered, for a person to judge.
        self.assertIn(f'data-source-id="{moved.id}"', self._page(new.id))

    def test_rejecting_a_move_leaves_a_shared_bundle_to_its_other_findings(self, *_):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        self._import(_fvdl(_vuln('I-1', 415), _vuln('I-9', 547, function='export')))
        ingest, export = self._findings()
        bundle = NativeFalsePositive(name='jsonify is safe here', justification='Output is JSON, not HTML')
        self.db.session.add(bundle)
        self.db.session.flush()
        for f in (ingest, export):
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=bundle.id, finding_id=f.id))
            row = self._get(f.id)
            row.false_p = True
            row.active = False
        self.db.session.commit()
        self._import(_fvdl(_vuln('I-2', 420), _vuln('I-9', 547, function='export')))
        moved = self._get(ingest.id)
        self.assertEqual((moved.line, moved.false_p), (420, True))

        self._post(f'/finding/{moved.id}/sast-relocation/reject')
        moved, export = self._get(ingest.id), self._get(export.id)
        self.assertFalse(moved.false_p)
        self.assertTrue(moved.active)
        self.assertTrue(export.false_p)                          # nobody else's decision changes
        self.assertIsNone(self.db.session.get(NativeFalsePositive, bundle.id).retired_at)
        links = {l.finding_id for l in self.db.session.query(NativeFalsePositiveFinding)
                 .filter_by(false_positive_id=bundle.id)}
        self.assertEqual(links, {export.id})
        audit, = self._audits('sast_relocation_rejected')
        self.assertIn(f'#{bundle.id}', audit.detail)

    def test_only_who_may_withdraw_a_false_positive_may_reject(self, *_):
        moved = self._relocated_fp()
        resp = self._post(f'/finding/{moved.id}/sast-relocation/reject', user=self.viewer)
        self._assert_refused(resp)
        self.assertTrue(self._get(moved.id).false_p)

    def test_a_finding_no_import_moved_cannot_be_rejected(self, *_):
        self._import(_fvdl(_vuln('I-1', 415)))
        fp, = self._findings()
        self._mark_fp(fp)
        self.assertNotIn('Not the same finding', self._page(fp.id))
        resp = self._post(f'/finding/{fp.id}/sast-relocation/reject')
        self.assertEqual(resp.status_code, 302)
        finding = self._get(fp.id)
        self.assertTrue(finding.false_p)
        self.assertIsNone(finding.sast_relocation_blocked)
        self.assertEqual(self._audits('sast_relocation_rejected'), [])


if __name__ == '__main__':
    unittest.main()
