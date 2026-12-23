"""ROBUST-ACTIVE-01: a reader that decides "open" uses the robust rule, not the `active` flag alone.

Until 2026-10-24 production held 103 findings that were `active=true` and `risk_accepted=true` (repaired by
NOFIX-REV-01-F16). Any reader that asked `active` alone counted them as open. Every reader changed for this item is
pinned here with two findings that still carry `active=True`: one risk-accepted and one false positive (a duplicate, an
out-of-scope and a mitigated one in the twin's truth table). The readers that mean the raw flag on purpose (the
import's reactivation, lifecycle closing, scan-stream housekeeping, the repair scripts, the AI triage selection, the
DefectDojo-style `/api/v2/findings?active=`) are left as they are and are named in the CHANGELOG entry.
"""
import itertools
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from models.dashboard import User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeScanTool, NativeTest,
)
from tests import pg_support  # noqa: E402

FLAGS = ('active', 'mitigated', 'false_p', 'duplicate', 'out_of_scope', 'risk_accepted')


class RobustActiveReadersTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""
        os.environ["CACHE_REDIS_URL"] = ""
        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        product = NativeProduct(name="Type RA01")
        cls.db.session.add(product)
        cls.db.session.flush()
        project = NativeProject(name="Prod RA01", prod_type_id=product.id)
        cls.db.session.add(project)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=project.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan RA01")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.project_id = project.id
        cls.tool_id = tool.id
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        admin = User(id="admin_ra01", name="Admin RA01", email="admin-ra01@test.com")
        admin.role = "admin"
        cls.db.session.add(admin)
        cls.db.session.commit()
        cls.admin = admin

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def tearDown(self):
        self.db.session.rollback()
        for finding in self.db.session.query(NativeFinding).all():
            self.db.session.delete(finding)
        self.db.session.commit()

    # -- builders -----------------------------------------------------------------------------------------------

    def _finding(self, **kw):
        defaults = {'test_id': self.test.id, 'title': 'Vulnerability in pkg', 'severity': 'High', 'active': True,
                    'component_name': 'pkg', 'component_version': '1.0.0', 'tags': ['sca'], 'mitigation': '',
                    'risk_level': 'high', 'cve': 'CVE-2026-0001', 'date': date.today()}
        defaults.update(kw)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _trio(self):
        """An open finding, and two that still carry `active=True` but are not open."""
        return (self._finding(title='open'), self._finding(title='accepted', risk_accepted=True),
                self._finding(title='false positive', false_p=True))

    # -- the twin ------------------------------------------------------------------------------------------------

    def test_python_twin_is_the_sql_filter_for_every_combination(self):
        from services.findings_service import FindingsService
        made = {}
        for active, mitigated, false_p, duplicate, out_of_scope, risk_accepted in itertools.product(
                (True, False), (None, datetime(2026, 1, 1)), (False, True), (False, True), (False, True),
                (False, True)):
            finding = self._finding(active=active, mitigated=mitigated, false_p=false_p, duplicate=duplicate,
                                    out_of_scope=out_of_scope, risk_accepted=risk_accepted)
            made[finding.id] = finding
        in_sql = {i for (i,) in self.db.session.query(NativeFinding.id)
                  .filter(FindingsService._robust_active_filter()).all()}
        self.assertEqual(len(made), 64)
        self.assertEqual(len(in_sql), 1)
        for finding_id, finding in made.items():
            as_dict = {name: getattr(finding, name) for name in FLAGS}
            self.assertEqual(FindingsService.is_robust_active(finding), finding_id in in_sql, as_dict)
            self.assertEqual(FindingsService.is_robust_active(as_dict), finding_id in in_sql, as_dict)

    # -- lists and counts ----------------------------------------------------------------------------------------

    def test_findings_list_rows_carry_the_robust_flag(self):
        from services.findings_service import FindingsService
        opened, accepted, fp = self._trio()
        rows = {r['id']: r for r in FindingsService(self.db.session).get_all_findings(
            active_only=False, status='all', limit=100, with_source=False)}
        self.assertTrue(rows[opened.id]['active'])
        self.assertFalse(rows[accepted.id]['active'])
        self.assertFalse(rows[fp.id]['active'])

    def test_import_api_before_and_after_counts_only_open(self):
        from routes.api_v2 import get_active_stats
        self._trio()
        stats = get_active_stats(self.project_id)
        self.assertEqual((stats['total'], stats['high']), (1, 1))

    def test_parser_health_open_counts_leave_out_accepted_and_false_positive(self):
        from datetime import datetime as dt
        from services import parser_health_service as ph
        self._trio()
        self._finding(title='out of scope', out_of_scope=True)
        rows = ph._severity_rows(self.db.session, dt.now(timezone.utc).replace(tzinfo=None) + timedelta(days=400))
        open_total = sum(row[-1] for row in rows if row[ph._TOOL + 1] is True)
        self.assertEqual(open_total, 1)

    # -- guards --------------------------------------------------------------------------------------------------

    def test_page_helper_calls_an_accepted_active_finding_closed(self):
        from routes.projects import _finding_is_closed
        opened, accepted, fp = self._trio()
        self.assertFalse(_finding_is_closed(opened.id))
        self.assertTrue(_finding_is_closed(accepted.id))
        self.assertTrue(_finding_is_closed(fp.id))

    def test_issue_creation_does_not_treat_an_accepted_active_finding_as_open(self):
        from services.issue_creation_service import _finding_is_open
        opened, accepted, fp = self._trio()
        self.assertTrue(_finding_is_open(opened.id, {}))
        self.assertFalse(_finding_is_open(accepted.id, {}))
        self.assertFalse(_finding_is_open(fp.id, {}))

    def test_sla_breach_of_one_finding_needs_it_to_be_open(self):
        from services.sla_service import SLAService
        opened, accepted, _fp = self._trio()
        yesterday = date.today() - timedelta(days=1)
        for finding in (opened, accepted):
            finding.sla_expiration_date = yesterday
        self.db.session.commit()
        self.assertTrue(SLAService.finding_breached(opened, self.project_id, policy_state='enabled'))
        self.assertFalse(SLAService.finding_breached(accepted, self.project_id, policy_state='enabled'))

    def test_capabilities_read_the_robust_rule_for_rows_and_dicts(self):
        from services.action_capability_service import ActionCapabilityService as Caps, _finding_is_open
        opened, accepted, fp = self._trio()
        self.assertTrue(_finding_is_open(opened))
        self.assertFalse(_finding_is_open(accepted))
        self.assertFalse(_finding_is_open(fp))
        self.assertTrue(_finding_is_open({'id': 1}))                    # a field the dict lacks is not a closure
        self.assertFalse(_finding_is_open({'id': 1, 'risk_accepted': True}))
        user = self.admin
        decision = Caps.can_finding_request_risk_acceptance(self.db.session, user, fp, project_id=self.project_id)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, 'already_closed')
        decision = Caps.can_finding_apply_ai_fp(self.db.session, user, accepted, project_id=self.project_id)
        self.assertEqual(decision.reason_code, 'finding_not_active')
        decision = Caps.can_finding_decide(self.db.session, user, accepted, project_id=self.project_id)
        self.assertFalse(decision.allowed)

    def test_fp_decision_card_and_decision_refuse_an_accepted_active_finding(self):
        from services import fp_decision_service as fps
        _opened, accepted, fp = self._trio()
        for finding in (accepted, fp):
            self.assertIsNone(fps.build_card(self.db.session, finding, user=self.admin))
            with self.assertRaises(fps.DecisionRefused):
                fps.apply_decision(self.db.session, finding, decision=fps.DECISION_VALID, scope=fps.SCOPE_FINDING,
                                   reason='checked', user=self.admin)

    def test_sast_previous_decisions_are_offered_on_an_open_finding_only(self):
        from services.sast_decision_service import previous_decisions
        _opened, accepted, fp = self._trio()
        for finding in (accepted, fp):
            finding.sast_identity = 'rule:file:1'
        self.db.session.commit()
        self.assertEqual(previous_decisions(self.db.session, accepted), [])
        self.assertEqual(previous_decisions(self.db.session, fp), [])

    def test_a_risk_acceptance_request_skips_an_accepted_active_finding(self):
        from services.risk_approval_service import create_pending_request
        _opened, accepted, fp = self._trio()
        dojo = SimpleNamespace(resolve_native_user_id=lambda email, display_name=None: 1)
        ra, skipped = create_pending_request(self.db.session, self.admin, dojo, [accepted.id, fp.id], 'name', 'proof')
        self.assertIsNone(ra)
        self.assertEqual(sorted(skipped), sorted([accepted.id, fp.id]))

    def test_stream_staleness_is_not_drawn_for_a_closed_finding(self):
        from services.scan_stream_service import stream_staleness_for_finding
        _opened, accepted, fp = self._trio()
        self.assertIsNone(stream_staleness_for_finding(self.db.session, accepted))
        self.assertIsNone(stream_staleness_for_finding(self.db.session, fp))


if __name__ == '__main__':
    unittest.main()
