"""
Unit and integration tests for Lifecycle 02:
Single Automatic Risk Acceptance Engine & Fail-Closed Guardrails.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


def _make_hierarchy(db, product_name="Prod A", portfolio_name=None):
    from models.native import (
        NativeProduct, NativeProject, NativeEnvironment,
        NativeScanTool, NativeTest,
    )
    port_name = portfolio_name or f"Type for {product_name}"
    pt = db.session.query(NativeProduct).filter_by(name=port_name).first()
    if not pt:
        pt = NativeProduct(name=port_name)
        db.session.add(pt)
        db.session.flush()

    prod = NativeProject(name=product_name, prod_type_id=pt.id)
    db.session.add(prod)
    db.session.flush()

    env = NativeEnvironment(name="dev", product_id=prod.id)
    db.session.add(env)
    db.session.flush()

    tool = db.session.query(NativeScanTool).filter_by(name="Trivy Scan").first()
    if not tool:
        tool = NativeScanTool(name="Trivy Scan")
        db.session.add(tool)
        db.session.flush()

    test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
    db.session.add(test)
    db.session.flush()
    return pt, prod, test


def _make_finding(db, test_id, title="CVE-Finding", severity="Medium", cve=None,
                  component_name="libssl", active=True, risk_accepted=False,
                  risk_level="medium", mitigated=None, false_p=False,
                  duplicate=False, out_of_scope=False, file_path=None, tags=None):
    from models.native import NativeFinding
    f = NativeFinding(
        test_id=test_id,
        title=title,
        severity=severity,
        cve=cve,
        component_name=component_name,
        file_path=file_path,
        tags=tags if tags is not None else [],
        active=active,
        risk_accepted=risk_accepted,
        risk_level=risk_level,
        mitigated=mitigated,
        false_p=false_p,
        duplicate=duplicate,
        out_of_scope=out_of_scope,
        date=date.today(),
    )
    db.session.add(f)
    db.session.flush()
    return f

from tests import pg_support


class Lifecycle02AutoRATestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"
        os.environ["VALKEY_URL"] = ""
        os.environ["REDIS_URL"] = ""

        from app import create_app
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()

        from services.migration_service import run_migrations
        run_migrations(cls.app)

        from models import db as _db, User
        cls.db = _db

        cls.admin = User(
            id="admin-l02",
            name="Admin L02",
            email="admin.l02@test.local",
        )
        cls.admin.role = "admin"
        cls.db.session.add(cls.admin)
        cls.db.session.commit()

        cls.pt_a, cls.prod_a, cls.test_a = _make_hierarchy(cls.db, product_name="Project Alpha", portfolio_name="Portfolio One")
        cls.pt_b, cls.prod_b, cls.test_b = _make_hierarchy(cls.db, product_name="Project Beta", portfolio_name="Portfolio Two")

        from services.findings_service import FindingsService
        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.rollback()
        from models.dashboard import AutoRiskAcceptanceRule, AuditLog
        from models.native import NativeFinding, NativeRiskAcceptanceFinding, NativeRiskAcceptance, NativeRiskAcceptanceRevision, NativeVulnIntel
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        self.db.session.query(NativeRiskAcceptanceRevision).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeVulnIntel).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.query(AutoRiskAcceptanceRule).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.commit()
        # The session is class-scoped and SQLite reuses rowids after a delete,
        # so instances of the per-test tables left in the identity map collide
        # with the next test's freshly inserted rows ("Identity map already had
        # an identity for..."). Only those are dropped; the class-level
        # hierarchy fixtures must stay attached.
        per_test = (NativeFinding, NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                    NativeRiskAcceptanceRevision, NativeVulnIntel,
                    AutoRiskAcceptanceRule, AuditLog)
        for obj in list(self.db.session.identity_map.values()):
            if isinstance(obj, per_test):
                self.db.session.expunge(obj)



    # -------------------------------------------------------------------------
    # Scenario 1: Snapshot does not mutate any finding state
    # -------------------------------------------------------------------------
    def test_snapshot_is_strictly_read_only(self):
        """Verify take_snapshot generates snapshots without evaluating or modifying auto-RA."""
        from services.analytics import take_snapshot
        from models.dashboard import AutoRiskAcceptanceRule

        f = _make_finding(self.db, self.test_a.id, title="Open Finding", severity="Low", risk_level="low")
        rule = AutoRiskAcceptanceRule(
            rule_name="Accept All Low",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        # Run snapshot
        take_snapshot(self.dojo_service, excluded_types=[], included_projects=[])

        self.db.session.refresh(f)
        self.assertTrue(f.active, "Finding active state must not be mutated by snapshot")
        self.assertFalse(f.risk_accepted, "Finding must not be risk_accepted by snapshot")

    # -------------------------------------------------------------------------
    # Scenario 2: Fail-closed target scoping (product vs project vs invalid)
    # -------------------------------------------------------------------------
    def test_project_scope_only_accepts_findings_in_targeted_project(self):
        """target_type='project' targets NativeProject (Component) and does not touch other projects."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule

        fa = _make_finding(self.db, self.test_a.id, title="Finding In Prod A", severity="Low", risk_level="low")
        fb = _make_finding(self.db, self.test_b.id, title="Finding In Prod B", severity="Low", risk_level="low")

        rule = AutoRiskAcceptanceRule(
            rule_name="Scoped to Prod A only",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="project",
            target_ids=str(self.prod_a.id),
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 1)

        self.db.session.refresh(fa)
        self.db.session.refresh(fb)
        self.assertTrue(fa.risk_accepted)
        self.assertFalse(fa.active)
        self.assertFalse(fb.risk_accepted, "Prod B finding must remain unaccepted")
        self.assertTrue(fb.active)

    def test_portfolio_scope_only_accepts_findings_in_targeted_portfolio(self):
        """target_type='product' targets NativeProduct (Portfolio) prod_type_id."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule

        fa = _make_finding(self.db, self.test_a.id, title="Finding In Port One", severity="Medium", risk_level="medium")
        fb = _make_finding(self.db, self.test_b.id, title="Finding In Port Two", severity="Medium", risk_level="medium")

        rule = AutoRiskAcceptanceRule(
            rule_name="Scoped to Port One",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="product",
            target_ids=str(self.pt_a.id),
            max_severity="Medium",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 1)

        self.db.session.refresh(fa)
        self.db.session.refresh(fb)
        self.assertTrue(fa.risk_accepted)
        self.assertFalse(fb.risk_accepted, "Portfolio Two finding must remain unaccepted")

    def test_empty_or_corrupted_scoped_target_ids_fails_closed(self):
        """When target_type is 'product' or 'project' but target_ids is empty/corrupt, rule is skipped."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule

        fa = _make_finding(self.db, self.test_a.id, title="Finding Alpha", severity="Low", risk_level="low")
        fb = _make_finding(self.db, self.test_b.id, title="Finding Beta", severity="Low", risk_level="low")

        rule_corrupt = AutoRiskAcceptanceRule(
            rule_name="Corrupt IDs Rule",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="project",
            target_ids="abc, ,,xyz",
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule_corrupt)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 0)
        self.assertEqual(len(stats['skipped_rules']), 1)
        # Tur 2: the message now names the entry that failed rather than only
        # reporting that nothing usable was left — dropping the unparseable
        # parts was the bug, so the reason has to say which part was rejected.
        self.assertIn("target_ids", stats['skipped_rules'][0]['reason'])
        self.assertIn("'abc'", stats['skipped_rules'][0]['reason'])

        self.db.session.refresh(fa)
        self.db.session.refresh(fb)
        self.assertFalse(fa.risk_accepted)
        self.assertFalse(fb.risk_accepted)

    # -------------------------------------------------------------------------
    # Scenario 3: Threat Intel Guardrails (KEV, Urgent, Unscored, Stale)
    # -------------------------------------------------------------------------
    def test_kev_listed_finding_is_unconditionally_blocked(self):
        """Live KEV finding can never be auto-accepted even if rule allows Critical."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule
        from models.native import NativeVulnIntel

        cve = "CVE-2026-9999"
        f = _make_finding(self.db, self.test_a.id, title="KEV Exploited", severity="High",
                          cve=cve, risk_level="urgent")

        # Add live KEV intel row
        intel = NativeVulnIntel(cve=cve, kev_listed=True, epss_score=0.95)
        self.db.session.add(intel)

        rule = AutoRiskAcceptanceRule(
            rule_name="Accept High",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            max_severity="High",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 0)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

    def test_unscored_finding_is_refused(self):
        """Findings with null/empty risk_level must not be treated as 'low'; they must be refused."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule

        f = _make_finding(self.db, self.test_a.id, title="Unscored Finding", severity="Low", risk_level=None)

        rule = AutoRiskAcceptanceRule(
            rule_name="Accept Low Severity",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 0)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)

    def test_non_robust_active_findings_are_ignored(self):
        """Mitigated, false_p, duplicate, or out_of_scope findings are ignored."""
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        from models.dashboard import AutoRiskAcceptanceRule

        f_fp = _make_finding(self.db, self.test_a.id, title="FP Finding", severity="Low", risk_level="low", false_p=True)
        f_dup = _make_finding(self.db, self.test_a.id, title="Dup Finding", severity="Low", risk_level="low", duplicate=True)
        f_mit = _make_finding(self.db, self.test_a.id, title="Mitigated Finding", severity="Low", risk_level="low", mitigated=datetime.now(timezone.utc))
        f_oos = _make_finding(self.db, self.test_a.id, title="OOS Finding", severity="Low", risk_level="low", out_of_scope=True)

        rule = AutoRiskAcceptanceRule(
            rule_name="Accept All Low",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        stats = run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)
        self.assertEqual(stats['findings_accepted'], 0)

    # -------------------------------------------------------------------------
    # Scenario 4: Atomic Claim & Transaction Rollback
    # -------------------------------------------------------------------------
    def test_claim_auto_risk_daily_slot_prevents_duplicate_runs(self):
        """Only one process/worker wins the daily slot claim per day."""
        from services.risk_approval_service import _claim_auto_risk_daily_slot
        today = date(2026, 9, 5)
        tomorrow = date(2026, 9, 6)

        self.assertTrue(_claim_auto_risk_daily_slot(self.db.session, today, job_name='test_ra_slot'))
        self.assertFalse(_claim_auto_risk_daily_slot(self.db.session, today, job_name='test_ra_slot'))
        self.assertTrue(_claim_auto_risk_daily_slot(self.db.session, tomorrow, job_name='test_ra_slot'))

    def test_atomic_transaction_rolls_back_completely_on_failure(self):
        """If error occurs inside create_pre_approved, RA container, flags, and audit are all rolled back."""
        from services.risk_approval_service import create_pre_approved
        from models.dashboard import AutoRiskAcceptanceRule, AuditLog
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding

        f = _make_finding(self.db, self.test_a.id, title="Rollback Test", severity="Low", risk_level="low")
        rule = AutoRiskAcceptanceRule(
            rule_name="Rollback Rule",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            max_severity="Low",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()

        # Patch _record_revision to raise an exception midway
        with patch('services.risk_approval_service._record_revision', side_effect=RuntimeError("Simulated mid-transaction failure")):
            with self.assertRaises(RuntimeError):
                create_pre_approved(self.db.session, rule, [f.id], self.dojo_service)

        self.db.session.refresh(f)
        self.assertFalse(f.risk_accepted)
        self.assertTrue(f.active)

        # Confirm no RA container or audit rows persisted
        ra_count = self.db.session.query(NativeRiskAcceptance).count()
        raf_count = self.db.session.query(NativeRiskAcceptanceFinding).count()
        audit_count = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept').count()

        self.assertEqual(ra_count, 0)
        self.assertEqual(raf_count, 0)
        self.assertEqual(audit_count, 0)

    # -------------------------------------------------------------------------
    # Scenario 5: Orphaned Risk-Accepted Findings Detection
    # -------------------------------------------------------------------------
    def test_find_orphaned_risk_accepted_findings(self):
        """Detects findings with risk_accepted=True without a NativeRiskAcceptanceFinding row."""
        from services.risk_approval_service import find_orphaned_risk_accepted_findings, create_pre_approved
        from models.dashboard import AutoRiskAcceptanceRule

        # 1. Normal properly linked risk-accepted finding
        f_linked = _make_finding(self.db, self.test_a.id, title="Linked RA", severity="Low", risk_level="low")
        rule = AutoRiskAcceptanceRule(
            rule_name="Rule for Linked",
            component_name="libssl",  # ARG-7: a rule names a CVE or a component
            target_type="global",
            is_active=True,
            created_by_email=self.admin.email,
        )
        self.db.session.add(rule)
        self.db.session.commit()
        create_pre_approved(self.db.session, rule, [f_linked.id], self.dojo_service)

        # 2. Orphaned risk-accepted finding (e.g. from legacy field flip)
        f_orphan = _make_finding(self.db, self.test_b.id, title="Legacy Orphan RA", severity="Low",
                                 risk_level="low", active=False, risk_accepted=True)
        self.db.session.commit()

        orphaned = find_orphaned_risk_accepted_findings(self.db.session)
        self.assertEqual(len(orphaned), 1)
        self.assertEqual(orphaned[0]['id'], f_orphan.id)
        self.assertEqual(orphaned[0]['title'], "Legacy Orphan RA")

    def test_orphaned_findings_api_endpoint(self):
        """Verify GET /api/v1/findings/orphaned-risk-accepted returns JSON report."""
        _make_finding(self.db, self.test_b.id, title="API Orphan RA", severity="Medium",
                      risk_level="medium", active=False, risk_accepted=True)
        self.db.session.commit()

        # Generate an API Token for testing
        from services.api_token_service import generate_api_token
        token_obj, raw_token = generate_api_token("test-api-token", scopes="read", all_projects=True)
        self.db.session.add(token_obj)
        self.db.session.commit()

        resp = self.client.get('/api/v1/findings/orphaned-risk-accepted', headers={'X-API-Key': raw_token})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn('count', data)
        self.assertIn('orphaned_findings', data)
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['orphaned_findings'][0]['title'], "API Orphan RA")


    # -------------------------------------------------------------------------
    # Rework R1 — the acceptance boundary re-validates; the caller is not a guard
    # -------------------------------------------------------------------------

    def _rule(self, **kw):
        from models.dashboard import AutoRiskAcceptanceRule
        kw.setdefault('rule_name', 'boundary probe')
        kw.setdefault('target_type', 'global')
        if 'cve' not in kw and 'component_name' not in kw:
            kw['component_name'] = 'libssl'   # ARG-7: a rule names a CVE or a component; _make_finding's default
        kw.setdefault('is_active', True)
        kw.setdefault('created_by_email', self.admin.email)
        rule = AutoRiskAcceptanceRule(**kw)
        self.db.session.add(rule)
        self.db.session.commit()
        return rule

    def _assert_nothing_recorded(self, finding):
        from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeRiskAcceptanceRevision)
        from models.dashboard import AuditLog
        self.assertEqual(self.db.session.query(NativeRiskAcceptance).count(), 0)
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).count(), 0)
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceRevision).count(), 0)
        self.assertEqual(
            self.db.session.query(AuditLog).filter_by(action='auto_risk_accept').count(), 0)
        self.db.session.refresh(finding)
        self.assertFalse(finding.risk_accepted)
        self.assertTrue(finding.active)

    def test_direct_service_call_refuses_an_urgent_finding(self):
        """R1: every guard lived in the rule engine's selection query, so the
        service that actually closes findings accepted whatever ids it was
        handed."""
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Urgent", risk_level="urgent")
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_direct_service_call_refuses_a_live_kev_finding(self):
        from models.native import NativeVulnIntel
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="KEV", cve="CVE-2021-44228",
                          risk_level="low")
        self.db.session.add(NativeVulnIntel(cve="CVE-2021-44228", epss_score=0.9, kev_listed=True))
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_direct_service_call_refuses_an_unscored_finding(self):
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Unscored", risk_level=None)
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_direct_service_call_refuses_a_human_triaged_finding(self):
        from services.risk_approval_service import create_pre_approved
        for label, kw in (('false positive', {'false_p': True, 'active': False}),
                          ('mitigated', {'mitigated': datetime(2026, 1, 1), 'active': False}),
                          ('out of scope', {'out_of_scope': True, 'active': False}),
                          ('duplicate', {'duplicate': True, 'active': False})):
            with self.subTest(triage=label):
                f = _make_finding(self.db, self.test_a.id, title=f"Triaged {label}",
                                  risk_level="low", **kw)
                self.db.session.commit()

                ra = create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)

                self.assertIsNone(ra)
                self.db.session.refresh(f)
                self.assertFalse(f.risk_accepted,
                                 f"a {label} finding is a human decision, not an auto-accept target")

    def test_direct_service_call_enforces_the_rules_own_severity_limit(self):
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Critical", severity="Critical",
                          risk_level="low")
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(max_severity="Low"),
                                 [f.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_direct_service_call_enforces_the_rules_own_risk_limit(self):
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Needs action",
                          risk_level="needs_action")
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(max_risk_level="low"),
                                 [f.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_state_changing_between_selection_and_acceptance_is_not_overwritten(self):
        """The nightly job queries first and writes afterwards. A finding
        triaged inside that window must win the race."""
        from services.risk_approval_service import create_pre_approved
        from models.native import NativeFinding
        eligible = _make_finding(self.db, self.test_a.id, title="Still eligible", risk_level="low")
        raced = _make_finding(self.db, self.test_a.id, title="Triaged mid-run", risk_level="low")
        self.db.session.commit()
        selected = [eligible.id, raced.id]

        # Someone false-positives `raced` after selection, before the write.
        real_get = self.db.session.get

        def _triage_on_read(model, ident, *a, **kw):
            obj = real_get(model, ident, *a, **kw)
            if model is NativeFinding and ident == raced.id and not raced.false_p:
                self.db.session.execute(
                    NativeFinding.__table__.update()
                    .where(NativeFinding.id == raced.id)
                    .values(false_p=True, active=False))
            return obj

        with patch.object(self.db.session, 'get', side_effect=_triage_on_read):
            ra = create_pre_approved(self.db.session, self._rule(), selected, self.dojo_service)

        self.db.session.expire_all()
        self.assertIsNotNone(ra, "the still-eligible finding is accepted")
        self.db.session.refresh(eligible)
        self.db.session.refresh(raced)
        self.assertTrue(eligible.risk_accepted)
        self.assertFalse(raced.risk_accepted,
                         "a finding triaged between selection and write is not accepted")
        revision = sorted(ra.revisions, key=lambda r: r.revision_no)[-1]
        self.assertEqual(revision.finding_ids, [eligible.id],
                         "the approved revision records what was accepted, not what was proposed")

    def test_a_partially_refused_batch_records_only_what_it_accepted(self):
        from services.risk_approval_service import create_pre_approved
        from models.native import NativeRiskAcceptanceFinding
        good = _make_finding(self.db, self.test_a.id, title="Low", risk_level="low")
        bad = _make_finding(self.db, self.test_a.id, title="Urgent", risk_level="urgent")
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(), [good.id, bad.id],
                                 self.dojo_service)

        self.assertIsNotNone(ra)
        linked = {m.finding_id for m in self.db.session.query(NativeRiskAcceptanceFinding)
                  .filter_by(risk_acceptance_id=ra.id).all()}
        self.assertEqual(linked, {good.id})
        self.db.session.refresh(bad)
        self.assertFalse(bad.risk_accepted)

    # -------------------------------------------------------------------------
    # Rework R2 — a rule's configuration is applied whole, or not at all
    # -------------------------------------------------------------------------

    def _run_rules(self):
        from services.risk_approval_service import run_auto_risk_acceptance_rules
        return run_auto_risk_acceptance_rules(self.db.session, dojo_service=self.dojo_service)

    def test_a_partially_corrupt_scope_skips_the_rule(self):
        """R2: `parsed_ids = [int(x) for x in raw if x.isdigit()]` turned
        "1,corrupt" into "just product 1" — a different, narrower-looking policy
        that nobody configured."""
        f = _make_finding(self.db, self.test_a.id, title="In scope", severity="Low",
                          risk_level="low")
        self.db.session.commit()
        self._rule(rule_name="Half-parsable scope", target_type="project",
                   target_ids=f"{self.prod_a.id},corrupt", max_severity="Low")

        stats = self._run_rules()

        self.assertEqual(stats['findings_accepted'], 0)
        self.assertEqual(len(stats['skipped_rules']), 1)
        self.assertIn('corrupt', stats['skipped_rules'][0]['reason'])
        self._assert_nothing_recorded(f)

    def test_a_scope_pointing_at_a_missing_target_skips_the_rule(self):
        f = _make_finding(self.db, self.test_a.id, title="In scope", severity="Low",
                          risk_level="low")
        self.db.session.commit()
        self._rule(rule_name="Deleted project", target_type="project",
                   target_ids="999999", max_severity="Low")

        stats = self._run_rules()

        self.assertEqual(stats['findings_accepted'], 0)
        self.assertIn('do not exist', stats['skipped_rules'][0]['reason'])
        self._assert_nothing_recorded(f)

    def test_an_unrecognised_severity_limit_skips_the_rule(self):
        """It used to drop the severity filter entirely, so a rule meant to
        accept only 'Sev-Low' accepted everything."""
        f = _make_finding(self.db, self.test_a.id, title="Critical", severity="Critical",
                          risk_level="low")
        self.db.session.commit()
        self._rule(rule_name="Typo'd severity", max_severity="Sev-Low")

        stats = self._run_rules()

        self.assertEqual(stats['findings_accepted'], 0)
        self.assertIn('max_severity', stats['skipped_rules'][0]['reason'])
        self._assert_nothing_recorded(f)

    def test_an_unrecognised_risk_limit_skips_the_rule(self):
        f = _make_finding(self.db, self.test_a.id, title="Needs action", severity="Low",
                          risk_level="needs_action")
        self.db.session.commit()
        self._rule(rule_name="Typo'd risk", max_severity="Low", max_risk_level="lowish")

        stats = self._run_rules()

        self.assertEqual(stats['findings_accepted'], 0)
        self.assertIn('max_risk_level', stats['skipped_rules'][0]['reason'])
        self._assert_nothing_recorded(f)

    def test_an_absent_limit_is_not_an_invalid_one(self):
        """A rule that simply sets no severity/risk limit is legitimate and must
        keep working — only a value that is set and unusable disables the rule."""
        f = _make_finding(self.db, self.test_a.id, title="Low", severity="Low",
                          risk_level="low")
        self.db.session.commit()
        self._rule(rule_name="No limits", max_severity=None, max_risk_level=None)

        stats = self._run_rules()

        self.assertEqual(stats['skipped_rules'], [])
        self.assertEqual(stats['findings_accepted'], 1)
        self.db.session.refresh(f)
        self.assertTrue(f.risk_accepted)

    def test_valid_scoped_rules_still_work(self):
        f = _make_finding(self.db, self.test_a.id, title="Low", severity="Low",
                          risk_level="low")
        other = _make_finding(self.db, self.test_b.id, title="Elsewhere", severity="Low",
                              risk_level="low")
        self.db.session.commit()
        self._rule(rule_name="Scoped", target_type="project",
                   target_ids=str(self.prod_a.id), max_severity="Low")

        stats = self._run_rules()

        self.assertEqual(stats['skipped_rules'], [])
        self.assertEqual(stats['findings_accepted'], 1)
        self.db.session.refresh(f); self.db.session.refresh(other)
        self.assertTrue(f.risk_accepted)
        self.assertFalse(other.risk_accepted)


    # -------------------------------------------------------------------------
    # Tur 3 R1 — scope is part of the rule, so the service verifies it too
    # -------------------------------------------------------------------------

    def test_direct_service_refuses_a_finding_outside_the_rules_project_scope(self):
        """Tur 3 R1: severity, risk and threat intel were re-checked at the
        acceptance boundary but SCOPE was still taken on the caller's word. A
        valid project-A-only rule, handed a project-B finding, accepted it —
        and scope is the part of a rule that says whose risk this is."""
        from services.risk_approval_service import create_pre_approved
        outside = _make_finding(self.db, self.test_b.id, title="Other project",
                                severity="Low", risk_level="low")
        self.db.session.commit()

        ra = create_pre_approved(
            self.db.session,
            self._rule(target_type='project', target_ids=str(self.prod_a.id)),
            [outside.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(outside)

    def test_direct_service_refuses_a_finding_outside_the_rules_portfolio_scope(self):
        from services.risk_approval_service import create_pre_approved
        outside = _make_finding(self.db, self.test_b.id, title="Other portfolio",
                                severity="Low", risk_level="low")
        self.db.session.commit()

        ra = create_pre_approved(
            self.db.session,
            self._rule(target_type='product', target_ids=str(self.pt_a.id)),
            [outside.id], self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(outside)

    def test_direct_service_accepts_a_finding_inside_the_scope(self):
        """The guard must not become a blanket refusal."""
        from services.risk_approval_service import create_pre_approved
        inside = _make_finding(self.db, self.test_a.id, title="In scope",
                               severity="Low", risk_level="low")
        self.db.session.commit()

        ra = create_pre_approved(
            self.db.session,
            self._rule(target_type='project', target_ids=str(self.prod_a.id)),
            [inside.id], self.dojo_service)

        self.assertIsNotNone(ra)
        self.db.session.refresh(inside)
        self.assertTrue(inside.risk_accepted)

    def test_direct_service_refuses_a_corrupt_or_missing_scope(self):
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="In scope", severity="Low",
                          risk_level="low")
        self.db.session.commit()
        for label, kw in (
            ('corrupt', {'target_type': 'project', 'target_ids': f'{self.prod_a.id},corrupt'}),
            ('deleted target', {'target_type': 'project', 'target_ids': '999999'}),
            ('scoped with no ids', {'target_type': 'project', 'target_ids': ''}),
            ('unknown target_type', {'target_type': 'squad', 'target_ids': '1'}),
        ):
            with self.subTest(scope=label):
                ra = create_pre_approved(self.db.session, self._rule(**kw), [f.id],
                                         self.dojo_service)
                self.assertIsNone(ra)
                self._assert_nothing_recorded(f)

    def test_direct_service_refuses_a_finding_the_rule_criteria_do_not_match(self):
        """Selection criteria get the same treatment as scope: the engine's
        query is an optimisation, not the authorisation."""
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Other component",
                          severity="Low", risk_level="low",
                          cve="CVE-2020-0001", component_name="libfoo")
        self.db.session.commit()

        self.assertIsNone(create_pre_approved(
            self.db.session, self._rule(cve="CVE-2099-9999"), [f.id], self.dojo_service))
        self.assertIsNone(create_pre_approved(
            self.db.session, self._rule(component_name="openssl"), [f.id], self.dojo_service))
        self._assert_nothing_recorded(f)

    def test_direct_service_refuses_an_inactive_rule(self):
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="In scope", severity="Low",
                          risk_level="low")
        self.db.session.commit()

        ra = create_pre_approved(self.db.session, self._rule(is_active=False), [f.id],
                                 self.dojo_service)

        self.assertIsNone(ra)
        self._assert_nothing_recorded(f)

    def test_scope_enforcement_does_not_weaken_the_earlier_guards(self):
        """Tur 2's urgent / live-KEV / race protections stay green."""
        from models.native import NativeVulnIntel
        from services.risk_approval_service import create_pre_approved
        urgent = _make_finding(self.db, self.test_a.id, title="Urgent", risk_level="urgent")
        kev = _make_finding(self.db, self.test_a.id, title="KEV", cve="CVE-2021-44228",
                            risk_level="low")
        self.db.session.add(NativeVulnIntel(cve="CVE-2021-44228", epss_score=0.9, kev_listed=True))
        self.db.session.commit()

        rule = self._rule(target_type='project', target_ids=str(self.prod_a.id))
        self.assertIsNone(create_pre_approved(self.db.session, rule, [urgent.id], self.dojo_service))
        self.assertIsNone(create_pre_approved(self.db.session, rule, [kev.id], self.dojo_service))

    # --- AUDIT-09: the rule's acceptance row names its actor and commits with the acceptance ----------------------

    def test_the_acceptance_row_names_the_rule_actor(self):
        from services.risk_approval_service import create_pre_approved
        from models.dashboard import AuditLog
        f = _make_finding(self.db, self.test_a.id, title="Low one", severity="Low", risk_level="low")
        self.db.session.commit()
        ra = create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)
        self.assertIsNotNone(ra)
        row = self.db.session.query(AuditLog).filter_by(action='auto_risk_accept', target_id=str(ra.id)).one()
        self.assertEqual((row.actor_type, row.user_name, row.user_role),
                         ('system', 'Auto risk acceptance rule', 'system'))
        self.assertIsNone(row.ip_address)

    def test_an_acceptance_whose_audit_row_cannot_be_built_is_not_recorded(self):
        from services.risk_approval_service import create_pre_approved
        from tests.audit_helpers import audit_row_fails_for
        f = _make_finding(self.db, self.test_a.id, title="Low two", severity="Low", risk_level="low")
        self.db.session.commit()
        with audit_row_fails_for('auto_risk_accept'), self.assertRaises(RuntimeError):
            create_pre_approved(self.db.session, self._rule(), [f.id], self.dojo_service)
        self._assert_nothing_recorded(f)

    # --- ARG-7 Phase 2: a rule names a CVE or a component; secret and licence findings are never auto-accepted -------

    def _admin_client(self):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin.id
            sess['_fresh'] = True
        return client

    def _stored_rules(self):
        from models.dashboard import AutoRiskAcceptanceRule
        self.db.session.expire_all()
        return [(r.rule_name, r.cve, r.component_name)
                for r in self.db.session.query(AutoRiskAcceptanceRule).order_by(AutoRiskAcceptanceRule.id)]

    def test_the_form_refuses_a_rule_without_cve_or_component_on_create_and_edit(self):
        """(i) The form is where an admin writes a rule; it refuses one that names neither, and keeps the stored rule
        unchanged when an edit would clear both."""
        refused = 'Enter a CVE, a component name, or both: a rule needs at least one.'
        client = self._admin_client()
        form = {'action': 'create', 'rule_name': 'No selector', 'target_type': 'global',
                'cve': '  ', 'component_name': '', 'max_severity': 'Low'}

        res = client.post('/config/rules', data=form, follow_redirects=True)
        self.assertEqual(res.status_code, 200)
        self.assertIn(refused, res.get_data(as_text=True))
        self.assertEqual(self._stored_rules(), [])

        self.assertEqual(client.post('/config/rules', data=dict(form, component_name='libssl')).status_code, 302)
        self.assertEqual(self._stored_rules(), [('No selector', '', 'libssl')])

        from models.dashboard import AutoRiskAcceptanceRule
        rule_id = self.db.session.query(AutoRiskAcceptanceRule).one().id
        edit = {'action': 'edit', 'id': str(rule_id), 'rule_name': 'Cleared', 'target_type': 'global',
                'cve': '', 'component_name': ' ', 'max_severity': 'Low', 'is_active': '1'}
        res = client.post('/config/rules', data=edit, follow_redirects=True)
        self.assertIn(refused, res.get_data(as_text=True))
        self.assertEqual(self._stored_rules(), [('No selector', '', 'libssl')])

        self.assertEqual(client.post('/config/rules', data=dict(edit, cve='CVE-2026-0007')).status_code, 302)
        self.assertEqual(self._stored_rules(), [('Cleared', 'CVE-2026-0007', '')])

    def test_a_stored_rule_without_cve_or_component_does_not_run(self):
        """(ii) A row stored before the form check, or written past it, never runs: _parse_rule refuses it, on the
        nightly run and on a direct create_pre_approved."""
        from services.risk_approval_service import create_pre_approved
        f = _make_finding(self.db, self.test_a.id, title="Would match anything", severity="Low", risk_level="low")
        self.db.session.commit()
        for label, kw in (('empty', {'cve': '', 'component_name': ''}),
                          ('null', {'cve': None, 'component_name': None}),
                          ('blank', {'cve': '  ', 'component_name': ' '})):
            with self.subTest(selector=label):
                rule = self._rule(rule_name=f"Stored before ARG-7 ({label})", max_severity="Low", **kw)
                stats = self._run_rules()
                self.assertEqual(stats['findings_accepted'], 0)
                self.assertEqual([s['rule_id'] for s in stats['skipped_rules']], [rule.id])
                self.assertIn('neither a CVE nor a component', stats['skipped_rules'][0]['reason'])
                self.assertIsNone(create_pre_approved(self.db.session, rule, [f.id], self.dojo_service))
                self._assert_nothing_recorded(f)
                rule.is_active = False
                self.db.session.commit()

    def _classified(self, finding, source_type):
        from models.dashboard import FindingClassification
        finding_id = finding.id      # read now: tearDown expunges the finding before the cleanup runs
        self.db.session.add(FindingClassification(finding_id=finding_id, source_type=source_type))
        self.db.session.commit()
        self.addCleanup(lambda: (self.db.session.query(FindingClassification)
                                 .filter_by(finding_id=finding_id).delete(), self.db.session.commit()))

    def test_a_component_rule_never_accepts_a_secret_or_licence_finding(self):
        """(iii) The rule's component matches all four; the two whose class is secret or licence -- read from their
        tags, or from a stored classification -- are refused at the acceptance boundary and by the nightly run."""
        from services.risk_approval_service import (_acceptance_refusal, _parse_rule, create_pre_approved)
        secret = _make_finding(self.db, self.test_a.id, title="Secret in libssl", severity="Low", risk_level="low",
                               file_path="src/config.py", tags=["secret"])
        licence = _make_finding(self.db, self.test_a.id, title="Licence of libssl", severity="Low", risk_level="low",
                                tags=["license"])
        stored_secret = _make_finding(self.db, self.test_a.id, title="Stored secret", severity="Low",
                                      risk_level="low")
        stored_licence = _make_finding(self.db, self.test_a.id, title="Stored licence", severity="Low",
                                       risk_level="low")
        self.db.session.commit()
        self._classified(stored_secret, 'secret')
        self._classified(stored_licence, 'license')
        self.assertEqual(self.dojo_service._determine_auto_classification(secret), 'secret')
        self.assertEqual(self.dojo_service._determine_auto_classification(licence), 'license')

        rule = self._rule(rule_name="Accept libssl", component_name="libssl", max_severity="Low")
        parsed = _parse_rule(self.db.session, rule)
        for finding in (secret, licence, stored_secret, stored_licence):
            with self.subTest(finding=finding.title):
                refusal = _acceptance_refusal(self.db.session, finding, rule, *parsed)
                self.assertEqual(getattr(refusal, 'code', None), 'never_auto_accepted')
                self.assertIsNone(create_pre_approved(self.db.session, rule, [finding.id], self.dojo_service))

        stats = self._run_rules()
        self.assertEqual((stats['rules_matched'], stats['findings_accepted']), (0, 0))
        for finding in (secret, licence, stored_secret, stored_licence):
            self._assert_nothing_recorded(finding)

    def test_a_component_rule_still_accepts_a_package_finding(self):
        """(iv) The guard is about the class, not the rule: a package finding the rule matches is accepted as before,
        next to a secret finding of the same component that is not."""
        package = _make_finding(self.db, self.test_a.id, title="log4j", severity="Low", risk_level="low",
                                component_name="org.apache.logging.log4j:log4j-core")
        secret = _make_finding(self.db, self.test_a.id, title="log4j secret", severity="Low", risk_level="low",
                               component_name="org.apache.logging.log4j:log4j-core", tags=["gitleaks"])
        self.db.session.commit()
        self.assertEqual(self.dojo_service._determine_auto_classification(package), 'package')

        self._rule(rule_name="Accept log4j-core", component_name="log4j-core", max_severity="Low")
        stats = self._run_rules()

        self.assertEqual((stats['rules_matched'], stats['findings_accepted']), (1, 1))
        self.db.session.refresh(package)
        self.assertTrue(package.risk_accepted)
        self.assertFalse(package.active)
        self._assert_nothing_recorded_for(secret)

    def _assert_nothing_recorded_for(self, finding):
        """One finding is still open and in no bundle (other findings may be)."""
        from models.native import NativeRiskAcceptanceFinding
        self.assertEqual(self.db.session.query(NativeRiskAcceptanceFinding).filter_by(finding_id=finding.id).count(), 0)
        self.db.session.refresh(finding)
        self.assertFalse(finding.risk_accepted)
        self.assertTrue(finding.active)


if __name__ == '__main__':
    unittest.main()
