"""NOFIX-REV-01-F1 and F3: the retire path of the No-Fix automatic risk acceptance and its ecosystem allow-list.

F1 (review C1, C8): a person's expiry of an acceptance is not rewritten as the robot's rejection, the row does not
ping-pong ineligible -> pending -> ineligible every night, a finding whose acceptance the robot retired is accepted again
when the evidence says so, a person's ended acceptance is not accepted again for the same package and version, and
an IntegrityError that is not a duplicate key is not read as a lost race. F3 (review C3): NuGet joined
`NO_FIX_ECOSYSTEMS`, and the list is enforced against the tracking row's own ecosystem.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from sqlalchemy import text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402

from models.dashboard import AuditLog, User  # noqa: E402
from models.native import (  # noqa: E402
    NativeEnvironment,
    NativeFinding,
    NativeNoFixAutoRA,
    NativeNote,
    NativeProduct,
    NativeProject,
    NativeRiskAcceptance,
    NativeRiskAcceptanceFinding,
    NativeScanTool,
    NativeTest,
)
from services.findings_service import FindingsService  # noqa: E402
from services.registry_clients import RegistryCheckResult  # noqa: E402
from tests import pg_support  # noqa: E402


def _now():
    return datetime.now(timezone.utc)


class NoFixRetirePathTestCase(unittest.TestCase):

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
        cls.app.config["WTF_CSRF_ENABLED"] = False
        cls.ctx = cls.app.app_context()
        cls.ctx.push()
        from models import db as _db
        cls.db = _db
        pt = NativeProduct(name="Type F1")
        cls.db.session.add(pt)
        cls.db.session.flush()
        prod = NativeProject(name="Prod F1", prod_type_id=pt.id)
        cls.db.session.add(prod)
        cls.db.session.flush()
        env = NativeEnvironment(name="dev", product_id=prod.id)
        cls.db.session.add(env)
        cls.db.session.flush()
        tool = NativeScanTool(name="Trivy Scan F1")
        cls.db.session.add(tool)
        cls.db.session.flush()
        cls.test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        cls.db.session.add(cls.test)
        cls.db.session.flush()
        admin = User(id="admin_f1", name="Admin F1", email="admin-f1@test.com")
        admin.role = "admin"
        cls.db.session.add(admin)
        cls.db.session.commit()
        cls.dojo_service = FindingsService(cls.db.session)

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def setUp(self):
        self.registry = RegistryCheckResult(ok=True, latest_version=None)
        self.registry_calls = MagicMock()
        patches = [
            patch('services.no_fix_auto_ra_service._check_registry', new=self._registry_answer),
            patch('services.no_fix_auto_ra_service._publication_checker', new=lambda *a, **k: (lambda v: True)),
            patch('services.advisory_evidence_service.collect_advisory_evidence', side_effect=self._advisory_for),
            patch('services.no_fix_auto_ra_service._get_product_contacts', new=lambda *a, **k: []),
            patch('services.no_fix_auto_ra_service.send_no_fix_reopened', new=lambda *a, **k: True),
            patch('services.no_fix_auto_ra_service.send_no_fix_digest', new=lambda *a, **k: True),
            # No network: a probe finds nothing, so a row keeps the ecosystem it already carries.
            patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem', new=lambda *a, **k: (None, None)),
            patch('services.no_fix_auto_ra_service._probe_maven_group_for_ecosystem',
                  new=lambda *a, **k: (None, None)),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _registry_answer(self, *args, **kwargs):
        self.registry_calls(*args)
        return self.registry

    def _advisory_for(self, cve, ecosystem, package_name, *args, **kwargs):
        github_ecosystem = {'pypi': 'pip', 'npm': 'npm', 'maven': 'maven', 'nuget': 'nuget'}
        return {
            'source': 'github_advisory_database', 'lookup_status': 'found',
            'package_match': True, 'advisory_ids': ['GHSA-f1'], 'advisory_urls': [],
            'affected_packages': [{
                'ecosystem': github_ecosystem.get(ecosystem, ecosystem),
                'name': package_name,
                'vulnerable_version_range': '>= 0',
                'first_patched_version': None,
            }],
            'machine_verified_package_mismatch': False,
            'fetched_at': _now().isoformat(),
        }

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.query(NativeNote).delete()
        self.db.session.query(AuditLog).delete()
        self.db.session.query(NativeNoFixAutoRA).delete()
        self.db.session.query(NativeRiskAcceptanceFinding).delete()
        from models.native import NativeRiskAcceptanceRevision
        self.db.session.query(NativeRiskAcceptanceRevision).delete()
        self.db.session.query(NativeRiskAcceptance).delete()
        self.db.session.query(NativeFinding).delete()
        self.db.session.commit()

    # -- builders -----------------------------------------------------------------------------------------------

    def _create_finding(self, **kwargs):
        defaults = {
            'test_id': self.test.id, 'title': 'Vulnerability in test-pkg', 'severity': 'High',
            'active': True, 'component_name': 'test-pkg', 'component_version': '1.0.0',
            'tags': ['sca'], 'mitigation': '', 'risk_level': 'high', 'cve': 'CVE-2026-0001',
            'date': date.today(),
        }
        defaults.update(kwargs)
        finding = NativeFinding(**defaults)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding

    def _tracking(self, finding, **kw):
        defaults = dict(finding_id=finding.id, ecosystem='pypi', package_name=finding.component_name,
                        installed_version=finding.component_version, status='pending', last_checked_at=_now())
        defaults.update(kw)
        row = NativeNoFixAutoRA(**defaults)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def _ra(self, finding, status='approved', **kw):
        ra = NativeRiskAcceptance(name=f"Auto: No Fix Available ({finding.component_name})", proof='x',
                                  status=status, approved_at=_now(), origin='no_fix', **kw)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
        self.db.session.commit()
        return ra

    def _night(self, row_id=None):
        """One run of the nightly job; every row is due."""
        from services.no_fix_auto_ra_service import run_no_fix_daily_job
        self.db.session.query(NativeNoFixAutoRA).update({'next_check_at': _now() - timedelta(days=1)})
        self.db.session.commit()
        run_no_fix_daily_job(self.app)
        self.db.session.expire_all()
        return self.db.session.get(NativeNoFixAutoRA, row_id) if row_id else None

    def _audit_count(self, action='auto_ra_ineligible'):
        return self.db.session.query(AuditLog).filter_by(action=action).count()

    def _approved_count(self, finding):
        return self.db.session.query(NativeRiskAcceptance).join(NativeRiskAcceptanceFinding).filter(
            NativeRiskAcceptanceFinding.finding_id == finding.id,
            NativeRiskAcceptance.status == 'approved').count()

    # -- F1: the retire path ------------------------------------------------------------------------------------

    def test_f1_pinned_a_robot_retired_acceptance_does_not_ping_pong_and_is_accepted_again(self):
        """The reviewer's F3 (C1): row ineligible, pointing at an acceptance the threat-intel revoke rejected."""
        f = self._create_finding()
        ra = self._ra(f, status='rejected', rejection_reason='Risk score predates the current threat intel')
        row = self._tracking(f, status='ineligible', risk_acceptance_id=ra.id,
                             skip_reason='Risk score predates the current threat intel; rescore first',
                             next_check_at=_now() - timedelta(days=1))
        audit_before = self._audit_count()
        row = self._night(row.id)
        first_night = self._audit_count() - audit_before
        row = self._night(row.id)
        second_night = self._audit_count() - audit_before
        self.assertEqual((row.status, first_night, second_night, self._approved_count(f)), ('active', 0, 0, 1))
        self.db.session.refresh(ra)
        self.assertEqual(ra.status, 'rejected')
        self.assertEqual(ra.rejection_reason, 'Risk score predates the current threat intel')
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)
        self.assertNotEqual(row.risk_acceptance_id, ra.id)
        self.assertIsNone(row.retired_component_digest, 'the robot retired it, no person did')

    def test_f1_a_person_expiry_is_left_as_the_person_wrote_it_and_the_row_holds(self):
        from services.finding_state_service import manual_expire_risk_acceptance
        from utils.audit import system_actor
        f = self._create_finding(active=False, risk_accepted=True)
        ra = self._ra(f)
        row = self._tracking(f, status='active', risk_acceptance_id=ra.id, outcome='confirmed_no_fix',
                             last_success_at=_now() - timedelta(days=1))
        ok, message, _ = manual_expire_risk_acceptance(self.db.session, ra.id, actor=system_actor('test'))
        self.assertTrue(ok, message)
        self.db.session.expire_all()
        audit_before = self._audit_count()

        row = self._night(row.id)
        ra = self.db.session.get(NativeRiskAcceptance, ra.id)
        self.assertEqual(ra.status, 'expired', 'the robot did not rewrite a person expiry as a rejection')
        self.assertIsNone(ra.rejection_reason)
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)
        self.assertTrue(row.retired_component_digest)
        self.assertIn('A person ended', row.skip_reason)
        self.assertEqual(self._approved_count(f), 0)
        self.assertEqual(self._audit_count() - audit_before, 1, 'one audit row, written when the link was let go')

        # Later nights: nothing changes, nothing is written, nothing is accepted.
        for _ in range(2):
            row = self._night(row.id)
            self.assertEqual(row.status, 'ineligible')
            self.assertEqual(self._approved_count(f), 0)
        self.assertEqual(self._audit_count() - audit_before, 1)
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'expired')

    def test_f1_a_person_ended_row_is_decided_anew_when_the_version_changes(self):
        from services.finding_state_service import manual_expire_risk_acceptance
        from services.no_fix_auto_ra_service import revalidate_tracking_for_finding
        from utils.audit import system_actor
        f = self._create_finding(active=False, risk_accepted=True)
        ra = self._ra(f)
        row = self._tracking(f, status='active', risk_acceptance_id=ra.id, outcome='confirmed_no_fix',
                             last_success_at=_now() - timedelta(days=1))
        manual_expire_risk_acceptance(self.db.session, ra.id, actor=system_actor('test'))
        self.db.session.expire_all()
        row = self._night(row.id)
        self.assertEqual((row.status, self._approved_count(f)), ('ineligible', 0))

        f = self.db.session.get(NativeFinding, f.id)
        f.component_version = '1.0.2'
        self.db.session.commit()
        revalidate_tracking_for_finding(self.db.session, f.id, 'version changed')
        self.db.session.commit()
        row = self._night(row.id)
        self.assertEqual(row.status, 'active')
        self.assertEqual(self._approved_count(f), 1)
        self.assertIsNone(row.retired_component_digest, 'a new acceptance in force ends the hold')
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'expired')

    def test_f1_a_person_revocation_holds_the_row_like_an_expiry(self):
        f = self._create_finding(active=True, risk_accepted=False)
        ra = self._ra(f, status='revoked')
        row = self._tracking(f, status='active', risk_acceptance_id=ra.id, outcome='confirmed_no_fix')
        row = self._night(row.id)
        self.assertEqual((row.status, self._approved_count(f)), ('ineligible', 0))
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'revoked')

    def test_f1_a_finding_taken_out_of_an_approved_acceptance_is_not_accepted_again(self):
        f = self._create_finding(active=True, risk_accepted=False)
        ra = self._ra(f)
        row = self._tracking(f, status='active', risk_acceptance_id=ra.id, outcome='confirmed_no_fix')
        row = self._night(row.id)
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)
        self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'rejected',
                         'an empty approved acceptance is cleaned up')
        row = self._night(row.id)
        self.assertEqual((row.status, self._approved_count(f)), ('ineligible', 0))

    def test_f1_the_robot_still_rejects_an_approved_acceptance_it_retires_by_evidence(self):
        f = self._create_finding(active=False, risk_accepted=True)
        ra = self._ra(f)
        row = self._tracking(f, status='active', risk_acceptance_id=ra.id, outcome='confirmed_no_fix')
        f.risk_level = 'urgent'
        self.db.session.commit()
        row = self._night(row.id)
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)
        self.assertIsNone(row.retired_component_digest)
        ra = self.db.session.get(NativeRiskAcceptance, ra.id)
        self.assertEqual(ra.status, 'rejected')
        self.assertTrue(ra.rejection_reason)
        f = self.db.session.get(NativeFinding, f.id)
        self.assertTrue(f.active)
        self.assertFalse(f.risk_accepted)

    def test_f1_create_does_not_return_a_retired_acceptance_as_if_it_were_new(self):
        from services.no_fix_auto_ra_service import create_no_fix_risk_acceptance
        f = self._create_finding()
        old = self._ra(f, status='rejected')
        row = self._tracking(f, status='pending', risk_acceptance_id=old.id, outcome='confirmed_no_fix')
        created = create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service)
        self.assertIsNotNone(created)
        self.assertNotEqual(created.id, old.id)
        self.assertEqual(created.status, 'approved')
        self.db.session.refresh(row)
        self.assertEqual((row.risk_acceptance_id, row.retired_risk_acceptance_id), (created.id, old.id))

    def test_f1_an_approved_acceptance_is_still_returned_as_it_is(self):
        from services.no_fix_auto_ra_service import create_no_fix_risk_acceptance
        f = self._create_finding(active=False, risk_accepted=True)
        ra = self._ra(f)
        row = self._tracking(f, status='pending', risk_acceptance_id=ra.id)
        self.assertEqual(create_no_fix_risk_acceptance(self.db.session, row, self.dojo_service).id, ra.id)

    # -- C8: IntegrityError -------------------------------------------------------------------------------------

    def test_c8_a_duplicate_row_is_a_lost_race_and_any_other_integrity_error_is_raised(self):
        from services.no_fix_auto_ra_service import _track_ineligible_finding
        f = self._create_finding()
        self._tracking(f)
        self.assertIsNone(_track_ineligible_finding(self.db.session, f, 'duplicate finding_id: a lost race'))

        ghost = SimpleNamespace(id=2_000_000_000, component_name='ghost', component_version='1.0.0')
        with self.assertRaises(IntegrityError) as caught:
            _track_ineligible_finding(self.db.session, ghost, 'a foreign key failure is not a lost race')
        self.assertEqual(getattr(caught.exception.orig, 'pgcode', None), '23503')
        self.db.session.rollback()

    def test_c8_the_daily_claim_raises_on_an_integrity_error_that_is_not_a_duplicate(self):
        # F6: the daily claim is `job_claim_service.claim_date`; its INSERT fallback checks SQLSTATE 23505 too.
        from services.job_claim_service import claim_date

        class _NotNull(Exception):
            pgcode = '23502'

        session = MagicMock()
        session.execute.return_value = SimpleNamespace(rowcount=0)
        session.query.return_value.filter_by.return_value.first.return_value = None
        session.add.side_effect = IntegrityError('insert', {}, _NotNull())
        with self.assertRaises(IntegrityError):
            claim_date(session, 'c8-claim-test', date.today())
        session.rollback.assert_called()

        class _Duplicate(Exception):
            pgcode = '23505'

        session = MagicMock()
        session.execute.return_value = SimpleNamespace(rowcount=0)
        session.query.return_value.filter_by.return_value.first.return_value = None
        session.add.side_effect = IntegrityError('insert', {}, _Duplicate())
        self.assertFalse(claim_date(session, 'c8-claim-test', date.today()))

    # -- F3: the ecosystem allow-list on the row ----------------------------------------------------------------

    def test_f3_nuget_is_on_the_allow_list_and_a_nuget_row_is_accepted(self):
        from services.no_fix_auto_ra_service import NO_FIX_ECOSYSTEMS, _perform_no_fix_check
        self.assertIn('nuget', NO_FIX_ECOSYSTEMS)
        f = self._create_finding(component_name='Newtonsoft.Json', component_version='12.0.1',
                                 title='Vulnerability in Newtonsoft.Json')
        row = self._tracking(f, ecosystem='nuget', package_name='Newtonsoft.Json', installed_version='12.0.1')
        _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.db.session.refresh(row)
        self.assertEqual((row.status, row.outcome), ('active', 'confirmed_no_fix'))
        self.assertIsNotNone(row.risk_acceptance_id)

    def test_f3_a_row_whose_ecosystem_is_off_the_list_is_not_checked_or_accepted(self):
        from services.no_fix_auto_ra_service import _perform_no_fix_check
        f = self._create_finding()
        row = self._tracking(f, ecosystem='go', package_name='github.com/x/y')
        _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.db.session.refresh(row)
        self.assertEqual(row.status, 'ineligible')
        self.assertIsNone(row.risk_acceptance_id)
        self.assertIn("'go'", row.skip_reason)
        self.registry_calls.assert_not_called()

    def test_f3_an_acceptance_in_force_on_such_a_row_is_retired_like_any_ineligibility(self):
        from services.no_fix_auto_ra_service import _perform_no_fix_check
        f = self._create_finding(active=False, risk_accepted=True)
        ra = self._ra(f)
        row = self._tracking(f, status='active', ecosystem='crates.io', package_name='serde',
                             risk_acceptance_id=ra.id, outcome='confirmed_no_fix')
        _perform_no_fix_check(self.db.session, row, self.dojo_service)
        self.db.session.refresh(row)
        self.db.session.refresh(ra)
        self.assertEqual(row.status, 'ineligible')
        self.assertEqual(ra.status, 'rejected')
        self.assertIn("'crates.io'", ra.rejection_reason)
        self.assertEqual(row.retired_risk_acceptance_id, ra.id)

    def test_f3_a_probe_that_names_an_ecosystem_off_the_list_does_not_make_a_pending_row(self):
        from services.no_fix_auto_ra_service import _resolve_and_track_ambiguous_findings
        f = self._create_finding(component_name='unresolvable-lib', component_version='3.0.0')
        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem',
                   new=lambda *a, **k: ('go', 'github.com/x/unresolvable-lib')), \
                patch('services.no_fix_auto_ra_service.feed_version_source.feed_mode', new=lambda: False):
            created = _resolve_and_track_ambiguous_findings(self.db.session, self.dojo_service, [f])
        self.assertEqual(created, [])
        row = self.db.session.query(NativeNoFixAutoRA).filter_by(finding_id=f.id).one()
        self.assertEqual(row.status, 'ineligible')
        self.assertIn("'go'", row.skip_reason)

    def test_f3_a_probe_that_names_nuget_makes_a_pending_row(self):
        from services.no_fix_auto_ra_service import _resolve_and_track_ambiguous_findings
        f = self._create_finding(component_name='Unresolvable.Lib', component_version='3.0.0')
        with patch('services.no_fix_auto_ra_service._probe_registries_for_ecosystem',
                   new=lambda *a, **k: ('nuget', 'Unresolvable.Lib')), \
                patch('services.no_fix_auto_ra_service.feed_version_source.feed_mode', new=lambda: False):
            created = _resolve_and_track_ambiguous_findings(self.db.session, self.dojo_service, [f])
        self.assertEqual(len(created), 1)
        row = self.db.session.get(NativeNoFixAutoRA, created[0])
        self.assertEqual((row.status, row.ecosystem), ('pending', 'nuget'))

    def test_f3_a_registry_route_naming_an_ecosystem_off_the_list_parks_an_unaccepted_row(self):
        from services.no_fix_auto_ra_service import requeue_rows_for_registry_route
        f = self._create_finding()
        row = self._tracking(f, status='pending')
        route = SimpleNamespace(ecosystem='go', id=987654)
        with patch('services.package_registry_service.registry_route_candidate', new=lambda r, name: name), \
                patch('services.package_registry_service.bump_routing_revision', new=lambda s: None), \
                patch('services.no_fix_auto_ra_service._route_scoped_rows', new=lambda *a, **k: [row]), \
                patch('services.no_fix_auto_ra_service._read_int_cursor', new=lambda *a, **k: 0), \
                patch('services.no_fix_auto_ra_service._write_int_cursor', new=lambda *a, **k: None):
            matched = requeue_rows_for_registry_route(self.db.session, route, limit=10)
        self.assertEqual(matched, 1)
        self.db.session.refresh(row)
        self.assertEqual((row.status, row.ecosystem), ('ineligible', 'go'))


class Migration255TestCase(unittest.TestCase):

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

    @classmethod
    def tearDownClass(cls):
        cls.db.session.remove()
        cls.ctx.pop()

    def _columns(self):
        with self.db.engine.connect() as conn:
            return {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('n_no_fix_auto_ra') "
                "AND attnum > 0 AND NOT attisdropped")).all()}

    def test_migration_255_is_registered_and_is_a_no_op_when_run_again(self):
        from services.migration_service import _migrate_255_no_fix_retired_risk_acceptance as m255
        import services.migration_service as migration_service
        import inspect
        self.assertIn("'255_no_fix_retired_risk_acceptance'", inspect.getsource(migration_service))
        self.assertFalse(m255(self.app), 'the model built both columns already')
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_no_fix_auto_ra DROP COLUMN retired_risk_acceptance_id'))
            conn.execute(text('ALTER TABLE n_no_fix_auto_ra DROP COLUMN retired_component_digest'))
        try:
            self.assertTrue(m255(self.app))
            self.assertLessEqual({'retired_risk_acceptance_id', 'retired_component_digest'}, self._columns())
            self.assertFalse(m255(self.app), 'a second run changes nothing')
        finally:
            with self.db.engine.begin() as conn:
                conn.execute(text('ALTER TABLE n_no_fix_auto_ra ADD COLUMN IF NOT EXISTS '
                                  'retired_risk_acceptance_id INTEGER REFERENCES n_risk_acceptance(id)'))
                conn.execute(text('ALTER TABLE n_no_fix_auto_ra ADD COLUMN IF NOT EXISTS '
                                  'retired_component_digest VARCHAR(16)'))

    def test_migration_255_adds_only_the_missing_column_and_backfills_nothing(self):
        from services.migration_service import _migrate_255_no_fix_retired_risk_acceptance as m255
        self.db.session.remove()
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE n_no_fix_auto_ra DROP COLUMN retired_component_digest'))
        try:
            self.assertTrue(m255(self.app))
            self.assertIn('retired_component_digest', self._columns())
            with self.db.engine.connect() as conn:
                self.assertEqual(conn.execute(text(
                    'SELECT COUNT(*) FROM n_no_fix_auto_ra WHERE retired_risk_acceptance_id IS NOT NULL '
                    'OR retired_component_digest IS NOT NULL')).scalar(), 0)
        finally:
            with self.db.engine.begin() as conn:
                conn.execute(text('ALTER TABLE n_no_fix_auto_ra ADD COLUMN IF NOT EXISTS '
                                  'retired_component_digest VARCHAR(16)'))


if __name__ == '__main__':
    unittest.main()
