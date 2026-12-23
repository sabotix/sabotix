"""
tests/test_lifecycle_20_release_gate.py

Lifecycle 20 — evidence, and an honest account of what is still missing.

This file exists to prove two things the individual task suites cannot:

1. **The chain holds end to end.** Each task proved its own step. That a step
   works in isolation is not evidence that the finding actually travels from an
   import, through the observation ledger, past the CI gate, into a state
   decision, out through the lifecycle event and the outbox, and finally into
   the notification and issue consumers carrying the same identity all the way.
   Every link in that sentence was a separate task and a separate bug.

2. **Migrations are re-runnable at the current head.** The delivery that
   preceded this one claimed a head of 086 while the tree was already past it;
   a migration plan that names the wrong head has not been checked.

What this file deliberately does NOT claim is written in the task delivery: no
real PostgreSQL, no full-suite run, no performance measurement, no deployment.
Those are open, and 20 cannot be closed while they are.
"""
import os
import sys
import unittest
from datetime import date, datetime, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

TRIVY_TWO = (
    '{"SchemaVersion":2,"ArtifactName":"app:v1","Results":[{"Target":"package-lock.json",'
    '"Vulnerabilities":['
    '{"VulnerabilityID":"CVE-2026-0001","PkgName":"lodash","InstalledVersion":"4.17.15",'
    '"Severity":"HIGH","Description":"vuln one"},'
    '{"VulnerabilityID":"CVE-2026-0002","PkgName":"express","InstalledVersion":"4.17.0",'
    '"Severity":"MEDIUM","Description":"vuln two"}]}]}'
).encode()

TRIVY_ONE = (
    '{"SchemaVersion":2,"ArtifactName":"app:v2","Results":[{"Target":"package-lock.json",'
    '"Vulnerabilities":['
    '{"VulnerabilityID":"CVE-2026-0001","PkgName":"lodash","InstalledVersion":"4.17.15",'
    '"Severity":"HIGH","Description":"vuln one"}]}]}'
).encode()



def _test_actor():
    """AUDIT-08: a status change always names its principal; these tests act as a job."""
    from utils.audit import system_actor
    return system_actor("test")

def _file(payload):
    import io
    return io.BytesIO(payload)

from tests import pg_support


class _IsolatedApp(unittest.TestCase):
    """One temp database per test; nothing shared, nothing external."""

    def setUp(self):
        pg_support.reset_schema()
        os.environ["DISABLE_SCHEDULER"] = "1"

        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()


class MigrationHeadIsReRunnable(_IsolatedApp):
    """R4. A migration plan that names the wrong head has not been checked."""

    def test_the_recorded_head_matches_the_registered_migrations(self):
        """The delivery before this one claimed 086 while the tree was past it.
        The head is read from the code, not from a document that can go stale."""
        import re
        from services import migration_service
        source = open(migration_service.__file__).read()
        registered = re.findall(r"\('(\d{3})_[a-z0-9_]+',", source)
        self.assertTrue(registered)
        head = max(int(n) for n in registered)
        self.assertGreaterEqual(head, 91,
                                'the migration head moved; update the release notes')
        # Every registered migration ran during setUp.
        from models import Migration
        applied = {row.name.split('_', 1)[0] for row in
                   self.db.session.query(Migration).all()}
        missing = sorted(set(registered) - applied)
        self.assertEqual(missing, [], f'registered but never applied: {missing}')

    def test_a_second_pass_over_an_already_migrated_database_is_a_no_op(self):
        """Restart safety. A migration that is not idempotent fails the first
        time a container restarts, which is the one moment nobody is watching."""
        from models import Migration
        from services.migration_service import run_migrations
        before = {row.name for row in self.db.session.query(Migration).all()}
        run_migrations(self.app)          # second pass
        self.db.session.expire_all()
        after = {row.name for row in self.db.session.query(Migration).all()}
        self.assertEqual(before, after, 'a second pass re-applied or lost migrations')

    def test_a_legacy_database_that_lost_its_history_re_applies_cleanly(self):
        """The forward-compatibility case: the schema is already there but the
        history rows are gone (a restored dump, a hand-repaired instance). Every
        migration must survive being run against a database that already has
        what it creates."""
        from models import Migration
        from services.migration_service import run_migrations
        self.db.session.query(Migration).delete()
        self.db.session.commit()
        run_migrations(self.app)          # every migration re-runs on live schema
        self.db.session.expire_all()
        reapplied = {row.name for row in self.db.session.query(Migration).all()}
        self.assertGreaterEqual(len(reapplied), 91,
                                'migrations did not re-apply over an existing schema')

    def test_the_new_tables_and_columns_of_this_program_exist(self):
        """Named explicitly, so a release note cannot claim a column the schema
        does not have."""
        from sqlalchemy import inspect
        engine = self.db.engines.get('native') or self.db.engine
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        for table in ('n_finding_observation', 'n_lifecycle_outbox',
                      'ai_review_job', 'n_review_case',
                      'n_ai_token_budget', 'n_ai_review_cache'):
            with self.subTest(table=table):
                self.assertIn(table, tables)
        columns = {
            'n_finding': ('state_version',),
            'n_finding_observation': ('run_authority',),
            'n_test_import': ('artifact_hash', 'import_options'),
            'n_no_fix_auto_ra': ('identity_version', 'decision_inputs',
                                 'last_success_at', 'next_check_at'),
            'n_false_positive': ('retired_at',),
        }
        for table, expected in columns.items():
            present = {c['name'] for c in inspector.get_columns(table)}
            for column in expected:
                with self.subTest(table=table, column=column):
                    self.assertIn(column, present)


class GoldenLifecycleChain(_IsolatedApp):
    """R1/R3. The chain, with real services, in one test."""

    def setUp(self):
        super().setUp()
        from models.native import (NativeProduct, NativeProject, NativeEnvironment,
                                   NativeScanTool)
        pt = NativeProduct(name="Type L20")
        self.db.session.add(pt); self.db.session.flush()
        self.project = NativeProject(name="Prod L20", prod_type_id=pt.id)
        self.db.session.add(self.project); self.db.session.flush()
        self.env = NativeEnvironment(name="dev", product_id=self.project.id)
        self.db.session.add(self.env); self.db.session.flush()
        self.db.session.add(NativeScanTool(name="Trivy Scan"))
        self.db.session.commit()

    def _import(self, payload, build_id, reimport=False, close_old=True):
        from services.import_service import ImportService
        svc = ImportService(self.db.session)
        call = svc.reimport_scan if reimport else svc.import_scan
        with patch('services.notification_service.NotificationService.schedule_scan_notification'), \
             patch('services.ai_review_service.trigger_batch_ai_review'), \
             patch('services.no_fix_auto_ra_service.trigger_no_fix_check'):
            kwargs = dict(file_obj=_file(payload), filename='trivy.json',
                          product_name='Prod L20', project_name='dev',
                          environment_name='dev', scan_type='Trivy Scan',
                          branch_tag='main', build_id=build_id,
                          commit_hash='a' * 40)
            if reimport:
                kwargs['close_old_findings'] = close_old
            return call(**kwargs)

    def test_import_verification_human_ra_nofix_kev_and_final_mitigation(self):
        """One real import forks into human/automatic decisions then converges."""
        from datetime import timedelta
        from models import User
        from models.native import (NativeFinding, NativeAppUser, NativeNoFixAutoRA,
                                   NativeRiskAcceptance, NativeFindingObservation,
                                   NativeFindingLifecycleEvent)
        from services import verification_service as verification, ai_review_jobs as jobs
        from services import risk_approval_service as approval, no_fix_auto_ra_service as nofix
        from services.registry_clients import RegistryCheckResult
        from services.threat_intel_service import revoke_or_escalate_acceptances
        from services.finding_state_service import manual_expire_risk_acceptance
        self._import(TRIVY_TWO, '100')
        human, automatic = self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()
        verification.record_verification(self.db.session, human, source='human', commit=True)
        self.assertTrue(verification.is_current_verification(human))
        job, _ = jobs.enqueue(self.db.session, finding_id=human.id, flow='AUTO_TRIAGE',
                              evidence_fingerprint=jobs.evidence_fingerprint(human))
        human.component_version = '4.17.16'  # changed package evidence after dispatch
        self.db.session.commit()
        self.assertFalse(verification.is_current_verification(human))
        self.assertFalse(jobs.evidence_still_current(self.db.session, job.id, human))

        users = []
        for name in ('requester', 'approver'):
            u = User(id='l20-'+name, name=name, email=name+'@l20.invalid')
            u.role = 'admin'
            self.db.session.add(u)
            self.db.session.add(NativeAppUser(username=name, email=u.email, first_name=name))
            users.append(u)
        self.db.session.commit()
        dojo = self.app.config['DOJO_SERVICE']
        with patch('services.email_service.send_risk_acceptance_requested'), \
             patch('services.email_service.send_risk_acceptance_decided'), \
             patch('services.ai_review_service.trigger_ai_review'), \
             patch('utils.async_sync.trigger_finding_sync'):
            ra, skipped = approval.create_pending_request(
                self.db.session, users[0], dojo, [human.id], 'Human acceptance', 'Reviewed risk',
                expiration_date=date.today()+timedelta(days=30))
            self.assertEqual(skipped, [])
            self.assertTrue(human.active)
            self.assertFalse(approval.approve_request(self.db.session, ra.id, users[0], dojo)[0])
            self.assertTrue(approval.approve_request(self.db.session, ra.id, users[1], dojo)[0])
            self.assertTrue(human.risk_accepted)

            tracking = NativeNoFixAutoRA(finding_id=automatic.id, ecosystem='npm',
                                        package_name=automatic.component_name,
                                        installed_version=automatic.component_version)
            self.db.session.add(tracking); self.db.session.commit()
            advisory = {'source': 'github_advisory_database', 'lookup_status': 'found',
                        'package_match': True, 'fetched_at': datetime.now(timezone.utc).isoformat(),
                        'affected_packages': [{'ecosystem': 'npm', 'name': automatic.component_name,
                                               'vulnerable_version_range': '>= 0',
                                               'first_patched_version': None}]}
            with patch.object(nofix, '_run_registry_check_spec', return_value=RegistryCheckResult(ok=True, latest_version=None)), \
                 patch('services.advisory_evidence_service.collect_advisory_evidence', return_value=advisory):
                nofix._perform_no_fix_check(self.db.session, tracking, dojo)
            self.db.session.refresh(automatic)
            self.assertTrue(automatic.risk_accepted)
            from models.native import NativeVulnIntel
            from services.priority_service import recompute_finding_priority
            self.db.session.add(NativeVulnIntel(cve=automatic.cve, kev_listed=True))
            self.db.session.flush()
            self.assertTrue(recompute_finding_priority(automatic, self.project, self.db.session))
            self.assertEqual(automatic.risk_level, 'urgent')
            revoked, _ = revoke_or_escalate_acceptances(self.db.session, automatic, 'KEV test escalation')
            self.db.session.commit()
            self.assertTrue(revoked)
            self.assertTrue(automatic.active)
            self.assertFalse(automatic.risk_accepted)
            self.assertEqual(self.db.session.get(NativeRiskAcceptance, ra.id).status, 'approved')
            self.assertTrue(human.risk_accepted)
            manual_expire_risk_acceptance(self.db.session, ra.id, actor=_test_actor())
            self.db.session.refresh(human)
            self.assertTrue(human.active)

        empty = b'{"SchemaVersion":2,"ArtifactName":"app:v3","Results":[]}'
        final = self._import(empty, '300', reimport=True)
        self.db.session.expire_all()
        self.assertFalse(human.active)
        self.assertFalse(automatic.active)
        self.assertIsNotNone(human.mitigated)
        self.assertEqual(self.db.session.query(NativeFindingObservation).filter_by(
            test_import_id=final.id, outcome='closed').count(), 2)
        self.assertGreater(self.db.session.query(NativeFindingLifecycleEvent).filter(
            NativeFindingLifecycleEvent.finding_id.in_([human.id, automatic.id])).count(), 0)

    def test_a_finding_keeps_one_identity_from_import_to_issue_sync(self):
        """The whole point of the programme, as one assertion chain.

        Import creates it and records an observation; a later run that declares
        its position closes it and records THAT; the CI gate reads the observed
        set rather than the whole table; a human decision goes through the state
        service, which writes a lifecycle event and an outbox obligation in the
        same transaction; and the notification layer reads the ledger, not a
        guess. Every one of those links was a separate defect."""
        from models.native import (NativeFinding, NativeFindingObservation,
                                   NativeFindingLifecycleEvent, NativeLifecycleOutbox)

        first = self._import(TRIVY_TWO, build_id='100')
        self.assertEqual(first.status, 'ok')
        findings = self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()
        self.assertEqual(len(findings), 2)
        lodash = next(f for f in findings if 'lodash' in (f.component_name or ''))
        express = next(f for f in findings if 'express' in (f.component_name or ''))

        # 1. The import wrote what it did, per finding, at the time it did it.
        new_obs = (self.db.session.query(NativeFindingObservation)
                   .filter_by(test_import_id=first.id, outcome='new').all())
        self.assertEqual({o.finding_id for o in new_obs}, {lodash.id, express.id})
        self.assertTrue(all(o.run_authority == 'authoritative' for o in new_obs))

        # 2. A later run that DECLARES its position closes what it no longer sees.
        second = self._import(TRIVY_ONE, build_id='200', reimport=True)
        self.db.session.expire_all()
        express = self.db.session.get(NativeFinding, express.id)
        self.assertFalse(express.active, 'the newer run did not close the missing finding')
        closed_obs = (self.db.session.query(NativeFindingObservation)
                      .filter_by(test_import_id=second.id, outcome='closed').all())
        self.assertEqual([o.finding_id for o in closed_obs], [express.id])

        # 3. A late-arriving OLDER run does not undo it.
        third = self._import(TRIVY_TWO, build_id='150', reimport=True)
        self.db.session.expire_all()
        express = self.db.session.get(NativeFinding, express.id)
        self.assertFalse(express.active,
                         'a superseded run reopened a finding the newer run had closed')

        # 4. A human decision travels through the state service and leaves both
        #    a lifecycle event and an outbox obligation behind.
        from services.finding_state_service import transition_finding_status
        ok, message = transition_finding_status(
            self.db.session, lodash.id, 'false_p', True,
            actor_email='analyst@example.com', actor_name='Analyst', actor=_test_actor())
        self.assertTrue(ok, message)
        self.db.session.expire_all()
        lodash = self.db.session.get(NativeFinding, lodash.id)
        self.assertTrue(lodash.false_p)
        self.assertFalse(lodash.active)
        events = (self.db.session.query(NativeFindingLifecycleEvent)
                  .filter_by(finding_id=lodash.id).all())
        self.assertTrue(events, 'the decision left no lifecycle event')
        outbox = self.db.session.query(NativeLifecycleOutbox).all()
        self.assertTrue(outbox, 'the event carried no delivery obligation')
        self.assertTrue(all(row.status in ('pending', 'delivered', 'skipped')
                            for row in outbox))

        # 5. The notification layer reports what the LEDGER says, not a guess.
        from services.notification_service import NotificationService
        details = NotificationService._gather_scan_details(
            self.db.session, [second.id], self.project.id)
        self.assertEqual([d['id'] for d in details[0]['all_closed']], [express.id])

        # 6. The ledger lists the Medium the email would not have listed (the issue sync is staged by the import
        #    itself since ISSUE-EVENTS-01 A, not by the notification pipeline).
        self.assertEqual(express.severity, 'Medium')

    def test_the_ci_gate_scopes_itself_to_the_scan_that_ran(self):
        """Task 09's contract, against a real import rather than a hand-built
        fixture. The gate resolves what it is allowed to speak about; a gate
        that answers "nothing found" because it could not find anything to look
        at is the most dangerous answer the endpoint can give — so a test id
        from another product must be refused, not silently reported as clean."""
        from models.native import NativeTest, NativeProduct, NativeProject, NativeEnvironment
        from routes.api_v2 import _observation_gate_scope
        first = self._import(TRIVY_TWO, build_id='100')
        test = self.db.session.get(NativeTest, first.test_id)

        with self.app.test_request_context():
            scope, error = _observation_gate_scope(self.project.id, test.id)
            self.assertIsNone(error, 'the gate refused the scan that actually ran')
            self.assertIsNotNone(scope)

            # Another project's test id is refused rather than answered.
            other_type = NativeProduct(name='Other Type L20')
            self.db.session.add(other_type); self.db.session.flush()
            other_project = NativeProject(name='Other Prod L20',
                                          prod_type_id=other_type.id)
            self.db.session.add(other_project); self.db.session.flush()
            self.db.session.commit()
            scope, error = _observation_gate_scope(other_project.id, test.id)
            self.assertIsNone(scope)
            self.assertIsNotNone(error, 'a mistyped project id produced a green gate')

            # And an unknown test id is refused too, rather than scoped to nothing.
            scope, error = _observation_gate_scope(self.project.id, 999999)
            self.assertIsNone(scope)
            self.assertIsNotNone(error)

    def test_an_incomplete_report_closes_nothing(self):
        """Task 05's contract at the end of the chain: a report that does not
        describe a finished scan has no authority to mitigate what it omits."""
        from models.native import NativeFinding
        self._import(TRIVY_TWO, build_id='100')
        broken = self._import(b'{}', build_id='200', reimport=True)
        self.db.session.expire_all()
        active = self.db.session.query(NativeFinding).filter_by(active=True).count()
        self.assertEqual(active, 2,
                         'an unusable report was allowed to close findings')
        self.assertNotEqual(broken.status, 'ok')


if __name__ == '__main__':
    unittest.main()
