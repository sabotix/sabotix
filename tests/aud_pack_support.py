"""Shared fixtures of the AUD-01 part 4 tests (the evidence pack collector): a portfolio with two projects and three
environments, a few people (with and without a dashboard account), and builders that write scans, findings, risk
acceptances, false positives, audit rows and reports the way the application leaves them, at the times the test names.

Times are naive UTC, as the database keeps them. `PERIOD` is 1 March to 31 May 2026, both days included."""
import hashlib
import os
import sys
import unittest
from datetime import date, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from sqlalchemy import text

from tests import pg_support

TRIVY, GITLEAKS, ZAP, OTHER = 'Trivy Scan', 'Gitleaks Scan', 'ZAP Scan', 'Pack Findings Scan'
PERIOD = (date(2026, 3, 1), date(2026, 5, 31))

#: Child tables first: every test starts from none of the rows the builders write.
DATA_TABLES = ('n_risk_acceptance_finding', 'n_risk_acceptance_revision', 'n_risk_acceptance',
               'n_false_positive_finding', 'n_false_positive', 'n_finding', 'n_test_import', 'n_test',
               'n_scan_report', 'audit_log')


def at(day, hour=12):
    """`day` ('2026-04-10') at `hour` as a naive datetime."""
    return datetime.combine(date.fromisoformat(day), datetime.min.time()) + timedelta(hours=hour)


class PackBase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import NativeAppUser, User, db
            from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool
            cls.people = {}
            for key, first, last, role, account in (
                    ('alice', 'Alice', 'Analyst', 'user', True), ('bob', 'Bob', 'Approver', 'sec_admin', True),
                    ('carol', 'Carol', 'NoAccount', None, False)):
                email = f'{key}@corp.example'
                if account:
                    user = User(id=f'pack_{key}', name=f'{first} {last}', email=email)
                    user.role = role
                    db.session.add(user)
                row = NativeAppUser(email=email, first_name=first, last_name=last, username=key)
                db.session.add(row)
                db.session.flush()
                cls.people[key] = row.id
            portfolio = NativeProduct(name='PackPortfolio')
            db.session.add(portfolio)
            db.session.flush()
            one = NativeProject(name='pack-one', prod_type_id=portfolio.id)
            two = NativeProject(name='pack-two', prod_type_id=portfolio.id)
            db.session.add_all([one, two])
            db.session.flush()
            e1 = NativeEnvironment(name='Main', product_id=one.id)
            e2 = NativeEnvironment(name='Staging', product_id=one.id)
            e3 = NativeEnvironment(name='Main', product_id=two.id)
            db.session.add_all([e1, e2, e3])
            tools = {}
            for name in (TRIVY, GITLEAKS, ZAP, OTHER):
                tool = NativeScanTool.query.filter_by(name=name).first() or NativeScanTool(name=name, aliases=[])
                db.session.add(tool)
                tools[name] = tool
            db.session.flush()
            cls.portfolio, cls.project1, cls.project2 = portfolio.id, one.id, two.id
            cls.env1, cls.env2, cls.env3 = e1.id, e2.id, e3.id
            cls.tools = {name: tool.id for name, tool in tools.items()}
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.clear()
        self.serial = 0
        self._tests = {}

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def clear(self):
        with self.db.engine.begin() as conn:
            for table in DATA_TABLES:
                conn.execute(text(f'DELETE FROM {table}'))

    def collect(self, scope=None, period=PERIOD):
        from services import audit_evidence_pack as pack
        return pack.collect({'project_ids': [self.project1, self.project2]} if scope is None else scope, period,
                            self.db.session)

    # -- builders ----------------------------------------------------------------------------------------------------

    def scan(self, env, tool, when, status='ok'):
        """One import of `tool` into `env` at `when` with `status`."""
        from models.native import NativeTest, NativeTestImport
        self.serial += 1
        test = NativeTest(environment_id=env, scan_tool_id=self.tools[tool], title=f'scan-{self.serial}',
                          scan_date=at(when).date() if isinstance(when, str) else when.date(),
                          created=at(when) if isinstance(when, str) else when)
        self.db.session.add(test)
        self.db.session.flush()
        self.db.session.add(NativeTestImport(test_id=test.id, status=status,
                                             created=at(when) if isinstance(when, str) else when))
        self.db.session.commit()

    def _findings_test(self, env):
        from models.native import NativeTest
        if env not in self._tests:
            test = NativeTest(environment_id=env, scan_tool_id=self.tools[OTHER], title='findings',
                              created=at('2026-01-01'))
            self.db.session.add(test)
            self.db.session.flush()
            self._tests[env] = test.id
        return self._tests[env]

    def finding(self, env, severity='High', opened='2026-04-01', mitigated=None, sla=None, **flags):
        """One finding in `env`: opened on the day `opened`, closed at `mitigated` (a day), SLA deadline `sla` (a day)."""
        from models.native import NativeFinding
        self.serial += 1
        row = NativeFinding(test_id=self._findings_test(env), title=f'finding-{self.serial}', severity=severity,
                            date=date.fromisoformat(opened), created=at(opened),
                            mitigated=at(mitigated) if mitigated else None, active=mitigated is None,
                            sla_expiration_date=date.fromisoformat(sla) if sla else None, **flags)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id

    def risk_acceptance(self, findings, name='ra', created='2026-04-02', status='approved', approved='2026-04-03',
                        expires=None, requester='alice', approver='bob', origin='human', rejected=None):
        from models.native import (NativeRiskAcceptance, NativeRiskAcceptanceFinding,
                                   NativeRiskAcceptanceRevision)
        row = NativeRiskAcceptance(
            name=name, origin=origin, status=status, created_at=at(created), created_by_id=self.people[requester],
            approved_by_id=self.people[approver] if status == 'approved' else None,
            approved_at=at(approved) if status == 'approved' and approved else None,
            expiration_date=date.fromisoformat(expires) if expires else None,
            proof='PROOF-SECRET', security_recommendation='RECOMMENDATION-SECRET')
        self.db.session.add(row)
        self.db.session.flush()
        for finding_id in findings:
            self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=row.id, finding_id=finding_id))
        if rejected:
            self.db.session.add(NativeRiskAcceptanceRevision(
                risk_acceptance_id=row.id, revision_no=1, status='rejected', name=name, requested_at=at(created),
                requested_by_id=self.people[requester], decided_at=at(rejected), decided_by_id=self.people[approver]))
        self.db.session.commit()
        return row.id

    def false_positive(self, findings, name='fp', justification='not reachable', created='2026-04-05',
                       retired=None, decider='alice', withdrawer='bob'):
        from models.native import NativeFalsePositive, NativeFalsePositiveFinding
        row = NativeFalsePositive(name=name, justification=justification, created_at=at(created),
                                  created_by_id=self.people[decider],
                                  retired_at=at(retired) if retired else None,
                                  retired_by_id=self.people[withdrawer] if retired else None)
        self.db.session.add(row)
        self.db.session.flush()
        for finding_id in findings:
            self.db.session.add(NativeFalsePositiveFinding(false_positive_id=row.id, finding_id=finding_id))
        self.db.session.commit()
        return row.id

    def audit(self, action, when, target_type='finding', target_id=None, detail='detail', name='Alice Analyst',
              email='alice@corp.example', role='user', ip='203.0.113.9', actor_type='human'):
        from models.dashboard import AuditLog
        self.db.session.add(AuditLog(user_name=name, user_email=email, user_role=role, actor_type=actor_type,
                                     action=action, target_type=target_type,
                                     target_id=None if target_id is None else str(target_id), detail=detail,
                                     ip_address=ip, timestamp=at(when) if isinstance(when, str) else when))
        self.db.session.commit()

    def report(self, number, generated, env=None, project=None, kind='environment', status='ready', fmt='pdf',
               data=None, pruned=None, scope_json=None, product_type=None):
        from models.native import NativeScanReport
        data = b'%PDF-1.4 ' + number.encode() if data is None else data
        row = NativeScanReport(
            report_no=number, kind=kind, status=status, format=fmt, environment_id=env, project_id=project,
            product_type_id=product_type, scope_json=scope_json, generated_at=at(generated), requested_at=at(generated),
            created=at(generated), size_bytes=len(data), pdf_sha256=hashlib.sha256(data).hexdigest(),
            pdf_data=None if pruned else data, pruned_at=at(pruned) if pruned else None)
        self.db.session.add(row)
        self.db.session.commit()
        return row.id
