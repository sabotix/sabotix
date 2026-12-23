"""ADV-28 test fixtures: one project with two Dependency-Check tests in two environments, and helpers that write
findings, advisory rows and verdicts the way the content check stores them. Not a test module.

Production shapes (internal review evidence §4): Dependency-Check names
`spring-webmvc-7.0.7.jar` `spring-core`, and `netty-codec-dns-4.1.132.Final.jar` `netty-transport`.
"""
import io
import os
import sys
import unittest
import zipfile
from datetime import date, datetime, timezone

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

SPRING = 'org.springframework'
NETTY = 'io.netty'

TABLES = ('retro_run_item', 'retro_run', 'n_note', 'n_finding_advisory_verdict', 'n_false_positive_finding',
          'n_false_positive', 'n_finding_lifecycle_event', 'n_finding_observation', 'n_no_fix_auto_ra',
          'n_review_case', 'n_risk_acceptance_finding', 'finding_classification', 'issue_link', 'ai_review_job',
          'ai_review', 'n_finding', 'n_advisory_intel', 'n_nvd_cve', 'n_advisory_content_run',
          'n_artifact_content_index', 'n_vuln_intel', 'scheduled_job_claim', 'audit_log')


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def jar_bytes(names):
    """A jar holding empty entries `names`: the content index reads class lists from these."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as jar:
        for name in names:
            jar.writestr(name, b'')
    return buffer.getvalue()


def fake_http_get(routes):
    """An `http_get` stand-in: `routes` maps a file name suffix of the URL to ('ok', bytes); anything else is not found.
    No network is used."""
    def _http_get(url, *, target=None, max_bytes, accept=None):
        for suffix, answer in routes.items():
            if url.endswith(suffix):
                return answer
        return 'not_found', None
    return _http_get


class Adv28Case(unittest.TestCase):
    PREFIX = 'adv28'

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
            admin = User(id=f'{cls.PREFIX}-admin', name='Admin 28', email=f'{cls.PREFIX}-admin@example.com')
            admin.role = 'admin'
            person = User(id=f'{cls.PREFIX}-person', name='Person 28', email=f'{cls.PREFIX}-person@example.com')
            person.role = 'admin'
            db.session.add_all([admin, person])
            db.session.flush()
            db.session.add(NativeAppUser(email=admin.email, first_name='Admin', last_name='', username=admin.id))
            portfolio = NativeProduct(name=f'{cls.PREFIX}-portfolio')
            db.session.add(portfolio)
            db.session.flush()
            project = NativeProject(name=f'{cls.PREFIX}-websuite', prod_type_id=portfolio.id)
            db.session.add(project)
            db.session.flush()
            env = NativeEnvironment(name='Development', product_id=project.id)
            other_env = NativeEnvironment(name='Production', product_id=project.id)
            dc = NativeScanTool(name=f'Dependency Check {cls.PREFIX}')
            db.session.add_all([env, other_env, dc])
            db.session.flush()
            test = NativeTest(title='OWASP Dependency Check', environment_id=env.id, scan_tool_id=dc.id,
                              scan_date=date.today())
            other = NativeTest(title='OWASP Dependency Check', environment_id=other_env.id, scan_tool_id=dc.id,
                               scan_date=date.today())
            db.session.add_all([test, other])
            db.session.commit()
            cls.test_id, cls.other_test_id, cls.project_id = test.id, other.id, project.id
            cls.admin_id, cls.person_id = admin.id, person.id
            db.session.remove()

    def setUp(self):
        from models import db
        self.db = db
        self.ctx = self.app.app_context()
        self.ctx.push()

    def tearDown(self):
        self.db.session.rollback()
        for table in TABLES:
            self.db.session.execute(text(f'DELETE FROM {table}'))
        self.db.session.commit()
        self.db.session.remove()
        self.ctx.pop()

    # -- fixtures ---------------------------------------------------------------------------------------------------

    def finding(self, name, version, *, group=SPRING, jar=None, cve='CVE-2026-41844', test_id=None, open_=True,
                false_p=False, file_path=None, tags=None, ecosystem='maven', **extra):
        """A Dependency-Check finding. `jar`: the scanned file's name (`file_path` ends with it); default the
        scanner's own `<name>-<version>.jar`."""
        from models.native import NativeFinding
        if file_path is None:
            file_path = f'/app/lib/{jar or f"{name}-{version}.jar"}' if ecosystem == 'maven' else 'package-lock.json'
        if tags is None:
            tags = ['sca', 'dependency-check', f'ecosystem:{ecosystem}']
            if ecosystem == 'maven':
                tags.append(f'purl-namespace:{group}')
        values = dict(title=f'{jar or name} - {cve}', severity='High', active=open_ and not false_p,
                      mitigated=None if open_ else datetime(2026, 9, 1), false_p=false_p, duplicate=False,
                      out_of_scope=False, risk_accepted=False, component_name=name, component_version=version,
                      cve=cve, file_path=file_path, test_id=test_id or self.test_id, date=date.today(),
                      risk_level='medium', tags=tags)
        values.update(extra)
        finding = NativeFinding(**values)
        self.db.session.add(finding)
        self.db.session.flush()
        return finding

    def verdict(self, finding, packages, *, ecosystem='maven', verdict='mismatch', content_result='absent',
                evidence=None, auto_action=None, cve=None):
        """`packages`: [(advisory package, vulnerable range)]."""
        from models.native import NativeFindingAdvisoryVerdict
        from services import advisory_content_service as acs
        if evidence is None:
            evidence = [{'advisory_package': name, 'outcome': acs.DISJOINT, 'finding_entries': 10,
                         'advisory_entries': 10, 'shared': 0} for name, _range in packages]
        row = NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem=ecosystem, package_name=finding.component_name,
            cve=cve if cve is not None else finding.cve, verdict=verdict, advisory_ids=['GHSA-adv28-test'],
            advisory_data_as_of=now(), content_result=content_result, content_evidence=evidence,
            content_checked_at=now(), auto_action=auto_action,
            advisory_packages=[{'ecosystem': ecosystem, 'canonical_ecosystem': ecosystem, 'name': name,
                                'vulnerable_version_range': rng} for name, rng in packages])
        row.content_advisory_fingerprint = acs.advisory_fingerprint(row)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def blocker(self, finding, verdict):
        from services import advisory_content_service as acs
        return acs.dismissal_blocker(self.db.session, finding, verdict)

    def fresh(self, model, key):
        self.db.session.expire_all()
        return self.db.session.get(model, key)
