"""Shared fixtures for the INTG-02 part C tests: a migrated schema, findings and links, and fake trackers that answer
at the HTTP layer (`requests` for GitLab, `urllib.request.urlopen` for GitHub, Jira and Azure DevOps). Nothing is
ever sent over the network; the suite refuses outside connections anyway."""
import io
import json
import os
import unittest
import urllib.error
import urllib.parse
from datetime import date, datetime, timezone
from unittest.mock import MagicMock, patch

from tests import pg_support

GITLAB_URL = 'https://gitlab.example.com'
PROJECT = 'grp/app'


# -- GitLab over `requests` ---------------------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body
        self.text = json.dumps(body) if body is not None else ''
        self.headers = headers or {}

    def json(self):
        return self._body


class FakeGitLab:
    """A GitLab REST v4 stand-in at the HTTP session (`requests.Session.request`, which `IntegrationHttp` sends
    through since INTG-03 part C2; it used to replace `services.gitlab_service.requests.get/put/post`).

    `issues` maps (project path, iid) to 'opened' / 'closed'; `projects` is the set of paths that exist. A request
    for an issue or project that is not there answers 404, the way GitLab does. `answers` maps (method, kind) to a
    FakeResponse (or a list of them, used in order) that overrides the default for that kind of request: kinds are
    'issue' (GET/PUT on one issue), 'notes', 'create', 'project'.
    """

    def __init__(self):
        self.issues = {}
        self.projects = set()
        self.answers = {}
        self.requests = []
        self.next_iid = 100

    def install(self, test_case):
        patcher = patch('requests.sessions.Session.request',
                        side_effect=lambda method, url, **kw: self.handle(method.upper(), url, **kw))
        patcher.start()
        test_case.addCleanup(patcher.stop)
        return self

    def writes(self):
        return [r for r in self.requests if r[0] != 'GET']

    def _override(self, method, kind):
        answer = self.answers.get((method, kind))
        if isinstance(answer, list):
            return answer.pop(0) if len(answer) > 1 else answer[0]
        return answer

    def handle(self, method, url, params=None, json=None, headers=None, timeout=None, **_options):
        self.requests.append((method, url, params, json))
        path = urllib.parse.urlparse(url).path
        rest = path.split('/api/v4/projects/', 1)[1]
        segments = [urllib.parse.unquote(seg) for seg in rest.split('/')]
        project = segments[0]
        if len(segments) == 1:
            kind = 'project'
        elif len(segments) == 2:
            kind = 'create' if method == 'POST' else 'list'
        elif len(segments) == 3:
            kind = 'issue'
        else:
            kind = 'notes'
        override = self._override(method, kind)
        if override is not None:
            return override
        if project not in self.projects:
            return FakeResponse(404, {'message': '404 Project Not Found'})
        if kind == 'project':
            return FakeResponse(200, {'id': 77, 'path_with_namespace': project})
        if kind == 'create':
            self.next_iid += 1
            self.issues[(project, str(self.next_iid))] = 'opened'
            return FakeResponse(201, {'iid': self.next_iid, 'id': 9000 + self.next_iid, 'project_id': 77,
                                      'web_url': f'{GITLAB_URL}/{project}/-/issues/{self.next_iid}',
                                      'confidential': bool((json or {}).get('confidential'))})
        if kind == 'list':
            iids = (params or {}).get('iids[]')
            if method == 'GET' and iids is not None:
                # INTG-09 part A1: the polling engine's batch read, `GET /projects/:id/issues?iids[]=...&state=all`.
                return FakeResponse(200, [self.issue_doc(project, str(iid)) for iid in iids
                                          if (project, str(iid)) in self.issues])
            return FakeResponse(200, [])
        iid = segments[2]
        if (project, iid) not in self.issues:
            return FakeResponse(404, {'message': '404 Not found'})
        if kind == 'notes':
            return FakeResponse(201, {'id': 1})
        if method == 'PUT':
            event = (params or {}).get('state_event')
            if event == 'close':
                self.issues[(project, iid)] = 'closed'
            elif event == 'reopen':
                self.issues[(project, iid)] = 'opened'
        return FakeResponse(200, self.issue_doc(project, iid))

    #: The timestamps every issue document carries (INTG-09: `closed_at` is the tracker's own time of a close).
    CLOSED_AT = '2026-10-03T14:12:00.000Z'
    UPDATED_AT = '2026-10-03T14:12:00.000Z'

    def issue_doc(self, project, iid):
        state = self.issues[(project, iid)]
        return {'iid': int(iid), 'id': 9000 + int(iid), 'project_id': 77, 'state': state,
                'closed_at': self.CLOSED_AT if state == 'closed' else None, 'updated_at': self.UPDATED_AT,
                'moved_to_id': None, 'web_url': f'{GITLAB_URL}/{project}/-/issues/{iid}'}


# -- GitHub / Jira / Azure DevOps over urllib ---------------------------------------------------------------------

class _UrlResponse:
    def __init__(self, status, body, headers=None):
        self.status = status
        self._body = json.dumps(body).encode() if body is not None else b''
        self.headers = headers or {}

    def read(self, size=-1):
        # sec-082b L5: the legacy paths read capped (`no_redirect.read_capped`), as urllib's own response allows.
        return self._body if size is None or size < 0 else self._body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeUrlopen:
    """`urlopen` stand-in answering from a script of (status, body[, headers]) in order; 400+ raises HTTPError, an
    exception instance is raised as it is."""

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    def install(self, test_case):
        # Jira, Azure DevOps and (since sec-082b L9) GitHub open through `no_redirect.urlopen`; urllib's own is
        # patched too, so a path that went back to it would still not reach the network.
        for target in ('urllib.request.urlopen', 'services.issue_tracker.no_redirect.urlopen'):
            patcher = patch(target, self)
            patcher.start()
            test_case.addCleanup(patcher.stop)
        return self

    def __call__(self, req, timeout=None):
        data = req.data.decode() if req.data else None
        self.requests.append({'method': req.get_method(), 'url': req.full_url,
                              'json': json.loads(data) if data else None})
        entry = self.script.pop(0)
        if isinstance(entry, BaseException):
            raise entry
        status, body = entry[0], entry[1]
        headers = entry[2] if len(entry) > 2 else {}
        if status >= 400:
            raise urllib.error.HTTPError(req.full_url, status, 'refused', headers,
                                         io.BytesIO(json.dumps(body).encode()))
        return _UrlResponse(status, body, headers)


class FakeSettings:
    def __init__(self, values):
        self.values = values

    def get(self, key, default=None):
        return self.values.get(key, default)


# -- the database case --------------------------------------------------------------------------------------------

class PartCCase(unittest.TestCase):
    """A migrated schema, an admin, one project with an environment and a test; findings, links and risk
    acceptances on demand. GitLab is configured (URL and token in the environment); the findings service is a fake
    that reads the rows, as the part B tests do."""

    ENV_REPOSITORY = None

    def setUp(self):
        pg_support.reset_schema()
        env_patch = patch.dict(os.environ, {'GITLAB_API_TOKEN': 'glpat-test-token', 'GITLAB_URL': GITLAB_URL,
                                            'GITHUB_API_TOKEN': '', 'JIRA_URL': '', 'JIRA_API_TOKEN': '',
                                            'AZURE_DEVOPS_TOKEN': ''})
        env_patch.start()
        self.addCleanup(env_patch.stop)
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db, User
        self.db = db
        self.admin = User(id='intg02c-admin', name='Admin', email='intg02c-admin@example.com')
        self.admin.role = 'admin'
        db.session.add(self.admin)
        db.session.commit()
        self.findings_service = MagicMock(get_finding_by_id=MagicMock(side_effect=self.finding_dict))
        self.real_findings_service = self.app.config.get('FINDINGS_SERVICE')

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def use_fake_findings_service(self):
        self.app.config['DOJO_SERVICE'] = self.findings_service
        self.app.config['FINDINGS_SERVICE'] = self.findings_service

    def finding_dict(self, finding_id):
        from models.native import NativeFinding
        row = self.db.session.get(NativeFinding, finding_id)
        if row is None:
            return None
        return {'id': row.id, 'title': row.title, 'severity': row.severity, 'active': bool(row.active),
                'mitigated_date': row.mitigated, 'risk_accepted': bool(row.risk_accepted),
                'false_p': bool(row.false_p), 'description': 'd', 'mitigation': None, 'refs': None,
                'date': row.date, 'sla_expiration_date': None, 'component_name': 'c', 'component_version': '1'}

    def ensure_project(self):
        from models.native import (NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest)
        db = self.db
        if getattr(self, '_test_id', None) is not None:
            return self.project_id
        portfolio = NativeProduct(name='intg02c portfolio')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name='intg02c-project', prod_type_id=portfolio.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='env', product_id=project.id,
                                source_code_management_uri=self.ENV_REPOSITORY)
        db.session.add(env)
        db.session.flush()
        tool = NativeScanTool(name='intg02c tool')
        db.session.add(tool)
        db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.commit()
        self._test_id, self.project_id, self.environment_id = test.id, project.id, env.id
        return self.project_id

    def finding(self, title='SQLi in login', *, active=True, mitigated=False, false_p=False, out_of_scope=False,
                duplicate=False, risk_accepted=False):
        from models.native import NativeFinding
        self.ensure_project()
        closed = mitigated or false_p or out_of_scope or duplicate or risk_accepted
        finding = NativeFinding(test_id=self._test_id, title=title, severity='High', date=date.today(),
                                active=active and not closed, verified=False, false_p=false_p,
                                out_of_scope=out_of_scope, duplicate=duplicate, risk_accepted=risk_accepted,
                                mitigated=datetime.now(timezone.utc).replace(tzinfo=None) if mitigated else None)
        self.db.session.add(finding)
        self.db.session.commit()
        return finding.id

    def risk_acceptance(self, finding_id, *, status='approved', expiration_date=None):
        from models.native import NativeRiskAcceptance, NativeRiskAcceptanceFinding
        ra = NativeRiskAcceptance(name=f'RA for #{finding_id}', status=status, expiration_date=expiration_date)
        self.db.session.add(ra)
        self.db.session.flush()
        self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding_id))
        self.db.session.commit()
        return ra.id

    def link(self, finding_id, *, status='opened', tracker_type='gitlab', number=None, project_ref=PROJECT,
             link_state='linked', last_error_class=None):
        from models.dashboard import IssueLink
        number = number or str(finding_id)
        link = IssueLink(finding_id=finding_id, tracker_type=tracker_type, issue_number=number,
                         tracker_project_ref=project_ref, status=status, link_state=link_state,
                         issue_url=f'{GITLAB_URL}/{project_ref}/-/issues/{number}',
                         last_error_class=last_error_class,
                         closed_at=datetime.now(timezone.utc) if status == 'closed' else None)
        self.db.session.add(link)
        self.db.session.commit()
        return link.id

    def link_of(self, finding_id):
        from models.dashboard import IssueLink
        self.db.session.expire_all()
        return self.db.session.query(IssueLink).filter_by(finding_id=finding_id).first()

    def rows(self, **filters):
        from models.native import NativeLifecycleOutbox
        self.db.session.expire_all()
        return (self.db.session.query(NativeLifecycleOutbox).filter_by(**filters)
                .order_by(NativeLifecycleOutbox.id).all())

    def audits(self, action, finding_id=None):
        from models import AuditLog
        self.db.session.expire_all()
        query = self.db.session.query(AuditLog).filter(AuditLog.action == action)
        if finding_id is not None:
            query = query.filter(AuditLog.target_id == str(finding_id))
        return query.order_by(AuditLog.id).all()

    def client_for(self, user):
        """A client signed in as `user`."""
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True
        return client

    @staticmethod
    def flashes(client):
        with client.session_transaction() as sess:
            return [(category, str(message)) for category, message in sess.get('_flashes', [])]


class NoSleepPacer:
    """A pacer that never waits: these tests are about what is written, not when."""

    def wait(self, tracker_type):
        return 0
