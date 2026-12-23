"""Shared fixtures for the INTG-05 part A tests: INTG-02 part C's case (a migrated schema, an admin, one project with
an environment, findings) plus a saved GitLab connection on the legacy GitLab host, people with each access level,
and GitLab's project answer scripted at `Session.send` (tests/integrations/recorder.py). Nothing leaves the process."""
from unittest.mock import patch

from tests.integrations.recorder import Answer, Recorder
from tests.intg02c_support import GITLAB_URL, PROJECT, PartCCase

CONNECTION_TOKEN = 'glpat-intg05a-conn'
PROJECT_API_PATH = '/api/v4/projects/' + PROJECT.replace('/', '%2F')


def gitlab_project(project_id=4187, *, issues=True, access=30, name='Grp / App'):
    """GitLab's `GET /projects/:id` document, as much of it as validation reads."""
    body = {'id': project_id, 'name_with_namespace': name, 'path_with_namespace': PROJECT, 'visibility': 'private',
            'issues_enabled': issues, 'issues_access_level': 'enabled' if issues else 'disabled'}
    if access is not None:
        body['permissions'] = {'project_access': {'access_level': access}, 'group_access': None}
    return Answer(200, body)


class BindingCase(PartCCase):

    ENV_REPOSITORY = f'{GITLAB_URL}/{PROJECT}'

    def setUp(self):
        super().setUp()
        from models import User
        from models.native import NativeProjectMember
        self.settings = self.app.config['SETTINGS_SERVICE']
        self.settings.set('GITLAB_URL', GITLAB_URL)
        self.rec = Recorder().install(self)
        pid = self.ensure_project()
        self.people = {}
        for level in ('owner', 'maintainer', 'developer'):
            user = User(id=f'intg05-{level}', name=f'{level.title()} Person', email=f'intg05-{level}@example.com')
            user.role = 'user'
            self.db.session.add(user)
            self.db.session.flush()
            self.db.session.add(NativeProjectMember(product_id=pid, user_id=user.id, access_level=level))
            self.people[level] = user
        security = User(id='intg05-sec', name='Security', email='intg05-sec@example.com')
        security.role = 'sec_admin'
        self.db.session.add(security)
        self.people['sec_admin'] = security
        self.people['admin'] = self.admin
        self.db.session.commit()
        self.connection = self.make_connection()
        # ISSUE-ASSIGN-01: an issue opens assigned to the Project's Developer, which costs a GitLab user search the
        # scripted requests of these tests do not expect. The people above exist for the access checks; the
        # assignee and the mention comment have their own tests (tests/test_issue_assign_01_creation.py).
        from services.issue_people import IssuePeople
        nobody = patch('services.issue_people.resolve_issue_people_safely',
                       side_effect=lambda project_id, subject: IssuePeople(project_id=project_id))
        nobody.start()
        self.addCleanup(nobody.stop)

    def make_connection(self, *, name='Company GitLab', host='gitlab.example.com', enabled=True, issues=True,
                        provider='gitlab', edition='self_hosted', auth_kind='private_token'):
        from models.native import NativeIntegrationConnection
        from services.integrations.connections import secret_key_for
        row = NativeIntegrationConnection(provider=provider, edition=edition, name=name, web_url=f'https://{host}',
                                          host=host, auth_kind=auth_kind, enabled=enabled, issues_enabled=issues,
                                          scm_enabled=True)
        self.db.session.add(row)
        self.db.session.flush()
        row.secret_setting_key = secret_key_for(row.id)
        self.db.session.commit()
        self.settings.set(row.secret_setting_key, CONNECTION_TOKEN)
        return row

    def answer_project(self, *answers):
        self.rec.on('GET', PROJECT_API_PATH, *answers)

    def bind(self, ref=PROJECT, *, connection=None, enabled=True):
        """A binding written straight to the table (no validation, no audit): for tests about its readers."""
        from models.native import NativeIssueTrackerBinding
        row = NativeIssueTrackerBinding(project_id=self.project_id, connection_id=(connection or self.connection).id,
                                        target_ref=ref, enabled=enabled)
        self.db.session.add(row)
        self.db.session.commit()
        return row

    def binding(self):
        from models.native import NativeIssueTrackerBinding
        self.db.session.expire_all()
        return self.db.session.query(NativeIssueTrackerBinding).filter_by(project_id=self.project_id).first()

    def binding_audits(self):
        from models import AuditLog
        self.db.session.expire_all()
        return [(row.action, row.detail) for row in self.db.session.query(AuditLog)
                .filter(AuditLog.target_type == 'issue_tracker_binding').order_by(AuditLog.id).all()]
