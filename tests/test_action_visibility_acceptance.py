"""ACT-04: what a user is shown matches what the server lets them do.

The earlier ACT tests assert markup per role. This one asks a different
question, for every subject in the permission model and every critical
action: is the control rendered **exactly when** the request behind it is
accepted? A button shown for a request the server refuses is a dead end; a
permitted action hidden by a stale role check is lost work. Both directions
fail here.

"Accepted" is read from the server's side effect (the finding changed, the
note changed) or, where there is none to read, from where the request lands:
`require_product_access` answers a refusal with a redirect to `/`.
"""
import json
import os
import re
import sys
import unittest
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["FLASK_SECRET_KEY"] = "test-secret"


from tests import pg_support
from tests import sql_counter
from app import create_app
from models import db, User
from models.native import (
    NativeAppUser, NativeEnvironment, NativeFinding, NativeNote, NativeProduct,
    NativeProductMember, NativeProject, NativeProjectMember, NativeProjectTeam,
    NativeTeam, NativeTeamMember, NativeTest,
)

SUBJECTS = ('baseline', 'viewer', 'developer', 'maintainer', 'owner', 'team_developer',
            'portfolio_maintainer', 'admin', 'sec_admin', 'po', 'po_maintainer')


class AcceptanceBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.app.config['CACHE'] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        settings = self.app.config['SETTINGS_SERVICE']
        settings.set('EXCLUDED_TYPES', 'Research and Development', 'Excluded types')
        settings.set('INCLUDED_PROJECTS', '', 'Exceptions')

        self.portfolio = NativeProduct(name="Acceptance Portfolio")
        db.session.add(self.portfolio); db.session.flush()
        self.project = NativeProject(name="acceptance-api", prod_type_id=self.portfolio.id)
        self.other = NativeProject(name="acceptance-web", prod_type_id=self.portfolio.id)
        db.session.add_all([self.project, self.other]); db.session.flush()
        self.env = NativeEnvironment(name="prod", product_id=self.project.id)
        self.other_env = NativeEnvironment(name="prod", product_id=self.other.id)
        db.session.add_all([self.env, self.other_env]); db.session.flush()
        self.test = NativeTest(environment_id=self.env.id, title="scan", scan_date=date.today())
        self.other_test = NativeTest(environment_id=self.other_env.id, title="scan", scan_date=date.today())
        db.session.add_all([self.test, self.other_test]); db.session.flush()

        team = NativeTeam(name="acceptance-team"); db.session.add(team); db.session.flush()
        self.users = {}
        for key in SUBJECTS:
            role = {'admin': 'admin', 'sec_admin': 'sec_admin', 'po': 'po', 'po_maintainer': 'po'}.get(key, 'user')
            u = User(id=f"acc-{key}", name=key, email=f"{key}@acc.test"); u.role = role
            db.session.add(u)
            db.session.add(NativeAppUser(email=u.email, username=u.id, first_name=key))
            self.users[key] = u
        db.session.flush()
        grants = {'viewer': 'viewer', 'developer': 'developer', 'maintainer': 'maintainer',
                  'owner': 'owner', 'po_maintainer': 'maintainer'}
        for key, level in grants.items():
            db.session.add(NativeProjectMember(product_id=self.project.id, user_id=self.users[key].id,
                                               access_level=level))
        db.session.add(NativeTeamMember(team_id=team.id, user_id=self.users['team_developer'].id))
        db.session.add(NativeProjectTeam(product_id=self.project.id, team_id=team.id, access_level='developer'))
        db.session.add(NativeProductMember(product_type_id=self.portfolio.id,
                                           user_id=self.users['portfolio_maintainer'].id,
                                           access_level='maintainer'))
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.ctx.pop()

    # -- helpers ------------------------------------------------------------

    def finding(self, test=None, **kw):
        fields = dict(test_id=(test or self.test).id, title="finding", severity="High",
                      date=date.today() - timedelta(days=3), active=True, verified=False,
                      false_p=False, duplicate=False, out_of_scope=False, risk_accepted=False)
        fields.update(kw)
        f = NativeFinding(**fields)
        db.session.add(f); db.session.commit()
        return f

    def as_user(self, key):
        """A fresh client signed in as `key` (None = anonymous)."""
        client = self.app.test_client()
        if key is not None:
            with client.session_transaction() as sess:
                sess['_user_id'] = self.users[key].id; sess['_fresh'] = True
        return client

    @staticmethod
    def refused(res):
        return res.status_code in (401, 403, 404) or (
            res.status_code == 302 and res.headers.get('Location', '').rstrip('/') in ('', '/login', '/auth/login'))

    def reload(self, obj):
        db.session.expire_all()
        return db.session.get(type(obj), obj.id)


class TestShownExactlyWhenAccepted(AcceptanceBase):
    """The parity matrix: 11 subjects x 6 actions, both directions."""

    def _check(self, action, key, shown, accepted):
        self.assertEqual(shown, accepted,
                         f"{action} for {key}: shown={shown} but accepted={accepted}")

    def test_project_manage_access(self):
        for key in SUBJECTS:
            page = self.as_user(key).get(f'/project/{self.project.id}').data.decode()
            shown = 'id="projectAccessModal"' in page
            res = self.as_user(key).get(f'/config/products/{self.project.id}/access',
                                        headers={'HX-Request': 'true'})
            self._check('manage_access', key, shown, res.status_code == 200)

    def test_project_settings(self):
        for key in SUBJECTS:
            page = self.as_user(key).get(f'/project/{self.project.id}').data.decode()
            shown = 'id="productSettingsModal"' in page
            res = self.as_user(key).post(f'/project/{self.project.id}/settings',
                                         data={'dedup_scope': 'environment', 'criticality': 'none'})
            self._check('edit_settings', key, shown, not self.refused(res))

    def test_new_finding(self):
        target = f'/product/{self.project.id}/finding/new'
        for key in SUBJECTS:
            page = self.as_user(key).get(f'/project/{self.project.id}').data.decode()
            shown = f'href="{target}"' in page
            res = self.as_user(key).get(target)
            self._check('new_finding', key, shown, res.status_code == 200)
            if res.status_code == 200:
                # The form posts back to the route that serves it (it once posted to /products/<id>/findings/new, a 404).
                self.assertIn(f'action="{target}"', res.data.decode())

    def test_mark_false_positive(self):
        for key in SUBJECTS:
            f = self.finding(title=f"fp {key}")
            page = self.as_user(key).get(f'/finding/{f.id}').data.decode()
            shown = 'id="advancedFalsePositiveModal"' in page
            self.as_user(key).post(f'/finding/{f.id}/status',
                                   data={'type': 'false_p', 'value': 'true', 'note': f'by {key}'})
            self._check('mark_false_positive', key, shown, bool(self.reload(f).false_p))

    def test_edit_someone_elses_note(self):
        """Only the author or an admin. The note belongs to `developer`."""
        f = self.finding(title="noted")
        author = db.session.query(NativeAppUser).filter_by(email='developer@acc.test').one()
        note = NativeNote(finding_id=f.id, entry="original", author_id=author.id)
        db.session.add(note); db.session.commit()
        for key in SUBJECTS:
            page = self.as_user(key).get(f'/finding/{f.id}').data.decode()
            shown = f'data-note-id="{note.id}"' in page
            self.as_user(key).post(f'/finding/{f.id}/note/{note.id}/edit', data={'note': f'edited by {key}'})
            edited = self.reload(note).entry == f'edited by {key}'
            self._check('note.edit', key, shown, edited)
            if key in ('developer', 'admin'):
                self.assertTrue(edited, key)
            note.entry = "original"; db.session.commit()

    def test_bulk_selection(self):
        for key in SUBJECTS:
            f = self.finding(title=f"bulk {key}")
            page = self.as_user(key).get(f'/findings?product_id={self.project.id}').data.decode()
            shown = bool(re.search(rf'class="form-check-input select-item" type="checkbox" value="{f.id}"', page))
            self.as_user(key).post('/projects/bulk', data={
                'action': 'false_p', 'note': f'bulk by {key}', 'finding_ids': json.dumps([f.id])})
            self._check('bulk.false_positive', key, shown, bool(self.reload(f).false_p))

    def test_policy_is_what_was_decided(self):
        """Parity alone would pass if everything were hidden and refused. Pin the
        policy itself (ACT-01 inventory) for the subjects whose answer matters."""
        f = self.finding(title="policy")
        page = {k: self.as_user(k).get(f'/finding/{f.id}').data.decode() for k in SUBJECTS}
        can_fp = {k for k in SUBJECTS if 'id="advancedFalsePositiveModal"' in page[k]}
        self.assertEqual(can_fp, {'developer', 'maintainer', 'owner', 'team_developer',
                                  'portfolio_maintainer', 'admin', 'sec_admin', 'po_maintainer'})
        proj = {k: self.as_user(k).get(f'/project/{self.project.id}').data.decode() for k in SUBJECTS}
        self.assertEqual({k for k in SUBJECTS if 'id="projectAccessModal"' in proj[k]},
                         {'owner', 'admin', 'sec_admin'})
        self.assertEqual({k for k in SUBJECTS if 'id="productSettingsModal"' in proj[k]},
                         {'maintainer', 'owner', 'portfolio_maintainer', 'admin', 'sec_admin', 'po_maintainer'})

    def test_anonymous_is_sent_to_login_and_changes_nothing(self):
        f = self.finding(title="anon")
        anon = self.as_user(None)
        for path in (f'/project/{self.project.id}', f'/finding/{f.id}'):
            self.assertEqual(anon.get(path).status_code, 302, path)
        anon.post(f'/finding/{f.id}/status', data={'type': 'false_p', 'value': 'true', 'note': 'x'})
        anon.post('/projects/bulk', data={'action': 'false_p', 'note': 'x', 'finding_ids': json.dumps([f.id])})
        self.assertFalse(self.reload(f).false_p)


class TestObjectAndStateRules(AcceptanceBase):

    def test_a_revoked_grant_takes_effect_on_the_next_request(self):
        """The tab the developer left open still shows the button; the request it
        sends after the grant is gone must be refused, and the next render must
        not show it."""
        f = self.finding(title="revoked")
        stale_page = self.as_user('developer').get(f'/finding/{f.id}').data.decode()
        self.assertIn('id="advancedFalsePositiveModal"', stale_page)
        db.session.query(NativeProjectMember).filter_by(
            product_id=self.project.id, user_id=self.users['developer'].id).delete()
        db.session.commit()
        self.as_user('developer').post(f'/finding/{f.id}/status',
                                       data={'type': 'false_p', 'value': 'true', 'note': 'stale tab'})
        self.assertFalse(self.reload(f).false_p)
        self.assertNotIn('id="advancedFalsePositiveModal"',
                         self.as_user('developer').get(f'/finding/{f.id}').data.decode())

    def test_state_decides_which_control_a_permitted_user_gets(self):
        """Permission and eligibility are separate: a developer is shown Revert,
        not Mark, on a finding that is already a false positive."""
        fp = self.finding(title="already fp", false_p=True, active=False)
        page = self.as_user('developer').get(f'/finding/{fp.id}').data.decode()
        self.assertNotIn('id="advancedFalsePositiveModal"', page)
        self.assertRegex(page, r'name="type" value="false_p"')

    def test_mixed_project_bulk_is_refused_whole_not_applied_in_part(self):
        """Developer on one project, baseline viewer on the other: nothing changes."""
        mine = self.finding(title="mine")
        theirs = self.finding(test=self.other_test, title="theirs")
        self.as_user('developer').post('/projects/bulk', data={
            'action': 'false_p', 'note': 'mixed', 'finding_ids': json.dumps([mine.id, theirs.id])})
        self.assertFalse(self.reload(mine).false_p)
        self.assertFalse(self.reload(theirs).false_p)

    def test_all_matching_is_not_offered_beyond_the_permitted_scope(self):
        self.finding(title="a"); self.finding(test=self.other_test, title="b")
        unscoped = self.as_user('developer').get('/findings').data.decode()
        self.assertNotIn('data-total-matching', unscoped)
        scoped = self.as_user('developer').get(f'/findings?product_id={self.project.id}').data.decode()
        self.assertIn('data-total-matching', scoped)

    def test_a_decision_never_carries_over_to_the_next_user(self):
        """Capability caches live on the request. With one app context held open
        (as here, or in a worker) a cache on `g` would answer for the next user."""
        f = self.finding(title="cache")
        self.assertIn('id="advancedFalsePositiveModal"', self.as_user('admin').get(f'/finding/{f.id}').data.decode())
        self.assertNotIn('id="advancedFalsePositiveModal"', self.as_user('viewer').get(f'/finding/{f.id}').data.decode())
        self.assertIn('id="advancedFalsePositiveModal"', self.as_user('developer').get(f'/finding/{f.id}').data.decode())

    def test_retry_ai_review_decision_is_a_decision(self):
        """The allowed branch fell off the end and returned None (ACT-04 finding)."""
        from services.action_capability_service import ActionCapabilityService

        class Review:
            verdict = 'failed'
        f = self.finding(title="retry")
        with self.app.test_request_context():
            decision = ActionCapabilityService.can_finding_retry_ai_review(
                db.session, self.users['admin'], f, latest_review=Review(), project_id=self.project.id)
        self.assertIsNotNone(decision)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.to_dict()['reason_code'], 'ok')


class TestQueryCountDoesNotGrowWithRows(AcceptanceBase):
    """Capabilities are resolved once per request and once per distinct project,
    never once per row.

    Scoped to the tables a permission decision reads (grants, teams, policy
    settings). The page as a whole does grow with rows today: three SLA-config
    lookups per row, a pre-existing N+1 in the row enrichment that is not part
    of the capability work and is recorded separately (ACT-04 evidence).
    """
    DECISION_TABLES = ('n_product_member', 'n_product_type_member', 'n_team_member',
                       'n_product_team', 'n_product_type_team', 'system_setting')

    def _selects(self, client, url):
        counts = {'decision': 0, 'all': 0}
        with sql_counter.statements(db.engine, kinds=('select',)) as seen:
            res = client.get(url)
        for statement in seen:
            counts['all'] += 1
            m = re.search(r'\bFROM\s+(\w+)', statement)
            if m and m.group(1) in self.DECISION_TABLES:
                counts['decision'] += 1
        self.assertEqual(res.status_code, 200)
        return counts

    def test_workbench_decisions_cost_the_same_for_20_or_60_rows(self):
        for i in range(10):
            self.finding(title=f"row {i}")
            self.finding(test=self.other_test, title=f"other {i}")
        url = '/findings'
        self.as_user('developer').get(url)   # warm-up: first-request imports
        small = self._selects(self.as_user('developer'), url)
        for i in range(40):
            self.finding(title=f"more {i}", test=self.test if i % 2 else self.other_test)
        large = self._selects(self.as_user('developer'), url)
        self.assertGreater(small['decision'], 0, "the counter saw no permission reads at all")
        self.assertEqual(large['decision'], small['decision'],
                         f"permission reads: {small['decision']} for 20 rows, {large['decision']} for 60")


if __name__ == '__main__':
    unittest.main()
