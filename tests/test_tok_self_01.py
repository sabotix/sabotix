"""TOK-SELF-01: self-service API tokens (owner decision 2026-10-25, internal plan TOK-SELF-01).

- Switch off: a po and a Project developer are refused everywhere (service, My API tokens, the CI wizard).
- Switch on: a po makes a Product token for a Product it holds a grant on, and only that; a developer (or above) of a
  Project makes a Project token for that Project, and only that; the read-only manager never.
- Scopes beyond read, import, gate, scan are refused; an expiry is required and at most 365 days.
- An expired token is refused at authentication like a revoked one (an administrator's too).
- A self-service token is refused at its next use once its creator is demoted, removed from the Project, loses the
  po role or is deactivated, and works again when the access comes back; the refusal is audited once an hour.
- At most five active self-service tokens per person; revoking one's own token; the admin page lists them all.
- The expiry notice job sends once at 14 days and once at 1 day, claims its day and never sends twice.
- Migration 262 adds what is missing and is a no-op when run again.
"""
import os
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest import mock

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


def _naive_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class SelfServiceBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        from models.native import (NativeProduct, NativeProductMember, NativeProject, NativeProjectMember)
        from services import api_token_service
        api_token_service._lost_access_last.clear()
        self.db = db
        self.granted = NativeProduct(name='contoso')
        self.other = NativeProduct(name='paygate')
        db.session.add_all([self.granted, self.other])
        db.session.flush()
        self.project = NativeProject(name='contoso-engine', prod_type_id=self.granted.id)
        self.foreign = NativeProject(name='paygate-api', prod_type_id=self.other.id)
        db.session.add_all([self.project, self.foreign])
        self.users = {}
        for uid, role in (('admin', 'admin'), ('sec', 'sec_admin'), ('po', 'po'), ('dev', 'user'),
                          ('viewer', 'user'), ('mgr', 'manager')):
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            db.session.add(user)
            self.users[uid] = user
        db.session.flush()
        db.session.add_all([
            NativeProductMember(product_type_id=self.granted.id, user_id='po', access_level='viewer'),
            NativeProjectMember(product_id=self.project.id, user_id='dev', access_level='developer'),
            NativeProjectMember(product_id=self.foreign.id, user_id='dev', access_level='viewer'),
            NativeProjectMember(product_id=self.project.id, user_id='viewer', access_level='viewer'),
            NativeProductMember(product_type_id=self.granted.id, user_id='mgr', access_level='owner'),
        ])
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    # -- helpers ---------------------------------------------------------------------------------------------------

    def switch(self, on=True):
        from services.settings_service import SettingsService
        SettingsService().set('SELF_SERVICE_TOKENS_ENABLED', 'true' if on else 'false')

    def user(self, uid):
        from models import User
        return self.db.session.get(User, uid)

    def login(self, uid):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True

    def make(self, uid, name='ci', scopes=('read', 'import'), expiry='90', **target):
        from services import self_service_token_service as svc
        return svc.create(self.db.session, self.user(uid), name=name, scopes=list(scopes), expiry_days=expiry,
                          **target)

    def refusal(self, uid, **kwargs):
        from services import self_service_token_service as svc
        with self.assertRaises(svc.SelfServiceRefusal) as caught:
            self.make(uid, **kwargs)
        self.db.session.rollback()
        return caught.exception

    def tokens(self):
        from models import ApiToken
        self.db.session.expire_all()
        return self.db.session.query(ApiToken).order_by(ApiToken.id).all()

    def resolve(self, raw):
        from services.api_token_service import resolve_api_token
        self.db.session.expire_all()
        return resolve_api_token(raw)


class SwitchAndTargetsTest(SelfServiceBase):

    def test_switch_off_refuses_po_and_developer_everywhere(self):
        self.assertEqual(self.refusal('po', portfolio_id=self.granted.id).status, 403)
        self.assertEqual(self.refusal('dev', project_id=self.project.id).status, 403)
        self.login('dev')
        self.client.post('/my-tokens/create', data={'token_name': 'x', 'target': f'project:{self.project.id}',
                                                    'scopes': ['read'], 'expiry_days': '30'})
        self.assertEqual(self.client.post('/integration/token', data={}).status_code, 403)
        from services.api_token_service import my_tokens_context
        self.assertIsNone(my_tokens_context(self.user('dev')))
        self.assertEqual(self.tokens(), [])

    def test_po_makes_a_product_token_for_a_granted_product_only(self):
        from models import ApiTokenScope
        self.switch()
        issued = self.make('po', name='po-ci', portfolio_id=self.granted.id)
        token = issued.token
        self.assertTrue(token.self_service)
        self.assertEqual(token.created_by_user_id, 'po')
        self.assertFalse(token.all_projects)
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=token.id).all()
        self.assertEqual([(r.project_id, r.portfolio_id) for r in rows], [(None, self.granted.id)])
        left = token.expires_at - _naive_now()
        self.assertTrue(timedelta(days=89) < left <= timedelta(days=90))
        self.assertEqual(self.refusal('po', name='x', portfolio_id=self.other.id).status, 403)
        # a po without developer access on a Project does not get a Project token
        self.assertEqual(self.refusal('po', name='y', project_id=self.project.id).status, 403)
        self.assertEqual([t.name for t in self.tokens()], ['po-ci'])

    def test_developer_makes_a_project_token_for_a_developer_project_only(self):
        from models import ApiTokenScope
        self.switch()
        issued = self.make('dev', name='dev-ci', scopes=('import', 'scan'), project_id=self.project.id)
        rows = self.db.session.query(ApiTokenScope).filter_by(api_token_id=issued.token.id).all()
        self.assertEqual([(r.project_id, r.portfolio_id) for r in rows], [(self.project.id, None)])
        self.assertEqual(issued.project_name, 'contoso-engine')
        self.assertEqual(self.refusal('dev', name='a', project_id=self.foreign.id).status, 403)      # viewer there
        self.assertEqual(self.refusal('dev', name='b', portfolio_id=self.granted.id).status, 403)    # not a po
        self.assertEqual(self.refusal('viewer', name='c', project_id=self.project.id).status, 403)
        self.assertEqual(self.refusal('mgr', name='d', portfolio_id=self.granted.id).status, 403)
        self.assertEqual(self.refusal('admin', name='e', project_id=self.project.id).status, 403)    # admin page

    def test_a_team_grant_counts_as_the_access_service_says(self):
        from models.native import NativeProjectTeam, NativeTeam, NativeTeamMember
        self.switch()
        team = NativeTeam(name='builders')
        self.db.session.add(team)
        self.db.session.flush()
        self.db.session.add_all([NativeTeamMember(team_id=team.id, user_id='viewer'),
                                 NativeProjectTeam(product_id=self.project.id, team_id=team.id,
                                                   access_level='maintainer')])
        self.db.session.commit()
        issued = self.make('viewer', name='team-ci', project_id=self.project.id)
        self.assertIsNotNone(self.resolve(issued.raw))

    def test_scopes_beyond_the_four_are_refused(self):
        self.switch()
        for scopes in (('read', 'scan_logs'), ('admin',), ('bogus',), ()):
            with self.subTest(scopes=scopes):
                self.refusal('dev', scopes=scopes, project_id=self.project.id)
        self.assertEqual(self.tokens(), [])
        self.login('dev')
        self.client.post('/my-tokens/create', data={'token_name': 'all', 'target': f'project:{self.project.id}',
                                                    'scopes': ['read'], 'expiry_days': '30', 'all_projects': '1'})
        token, = self.tokens()
        self.assertFalse(token.all_projects)

    def test_expiry_is_required_and_at_most_365_days(self):
        self.switch()
        for expiry in ('', None, '366', '0', 'abc', '-5', '٣'):
            with self.subTest(expiry=expiry):
                self.refusal('dev', expiry=expiry, project_id=self.project.id)
        self.assertEqual(self.tokens(), [])
        issued = self.make('dev', expiry='365', project_id=self.project.id)
        self.assertTrue(issued.token.expires_at - _naive_now() <= timedelta(days=365))

    def test_wizard_offers_the_narrowest_row_and_makes_it(self):
        from services import integration_service as wizard
        self.switch()
        self.assertIsNone(wizard.self_service_token_offer(self.user('admin'), self.granted.id, self.project.id))
        offer = wizard.self_service_token_offer(self.user('dev'), self.granted.id, self.project.id)
        self.assertEqual(offer['target'], 'project')
        self.assertIsNone(wizard.self_service_token_offer(self.user('dev'), self.other.id, self.foreign.id)['target'])
        self.assertEqual(wizard.self_service_token_offer(self.user('po'), self.granted.id, None)['target'],
                         'portfolio')
        self.assertIsNone(wizard.self_service_token_offer(self.user('po'), self.granted.id, None,
                                                          platform=True)['target'])
        issued = wizard.create_self_service_pipeline_token(
            self.db.session, self.user('dev'), name='gitlab-contoso-engine', product_id=self.granted.id,
            project_id=self.project.id, expiry_days='30')
        self.assertEqual((issued.token.scopes, issued.token.self_service), ('import', True))
        scan = wizard.create_self_service_pipeline_token(
            self.db.session, self.user('dev'), name='onb-contoso-engine', product_id=self.granted.id,
            project_id=self.project.id, expiry_days='30', platform=True)
        self.assertEqual(scan.token.scopes, 'scan')


class AuthenticationTest(SelfServiceBase):

    def test_an_expired_token_is_refused_like_a_revoked_one(self):
        from models import ApiToken
        from services.api_token_service import generate_api_token
        self.switch()
        issued = self.make('dev', project_id=self.project.id)
        admin_token, admin_raw = generate_api_token('admin-ci', 'read', 'admin@example.com', all_projects=True,
                                                    expires_at=datetime.now(timezone.utc) + timedelta(days=1))
        _forever, forever_raw = generate_api_token('forever', 'read', 'admin@example.com', all_projects=True)
        self.assertIsNotNone(self.resolve(issued.raw))
        self.assertIsNotNone(self.resolve(admin_raw))
        past = _naive_now() - timedelta(minutes=1)
        self.db.session.query(ApiToken).filter(ApiToken.id.in_([issued.token.id, admin_token.id])).update(
            {ApiToken.expires_at: past}, synchronize_session=False)
        self.db.session.commit()
        self.assertIsNone(self.resolve(issued.raw))
        self.assertIsNone(self.resolve(admin_raw))
        self.assertIsNotNone(self.resolve(forever_raw))

    def test_the_api_answers_401_for_an_expired_token(self):
        from models import ApiToken
        self.switch()
        issued = self.make('dev', project_id=self.project.id)
        self.db.session.query(ApiToken).update({ApiToken.expires_at: _naive_now() - timedelta(seconds=5)})
        self.db.session.commit()
        response = self.client.post('/api/v3/import-scan/', headers={'Authorization': f'Token {issued.raw}'})
        self.assertEqual(response.status_code, 401)

    def test_a_developer_token_stops_when_its_creator_loses_the_access_and_works_when_it_comes_back(self):
        from models import AuditLog
        from models.native import NativeProjectMember
        self.switch()
        issued = self.make('dev', project_id=self.project.id)
        self.assertIsNotNone(self.resolve(issued.raw))
        member = self.db.session.get(NativeProjectMember, (self.project.id, 'dev'))
        member.access_level = 'viewer'                      # demoted
        self.db.session.commit()
        self.assertIsNone(self.resolve(issued.raw))
        self.assertIsNone(self.resolve(issued.raw))
        self.db.session.delete(self.db.session.get(NativeProjectMember, (self.project.id, 'dev')))  # removed
        self.db.session.commit()
        self.assertIsNone(self.resolve(issued.raw))
        self.db.session.add(NativeProjectMember(product_id=self.project.id, user_id='dev', access_level='owner'))
        self.db.session.commit()
        self.assertIsNotNone(self.resolve(issued.raw))
        rows = self.db.session.query(AuditLog).filter_by(action='api_token_refused_creator_access').all()
        self.assertEqual(len(rows), 1)                      # at most once an hour per token
        self.assertEqual(rows[0].target_id, str(issued.token.id))

    def test_a_deactivated_or_read_only_creator_stops_the_token(self):
        self.switch()
        issued = self.make('dev', project_id=self.project.id)
        for role in ('deactivated', 'manager'):
            with self.subTest(role=role):
                user = self.user('dev')
                user.role = role
                self.db.session.commit()
                self.assertIsNone(self.resolve(issued.raw))
        user = self.user('dev')
        user.role = 'user'
        self.db.session.commit()
        self.assertIsNotNone(self.resolve(issued.raw))

    def test_a_po_token_stops_with_the_role_or_the_grant(self):
        from models.native import NativeProductMember
        self.switch()
        issued = self.make('po', portfolio_id=self.granted.id)
        self.assertIsNotNone(self.resolve(issued.raw))
        user = self.user('po')
        user.role = 'user'
        self.db.session.commit()
        self.assertIsNone(self.resolve(issued.raw))
        user = self.user('po')
        user.role = 'po'
        self.db.session.commit()
        self.assertIsNotNone(self.resolve(issued.raw))
        self.db.session.delete(self.db.session.get(NativeProductMember, (self.granted.id, 'po')))
        self.db.session.commit()
        self.assertIsNone(self.resolve(issued.raw))

    def test_an_admin_token_ignores_its_creator(self):
        from services.api_token_service import generate_api_token
        _token, raw = generate_api_token('admin-ci', 'read', 'admin@example.com', all_projects=True,
                                         created_by_user_id='admin')
        user = self.user('admin')
        user.role = 'deactivated'
        self.db.session.commit()
        self.assertIsNotNone(self.resolve(raw))


class LimitRevokeAndListTest(SelfServiceBase):

    def test_five_active_tokens_at_most(self):
        from models import ApiToken
        self.switch()
        made = [self.make('dev', name=f'ci-{n}', project_id=self.project.id) for n in range(5)]
        refusal = self.refusal('dev', name='ci-6', project_id=self.project.id)
        self.assertEqual(refusal.status, 409)
        self.assertIn('5', refusal.message)
        # an expired token no longer counts, nor does a revoked one
        self.db.session.query(ApiToken).filter(ApiToken.id == made[0].token.id).update(
            {ApiToken.expires_at: _naive_now() - timedelta(days=1)})
        self.db.session.commit()
        self.make('dev', name='ci-6', project_id=self.project.id)
        self.refusal('dev', name='ci-7', project_id=self.project.id)
        from services import self_service_token_service as svc
        self.assertTrue(svc.revoke_own(self.db.session, self.user('dev'), made[1].token.id))
        self.make('dev', name='ci-7', project_id=self.project.id)

    def test_revoking_ones_own_token_and_nobody_elses(self):
        from models import AuditLog
        self.switch()
        mine = self.make('dev', name='mine', project_id=self.project.id)
        theirs = self.make('po', name='theirs', portfolio_id=self.granted.id)
        mine_id, theirs_id = mine.token.id, theirs.token.id
        self.login('dev')
        response = self.client.post(f'/my-tokens/{theirs_id}/revoke')
        self.assertEqual(response.status_code, 302)
        response = self.client.post(f'/my-tokens/{mine_id}/revoke')
        self.assertEqual(response.status_code, 302)
        state = {t.name: t.is_active for t in self.tokens()}
        self.assertEqual(state, {'mine': False, 'theirs': True})
        self.assertIsNone(self.resolve(mine.raw))
        audit = self.db.session.query(AuditLog).filter_by(action='revoke_api_token').one()
        self.assertEqual(audit.target_id, str(mine_id))

    def test_the_create_route_shows_the_value_once_and_audits(self):
        from models import AuditLog
        self.switch()
        self.login('dev')
        response = self.client.post('/my-tokens/create', data={
            'token_name': 'route-ci', 'target': f'project:{self.project.id}', 'scopes': ['read', 'gate'],
            'expiry_days': '30'})
        self.assertEqual(response.status_code, 200)
        self.assertIn('no-store', response.headers.get('Cache-Control', ''))
        page = response.get_data(as_text=True)
        self.assertIn('sec_live_', page)
        token, = self.tokens()
        self.assertEqual((token.name, token.scopes), ('route-ci', 'read,gate'))
        audit = self.db.session.query(AuditLog).filter_by(action='create_api_token').one()
        self.assertIn('self-service', audit.detail)
        self.assertNotIn('sec_live_', audit.detail)

    def test_the_section_and_the_admin_page(self):
        from flask import render_template_string
        from flask_login import login_user
        self.switch()
        issued = self.make('dev', name='dev-ci', project_id=self.project.id)
        expiry = issued.token.expires_at.strftime('%Y-%m-%d')
        with self.app.test_request_context('/'):
            login_user(self.user('dev'))
            html = render_template_string("{% include 'partials/my_tokens.html' %}")
        self.assertIn('id="api-tokens"', html)
        self.assertIn('dev-ci', html)
        self.assertIn('data-my-token-form', html)
        self.assertNotIn(issued.raw, html)
        with self.app.test_request_context('/'):
            login_user(self.user('mgr'))
            self.assertEqual(render_template_string("{% include 'partials/my_tokens.html' %}").strip(), '')
        for uid in ('admin', 'sec'):
            with self.subTest(uid=uid):
                self.login(uid)
                page = self.client.get('/config/api-tokens').get_data(as_text=True)
                self.assertIn('dev-ci', page)
                self.assertIn('data-self-service', page)
                self.assertIn(expiry, page)
                self.assertIn('SELF_SERVICE_TOKENS_ENABLED', page)
        self.login('po')
        self.assertNotEqual(self.client.get('/config/api-tokens').status_code, 200)

    def test_an_administrator_may_give_a_token_an_expiry(self):
        self.login('admin')
        self.client.post('/config/api-tokens/create', data={'name': 'a', 'scopes': ['read'], 'all_projects': '1',
                                                           'expiry_days': 'x'})
        self.assertEqual(self.tokens(), [])
        self.client.post('/config/api-tokens/create', data={'name': 'b', 'scopes': ['read'], 'all_projects': '1',
                                                           'expiry_days': '400'})
        token, = self.tokens()
        self.assertFalse(token.self_service)
        self.assertEqual(token.created_by_user_id, 'admin')
        self.assertTrue(timedelta(days=399) < token.expires_at - _naive_now() <= timedelta(days=400))


class ExpiryNoticeJobTest(SelfServiceBase):

    def _token(self, name, expires_in, *, active=True, self_service=True):
        from services.api_token_service import generate_api_token
        token, _raw = generate_api_token(name, 'read', 'dev@example.com', project_ids=(self.project.id,),
                                         expires_at=datetime.now(timezone.utc) + expires_in,
                                         self_service=self_service, created_by_user_id='dev')
        if not active:
            token.is_active = False
            self.db.session.commit()
        return token

    def test_one_notice_at_14_days_and_one_at_1_day_claimed_and_never_twice(self):
        from models import AuditLog
        from services import self_service_token_service as svc
        soon = self._token('soon', timedelta(days=10))
        tomorrow = self._token('tomorrow', timedelta(hours=12))
        self._token('later', timedelta(days=30))
        self._token('revoked', timedelta(days=5), active=False)
        sent = []

        def send(recipient, token, days, expires_at):
            sent.append((recipient, token.name, days))
            return True

        now = datetime.now(timezone.utc)
        day = date(2026, 10, 25)
        counts = svc.run_expiry_notices(self.db.session, today=day, now=now, send=send)
        self.assertEqual(counts['sent'], 2)
        self.assertEqual(sorted(sent), [('dev@example.com', 'soon', 14), ('dev@example.com', 'tomorrow', 1)])
        self.assertEqual(svc.run_expiry_notices(self.db.session, today=day, now=now, send=send),
                         svc.CLAIMED_ELSEWHERE)
        # the next day: nothing new for "soon" (9 days left), "tomorrow" has had its 1-day notice
        svc.run_expiry_notices(self.db.session, today=day + timedelta(days=1), now=now + timedelta(days=1),
                               send=send)
        self.assertEqual(len(sent), 2)
        # nine days later "soon" is within a day: its 1-day notice, once
        svc.run_expiry_notices(self.db.session, today=day + timedelta(days=10),
                               now=now + timedelta(days=9, hours=12), send=send)
        self.assertEqual(sent[-1], ('dev@example.com', 'soon', 1))
        self.assertEqual(len(sent), 3)
        self.db.session.expire_all()
        self.assertEqual((soon.expiry_notice_days, tomorrow.expiry_notice_days), (1, 1))
        self.assertEqual(self.db.session.query(AuditLog).filter_by(action='api_token_expiry_notice').count(), 3)

    def test_a_failed_mail_is_tried_again_the_next_day(self):
        from services import self_service_token_service as svc
        token = self._token('soon', timedelta(days=10), self_service=False)
        now = datetime.now(timezone.utc)
        counts = svc.run_expiry_notices(self.db.session, today=date(2026, 10, 25), now=now,
                                        send=lambda *args: False)
        self.assertEqual(counts['failed'], 1)
        self.db.session.expire_all()
        self.assertIsNone(token.expiry_notice_days)
        sent = []
        svc.run_expiry_notices(self.db.session, today=date(2026, 10, 26), now=now + timedelta(days=1),
                               send=lambda recipient, tok, days, when: sent.append(days) or True)
        self.assertEqual(sent, [14])

    def test_the_mail_names_the_token_and_never_its_value(self):
        from services import email_service
        issued_token = self._token('mail-ci', timedelta(days=10))
        messages = []

        class Client:
            def send(self, message):
                messages.append(message)

        with self.app.test_request_context('/'), \
                mock.patch.object(email_service, 'get_mail_client', return_value=Client()), \
                mock.patch.object(email_service, 'current_mode', return_value='production'):
            self.assertIs(email_service.send_api_token_expiry_notice('dev@example.com', issued_token, 14,
                                                                     issued_token.expires_at), True)
        message, = messages
        self.assertIn('mail-ci', message.subject)
        self.assertIn(issued_token.token_prefix, message.html)
        self.assertNotIn(issued_token.token_hash, message.html)

    def test_the_job_is_registered(self):
        from services import job_health_service, schedule
        self.assertIn('api_token_expiry_notice', job_health_service.KNOWN_DAILY_JOBS)
        self.assertIn('api_token_expiry_notice', job_health_service.JOB_EXPECTED_INTERVAL_SECONDS)
        self.assertEqual(schedule.TIMETABLE['api_token_expiry_notice_job'].runs, ('api_token_expiry_notice',))


class Migration262Test(SelfServiceBase):

    COLUMNS = ('expires_at', 'self_service', 'created_by_user_id', 'expiry_notice_days')

    def _present(self):
        from sqlalchemy import text
        with self.db.engine.connect() as conn:
            return {row[0] for row in conn.execute(text(
                "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass('api_token') "
                "AND attnum > 0 AND NOT attisdropped")).all()}

    def test_adds_what_is_missing_and_runs_again_as_a_no_op(self):
        from sqlalchemy import text
        from services.migration_service import _migrate_262_api_token_self_service as migrate
        self.db.session.remove()
        self.assertFalse(migrate(self.app))               # the schema build made the columns already
        with self.db.engine.begin() as conn:
            conn.execute(text('ALTER TABLE api_token DROP COLUMN expires_at, DROP COLUMN self_service, '
                              'DROP COLUMN created_by_user_id, DROP COLUMN expiry_notice_days'))
        self.assertFalse(set(self.COLUMNS) & self._present())
        self.assertTrue(migrate(self.app))
        self.assertTrue(set(self.COLUMNS) <= self._present())
        self.assertFalse(migrate(self.app))
        from services.migration_service import M262_COLUMNS
        self.assertEqual(tuple(name for name, _definition in M262_COLUMNS), self.COLUMNS)


if __name__ == '__main__':
    unittest.main()
