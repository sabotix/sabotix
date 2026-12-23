"""ACCESS-S1 and ACCESS-S3: two fixes from the access-control review.

S1 - moving a Project to another Product (or to none) through the Project edit form (`/config/products`,
`action=edit`). A Product's grants reach every Project under it, so a move changes who holds what on the Project.
Admin and sec_admin may always. Anyone else needs an explicit owner grant on the Product the Project leaves and on the
one it joins. A Project with no Product has no Product to leave, so the owner level on the Project itself is asked
instead (R1); a blank target has nothing to join. A refusal writes
nothing and an `update_product_refused` audit row; an allowed move names both Products in the `update_product` row.

S3 - a deactivated account. `load_user` answers no user for it, so a signed-in session is anonymous on the next
request, and every access resolver answers no level for such an account.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pg_support

PRODUCT_A = 9600
PRODUCT_B = 9601
PROJECT_P = 9610
PROJECT_Q = 9611   # no Product at all

REFUSAL = ('Access denied: moving a project to another product requires owner access on both products, '
           'or administrator access.')
REFUSAL_NO_PRODUCT = ('Access denied: moving this project into a product requires owner access on the project and '
                      'on that product, or administrator access.')


class _AccessTest(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ["FLASK_SECRET_KEY"] = "test-secret"
        os.environ["DISABLE_SCHEDULER"] = "1"
        from app import create_app
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.config["WTF_CSRF_ENABLED"] = False
        self.app.config["CACHE"] = None
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        from models import User, db
        from models.native import (
            NativeProduct, NativeProject, NativeProjectMember, NativeProductMember, NativeTeam, NativeTeamMember,
            NativeProductTeam,
        )
        self.db = db
        self.User = User
        self.admin = self.make_user('as-admin', 'admin')
        self.sec_admin = self.make_user('as-secadmin', 'sec_admin')
        # Maintainer of Project P (in Product A) who also owns Product B: the escalation the review found.
        self.maint_owns_b = self.make_user('as-maint-owns-b', 'user')
        # Maintainer of P who owns nothing else.
        self.maint = self.make_user('as-maint', 'user')
        # Owner of A and B through a team (a direct owner of A alone is `owner_a`).
        self.owns_both = self.make_user('as-owns-both', 'user')
        self.owner_a = self.make_user('as-owner-a', 'user')
        # Owner of the Product-less Project Q and of Product B (R1).
        self.q_owner_owns_b = self.make_user('as-q-owner-owns-b', 'user')
        db.session.add_all([self.admin, self.sec_admin, self.maint_owns_b, self.maint, self.owns_both, self.owner_a,
                            self.q_owner_owns_b])

        db.session.add_all([NativeProduct(id=PRODUCT_A, name='as-product-a'), NativeProduct(id=PRODUCT_B, name='as-product-b')])
        db.session.flush()
        db.session.add_all([
            NativeProject(id=PROJECT_P, name='as-project-p', prod_type_id=PRODUCT_A),
            NativeProject(id=PROJECT_Q, name='as-project-q', prod_type_id=None),
        ])
        db.session.flush()
        for user in (self.maint_owns_b, self.maint, self.owns_both, self.owner_a):
            db.session.add(NativeProjectMember(product_id=PROJECT_P, user_id=user.id, access_level='maintainer'))
            db.session.add(NativeProjectMember(product_id=PROJECT_Q, user_id=user.id, access_level='maintainer'))
        db.session.add(NativeProductMember(product_type_id=PRODUCT_B, user_id=self.maint_owns_b.id, access_level='owner'))
        db.session.add(NativeProjectMember(product_id=PROJECT_Q, user_id=self.q_owner_owns_b.id, access_level='owner'))
        db.session.add(NativeProductMember(product_type_id=PRODUCT_B, user_id=self.q_owner_owns_b.id, access_level='owner'))
        db.session.add(NativeProductMember(product_type_id=PRODUCT_A, user_id=self.owner_a.id, access_level='owner'))
        team = NativeTeam(id=9620, name='as-team')
        db.session.add(team)
        db.session.flush()
        db.session.add(NativeTeamMember(team_id=9620, user_id=self.owns_both.id, role='member'))
        db.session.add(NativeProductTeam(team_id=9620, product_type_id=PRODUCT_A, access_level='owner'))
        db.session.add(NativeProductTeam(team_id=9620, product_type_id=PRODUCT_B, access_level='owner'))
        db.session.commit()
        self.client = self.app.test_client()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    @staticmethod
    def make_user(uid, role):
        from models import User
        user = User(id=uid, name=uid.replace('-', ' ').title(), email=f'{uid}@example.test')
        user.role = role
        return user

    def login(self, user):
        with self.client.session_transaction() as sess:
            sess['_user_id'] = user.id
            sess['_fresh'] = True

    def fresh(self):
        self.db.session.rollback()
        self.db.session.expire_all()

    def product_of(self, project_id):
        from models.native import NativeProject
        self.fresh()
        return self.db.session.get(NativeProject, project_id).prod_type_id

    def flashes(self):
        with self.client.session_transaction() as sess:
            return [message for _, message in sess.pop('_flashes', [])]

    def audits(self, action):
        from models.dashboard import AuditLog
        self.fresh()
        return self.db.session.query(AuditLog).filter(AuditLog.action == action).order_by(AuditLog.id).all()

    def edit(self, project_id, product_id, name):
        return self.client.post('/config/products', data={
            'action': 'edit', 'id': str(project_id), 'name': name,
            'prod_type_id': '' if product_id is None else str(product_id),
        })


class ProjectMoveBetweenProductsTest(_AccessTest):

    def test_a_maintainer_who_owns_the_other_product_cannot_move_the_project_there(self):
        self.login(self.maint_owns_b)
        res = self.edit(PROJECT_P, PRODUCT_B, 'as-project-p')
        self.assertEqual(res.status_code, 302)
        self.assertIn(REFUSAL, self.flashes())
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)
        self.assertEqual(self.audits('update_product'), [])
        refused = self.audits('update_product_refused')
        self.assertEqual(len(refused), 1)
        self.assertIn('as-product-a', refused[0].detail)
        self.assertIn('as-product-b', refused[0].detail)
        # No owner level on the Project came out of it: the level is the direct maintainer grant only.
        from services.access_service import get_project_access_level
        user = self.db.session.get(self.User, self.maint_owns_b.id)
        self.assertEqual(get_project_access_level(user, PROJECT_P), 'maintainer')

    def test_a_blank_product_is_a_move_and_is_refused(self):
        self.login(self.maint)
        self.edit(PROJECT_P, None, 'as-project-p')
        self.assertIn(REFUSAL, self.flashes())
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)
        self.assertEqual(self.audits('update_product'), [])

    def test_a_refused_move_changes_nothing_else_on_the_project(self):
        from models.native import NativeProject
        self.login(self.maint_owns_b)
        self.edit(PROJECT_P, PRODUCT_B, 'as-project-renamed')
        self.fresh()
        self.assertEqual(self.db.session.get(NativeProject, PROJECT_P).name, 'as-project-p')

    def test_the_same_product_is_not_a_move(self):
        self.login(self.maint)
        self.edit(PROJECT_P, PRODUCT_A, 'as-project-p-renamed')
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)
        rows = self.audits('update_product')
        self.assertEqual(len(rows), 1)
        self.assertNotIn('moved from', rows[0].detail)
        self.assertEqual(self.audits('update_product_refused'), [])

    def test_owner_of_the_old_product_only_is_refused_a_move_into_another(self):
        self.login(self.owner_a)
        self.edit(PROJECT_P, PRODUCT_B, 'as-project-p')
        self.assertIn(REFUSAL, self.flashes())
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)

    def test_owner_of_both_products_may_move_it_and_the_audit_names_both(self):
        self.login(self.owns_both)
        self.edit(PROJECT_P, PRODUCT_B, 'as-project-p')
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_B)
        rows = self.audits('update_product')
        self.assertEqual(len(rows), 1)
        self.assertIn("moved from product 'as-product-a' (#%d) to 'as-product-b' (#%d)" % (PRODUCT_A, PRODUCT_B),
                      rows[0].detail)

    def test_owner_of_the_old_product_may_detach_the_project(self):
        self.login(self.owner_a)
        self.edit(PROJECT_P, None, 'as-project-p')
        self.assertEqual(self.product_of(PROJECT_P), None)
        self.assertIn('to none', self.audits('update_product')[0].detail)

    def test_a_project_without_a_product_needs_owner_on_the_project_and_on_the_target(self):
        # No owner on the target Product: refused.
        self.login(self.maint)
        self.edit(PROJECT_Q, PRODUCT_B, 'as-project-q')
        self.assertIn(REFUSAL_NO_PRODUCT, self.flashes())
        self.assertEqual(self.product_of(PROJECT_Q), None)
        # R1: a maintainer of the Project who owns the target Product is refused too; it would make them owner of it.
        self.client = self.app.test_client()
        self.login(self.maint_owns_b)
        self.edit(PROJECT_Q, PRODUCT_B, 'as-project-q')
        self.assertIn(REFUSAL_NO_PRODUCT, self.flashes())
        self.assertEqual(self.product_of(PROJECT_Q), None)
        self.assertEqual(self.audits('update_product'), [])
        self.assertEqual(len(self.audits('update_product_refused')), 2)
        from services.access_service import get_project_access_level
        user = self.db.session.get(self.User, self.maint_owns_b.id)
        self.assertEqual(get_project_access_level(user, PROJECT_Q), 'maintainer')
        # An owner of the Project who owns the target Product may move it.
        self.client = self.app.test_client()
        self.login(self.q_owner_owns_b)
        self.edit(PROJECT_Q, PRODUCT_B, 'as-project-q')
        self.assertEqual(self.product_of(PROJECT_Q), PRODUCT_B)
        self.assertIn('moved from product none to', self.audits('update_product')[0].detail)

    def test_admin_and_sec_admin_may_move_and_the_audit_names_both_products(self):
        self.login(self.admin)
        self.edit(PROJECT_P, PRODUCT_B, 'as-project-p')
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_B)
        self.client = self.app.test_client()
        self.login(self.sec_admin)
        self.edit(PROJECT_P, PRODUCT_A, 'as-project-p')
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)
        details = [row.detail for row in self.audits('update_product')]
        self.assertEqual(len(details), 2)
        self.assertIn("moved from product 'as-product-a' (#%d) to 'as-product-b' (#%d)" % (PRODUCT_A, PRODUCT_B), details[0])
        self.assertIn("moved from product 'as-product-b' (#%d) to 'as-product-a' (#%d)" % (PRODUCT_B, PRODUCT_A), details[1])
        self.assertEqual(self.audits('update_product_refused'), [])

    def test_the_refusal_sentence_has_turkish(self):
        from flask_babel import force_locale, gettext
        with self.app.test_request_context('/'):
            with force_locale('tr'):
                self.assertNotEqual(gettext(REFUSAL), REFUSAL)
                self.assertNotEqual(gettext(REFUSAL_NO_PRODUCT), REFUSAL_NO_PRODUCT)


class DeactivatedAccountTest(_AccessTest):

    def deactivate(self, user):
        row = self.db.session.get(self.User, user.id)
        row.role = 'deactivated'
        self.db.session.commit()

    def test_a_signed_in_session_is_anonymous_after_deactivation(self):
        self.login(self.maint)
        self.assertEqual(self.client.get('/config/products').status_code, 200)
        self.deactivate(self.maint)
        res = self.client.get('/config/products')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers['Location'])
        # The session forgot the person: activating the account again does not bring the old cookie back.
        row = self.db.session.get(self.User, self.maint.id)
        row.role = 'user'
        self.db.session.commit()
        res = self.client.get('/config/products')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers['Location'])

    def test_a_write_by_a_deactivated_session_is_refused_and_nothing_is_written(self):
        self.login(self.maint_owns_b)
        self.deactivate(self.maint_owns_b)
        res = self.edit(PROJECT_P, PRODUCT_B, 'as-project-hijacked')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers['Location'])
        self.assertEqual(self.product_of(PROJECT_P), PRODUCT_A)
        from models.native import NativeProject
        self.assertEqual(self.db.session.get(NativeProject, PROJECT_P).name, 'as-project-p')

    def test_a_team_grant_post_by_a_deactivated_team_owner_is_refused(self):
        from models.native import NativeTeamMember, NativeProjectTeam, NativeProjectMember
        self.db.session.query(NativeProjectMember).filter_by(
            product_id=PROJECT_P, user_id=self.maint.id).one().access_level = 'owner'
        self.db.session.add(NativeTeamMember(team_id=9620, user_id=self.maint.id, role='owner'))
        self.db.session.commit()
        self.login(self.maint)
        self.deactivate(self.maint)
        res = self.client.post('/teams/9620/products', data={'product_id': str(PROJECT_P), 'access_level': 'viewer'})
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers['Location'])
        self.fresh()
        self.assertEqual(self.db.session.query(NativeProjectTeam).filter_by(team_id=9620).count(), 0)

    def test_load_user_answers_no_user_for_a_deactivated_role_only(self):
        self.deactivate(self.maint)
        with self.app.test_request_context('/'):
            loader = self.app.login_manager._user_callback
            self.assertIsNone(loader(self.maint.id))
            self.assertIsNotNone(loader(self.maint_owns_b.id))
            self.assertIsNotNone(loader(self.admin.id))

    def test_the_resolvers_give_a_deactivated_account_nothing(self):
        from services import access_service as acc
        control = self.db.session.get(self.User, self.maint_owns_b.id)
        self.assertEqual(acc.get_project_access_level(control, PROJECT_P), 'maintainer')
        self.assertEqual(acc.get_user_portfolio_access_map(control), {PRODUCT_B: 'owner'})
        self.assertEqual(acc.get_user_project_access_map(control)[PROJECT_P], 'maintainer')

        self.deactivate(self.maint_owns_b)
        self.deactivate(self.owns_both)
        for user_id in (self.maint_owns_b.id, self.owns_both.id):
            user = self.db.session.get(self.User, user_id)
            self.assertIsNone(acc.get_project_access_level(user, PROJECT_P))
            self.assertIsNone(acc.get_product_access_level(user, PRODUCT_B))
            self.assertEqual(acc.get_all_project_access_levels(user), {})
            self.assertEqual(acc.get_user_project_access_map(user), {})
            self.assertEqual(acc.get_user_portfolio_access_map(user), {})
            self.assertFalse(acc.has_explicit_project_access(user, PROJECT_P))
            self.assertEqual(acc.granted_project_scope(user), [])
            self.assertEqual(acc.project_scope_at_level(user, 'viewer'), [])
            self.assertFalse(acc.may_grant_team_access(user, 'viewer', project_id=PROJECT_P))
            self.assertFalse(acc.may_grant_team_access(user, 'viewer', product_id=PRODUCT_B))
            self.assertEqual(acc.team_grant_scope(user), (set(), set()))

    def test_a_deactivated_account_is_not_an_eligible_approver(self):
        from services.risk_approval_service import is_eligible_approver
        ra = SimpleNamespace(created_by_id=None)
        user = self.db.session.get(self.User, self.owns_both.id)
        eligible, _ = is_eligible_approver(user, ra, product_ids=[PROJECT_P])
        self.assertTrue(eligible)
        self.deactivate(self.owns_both)
        user = self.db.session.get(self.User, self.owns_both.id)
        eligible, _ = is_eligible_approver(user, ra, product_ids=[PROJECT_P])
        self.assertFalse(eligible)


class DeactivatedAccountGetsNoMailTest(_AccessTest):
    """ACCESS-R2: a deactivated account keeps its grant rows but is on no recipient list, and the sender drops its
    address whatever put it there (a Product contact, an extra address)."""

    def deactivate(self, user):
        row = self.db.session.get(self.User, user.id)
        row.role = 'deactivated'
        self.db.session.commit()

    def addresses(self, recipients):
        return {r['email'] for r in recipients}

    def test_the_import_and_finding_notification_recipients_skip_a_deactivated_grantee(self):
        from models.native import NativeProject
        from services.notification_service import NotificationService
        project = self.db.session.get(NativeProject, PROJECT_P)
        before = self.addresses(NotificationService._resolve_recipients(self.db.session, project))
        self.assertIn(self.maint.email, before)
        self.deactivate(self.maint)
        project = self.db.session.get(NativeProject, PROJECT_P)
        after = self.addresses(NotificationService._resolve_recipients(self.db.session, project))
        self.assertNotIn(self.maint.email, after)
        self.assertIn(self.maint_owns_b.email, after)

    def test_the_sla_and_stale_digest_contacts_skip_a_deactivated_grantee(self):
        from services.analytics import _get_product_contacts
        before = self.addresses(_get_product_contacts(None, PROJECT_P))
        self.assertIn(self.maint.email, before)
        self.deactivate(self.maint)
        after = self.addresses(_get_product_contacts(None, PROJECT_P))
        self.assertNotIn(self.maint.email, after)
        self.assertIn(self.maint_owns_b.email, after)

    def test_the_approval_request_mail_skips_a_deactivated_approver(self):
        from unittest.mock import patch
        from services import risk_approval_service as ras
        ra = SimpleNamespace(created_by_id=None, findings=[])
        with patch.object(ras, '_product_ids_for_ra', return_value={PROJECT_P}):
            before = set(ras.resolve_eligible_approver_emails(ra, session=self.db.session))
            self.assertIn(self.owns_both.email, before)
            self.deactivate(self.owns_both)
            after = set(ras.resolve_eligible_approver_emails(ra, session=self.db.session))
        self.assertNotIn(self.owns_both.email, after)

    def test_the_ai_review_result_mail_is_not_sent_to_a_deactivated_requester(self):
        """The requester (`user_email`) is not filtered where the recipients are collected; the sender's funnel drops it
        (`_send_by_locale`, ACCESS-R2), so no second check in the AI review module is needed."""
        from unittest.mock import MagicMock, patch
        from services import ai_review_service
        self.deactivate(self.owner_a)
        self.db.session.get(self.User, self.maint.id).locale = 'en'
        self.db.session.commit()
        self.app.config['SETTINGS_SERVICE'].set('APP_MODE', 'production')
        finding = SimpleNamespace(id=9, title='A finding', test=SimpleNamespace(
            environment=SimpleNamespace(product=SimpleNamespace(id=PROJECT_P))))
        mail = MagicMock()
        with patch('services.email_service.get_mail_client', return_value=mail), \
                patch('services.access_service.get_all_grantees_for_product',
                      return_value=[(self.maint.id, 'developer')]), \
                patch('flask.render_template', return_value='<p>x</p>'):
            result = ai_review_service._send_result_email(
                self.app, finding, 'false_p', 'confirmed', 'because', self.owner_a.email, 'Owner A', 'p', False)
        self.assertTrue(result)
        sent = [call.args[0] for call in mail.send.call_args_list]
        self.assertEqual(sorted(r for msg in sent for r in msg.recipients), [self.maint.email])

    def test_the_sender_drops_a_deactivated_address_and_counts_an_all_deactivated_list_as_sent(self):
        from unittest.mock import MagicMock
        from services.email_service import _send_by_locale
        self.deactivate(self.maint)
        seen = []
        mail = MagicMock()

        def build(recipients):
            seen.append(sorted(recipients))
            return object()

        self.assertTrue(_send_by_locale(mail, [self.maint.email, self.owner_a.email], build, 'test'))
        self.assertEqual(seen, [[self.owner_a.email]])
        seen.clear()
        mail.reset_mock()
        self.assertTrue(_send_by_locale(mail, [self.maint.email.upper()], build, 'test'))
        self.assertEqual(seen, [])
        mail.send.assert_not_called()


class DeactivatedAccountIsNotAGranteeTest(_AccessTest):
    """ACCESS-R6: neither access panel adds a deactivated account; nothing is written."""

    REFUSAL_FOR = '%s is deactivated and cannot be given access.'

    def deactivate(self, user):
        row = self.db.session.get(self.User, user.id)
        row.role = 'deactivated'
        self.db.session.commit()

    def rows(self):
        from models.native import NativeProductMember, NativeProjectMember
        from models.dashboard import AuditLog
        self.fresh()
        return (
            self.db.session.query(NativeProjectMember).filter_by(user_id=self.maint.id).count(),
            self.db.session.query(NativeProductMember).filter_by(user_id=self.maint.id).count(),
            self.db.session.query(AuditLog).filter(AuditLog.action.like('grant_%')).count(),
        )

    def test_both_panels_refuse_a_deactivated_account_and_write_nothing(self):
        from models.native import NativeProjectMember
        # The setup gives `maint` a Project grant; drop it so the counts show only what a panel would add.
        self.db.session.query(NativeProjectMember).filter_by(user_id=self.maint.id).delete()
        self.db.session.commit()
        self.deactivate(self.maint)
        self.login(self.admin)
        expected = self.REFUSAL_FOR % self.maint.name
        before = self.rows()
        for url in (f'/config/products/{PROJECT_P}/access/users', f'/config/product-types/{PRODUCT_A}/access/users'):
            with self.subTest(url=url):
                res = self.client.post(url, data={'user_id': [self.owner_a.id, self.maint.id], 'access_level': 'viewer'})
                self.assertEqual(res.status_code, 302)
                self.assertIn(expected, self.flashes())
                self.assertEqual(self.rows(), before)
        self.assertEqual(before[:2], (0, 0))

    def test_the_sentence_has_turkish(self):
        from flask_babel import force_locale, gettext
        with self.app.test_request_context('/'):
            with force_locale('tr'):
                text = '%(name)s is deactivated and cannot be given access.'
                self.assertNotEqual(gettext(text, name='X'), text.replace('%(name)s', 'X'))


class TestEmailCountTest(_AccessTest):
    """The project test-mail route counts the recipients the sender really mails, not the addresses it was given."""

    def run_route(self, grantees, technical_contact):
        from unittest.mock import MagicMock, patch
        product = SimpleNamespace(id=PROJECT_P, name='as-project-p', product_manager=None,
                                  technical_contact=technical_contact)
        findings = MagicMock()
        findings.get_product_by_id.return_value = product
        findings.get_latest_scan_details.return_value = None
        self.app.config['FINDINGS_SERVICE'] = findings
        self.login(self.admin)
        with patch('services.access_service.get_all_grantees_for_product', return_value=grantees), \
                patch('services.email_service.send_scan_notification', return_value=True) as send:
            res = self.client.post('/config/products/test-email', data={'product_id': str(PROJECT_P)})
        self.assertEqual(res.status_code, 302)
        return send, self.flashes()

    def set_role(self, user, role):
        self.db.session.get(self.User, user.id).role = role
        self.db.session.commit()

    def contact(self, user):
        return SimpleNamespace(first_name='O', last_name='A', email=user.email)

    def test_a_deactivated_contact_is_not_counted(self):
        self.set_role(self.owner_a, 'deactivated')
        send, flashes = self.run_route([(self.maint.id, 'developer'), (self.maint_owns_b.id, 'developer')],
                                       self.contact(self.owner_a))
        self.assertEqual(len(send.call_args.args[0]), 3)
        self.assertEqual(flashes, ['Test email sent to 2 recipients.'])

    def test_a_manager_contact_is_not_counted(self):
        self.set_role(self.owner_a, 'manager')
        _, flashes = self.run_route([(self.maint.id, 'developer')], self.contact(self.owner_a))
        self.assertEqual(flashes, ['Test email sent to 1 recipient.'])

    def test_when_nobody_can_receive_it_the_page_says_so(self):
        self.set_role(self.owner_a, 'deactivated')
        _, flashes = self.run_route([], self.contact(self.owner_a))
        self.assertEqual(flashes, ['No test email was sent: none of the recipients can receive it.'])

    def test_the_new_sentence_has_turkish(self):
        from flask_babel import force_locale, gettext
        text = 'No test email was sent: none of the recipients can receive it.'
        with self.app.test_request_context('/'):
            with force_locale('tr'):
                self.assertNotEqual(gettext(text), text)


if __name__ == '__main__':
    unittest.main()
