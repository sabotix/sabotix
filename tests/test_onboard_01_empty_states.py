"""ONBOARD-01 part B: the pages of an empty installation say that it is empty (plan section 2.2, part B acceptance 1-6).

Run with `vm_pytest.sh --guard-lite <wt> onboard01-b tests/test_onboard_01_empty_states.py
tests/test_perf_dash_cold.py -q -n 2`.

What this file pins:

* no Project row at all: `/` says "No Projects yet" (an administrator and a sec_admin get the first sentence and the
  "Add the first Project" button to `onboarding.index`; every other role gets the second sentence and no button) and
  draws no "Synced recently" dot; `/products` says "No Products yet"; `/findings` says "No findings yet" while nothing
  narrows the list;
* an installation in use keeps today's texts: a Project with a filter that matches nothing, a Product page without a
  Product that is listed while a Project exists, a findings filter on an empty installation;
* `installation_empty` is one `EXISTS` with no access scope, and it is sent only when a page has no row to show (a
  page with a Product on screen sends nothing for it);
* the setup card: drawn for an administrator while a first-findings item is open, never for another role, not after
  "do not show", not when the three items are done;
* the Profile page's "not shown again" count leaves the card's own preference row out.
"""
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
import tests.test_onboard_01_checklist as base

STAFF = ('admin', 'sec_admin')
OTHERS = ('manager', 'po', 'user')
BUTTON = 'Add the first Project'
FIRST_SENTENCE = 'This installation has no data yet. Add a first Project, then upload a scan report or start a scan.'
SECOND_SENTENCE = 'An administrator adds the first Project. The Projects you are given access to appear here.'


class EmptyStatesCase(base.ChecklistCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.app.config.update(SESSION_PROTECTION=None)

    def client(self, role):
        from flask_babel import refresh
        refresh()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = f'onb01-{role}'
            sess['_fresh'] = True
        return client

    def get(self, path, role='admin'):
        response = self.client(role).get(path)
        self.assertEqual(response.status_code, 200, f'{role} {path}')
        return response.get_data(as_text=True)

    def onboarding_href(self):
        from flask import url_for
        with self.app.test_request_context('/'):
            return f'href="{url_for("onboarding.index")}"'

    def product_only(self):
        from models.native import NativeProduct
        product = NativeProduct(name='ONB01 product')
        self.db.session.add(product)
        self.db.session.commit()
        return product


class ProjectsPageTest(EmptyStatesCase):

    def test_an_empty_installation_says_so_and_staff_get_the_button(self):
        for role in STAFF:
            html = self.get('/', role)
            self.assertIn('No Projects yet', html, role)
            self.assertIn(FIRST_SENTENCE, html, role)
            self.assertIn(BUTTON, html, role)
            self.assertIn(self.onboarding_href(), html, role)
            self.assertNotIn(SECOND_SENTENCE, html, role)
            self.assertNotIn('Synced recently', html, role)
            self.assertNotIn('No projects found', html, role)

    def test_every_other_role_gets_the_second_sentence_and_no_button(self):
        for role in OTHERS:
            html = self.get('/', role)
            self.assertIn('No Projects yet', html, role)
            self.assertIn(SECOND_SENTENCE, html, role)
            self.assertNotIn(BUTTON, html, role)
            self.assertNotIn(FIRST_SENTENCE, html, role)
            self.assertNotIn('Synced recently', html, role)

    def test_a_project_with_a_filter_that_matches_nothing_keeps_todays_text(self):
        self.project()
        html = self.get('/?q=no-project-has-this-name')
        self.assertIn('No projects found', html)
        self.assertIn('Try adjusting filters or scope.', html)
        self.assertNotIn('No Projects yet', html)
        self.assertNotIn(FIRST_SENTENCE, html)
        self.assertIn('Synced recently', html)
        self.assertIn('Synced recently', self.get('/'))

    def test_the_question_is_not_asked_while_a_project_is_on_screen(self):
        self.project()
        with mock.patch('routes.dashboard._installation_empty', side_effect=AssertionError('asked')) as asked:
            html = self.get('/', 'user')
        self.assertIn('ONB01 project', html)
        asked.assert_not_called()


class ProductsPageTest(EmptyStatesCase):

    def test_an_empty_installation_says_no_products_yet(self):
        for role in STAFF + OTHERS:
            html = self.get('/products', role)
            self.assertIn('No Products yet', html, role)
            self.assertIn('A Product groups the Projects of one application or team.', html, role)
            self.assertNotIn('exist in the database', html, role)
            self.assertNotIn('No products found', html, role)
        self.assertIn(BUTTON, self.get('/products', 'admin'))
        self.assertIn(BUTTON, self.get('/products', 'sec_admin'))
        self.assertIn(self.onboarding_href(), self.get('/products', 'admin'))
        for role in OTHERS:
            self.assertNotIn(BUTTON, self.get('/products', role), role)

    def test_a_listed_product_is_drawn_as_before_and_nothing_is_asked(self):
        self.product_only()
        with mock.patch('routes.dashboard._installation_empty', side_effect=AssertionError('asked')) as asked:
            html = self.get('/products', 'user')
        self.assertIn('ONB01 product', html)
        self.assertNotIn('No Products yet', html)
        asked.assert_not_called()


class FindingsPageTest(EmptyStatesCase):

    def test_an_empty_installation_without_a_filter_says_no_findings_yet(self):
        for path in ('/findings', '/findings?page=1'):
            html = self.get(path)
            self.assertIn('No findings yet', html, path)
            self.assertIn('Findings appear here after the first scan result arrives.', html, path)
            self.assertNotIn('No findings found', html, path)

    def test_a_filter_keeps_todays_text(self):
        html = self.get('/findings?severity=Critical')
        self.assertIn('No findings found', html)
        self.assertIn('Try changing or clearing your active filters.', html)
        self.assertNotIn('No findings yet', html)

    def test_an_installation_with_a_project_keeps_todays_text(self):
        self.project()
        html = self.get('/findings')
        self.assertIn('No findings found', html)
        self.assertNotIn('No findings yet', html)


class InstallationEmptyTest(EmptyStatesCase):

    def test_it_is_one_exists_without_an_access_scope(self):
        from routes.dashboard import _installation_empty
        with sql_counter.statements(self.db.engine) as seen:
            self.assertTrue(_installation_empty())
        statements = [' '.join(s.upper().split()) for s in seen]
        self.assertEqual(len(statements), 1, statements)
        self.assertIn('EXISTS', statements[0])
        self.assertNotIn('WHERE', statements[0])
        self.assertNotIn('JOIN', statements[0])
        self.project()
        self.assertFalse(_installation_empty())

    def test_an_empty_page_pays_exactly_one_statement_for_it(self):
        for path in ('/', '/products', '/findings'):
            self.get(path, 'user')                       # the first page of a session carries one-shot elements
            self.get(path, 'user')                       # and hints are written once; the third read is steady
            with sql_counter.statements(self.db.engine) as asked:
                self.get(path, 'user')
            with mock.patch('routes.dashboard._installation_empty', return_value=False):
                with sql_counter.statements(self.db.engine) as not_asked:
                    self.get(path, 'user')
            self.assertEqual(len(asked), len(not_asked) + 1, path)


class SetupCardTest(EmptyStatesCase):

    def test_the_card_is_drawn_for_staff_while_an_item_is_open(self):
        for role in STAFF:
            html = self.get('/', role)
            self.assertIn('data-setup-card', html, role)
            self.assertIn('First findings: 0 of 3 steps done', html, role)
        self.project()
        self.assertIn('First findings: 1 of 3 steps done', self.get('/'))

    def test_no_other_role_sees_the_card(self):
        for role in OTHERS:
            self.assertNotIn('data-setup-card', self.get('/', role), role)

    def test_no_card_when_the_three_items_are_done(self):
        self.address()
        self.scan_result(self.project())
        html = self.get('/')
        self.assertNotIn('data-setup-card', html)
        self.assertIn('Synced recently', html)

    def test_no_card_after_do_not_show(self):
        from services import setup_checklist
        self.assertIn('data-setup-card', self.get('/'))
        setup_checklist.dismiss_card(self.user('admin'))
        self.assertNotIn('data-setup-card', self.get('/'))
        self.assertIn('data-setup-card', self.get('/', 'sec_admin'))

    def test_the_card_leaves_the_other_pages_alone(self):
        for path in ('/products', '/findings'):
            self.assertNotIn('data-setup-card', self.get(path), path)


class HintCountsTest(EmptyStatesCase):

    def test_the_cards_own_row_is_not_counted_as_a_hint_not_shown_again(self):
        from models.dashboard import UserHint
        from services import hints, setup_checklist
        user = self.user('user')
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        self.db.session.add_all([
            UserHint(user_id=user.id, hint_key='onb01-seen', shown_at=now, dismissed=False),
            UserHint(user_id=user.id, hint_key='onb01-gone', shown_at=now, dismissed=True)])
        self.db.session.commit()
        self.assertEqual(hints.counts(user), (1, 1))
        setup_checklist.dismiss_card(user)
        rows = self.db.session.query(UserHint).filter(UserHint.user_id == user.id).count()
        self.assertEqual(rows, 3, 'the preference row is there')
        self.assertEqual(hints.counts(user), (1, 1), 'and it is not a hint')


if __name__ == '__main__':
    unittest.main()
