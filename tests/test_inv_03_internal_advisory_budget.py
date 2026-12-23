"""INV-03 part 2: the SELECT ceilings of the internal advisory pages (a guard: tests/guard_set.txt [full]).

Plan: internal plan INV-03, section 5 ("sayfa <= 10 SELECT + evaluate"). Each count is a whole warm
request (the session's user, the shell, the page), only this thread's statements (`tests/sql_counter`).

- the list costs the same with one advisory as with five (no query per advisory) and stays under its ceiling;
- the detail page costs the same with one affected project as with two, and stays under its ceiling;
- the form stays under its ceiling;
- the preview costs at most PAGE_CEILING more than Inventory Watch's own `evaluate` for the same advisory.

Run with `vm_pytest.sh --guard-lite <wt> <label> tests/test_inv_03_internal_advisory_budget.py -q -n 2`.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.test_inv_03_internal_advisory_ui import _Base

#: The page's own SELECTs beyond `evaluate`, and the ceiling of a whole request to the list, detail and form pages.
PAGE_CEILING = 10
LIST_CEILING = 10
DETAIL_CEILING = 10
FORM_CEILING = 10


class BudgetTest(_Base):

    def _selects(self, url):
        self.client.get(url)      # warm the app-level caches (branding, settings)
        with sql_counter.statements(self.db.engine, kinds=('select',)) as seen:
            resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200, url)
        return len(seen), list(seen)

    def test_the_list_does_not_grow_with_the_advisories(self):
        self._draft()
        one, seen_one = self._selects('/advisories/internal/')
        for number in range(4):
            self._draft(title=f'Advisory {number}', package=f'pkg-{number}')
        five, seen_five = self._selects('/advisories/internal/')
        self.assertEqual(one, five, (seen_one, seen_five))
        self.assertLessEqual(five, LIST_CEILING, seen_five)

    def test_the_detail_page_does_not_grow_with_the_projects(self):
        from datetime import date
        self.scan([('npm', '', 'left-pad', '1.0.0')])
        advisory = self._draft()
        self._switch(True)
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        one, seen_one = self._selects(f'/advisories/internal/{advisory.id}')
        self.scan([('npm', '', 'left-pad', '1.1.0')], env=self.env2, scan_date=date.today())
        from services import inventory_match_service as inv
        inv.create_findings(self.db.session, settings=self.settings, advisory_ids=[advisory.advisory_id])
        self.assertEqual(len(self._findings()), 2)
        two, seen_two = self._selects(f'/advisories/internal/{advisory.id}')
        self.assertEqual(one, two, (seen_one, seen_two))
        self.assertLessEqual(two, DETAIL_CEILING, seen_two)

    def test_the_form_stays_within_its_ceiling(self):
        advisory = self._draft()
        for url in ('/advisories/internal/new', f'/advisories/internal/{advisory.id}/edit'):
            with self.subTest(url=url):
                count, seen = self._selects(url)
                self.assertLessEqual(count, FORM_CEILING, seen)

    def test_the_preview_costs_evaluate_plus_a_fixed_number(self):
        from services import inventory_match_service as inv
        self._two_environments()
        advisory = self._draft()
        self.ias.publish(self.db.session, advisory.id, self.admin, settings=self.settings)
        with sql_counter.statements(self.db.engine, kinds=('select',)) as own:
            inv.evaluate(self.db.session, advisory_ids=[advisory.advisory_id], count_no_cve=False)
        self.db.session.rollback()
        count, seen = self._selects(f'/advisories/internal/{advisory.id}/preview')
        self.assertLessEqual(count - len(own), PAGE_CEILING, (len(own), seen))
