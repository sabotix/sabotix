"""UPG-01: the SQL budget of the upgrade plan page and its CSV (internal plan UPG-01 section 5).

The number of SELECTs per request is the page's own ceiling and must not grow with the data: the same requests are
measured on 3 packages and on 60 packages of 4 CVEs each (advisory rows, mitigation versions, an open issue group on
some of them) and must issue the same number of statements, so a query per row (an N+1) fails here.

Counts are taken without the application cache (`CACHE=None`): the strict, repeatable upper bound. Plan target: the
page's own share is at most 8 SELECTs (project, environments, findings, classes, advisory versions, issue groups,
environment check); with the shared chrome (6 for an administrator) the plan expected 14 for an administrator and,
with the access checks of `require_product_access`, 20 for a project viewer.

Measured 2026-10-23 on the test VM (the 0.8.23 integration tree), the same on 3 and on 60 packages: the page 13 (14
with an environment) for an administrator and 18 (19) for a project viewer; the CSV 9 (10) and 13 (14).
"""
import os
import sys
from datetime import date, timedelta
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")
os.environ.setdefault("DISABLE_SCHEDULER", "1")

from tests import sql_counter
from tests import test_upg_01_page as page_tests

#: The most SELECTs a request may issue over every user and scope measured: the measured maximum (the project viewer
#: with an environment scope, see the module docstring).
CEILING = {'page': 19, 'csv': 14}


class UpgradePlanBudgetTest(page_tests.PageCase):

    def setUp(self):
        super().setUp()
        self.app.config['CACHE'] = None
        # The sidebar's "My queue" count of a non-admin reads DOJO_SERVICE; the base case's fake answers a MagicMock
        # there (no CACHE to hide it), so the chrome is measured with the real service, as a request in production is.
        self.app.config['DOJO_SERVICE'] = self.real_findings_service
        self.viewer_user = self.viewer()
        self.env2, self.test2 = self.second_environment_test()
        self.next_cve = 1000

    def fill(self, packages, test_id=None):
        """`packages` npm packages of 4 findings each in the Project (a bulk insert: one commit): every package has
        two advisory fixes and two mitigation fixes, and every fifth one an open issue group."""
        from models.dashboard import FindingClassification
        from models.native import NativeAdvisoryIntel, NativeFinding
        from tests.intg12_support import naive_utc_now
        self.ensure_project()
        test_id = test_id or self._test_id
        for i in range(packages):
            name = f'pkg-{self.next_cve}'
            for c in range(4):
                self.next_cve += 1
                cve = f'CVE-2024-{self.next_cve}'
                finding = NativeFinding(test_id=test_id, title=f'{name} {cve}', severity=('Critical', 'High', 'Medium', 'Low')[c],
                                        date=date.today(), active=True, verified=False, risk_level='needs_action',
                                        priority=500, component_name=name, component_version='1.0.0', cve=cve,
                                        created=naive_utc_now() - timedelta(days=3), tags=['ecosystem:npm'],
                                        kev_listed=(c == 0), mitigation=f'1.{c}.0' if c >= 2 else None)
                self.db.session.add(finding)
                self.db.session.flush()
                self.db.session.add(FindingClassification(finding_id=finding.id, source_type='package'))
                if c < 2:
                    self.db.session.add(NativeAdvisoryIntel(advisory_id=f'GHSA-{self.next_cve:04d}-aaaa-bbbb', cve=cve,
                                                            ecosystem='npm', package_name=name,
                                                            first_patched_version=f'1.{c}.5', source='osv'))
            if i % 5 == 0:
                self.db.session.commit()
                self.issue_group(SimpleNamespace(name=name, installed='1.0.0'), number=str(i + 1))
        self.db.session.commit()

    def selects(self, user, suffix, **query):
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.get(user, suffix, **query)
        self.assertEqual(response.status_code, 200, suffix)
        return len(seen)

    def measure(self):
        return {(kind, user.id, scope): self.selects(user, suffix, **query)
                for kind, suffix in (('page', 'upgrade-plan'), ('csv', 'upgrade-plan.csv'))
                for user in (self.admin, self.viewer_user)
                for scope, query in (('whole', {}), ('environment', {'environment_id': self.env2}))}

    def test_the_page_and_the_csv_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(3)
        self.fill(1, test_id=self.test2)
        small = self.measure()
        self.fill(57)
        self.fill(3, test_id=self.test2)
        large = self.measure()
        worst = {kind: max(count for (k, _user, _scope), count in large.items() if k == kind) for kind in CEILING}
        self.assertEqual(small, large, 'the statement count grew with the data: a query per row')
        for kind, ceiling in CEILING.items():
            self.assertLessEqual(worst[kind], ceiling, f'{kind}: {worst[kind]} SELECTs: {large}')

    def test_an_empty_scope_reads_no_more_than_one_with_rows(self):
        empty = self.selects(self.admin, 'upgrade-plan')
        self.assertLessEqual(empty, CEILING['page'], f'{empty} SELECTs')
