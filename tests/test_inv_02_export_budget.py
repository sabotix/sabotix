"""INV-02: the SQL budget of the SBOM / VEX download (internal plan INV-02 section 4).

The number of SELECTs of one download must not grow with the data: the same request is measured on a small and on a
larger environment (more packages, more findings, risk acceptances and false positives) and must issue the same number
of statements, so a query per component or per finding fails here.

Counts are taken without the application cache (`CACHE=None`). The route's own statements are the project and portfolio
(one), the exclusion policy's two settings reads, and the service's (`cyclonedx_export_service.build_bom`: the
environment, the lists, the scanners, the components, the findings, the risk acceptances, the false positives); an
administrator adds the shared chrome (session user, settings), a developer the access checks of
`require_product_access` as well. The ceiling is the measured maximum, raised only with a line in the plan saying what
the route now reads.

INV-05: the same measurement of the scan stream download (`.../streams/<test id>/sbom.cdx.json`). Its own addition is
one SELECT: the stream's test and its current list are two statements where the environment document's
`current_list_tests` was one. `CEILING['sbom_stream_export']` is the measured maximum, and each variant must be
exactly one above the environment download's.
"""
import os
import sys
from datetime import date

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import sql_counter
from tests.inv_support import InvUsersBase
from tests.inventory_match_support import DC, TRIVY

#: The most SELECTs one download may issue over every user and variant measured here (measured 2026-10-23: administrator
#: 12 with VEX and 9 without, a developer 16 and 13; the same on 4 and on 40 packages).
#: INV-05, the stream download over the same variants: exactly one SELECT more than the environment's in each; the worst
#: (a developer, with VEX) is 17; the same on 4 and on 40 packages (measured 2026-10-23).
CEILING = {'sbom_export': 16, 'sbom_stream_export': 17}


class ExportBudgetTest(InvUsersBase):

    def setUp(self):
        from sqlalchemy import text
        # The decisions go first, before and after: the base setUp of any test that follows deletes the findings they
        # point at.
        with self.app.app_context():
            from models import db
            engine = db.engine

        def clear():
            with engine.begin() as conn:
                for table in ('n_risk_acceptance_finding', 'n_risk_acceptance', 'n_false_positive_finding',
                              'n_false_positive'):
                    conn.execute(text(f'DELETE FROM {table}'))
        clear()
        self.addCleanup(clear)
        super().setUp()
        self.app.config['CACHE'] = None

    def fill(self, packages, versions=1):
        """`packages` packages of `versions` versions in each of the environment's two streams; a finding on every
        package, every third one risk accepted, every fourth marked false positive."""
        from models.native import (NativeFalsePositive, NativeFalsePositiveFinding, NativeRiskAcceptance,
                                   NativeRiskAcceptanceFinding)
        components = [('npm', '', f'pkg-{i}', f'{v}.0.0') for i in range(packages) for v in range(1, versions + 1)]
        self.scan(components, title='dc-report')
        self.scan(components, title='trivy-report', tool=TRIVY)
        for i in range(packages):
            flags = {'risk_accepted': True} if i % 3 == 0 else {'false_p': True} if i % 4 == 0 else {}
            finding = self.scanner_finding(f'CVE-2024-{1000 + i}', f'pkg-{i}', '1.0.0', **flags)
            if i % 3 == 0:
                ra = NativeRiskAcceptance(name=f'ra-{i}', proof='p', expiration_date=date(2027, 1, 1), origin='human',
                                          status='approved')
                self.db.session.add(ra)
                self.db.session.flush()
                self.db.session.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=finding.id))
            elif i % 4 == 0:
                fp = NativeFalsePositive(name=f'fp-{i}', justification='not reachable')
                self.db.session.add(fp)
                self.db.session.flush()
                self.db.session.add(NativeFalsePositiveFinding(false_positive_id=fp.id, finding_id=finding.id))
        self.db.session.commit()

    def selects(self, user_id, **query):
        url = f'/project/{self.project1}/environments/{self.env1}/sbom.cdx.json'
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client_as(user_id).get(url, query_string=query)
        self.assertEqual(response.status_code, 200)
        return len(seen)

    def measure(self):
        return {(user, vex): self.selects(user, vex=vex)
                for user in ('s01_admin', 'inv_dev') for vex in (1, 0)}

    def stream_selects(self, user_id, test_id, **query):
        url = f'/project/{self.project1}/environments/{self.env1}/streams/{test_id}/sbom.cdx.json'
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = self.client_as(user_id).get(url, query_string=query)
        self.assertEqual(response.status_code, 200)
        return len(seen)

    def measure_stream(self):
        from models.native import NativeTest
        test_id = (self.db.session.query(NativeTest.id).filter_by(environment_id=self.env1, title='dc-report')
                   .order_by(NativeTest.id.desc()).first()[0])
        return {(user, vex): self.stream_selects(user, test_id, vex=vex)
                for user in ('s01_admin', 'inv_dev') for vex in (1, 0)}

    def test_the_download_stays_within_its_ceiling_and_does_not_grow_with_the_data(self):
        self.fill(packages=4)
        small = self.measure()
        self.fill(packages=40, versions=3)
        large = self.measure()
        worst = max(list(small.values()) + list(large.values()))
        self.assertEqual(small, large, 'the statement count grew with the data: a query per component or finding')
        self.assertLessEqual(worst, CEILING['sbom_export'], f'{worst} SELECTs: {large}')

    def test_the_stream_download_stays_within_its_ceiling_one_select_above_the_environments(self):
        self.fill(packages=4)
        small, small_stream = self.measure(), self.measure_stream()
        self.fill(packages=40, versions=3)
        large, large_stream = self.measure(), self.measure_stream()
        self.assertEqual(small_stream, large_stream, 'the statement count grew with the data')
        self.assertEqual(large_stream, {key: count + 1 for key, count in large.items()},
                         f'the stream costs more than one SELECT above the environment: {large_stream} vs {large}')
        worst = max(list(small_stream.values()) + list(large_stream.values()))
        self.assertLessEqual(worst, CEILING['sbom_stream_export'], f'{worst} SELECTs: {large_stream}')
        self.assertEqual(worst, CEILING['sbom_stream_export'], f'the ceiling is not the measured maximum: {large_stream}')
