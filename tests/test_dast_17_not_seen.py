"""DAST-17: the finding page of a never-closing scanner says whether the stream's latest import reported it.

Pins: which scanners count (`closing_capability` is `NEVER_CLOSES`: Burp and Nuclei, not Trivy); only an open finding
with an import after the one that first saw it; seen again / not reported in the latest import; a closed-outcome
observation is not "seen"; an import that was not this scanner's format or did not finish is not the latest scan; a
finding from before the ledger (no observation rows) is judged from the import of its own test; streams are kept apart
by title, service and environment; two queries; and the page renders both wordings and nothing for a closing scanner.
"""
import os
import sys
import unittest
from datetime import date, datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import NativeAppUser, NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest, User, db
from models.native import NativeFindingObservation, NativeScanTool, NativeTestImport
from tests import pg_support, sql_counter


def _t(days_ago):
    return datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days_ago)


class NotSeenInLatestScanTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        os.environ['DISABLE_SCHEDULER'] = '1'
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)

        self.portfolio = NativeProduct(name='D17 Portfolio')
        db.session.add(self.portfolio)
        db.session.flush()
        self.project = NativeProject(name='d17-web', prod_type_id=self.portfolio.id)
        db.session.add(self.project)
        db.session.flush()
        self.env = NativeEnvironment(name='DAST Baseline', product_id=self.project.id, status='active')
        self.env2 = NativeEnvironment(name='Staging', product_id=self.project.id, status='active')
        db.session.add_all([self.env, self.env2])
        self.burp = NativeScanTool(name='Burp Scan', parser_key='Burp Scan')
        self.nuclei = NativeScanTool(name='Nuclei Scan', parser_key='Nuclei Scan')
        self.trivy = NativeScanTool(name='Trivy Scan', parser_key='Trivy Scan')
        db.session.add_all([self.burp, self.nuclei, self.trivy])
        db.session.flush()
        admin = User(id='u_admin', email='admin@d17.test', name='admin')
        admin.role = 'admin'
        db.session.add(admin)
        db.session.add(NativeAppUser(email=admin.email, username=admin.id, first_name='admin'))
        db.session.commit()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = admin.id
            sess['_fresh'] = True

    def tearDown(self):
        db.session.rollback()
        db.session.remove()
        self.ctx.pop()

    # -- fixtures ----------------------------------------------------------

    def _upload(self, tool=None, env=None, title='baseline', service=None, days_ago=0, status='ok', reported=(),
                new=0, outcome='seen_unchanged'):
        """One upload: a test, its import, `new` findings first reported in it, and an observation for each of
        `reported` (earlier findings) and of the new ones."""
        env = env or self.env
        tool = tool or self.burp
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, title=title, service=service,
                          scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        imp = NativeTestImport(test_id=test.id, created=_t(days_ago), status=status)
        db.session.add(imp)
        db.session.flush()
        created = []
        for n in range(new):
            f = NativeFinding(test_id=test.id, title=f'{title}-{test.id}-f{n}', severity='Medium',
                              date=date.today(), active=True)
            db.session.add(f)
            created.append(f)
        db.session.flush()
        for f in created:
            self._observe(imp, test, tool, env, f, 'new', title, service)
        for f in reported:
            self._observe(imp, test, tool, env, f, outcome, title, service)
        db.session.commit()
        return test, imp, created

    def _observe(self, imp, test, tool, env, finding, outcome, title, service):
        db.session.add(NativeFindingObservation(
            test_import_id=imp.id, finding_id=finding.id, test_id=test.id, environment_id=env.id,
            scan_tool_id=tool.id, test_title=title, service=service, outcome=outcome, scan_date=date.today()))

    def _read(self, finding):
        from services.scan_stream_service import never_closing_stream_observation
        return never_closing_stream_observation(db.session, db.session.get(NativeFinding, finding.id))

    # -- which scanners ----------------------------------------------------

    def test_burp_and_nuclei_count_and_a_closing_scanner_does_not(self):
        from services.scanner_catalog_service import NEVER_CLOSES, closing_capability
        self.assertEqual(closing_capability(self.burp), NEVER_CLOSES)
        self.assertEqual(closing_capability(self.nuclei), NEVER_CLOSES)
        self.assertNotEqual(closing_capability(self.trivy), NEVER_CLOSES)
        for tool in (self.burp, self.nuclei):
            _, _, (f,) = self._upload(tool=tool, days_ago=3, new=1)
            self._upload(tool=tool, days_ago=1)
            self.assertFalse(self._read(f)['seen'], tool.name)
        _, _, (g,) = self._upload(tool=self.trivy, days_ago=3, new=1)
        self._upload(tool=self.trivy, days_ago=1)
        self.assertIsNone(self._read(g))

    # -- seen / not seen ---------------------------------------------------

    def test_not_reported_in_the_latest_import(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        _, latest, _ = self._upload(days_ago=1)
        got = self._read(f)
        self.assertEqual(got['import_id'], latest.id)
        self.assertEqual(got['last_import_at'], latest.created)
        self.assertEqual(got['scanner'], 'Burp Scan')
        self.assertFalse(got['seen'])

    def test_reported_again_in_the_latest_import(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=3)
        _, latest, _ = self._upload(days_ago=1, reported=[f])
        got = self._read(f)
        self.assertEqual(got['import_id'], latest.id)
        self.assertTrue(got['seen'])

    def test_seen_earlier_but_not_in_the_latest(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=3, reported=[f])
        self._upload(days_ago=1)
        self.assertFalse(self._read(f)['seen'])

    def test_a_closed_outcome_is_not_seen(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=1, reported=[f], outcome='closed')
        self.assertFalse(self._read(f)['seen'])

    # -- where it means something -----------------------------------------

    def test_nothing_before_a_later_import(self):
        _, _, (f,) = self._upload(days_ago=1, new=1)
        self.assertIsNone(self._read(f))

    def test_nothing_for_a_finding_that_is_not_open(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=1)
        f.false_p = True
        db.session.commit()
        self.assertIsNone(self._read(f))
        f.false_p = False
        f.mitigated = datetime.now(timezone.utc).replace(tzinfo=None)
        db.session.commit()
        self.assertIsNone(self._read(f))

    def test_an_invalid_or_unfinished_import_is_not_the_latest_scan(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        _, good, _ = self._upload(days_ago=3, reported=[f])
        self._upload(days_ago=2, status='format_invalid')
        self._upload(days_ago=1, status='incomplete')
        got = self._read(f)
        self.assertEqual(got['import_id'], good.id)
        self.assertTrue(got['seen'])

    def test_a_finding_from_before_the_ledger_is_judged_from_its_own_test(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        db.session.query(NativeFindingObservation).filter_by(finding_id=f.id).delete()
        db.session.commit()
        self.assertIsNone(self._read(f))                # its own import is the latest one
        self._upload(days_ago=1)
        self.assertFalse(self._read(f)['seen'])

    def test_streams_are_kept_apart(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=1, title='another title')
        self._upload(days_ago=1, service='api')
        self._upload(days_ago=1, env=self.env2)
        self._upload(days_ago=1, tool=self.nuclei)
        self.assertIsNone(self._read(f))                # nothing of its own stream came after it
        _, mine, _ = self._upload(days_ago=0)
        self.assertEqual(self._read(f)['import_id'], mine.id)

    def test_two_queries(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        for n in range(4):
            self._upload(days_ago=4 - n)
        finding = db.session.get(NativeFinding, f.id)
        finding.test                                    # the page has loaded the finding's test already
        db.session.get(NativeScanTool, self.burp.id)
        from services.scan_stream_service import never_closing_stream_observation
        with sql_counter.statements(db.engine) as seen:
            self.assertFalse(never_closing_stream_observation(db.session, finding)['seen'])
        self.assertEqual(len(seen), 2, seen)

    # -- the page ----------------------------------------------------------

    def test_the_page_says_not_reported(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=1)
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        self.assertIn('data-status-band="stream-last-scan-not-seen"', html)
        self.assertIn('This finding was not reported in it.', html)
        self.assertIn('Burp Scan never closes findings by itself', html)
        self.assertNotIn('stream-last-scan-seen', html)

    def test_the_page_says_reported_again(self):
        _, _, (f,) = self._upload(days_ago=5, new=1)
        self._upload(days_ago=1, reported=[f])
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        self.assertIn('data-status-band="stream-last-scan-seen"', html)
        self.assertIn('This finding was reported again.', html)
        self.assertNotIn('stream-last-scan-not-seen', html)

    def test_the_page_is_silent_for_a_closing_scanner(self):
        _, _, (f,) = self._upload(tool=self.trivy, days_ago=5, new=1)
        self._upload(tool=self.trivy, days_ago=1)
        html = self.client.get(f'/finding/{f.id}').get_data(as_text=True)
        self.assertNotIn('data-status-band="stream-last-scan', html)


if __name__ == '__main__':
    unittest.main()
