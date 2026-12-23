"""ONB-01 part 2: the SQL budget of the onboarding wizard's pages (internal plan ONB-01, section 4).

The number of SELECTs a page issues must not grow with the data: the same requests are measured with a few definitions,
tokens, Environments and unfinished Projects and with many, and must issue the same number of statements, so a query
per definition, per token, per Environment or per Project (an N+1) fails here. Counts are taken without the application
cache (`CACHE=None`), and a page is measured twice (the first request may fill a per-process cache; the second is the
steady state the ceiling holds).

Each measurement is printed (`-s`: `ONB-01 budget ...`). `CEILING` holds the measured maximum per page; raise it only
with a line in the plan saying what the page now reads.

Run with `vm_pytest.sh --guard-lite <wt> onb01-p2 tests/test_onb_01_wizard.py tests/test_onb_01_snippet.py
tests/test_onb_01_budget.py -q -n 2 -s`.
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support, sql_counter

HOST = 'https://gitlab.onb-budget.test'
SETTING_READ = 'SELECT system_setting.key'

#: The measured maximum per page on the VM (2026-10-23, `onb01-p2b`: 2 and 27 definitions, tokens, Environments and
#: unfinished Projects gave the same numbers, apart from one `system_setting` read the settings memo sometimes saves):
#: the plan's ceilings were 12 for the result and every step page and 8 for the unfinished list. Of the CI page's 11,
#: seven are `system_setting` reads (the page's own settings plus the shell's); raise a number only with a line in the
#: plan saying what the page now reads. ONBOARD-01-F1 added one read to two pages: the public repository switch
#: (repository) and the connection of the chosen Environment's host (CI).
CEILING = {'list': 7, 'result': 8, 'product': 6, 'repository': 12, 'definitions': 8, 'token': 7, 'ci': 12,
           'ci_file': 6}


class FakeGitLab:
    DISCOVERY_MAX_PAGES = 50
    gitlab_url = HOST

    def get_project_detail(self, token, path_or_id):
        return None


class OnboardingBudgetTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        pg_support.reset_schema()
        from app import create_app
        cls.app = create_app()
        cls.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, CACHE=None)
        with cls.app.app_context():
            from services.migration_service import run_migrations
            run_migrations(cls.app)
            from models import db, User
            user = User(id='bud_admin', name='bud_admin', email='bud_admin@test.com')
            user.role, user.locale = 'admin', 'en'
            db.session.add(user)
            db.session.commit()
            db.session.remove()

    def setUp(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        from services.settings_service import SettingsService
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.db = db
        self.app.config['CACHE'] = None
        self.app.config['GITLAB_SERVICE'] = FakeGitLab()
        patcher = mock.patch('utils.auth.get_gitlab_token', return_value='glpat-test')
        patcher.start()
        self.addCleanup(patcher.stop)
        SettingsService().set('MANUAL_SCAN_SCANNERS', 'Trivy,Gitleaks,Semgrep')
        SettingsService().set('MANUAL_SCAN_ENABLED', 'true')
        SettingsService().set('DASHBOARD_URL', 'https://secops.onb-budget.test')
        self.seq = 0
        self.captured = {}
        self.product = NativeProduct(name=self.unique('budprod'))
        db.session.add(self.product)
        db.session.flush()
        self.project = NativeProject(name=self.unique('budproj'), prod_type_id=self.product.id)
        db.session.add(self.project)
        db.session.flush()
        self.environment = NativeEnvironment(name='Development', product_id=self.project.id,
                                             source_code_management_uri=f'{HOST}/acme/budget')
        db.session.add(self.environment)
        db.session.commit()
        from models import User
        self.admin = db.session.get(User, 'bud_admin')
        self.made = 0

    def tearDown(self):
        self.reset_settings()
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def reset_settings(self):
        from sqlalchemy import text
        self.db.session.rollback()
        self.db.session.execute(text("DELETE FROM system_setting WHERE key IN ('MANUAL_SCAN_SCANNERS', "
                                     "'MANUAL_SCAN_ENABLED', 'DASHBOARD_URL')"))
        self.db.session.commit()

    def unique(self, stem):
        self.seq += 1
        return f'{stem}{os.getpid()}x{self.seq}x{id(self) % 9973}'

    def fill(self, count):
        """`count` more definitions (half bound to an Environment), scan tokens (one for the Project, one for its
        Product), Environments with an address, and other Projects that are unfinished (an address, no definition)."""
        from models.native import NativeEnvironment, NativeProject
        from services import scan_definition_service as sds
        from services.api_token_service import generate_api_token
        for _ in range(count):
            self.made += 1
            sds.create_definition(self.db.session, self.admin, project_id=self.project.id, name=f'bud-def-{self.made}',
                                  scanner='Trivy', options={'ignore_unfixed': True},
                                  environment_id=self.environment.id if self.made % 2 else None)
            generate_api_token(f'bud-tok-{os.getpid()}-{self.made}-{id(self) % 9973}', 'scan', 'bud_admin@test.com',
                               project_ids=(self.project.id,) if self.made % 2 else (),
                               portfolio_ids=() if self.made % 2 else (self.product.id,))
            self.db.session.add(NativeEnvironment(name=f'Env {self.made}', product_id=self.project.id,
                                                  source_code_management_uri=f'{HOST}/acme/budget-{self.made}'))
            other = NativeProject(name=self.unique('budother'), prod_type_id=self.product.id)
            self.db.session.add(other)
            self.db.session.flush()
            self.db.session.add(NativeEnvironment(name='Development', product_id=other.id,
                                                  source_code_management_uri=f'{HOST}/acme/other-{self.made}'))
            self.db.session.commit()

    def selects(self, path, **query):
        client = self.app.test_client()
        with client.session_transaction() as session:
            session['_user_id'] = 'bud_admin'
            session['_fresh'] = True
        client.get(path, query_string=query)           # warm: a per-process cache fills here
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as seen:
            response = client.get(path, query_string=query)
        self.assertEqual(response.status_code, 200, path)
        self.captured[path] = [' '.join(str(statement).split())[:200] for statement in seen]
        return len(seen)

    def measure(self):
        base = f'/onboarding/{self.project.id}'
        return {
            'list': self.selects('/onboarding'),
            'result': self.selects(base),
            'product': self.selects('/onboarding/product'),
            'repository': self.selects('/onboarding/repository', product_id=self.product.id,
                                       project_id=self.project.id),
            'definitions': self.selects(base + '/definitions'),
            'token': self.selects(base + '/token'),
            'ci': self.selects(base + '/ci'),
            'ci_file': self.selects(base + '/ci.yml', apply='1', definition='bud-def-2'),
        }

    def test_the_pages_stay_within_their_ceilings_and_do_not_grow_with_the_data(self):
        self.fill(2)
        small = self.measure()
        small_statements = {path: list(rows) for path, rows in self.captured.items()}
        self.fill(25)
        large = self.measure()
        report = f'ONB-01 budget small={small} large={large}'
        print(report)             # under xdist a worker's stdout is not shown: the same text rides in the message
        # A setting read is one SELECT of `system_setting` whatever the data (the settings service keeps a short-lived
        # per-process memo, so a request can issue one more or one fewer): growth is judged on every other statement.
        grew = {}
        for path, rows in self.captured.items():
            data_now = [r for r in rows if not r.startswith(SETTING_READ)]
            data_before = [r for r in small_statements.get(path, ()) if not r.startswith(SETTING_READ)]
            if len(data_now) != len(data_before):
                grew[path] = (len(data_before), len(data_now))
        self.assertEqual(grew, {}, 'the statement count grew with the data: a query per row\n' + report)
        for page, count in large.items():
            self.assertLessEqual(count, CEILING[page], f'{page}: {count} SELECTs\n{report}')
            self.assertLessEqual(small[page], CEILING[page], f'{page}: {small[page]} SELECTs\n{report}')

    def test_an_empty_project_stays_within_the_ceilings(self):
        empty = self.measure_empty()
        print(f'ONB-01 budget empty={empty}')
        for page, count in empty.items():
            self.assertLessEqual(count, CEILING[page], f'{page}: {count} SELECTs (empty={empty})')

    def measure_empty(self):
        base = f'/onboarding/{self.project.id}'
        return {'result': self.selects(base), 'definitions': self.selects(base + '/definitions'),
                'token': self.selects(base + '/token'), 'ci': self.selects(base + '/ci')}


if __name__ == '__main__':
    unittest.main()
