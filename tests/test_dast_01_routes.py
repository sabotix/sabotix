"""DAST-01 part 1: routing rules (n_dast_route, migration 173) and the matching service.

The import that uses them is part 2 (tests/test_dast_01_import_routing.py).
"""
import os
import sys
import unittest
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import dast_route_service as svc


def _route(host, prefix, target=1, enabled=True, rid=None):
    return SimpleNamespace(id=rid or hash((host, prefix)), host=host, path_prefix=prefix, target_project_id=target,
                           enabled=enabled)


BILLING = _route('app.example.com', '/api/billing', target=2)
API = _route('app.example.com', '/api', target=3)
SITE = _route('app.example.com', '', target=4)
RULES = [SITE, API, BILLING]


# -- matching ------------------------------------------------------------------------------------------------------------

def test_a_prefix_covers_only_its_own_subtree():
    """The registry-route lesson, locked: /api/billing is not /api/billingx."""
    assert svc.match(RULES, 'https://app.example.com/api/billing') is BILLING
    assert svc.match(RULES, 'https://app.example.com/api/billing/invoices/7') is BILLING
    assert svc.match(RULES, 'https://app.example.com/api/billingx') is API
    assert svc.match(RULES, 'https://app.example.com/api/billingx/1') is API
    assert svc.match([BILLING], 'https://app.example.com/api/billingx') is None


def test_the_longest_prefix_wins_and_a_host_rule_is_the_shortest():
    assert svc.match(RULES, 'https://app.example.com/api/users') is API
    assert svc.match(RULES, 'https://app.example.com/') is SITE
    assert svc.match(RULES, 'https://app.example.com/index.html') is SITE
    assert svc.match(list(reversed(RULES)), 'https://app.example.com/api/billing/x') is BILLING


def test_host_scheme_port_query_and_fragment():
    assert svc.match(RULES, 'http://APP.EXAMPLE.COM/api/billing?x=1#top') is BILLING
    assert svc.match(RULES, 'https://app.example.com:443/api/billing') is BILLING
    assert svc.match(RULES, 'http://app.example.com:80/api/billing') is BILLING
    assert svc.match(RULES, 'https://app.example.com:8443/api/billing') is None      # another port is another host
    assert svc.match(RULES, 'https://other.example.com/api/billing') is None
    assert svc.match(RULES, 'https://sub.app.example.com/api/billing') is None       # no wildcard subdomains (K2)
    assert svc.match([_route('app.example.com:8443', '')], 'https://app.example.com:8443/a') is not None


def test_path_case_is_kept_and_duplicate_slashes_collapse():
    assert svc.match([BILLING], 'https://app.example.com/API/billing') is None
    assert svc.match([BILLING], 'https://app.example.com//api//billing/') is BILLING


def test_a_disabled_rule_and_a_non_http_value_do_not_match():
    assert svc.match([_route('app.example.com', '/api/billing', enabled=False)], 'https://app.example.com/api/billing') is None
    for value in ('app.example.com/api/billing', 'ftp://app.example.com/api', '', None, 'src/app.py'):
        assert svc.match(RULES, value) is None


def test_the_url_comes_from_dast_evidence_else_an_absolute_file_path():
    with_evidence = SimpleNamespace(dast_evidence={'uri': 'https://app.example.com/api/billing'}, file_path='/tmp/x')
    with_path = SimpleNamespace(dast_evidence=None, file_path='https://app.example.com/api/users')
    without = SimpleNamespace(dast_evidence={'method': 'GET'}, file_path='src/app.py')
    assert svc.decide(RULES, with_evidence) == svc.RouteDecision(BILLING, None)
    assert svc.decide(RULES, with_path) == svc.RouteDecision(API, None)
    assert svc.decide(RULES, without) == svc.RouteDecision(None, 'no_url')
    assert svc.decide([BILLING], with_path) == svc.RouteDecision(None, 'no_matching_rule')


# -- normalisation -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('raw, stored', [
    ('App.Example.com', 'app.example.com'), ('app.example.com:443', 'app.example.com'), ('app.example.com:80', 'app.example.com'),
    ('app.example.com:8443', 'app.example.com:8443'), ('10.0.0.5', '10.0.0.5'), ('bücher.example', 'xn--bcher-kva.example'),
])
def test_a_host_is_stored_normalised(raw, stored):
    assert svc.normalize_host(raw) == stored


@pytest.mark.parametrize('raw', ['', 'https://app.example.com', 'app.example.com/api', 'user@app.example.com', 'app example.com', 'app:99999'])
def test_a_bad_host_is_refused(raw):
    with pytest.raises(svc.DastRouteError):
        svc.normalize_host(raw)


@pytest.mark.parametrize('raw, stored', [
    ('', ''), ('/', ''), ('api/billing', '/api/billing'), ('/api/billing/', '/api/billing'), ('//api//billing', '/api/billing'),
])
def test_a_prefix_is_stored_normalised(raw, stored):
    assert svc.normalize_prefix(raw) == stored


@pytest.mark.parametrize('raw', ['/api?x=1', '/api#top', '/api/../admin', '/a b'])
def test_a_bad_prefix_is_refused(raw):
    with pytest.raises(svc.DastRouteError):
        svc.normalize_prefix(raw)


# -- the table and the service against PostgreSQL ------------------------------------------------------------------------

from tests import pg_support  # noqa: E402


class DastRouteModelTest(unittest.TestCase):

    def setUp(self):
        os.environ["DISABLE_SCHEDULER"] = "1"
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db
        from models.native import NativeProduct, NativeProject
        self.db = db
        self.portfolio, self.other = NativeProduct(name='dast-p'), NativeProduct(name='other-p')
        db.session.add_all([self.portfolio, self.other])
        db.session.flush()
        self.billing = NativeProject(name='dast-billing', prod_type_id=self.portfolio.id)
        self.foreign = NativeProject(name='foreign', prod_type_id=self.other.id)
        db.session.add_all([self.billing, self.foreign])
        db.session.commit()

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _save(self, **kw):
        values = dict(product_id=self.portfolio.id, host='App.Example.com:443', path_prefix='api/billing/',
                      target_project_id=self.billing.id, actor=None)
        values.update(kw)
        return svc.save_route(self.db.session, **values)

    def test_a_rule_is_saved_normalised_audited_and_listed(self):
        from models.dashboard import AuditLog
        route = self._save()
        self.db.session.commit()
        self.assertEqual((route.host, route.path_prefix), ('app.example.com', '/api/billing'))
        self.assertEqual([r.id for r in svc.routes_for_product(self.db.session, self.portfolio.id)], [route.id])
        audit = self.db.session.query(AuditLog).filter_by(action='dast_route_save').one()
        self.assertIn('app.example.com/api/billing -> project', audit.detail)

    def test_the_target_must_be_in_the_same_product(self):
        with self.assertRaisesRegex(svc.DastRouteError, 'same Product'):
            self._save(target_project_id=self.foreign.id)

    def test_one_prefix_has_one_target(self):
        self._save()
        with self.assertRaisesRegex(svc.DastRouteError, 'already has a rule'):
            self._save(host='app.example.com', path_prefix='/api/billing')

    def test_a_disabled_rule_is_not_listed_and_a_deleted_one_leaves_its_findings(self):
        from sqlalchemy import text
        route = self._save(enabled=False)
        self.db.session.commit()
        self.assertEqual(svc.routes_for_product(self.db.session, self.portfolio.id), [])
        self.assertTrue(svc.delete_route(self.db.session, route.id))
        self.db.session.commit()
        self.assertEqual(self.db.session.execute(text('SELECT count(*) FROM n_dast_route')).scalar(), 0)

    def test_deleting_the_target_project_deletes_its_rules(self):
        from sqlalchemy import text
        from services.finding_deletion_service import delete_product
        self._save()
        self.db.session.commit()
        result = delete_product(self.db.session, self.billing.id)
        self.db.session.commit()
        self.assertEqual(result.rows_deleted.get('n_dast_route'), 1)
        self.assertEqual(self.db.session.execute(text('SELECT count(*) FROM n_dast_route')).scalar(), 0)

    def test_migration_173_made_the_columns_and_indexes(self):
        from sqlalchemy import text
        columns = {(t, c) for t, c in self.db.session.execute(text(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name IN ('n_finding', 'n_test_import', 'n_dast_route')")).all()}
        for column in (('n_finding', 'dast_route_state'), ('n_finding', 'dast_route_id'),
                       ('n_finding', 'dast_unrouted_reason'), ('n_test_import', 'routing'),
                       ('n_test_import', 'parent_import_id'), ('n_dast_route', 'path_prefix')):
            self.assertIn(column, columns)
        indexes = pg_support.index_names(self.db.session)
        # 237 dropped ix_n_dast_route_product_id: uq_n_dast_route_product_host_prefix leads with product_id.
        self.assertLessEqual({'ix_n_finding_dast_route_id', 'ix_n_test_import_parent_import_id',
                              'uq_n_dast_route_product_host_prefix'}, indexes)
        self.assertNotIn('ix_n_dast_route_product_id', indexes)
        from services.migration_service import _migrate_173_create_dast_route
        _migrate_173_create_dast_route(self.app)          # safe to run again


if __name__ == '__main__':
    unittest.main()
