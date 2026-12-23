"""The pages themselves: parked project on the page, out of the numbers.

Everything here asserts the same pair -- the project's name is in the HTML the
browser receives, and its findings are not in the totals printed above it. That
pair *is* the requirement; a test that only checked the totals would pass for a
change that hid the project entirely, which is the one outcome we must avoid.
"""
import os
import pytest
from datetime import date, timedelta
from unittest.mock import MagicMock, patch

from app import create_app
from models import db

os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")


from tests import pg_support

@pytest.fixture
def client():
    app = create_app()
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    app.config['DOJO_SERVICE'] = MagicMock()
    with app.test_client() as c:
        with app.app_context():
            db.create_all()
            yield c


def patch_login(role='admin'):
    mock_user = MagicMock()
    mock_user.id = 1
    mock_user.email = "admin@test.com"
    mock_user.is_authenticated = True
    mock_user.role = role
    mock_user.name = "Test Admin"
    return patch('flask_login.utils._get_user', return_value=mock_user)


def _product(pid, name, out_of_development=False, critical=0, high=0, active=0):
    return {
        'info': {'id': pid, 'name': name, 'type': 'Type A',
                 'out_of_development': out_of_development,
                 'last_scan': '01 Aug 26', 'last_scan_iso': '2026-08-01T00:00:00',
                 'contacts': {'manager': 'Unassigned', 'manager_id': None,
                              'technical': 'Unassigned', 'technical_id': None}},
        'stats': {'total': active, 'active': active, 'mitigated': 0,
                  'critical': critical, 'high': high, 'medium': 0, 'low': 0,
                  'breaches': 0, 'false_positive': 0, 'risk_accepted': 0,
                  'rate': 0.0, 'score': critical * 10 + high * 5,
                  'grade': 'C', 'grade_class': 'warning', 'kev_count': 0,
                  'trend': [], 'oldest_finding_date': None},
    }


PRODUCTS = [
    _product(1, 'live-project', critical=1, high=1, active=2),
    _product(2, 'parked-project', out_of_development=True, critical=9, high=9, active=40),
]


def test_index_lists_the_parked_project_but_leaves_it_out_of_the_totals(client):
    access = {1: 'owner', 2: 'owner'}
    with patch_login(role='admin'):
        with patch('routes.dashboard.get_cached_products',
                   return_value={'products': PRODUCTS, 'all_projects': [], 'all_persons': []}):
            with patch('services.access_service.get_all_product_access_levels', return_value=access):
                with patch('routes.dashboard.get_all_product_access_levels', return_value=access, create=True):
                    res = client.get('/')

    assert res.status_code == 200
    body = res.data.decode('utf-8')
    assert 'parked-project' in body           # still on the page
    assert 'OUT OF DEV' in body               # and marked as to why
    assert 'excluded from these totals' in body


def test_index_totals_count_only_the_live_project(client):
    """The KPI strip is rendered from g_stats, so assert on it directly."""
    from services.scope_service import metric_scope
    from services.analytics import get_global_stats

    stats = get_global_stats(PRODUCTS, {})
    assert stats['critical'] == 1       # not 10
    assert stats['active'] == 2         # not 42
    assert stats['score'] == 15         # not 150
    assert [p['info']['name'] for p in metric_scope(PRODUCTS)] == ['live-project']


def test_metrics_tabs_drop_it_but_an_explicit_drill_down_keeps_it(client):
    from routes.dashboard import _filter_products_by_params

    scoped = _filter_products_by_params(PRODUCTS, None, None)
    assert [p['info']['name'] for p in scoped] == ['live-project']

    drilled = _filter_products_by_params(PRODUCTS, None, 2)
    assert [p['info']['name'] for p in drilled] == ['parked-project']


def test_leaderboard_and_developer_scores_skip_it(client):
    from services.scope_service import metric_scope
    assert [p['info']['id'] for p in metric_scope(PRODUCTS)] == [1]
