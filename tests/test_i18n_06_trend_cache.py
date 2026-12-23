"""I18N-06 part 2: the trend chart's cache holds dates, not labels, so a Turkish and an English viewer in a row each
get their own month names.

get_trend_data cached its labels ("27 Sep", "W39 Sep") for an hour; the first viewer's language was then served to
everyone. The cache now holds ISO bucket starts and the labels are made after every read.
"""
import os
import re

import pytest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

TR_MONTHS = {'Oca', 'Şub', 'Mar', 'Nis', 'May', 'Haz', 'Tem', 'Ağu', 'Eyl', 'Eki', 'Kas', 'Ara'}
EN_MONTHS = {'Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'}


@pytest.fixture
def app():
    pg_support.reset_schema()
    from app import create_app
    application = create_app()
    application.config['TESTING'] = True
    with application.app_context():
        application.config['CACHE'].clear()
        yield application
        application.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', 'en')
        from services.branding_service import BrandingService
        BrandingService.invalidate_cache()
        from models import db
        db.session.remove()


def _trend_in(app, locale, **kwargs):
    """get_trend_data inside a /findings request whose language is `locale` (the admin default)."""
    from flask import g
    from models import db
    from services.branding_service import BrandingService
    from services.findings_service import FindingsService
    app.config['SETTINGS_SERVICE'].set('DEFAULT_LOCALE', locale)
    BrandingService.invalidate_cache()
    with app.test_request_context('/findings'):
        g.pop('_flask_babel', None)
        return FindingsService(session=db.session).get_trend_data(**kwargs)


def _months(labels):
    return {word for label in labels for word in re.findall(r'[^\W\d_]+', label)} - {'W', 'H'}


@pytest.mark.parametrize('kwargs', [{'weeks': 8}, {'days': 14}])
def test_turkish_then_english_viewer_each_get_their_own_labels(app, kwargs):
    tr = _trend_in(app, 'tr', **kwargs)['labels']
    en = _trend_in(app, 'en', **kwargs)['labels']      # served from the cache the Turkish request filled

    assert len(tr) == len(en) > 0
    assert _months(en) <= EN_MONTHS and _months(en)
    assert _months(tr) <= TR_MONTHS and _months(tr)
    assert tr != en


def test_the_cache_holds_dates_not_labels(app):
    from models import db
    from services.cache_scope_service import scoped_cache_key
    _trend_in(app, 'tr', weeks=8)
    raw = app.config['CACHE'].get(scoped_cache_key('trend-data-v2:weeks:8:True:all', db.session))
    assert raw is not None and 'labels' not in raw
    assert all(re.fullmatch(r'\d{4}-\d{2}-\d{2}', start) for start in raw['bucket_starts'])
