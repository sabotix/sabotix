"""I18N-09 A2: stored scan errors keep their English text and, next to it, {msgid, params} for the page.

- `utils/stored_text.i18n_text` shows the translation when the row carries one, else the English text; a row whose
  msgid no longer formats, or a value that is not a message, falls back to the English and never raises.
- A scope snapshot keeps only its English warning (the API returns the snapshot as stored); the page makes the
  sentence again from the snapshot's manifest lists and uses it only when it gives the stored English.
- Migration 172 adds the four columns, nullable, and runs twice.
- The scan pages read the stored errors through the filter.
"""
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

ROOT = Path(__file__).resolve().parent.parent


def _mark(s, **kw):
    return '«' + (s % kw if kw else s) + '»'


@pytest.fixture
def marked():
    from utils import stored_text
    with patch.object(stored_text, 'gettext', _mark):
        yield stored_text


def test_a_row_with_its_message_is_translated(marked):
    i18n = {'msgid': 'Scanner %(scanner)r is not enabled for manual scans.', 'params': {'scanner': 'Trivy'}}
    assert marked.i18n_text("Scanner 'Trivy' is not enabled for manual scans.", i18n) == \
        "«Scanner 'Trivy' is not enabled for manual scans.»"


def test_a_schedule_keeps_one_message_per_target(marked):
    i18n = [{'msgid': 'Unknown timezone: %(timezone_name)s', 'params': {'timezone_name': 'Mars/Base'}},
            {'msgid': 'Invalid stream identifier.', 'params': {}}]
    assert marked.i18n_text('Unknown timezone: Mars/Base; Invalid stream identifier.', i18n) == \
        '«Unknown timezone: Mars/Base»; «Invalid stream identifier.»'


@pytest.mark.parametrize('i18n', [
    None, {}, [], 'not a message', {'msgid': 5}, {'msgid': 'x', 'params': 'y'},
    {'msgid': 'Needs %(missing)s.', 'params': {}},                      # the wording changed since the row
    [{'msgid': 'Fine.', 'params': {}}, {'msgid': 'Needs %(missing)s.', 'params': {}}],
])
def test_anything_else_shows_the_english(marked, i18n):
    assert marked.i18n_text('The English text.', i18n) == 'The English text.'


def test_no_text_is_an_empty_string(marked):
    assert marked.i18n_text(None) == ''


def test_the_result_is_a_plain_string_jinja_escapes(marked):
    from jinja2 import Environment
    shown = marked.i18n_text('x', {'msgid': 'Ref %(r)s', 'params': {'r': '<b>'}})
    assert type(shown) is str
    assert '&lt;b&gt;' in Environment(autoescape=True).from_string('{{ s }}').render(s=shown)


def _snapshot(**lists):
    from services.manual_scan_scm_service import scope_warning
    snapshot = {'supported': [], 'build_required': [], 'image_build': [], 'inventories': [], 'truncated': False,
                **lists}
    snapshot['warning'] = scope_warning(snapshot)
    return snapshot


def test_the_scope_warning_is_made_again_from_the_snapshot(marked):
    snapshot = _snapshot(build_required=[{'path': 'a/pom.xml'}])
    shown = marked.scope_warning_text(snapshot)
    assert shown == '«' + snapshot['warning'] + '»'


def test_a_scope_warning_in_an_older_wording_is_shown_as_stored(marked):
    snapshot = _snapshot(image_build=[{'path': 'Dockerfile'}])
    snapshot['warning'] = 'Older wording of the image build note.'
    assert marked.scope_warning_text(snapshot) == 'Older wording of the image build note.'
    assert marked.scope_warning_text({}) == '' and marked.scope_warning_text(None) == ''


def test_the_pages_read_stored_errors_through_the_filter():
    pages = {name: (ROOT / 'templates/manual_scans' / name).read_text(encoding='utf-8')
             for name in ('list.html', 'detail.html', 'run_scan.html', 'schedules.html')}
    assert '{{ job.error|i18n_text(job.error_i18n) }}' in pages['list.html']
    # SCAN-DETAIL-01: the detail page shows the job's reason from the live answer, which reads it through i18n_text and
    # then masks it (scan_live_service._job_reason); the task's error is still read through the filter.
    assert 'else live_job.reason' in pages['detail.html'] and '{{ alert_text }}' in pages['detail.html']
    assert '{% set live_job = live_initial.job %}' in pages['detail.html']
    assert 'i18n_text(job.error, job.error_i18n)' in (ROOT / 'services/scan_live_service.py').read_text(encoding='utf-8')
    assert 'task.error|i18n_text(task.error_i18n)' in pages['detail.html']
    assert 'scope_warning_text(job.scope_snapshot)' in pages['detail.html']
    assert 'scope_warning_text(preview)' in pages['run_scan.html']
    assert 'schedule.last_error|i18n_text(schedule.last_error_i18n)' in pages['schedules.html']
    for name, source in pages.items():
        assert '{{ job.error }}' not in source and '{{ preview.warning }}' not in source, name


@pytest.fixture
def app():
    pg_support.reset_schema()
    from app import create_app
    application = create_app()
    application.config['TESTING'] = True
    with application.app_context():
        yield application
        from models import db
        db.session.remove()


def test_migration_172_adds_the_columns_and_runs_twice(app):
    from sqlalchemy import inspect
    from models import db
    from services.migration_service import _migrate_172_add_scan_error_i18n
    _migrate_172_add_scan_error_i18n(app)
    _migrate_172_add_scan_error_i18n(app)
    inspector = inspect(db.engine)
    for table, column in (('manual_scan_job', 'error_i18n'), ('manual_scan_task', 'error_i18n'),
                          ('manual_scan_report', 'error_i18n'), ('scan_schedule', 'last_error_i18n')):
        columns = {c['name']: c for c in inspector.get_columns(table)}
        assert column in columns and columns[column]['nullable'], (table, column)
