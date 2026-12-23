"""AIR-04/06/07 texts under the I18N rules (written before I18N-09, caught up after the merge).

- The four ManualScanConflict refusals of AIR-04/06 carry an `N_` msgid and its values; `str(exc)` is the English
  they had as f-strings, byte for byte (it reaches the API, logs and stored scan errors).
- The Semgrep-rules and scanner-database readiness rows are translated for a page, and English for the API, which
  asks in English (locale_service.select_locale).
- AIR-07's database-age note is one whole sentence per scanner family and the remediation one per set of stale
  families, with ngettext for the day counts: no sentence is joined from parts or upper-cased.

gettext is replaced by one that marks what it translates, since the catalog gets these msgids in the train pass.
"""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def _mark(text):
    from flask_babel import get_locale
    return '«' + text + '»' if str(get_locale()) == 'tr' else text


def _gettext(s, **kw):
    return _mark(s % kw if kw else s)


def _ngettext(singular, plural, num, **kw):
    kw.setdefault('num', num)
    return _mark((singular if num == 1 else plural) % kw)


@pytest.fixture
def request_in():
    """request_in('tr') / request_in('en'): a request in that language, gettext marking Turkish."""
    from contextlib import ExitStack
    from flask import Flask
    from flask_babel import Babel, force_locale
    from services import scan_readiness_service as readiness
    from utils import errors

    app = Flask(__name__)
    Babel(app)
    stack = ExitStack()

    def enter(locale):
        stack.enter_context(patch.object(errors, 'gettext', _gettext))
        stack.enter_context(patch.object(readiness, 'gettext', _gettext))
        stack.enter_context(patch.object(readiness, 'ngettext', _ngettext))
        stack.enter_context(app.test_request_context())
        stack.enter_context(force_locale(locale))

    with stack:
        yield enter


@pytest.fixture
def english():
    """A request in English with Flask-Babel's own gettext and ngettext: the API's view."""
    from flask import Flask
    from flask_babel import Babel, force_locale
    app = Flask(__name__)
    Babel(app)
    with app.test_request_context(), force_locale('en'):
        yield


# --- The refusals keep their English -----------------------------------------------------------------------------

def _refusals():
    from services import k8s_scan_job_service as k8s
    from services import manual_scan_service as ms
    local = ms.SEMGREP_LOCAL_RULES_PATH
    return [
        (lambda: k8s.java_db_repository('registry.local/mirror/not-trivy'),
         "MANUAL_SCAN_TRIVY_DB_REPOSITORY must name a trivy-db repository (<registry>/<path>/trivy-db[:tag]) so the "
         "Java database can come from the same mirror; got 'registry.local/mirror/not-trivy'."),
        (lambda: ms.parse_semgrep_rules_volume('secret/rules'),
         "MANUAL_SCAN_SEMGREP_RULES_VOLUME must be configmap/<name> or pvc/<name>, got 'secret/rules'."),
        (lambda: ms.parse_scanner_db_volume('configmap/dbs'),
         "MANUAL_SCAN_SCANNER_DB_VOLUME must be pvc/<name>, got 'configmap/dbs'."),
        (lambda: ms.refuse_registry_rules_when_local([local, 'p/python', 'https://rules.example/r.yml']),
         f'Semgrep Registry packs and URLs are refused: this instance scans with local rules only ({local}, from '
         f'MANUAL_SCAN_SEMGREP_RULES_VOLUME). Refused: p/python, https://rules.example/r.yml.'),
        (lambda: ms.refuse_registry_rules_when_local([local, '/src/rules.yml']),
         f'Other Semgrep configs are refused: this instance scans with local rules only ({local}, from '
         f'MANUAL_SCAN_SEMGREP_RULES_VOLUME). Refused: /src/rules.yml.'),
    ]


@pytest.mark.parametrize('index', range(5))
def test_a_refusal_is_english_for_machines_and_translated_for_a_page(request_in, index):
    from services import manual_scan_service as ms
    request_in('tr')
    call, english = _refusals()[index]
    with pytest.raises(ms.ManualScanConflict) as raised:
        call()
    assert str(raised.value) == english
    assert raised.value.user_message() == '«' + english + '»'
    assert set(raised.value.i18n) == {'msgid', 'params'} and raised.value.i18n['params']


def test_each_semgrep_refusal_reason_is_its_own_msgid(request_in):
    """One msgid per reason: a translated reason is never put inside another translated sentence."""
    from services import manual_scan_service as ms
    request_in('tr')
    msgids = []
    for values in (['p/python'], ['/src/rules.yml']):
        with pytest.raises(ms.ManualScanConflict) as raised:
            ms.refuse_registry_rules_when_local(values)
        msgids.append(raised.value.i18n['msgid'])
    assert msgids[0] != msgids[1]
    assert all('%(path)s' in msgid and '%(refused)s' in msgid for msgid in msgids)


# --- Readiness rows ----------------------------------------------------------------------------------------------

#: The attribute a readiness row reads, and the setting behind it.
_SETTING_KEYS = {'semgrep_rules_volume': 'MANUAL_SCAN_SEMGREP_RULES_VOLUME',
                 'scanner_db_volume': 'MANUAL_SCAN_SCANNER_DB_VOLUME',
                 'trivy_db_repository': 'MANUAL_SCAN_TRIVY_DB_REPOSITORY'}


def _settings(**values):
    """The real ManualScanSettings over stored values, which the keywords name by the attribute they surface as (the
    way test_air_04_semgrep_local_rules builds it). A hand-made namespace went stale when AIR-08 made the Semgrep row
    read `semgrep_rulesets`, which is derived from the volume and the ruleset setting: this way a row reads what
    production derives from the same values."""
    from services import manual_scan_service as ms
    stored = {_SETTING_KEYS[name]: value for name, value in values.items()}
    return ms.ManualScanSettings(service=SimpleNamespace(get=lambda key, default=None: stored.get(key, default)))


@pytest.mark.parametrize('values', [
    {},
    {'semgrep_rules_volume': 'configmap/semgrep-rules'},
    {'semgrep_rules_volume': 'secret/rules'},
])
def test_the_semgrep_rules_row_is_translated_for_a_page(request_in, values):
    from services.scan_readiness_service import _semgrep_rules_check
    request_in('tr')
    row = _semgrep_rules_check(_settings(**values))
    assert row['label'] == '«Semgrep rules»'
    assert row['detail'].startswith('«') and row['detail'].endswith('»')
    assert row.get('remediation', '«»').startswith('«')


@pytest.mark.parametrize('values', [
    {},
    {'scanner_db_volume': 'pvc/scanner-dbs'},
    {'trivy_db_repository': 'registry.local/mirror/trivy-db'},
    {'trivy_db_repository': 'registry.local/mirror/not-trivy'},
])
def test_the_scanner_db_row_is_translated_for_a_page(request_in, values):
    from services.scan_readiness_service import _scanner_db_check
    request_in('tr')
    row = _scanner_db_check(_settings(**values))
    assert row['label'] == '«Scanner databases»'
    assert row['detail'].startswith('«') and row['detail'].endswith('»')
    assert row.get('remediation', '«»').startswith('«')


def test_the_rows_read_as_before_in_english(english):
    from services import manual_scan_service as ms
    from services.scan_readiness_service import _scanner_db_check, _semgrep_rules_check
    local = _semgrep_rules_check(_settings(semgrep_rules_volume='configmap/semgrep-rules'))
    bundled = ms.bundled_semgrep_rules()        # AIR-08: a rules volume runs beside the bundled open rules
    assert (local['label'], local['detail']) == (
        'Semgrep rules', f'Semgrep reads local rules from configmap/semgrep-rules, mounted read-only at '
                         f'{ms.SEMGREP_LOCAL_RULES_PATH}; the Semgrep Registry is not used. '
                         f"Also the bundled open rules ({bundled['rules']} rules, version {bundled['version']}). "
                         'Needs a runner image from release 0.8.0 or later.')
    broken = _semgrep_rules_check(_settings(semgrep_rules_volume='secret/rules'))
    assert broken['detail'] == "MANUAL_SCAN_SEMGREP_RULES_VOLUME is not configmap/<name> or pvc/<name>: 'secret/rules'."
    offline = _scanner_db_check(_settings(scanner_db_volume='pvc/scanner-dbs'))
    assert (offline['label'], offline['detail']) == (
        'Scanner databases', "Trivy and OSV-Scanner scan offline from pvc/scanner-dbs (trivy/db, trivy/java-db, osv/); "
                             "keeping those databases current is the installation's job.")
    blocked = _scanner_db_check(_settings(trivy_db_repository='registry.local/mirror/not-trivy'))
    assert blocked['status'] == 'blocked' and blocked['detail'].startswith('MANUAL_SCAN_TRIVY_DB_REPOSITORY must')


# --- AIR-07's database age ---------------------------------------------------------------------------------------

def _aged(days_by_family):
    """_with_database_age over a ready row, with the latest database dates given in days per family."""
    from services import scan_readiness_service as readiness
    now = datetime.now(timezone.utc)
    ages = [(family, now - timedelta(days=days, hours=1), now) for family, days in days_by_family]
    row = readiness._check('scanner_db', 'Scanner databases', 'ready', 'Base.')
    with patch.object(readiness, '_database_ages', return_value=ages):
        return readiness._with_database_age(row, session=object()), [f'{finished:%Y-%m-%d}' for _f, _updated, finished in ages]


def test_each_family_gets_a_whole_sentence_with_a_counted_day(english):
    row, dates = _aged([('Trivy', 1), ('OSV-Scanner', 3)])
    assert row['status'] == 'ready'
    assert row['detail'] == (f'Base. The last Trivy scan ran on {dates[0]} with a database 1 day old. '
                             f'The last OSV-Scanner scan ran on {dates[1]} with a database 3 days old.')


@pytest.mark.parametrize('stale, expected', [
    ([('Trivy', 10)], 'Refresh the Trivy database (the volume or the mirror): older than 7 days, it misses newer '
                      'vulnerabilities while the report reads clean.'),
    ([('OSV-Scanner', 9)], 'Refresh the OSV-Scanner database (the volume or the mirror): older than 7 days, it misses '
                           'newer vulnerabilities while the report reads clean.'),
    ([('Trivy', 10), ('OSV-Scanner', 9)], 'Refresh the Trivy and OSV-Scanner databases (the volume or the mirror): '
                                          'older than 7 days, they miss newer vulnerabilities while the report reads '
                                          'clean.'),
])
def test_the_remediation_is_one_sentence_per_set_of_stale_families(english, stale, expected):
    row, _dates = _aged(stale)
    assert (row['status'], row['remediation']) == ('warning', expected)


def test_the_age_texts_are_translated_whole_for_a_page(request_in):
    request_in('tr')
    row, dates = _aged([('Trivy', 10), ('OSV-Scanner', 2)])
    assert row['detail'] == (f'Base. «The last Trivy scan ran on {dates[0]} with a database 10 days old.» '
                             f'«The last OSV-Scanner scan ran on {dates[1]} with a database 2 days old.»')
    assert row['remediation'].startswith('«Refresh the Trivy database') and row['remediation'].endswith('»')
    from services import scan_readiness_service as readiness
    with patch.object(readiness, '_database_ages', return_value=[]):
        empty = readiness._with_database_age(readiness._check('scanner_db', 'L', 'ready', 'Base.'), session=object())
    assert empty['detail'] == 'Base. «No scan has recorded a database date yet.»'


# READINESS-DB-01: real persisted task timestamps and the shipped Turkish catalogue.
from models import db
from models.manual_scan import ManualScanJob, ManualScanTask
from services import manual_scan_service as ms
from services.scan_readiness_service import check_readiness
from tests.manual_scan_test_utils import ManualScanTestBase


class ReadinessAtScanTest(ManualScanTestBase):
    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,OSV-Scanner')
        self.job = self.enqueue()

    def _task(self, scanner, db_version):
        job = ManualScanJob(**{column.key: getattr(self.job, column.key)
                               for column in ManualScanJob.__table__.columns if column.key != 'id'})
        db.session.add(job)
        db.session.flush()
        task = ManualScanTask(job_id=job.id, scanner=scanner, db_version=db_version,
                              status=ManualScanTask.STATUS_SUCCEEDED, expected_report_kinds=['r'], scope_paths=[],
                              finished_at=datetime.now(timezone.utc))
        db.session.add(task)
        db.session.commit()
        return task

    def _readiness(self):
        from types import SimpleNamespace
        return check_readiness(db.session, settings=ms.get_settings(),
                               client=SimpleNamespace(available=lambda: False))

    def _row(self, readiness):
        return next(row for row in readiness['checks'] if row['key'] == 'scanner_db')

    def test_database_age_is_measured_at_the_scan_even_weeks_later(self):
        from services.scan_readiness_service import scanner_database_dates
        for scanner, prefix in [('Trivy', 'trivy-db 2 '), ('OSV-Scanner', 'osv offline ')]:
            with self.subTest(scanner=scanner):
                task = self._task(scanner, prefix + '2026-10-01T13:15:26Z')
                task.finished_at = datetime(2026, 10, 1, 16, 48)
                db.session.commit()
                row = self._row(self._readiness())
                self.assertEqual(row['status'], 'ready')
                self.assertIn(f'The last {scanner} scan ran on 2026-10-01 with a database 0 days old.', row['detail'])
                self.assertEqual(scanner_database_dates(db.session)[scanner],
                                 datetime(2026, 10, 1, 13, 15, 26, tzinfo=timezone.utc))

    def test_database_stale_at_an_old_scan_still_warns(self):
        task = self._task('Trivy', 'trivy-db 2 2026-09-20T13:15:26Z')
        task.finished_at = datetime(2026, 10, 1, 16, 48)
        db.session.commit()
        row = self._row(self._readiness())
        self.assertEqual(row['status'], 'warning')
        self.assertIn('ran on 2026-10-01 with a database 11 days old.', row['detail'])

    def test_invalid_osv_zip_date_is_ignored(self):
        from services.scan_readiness_service import scanner_database_dates
        self._task('OSV-Scanner', 'osv offline 1980-00-00T00:00:00 (3 ecosystems)')
        self.assertEqual(self._row(self._readiness())['status'], 'ready')
        self.assertEqual(scanner_database_dates(db.session), {})

    def test_a_missing_scan_time_does_not_use_today_as_a_substitute(self):
        from services.scan_readiness_service import scanner_database_dates
        task = self._task('Trivy', 'trivy-db 2 2026-09-01T00:00:00Z')
        task.finished_at = None
        db.session.commit()
        self.assertEqual(self._row(self._readiness())['status'], 'ready')
        self.assertIn('Trivy', scanner_database_dates(db.session))

    def test_age_threshold_uses_the_actual_duration_and_negative_age_is_zero(self):
        task = self._task('Trivy', 'trivy-db 2 2026-10-01T12:00:00Z')
        for finished, status, days in [(datetime(2026, 10, 8, 12), 'ready', 7),
                                        (datetime(2026, 10, 8, 12, 0, 1), 'warning', 7),
                                        (datetime(2026, 10, 1, 11), 'ready', 0)]:
            with self.subTest(finished=finished):
                task.finished_at = finished
                db.session.commit()
                row = self._row(self._readiness())
                self.assertEqual(row['status'], status)
                self.assertIn(f'database {days} days old.', row['detail'])

    def test_real_turkish_catalog_includes_the_scan_date_and_count(self):
        from flask_babel import force_locale
        task = self._task('Trivy', 'trivy-db 2 2026-10-01T00:00:00Z')
        for days in (0, 1, 2):
            task.finished_at = datetime(2026, 10, 1 + days, 12)
            db.session.commit()
            with force_locale('tr'):
                row = self._row(self._readiness())
            self.assertIn(f'Son Trivy taraması 2026-10-{1 + days:02} tarihinde, '
                          f'tarama anında {days} günlük bir veritabanıyla yapıldı.', row['detail'])
