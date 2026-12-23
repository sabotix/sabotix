"""INT-09-MVN-SEEDS step 2: the callback stores the parent POMs and BOMs a feed-mode Trivy scan lacked.

The runner (step 1) sends two form fields next to `maven_versions_unresolved`: `maven_missing_parents`, the JSON text of
a list of `group:artifact:version`, and `maven_missing_parents_total`, a number. The callback keeps them on the task as
`{"coordinates": [...], "total": n}` and only together with the "Incomplete scan" note. Checked here:

- the three regexes the application copied equal the updater's (the file is loaded, the application never imports it);
- a valid list with the count is stored and the task stays delivered with the existing note; no count, a scanner that is
  not Trivy, a failing exit code or a clean report store nothing;
- an item that is not a plain coordinate is dropped, the rest kept, sorted and deduplicated; 20 at most; `total` never
  below what is kept; a field over 16 KiB, bad JSON or a non-list stores nothing, and none of it changes the import
  or the answer;
- a retry that delivers no list clears the column (and so does the retry reset);
- migration 239 adds the column once, and a re-run issues no DDL;
- `status.json` carries the field beside `error`;
- step 3, the page: the list for everyone with access, the operator sentence and the seed-line chip for admin and
  sec_admin only, "and N more", nothing on a failed task or without a list, autoescaped coordinates, Turkish, and one
  contract test that posts the runner's real `upload_report` body to the callback and reads the page.
"""
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text  # noqa: E402

from models import db  # noqa: E402
from models.manual_scan import ManualScanTask  # noqa: E402
from models.native import NativeFinding  # noqa: E402
from services import manual_scan_callback_service as callback  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import scan_diagnostics_service as diagnostics  # noqa: E402
from services import scan_runner_service as scan_runner  # noqa: E402
from tests import sql_counter  # noqa: E402
from tests.leak_helpers import FAKE_SECRET  # noqa: E402
from tests.manual_scan_test_utils import TRIVY_REPORT, FakeK8sTransport, ManualScanTestBase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

PARENT = 'org.springframework.boot:spring-boot-starter-parent:3.3.4'
BOM = 'io.quarkus.platform:quarkus-bom:3.15.1'


def _load_updater():
    spec = importlib.util.spec_from_file_location('scanner_data_update_mvn_seeds', ROOT / 'scan-runner' / 'scanner_data_update.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- the copied rule --------------------------------------------------------------------------------------------------

def test_the_three_patterns_equal_the_updaters():
    sdu = _load_updater()
    assert diagnostics.MAVEN_PLAIN_GROUP.pattern == sdu._MAVEN_GROUP.pattern
    assert diagnostics.MAVEN_PLAIN_ARTIFACT.pattern == sdu._MAVEN_ARTIFACT.pattern
    assert diagnostics.MAVEN_PLAIN_VERSION.pattern == sdu._MAVEN_VERSION.pattern
    assert diagnostics.MAVEN_PLAIN_GROUP.flags == sdu._MAVEN_GROUP.flags
    assert diagnostics.MAVEN_PLAIN_ARTIFACT.flags == sdu._MAVEN_ARTIFACT.flags
    assert diagnostics.MAVEN_PLAIN_VERSION.flags == sdu._MAVEN_VERSION.flags


def test_the_length_bound_holds_the_updaters_longest_label():
    # The plan's wire bound is 503; the longest label `maven_coordinate` allows is 200 + 200 + 100 + 2 colons = 502.
    longest = 'g' * 200 + ':' + 'a' * 200 + ':' + '1' * 100
    assert len(longest) == 502 <= diagnostics.MAVEN_PLAIN_LABEL_MAX == 503
    assert diagnostics.maven_plain_coordinate(longest) is not None


def test_the_plain_coordinate_check_agrees_with_the_updaters_on_a_table_of_cases():
    sdu = _load_updater()
    cases = [
        PARENT, BOM, 'a:b:1', 'a.b-c:d_e.f:1.0+build_2', '_g:_a:_v',
        '', 'a', 'a:b', 'a:b:c:d', ':b:1', 'a::1', 'a:b:', 'a..b:c:1', '.a:b:1', 'a.:b:1', 'a:b..c:1', 'a:b:1..2',
        'org/../x:a:1', 'a:b:[1.0,2.0)', 'a:b:${v}', 'a b:c:1', 'a:b:1\n', '<script>', 'a:-b:1', 'a:b:-1',
        'g' * 201 + ':a:1', 'g:' + 'a' * 201 + ':1', 'g:a:' + '1' * 101,
        'g' * 200 + ':' + 'a' * 200 + ':' + '1' * 100,
    ]
    for label in cases:
        parts = label.split(':')
        expected = sdu.maven_coordinate(*parts) if len(parts) == 3 else None
        assert diagnostics.maven_plain_coordinate(label) == expected, label


def test_a_non_string_is_not_a_coordinate():
    for value in (None, 3, ['a', 'b', '1'], {'a': 1}, b'a:b:1'):
        assert diagnostics.maven_plain_coordinate(value) is None


# -- the validator ----------------------------------------------------------------------------------------------------

def _stored(items, total=None, scanner='Trivy'):
    raw = items if isinstance(items, str) else json.dumps(items)
    return callback._missing_parents(scanner, raw, total)


def test_a_valid_list_is_kept_sorted_and_deduplicated():
    assert _stored([BOM, PARENT, BOM], 3) == {'coordinates': [BOM, PARENT], 'total': 3}


def test_the_total_is_never_below_what_is_kept():
    assert _stored([BOM, PARENT], 1) == {'coordinates': [BOM, PARENT], 'total': 2}
    assert _stored([BOM, PARENT], -4) == {'coordinates': [BOM, PARENT], 'total': 2}
    assert _stored([BOM, PARENT], 'many') == {'coordinates': [BOM, PARENT], 'total': 2}
    assert _stored([BOM, PARENT], None) == {'coordinates': [BOM, PARENT], 'total': 2}
    assert _stored([BOM, PARENT], '') == {'coordinates': [BOM, PARENT], 'total': 2}
    assert _stored([BOM, PARENT], ' 7 ') == {'coordinates': [BOM, PARENT], 'total': 7}


def test_an_absurd_total_is_bounded():
    assert _stored([BOM], 10 ** 12)['total'] == callback._MAX_UNRESOLVED


def test_thirty_valid_items_are_cut_to_twenty():
    items = [f'org.example:lib-{i:02d}:1.0' for i in range(30)]
    stored = _stored(items, 30)
    assert stored['coordinates'] == sorted(items)[:20] and stored['total'] == 30
    assert _stored(items, 5)['total'] == 20


def test_an_item_that_is_not_a_plain_coordinate_is_dropped_and_the_rest_kept():
    items = ['<script>', 'a:b', 'a:b:c:d', 'org/../x:a:1', 'x' * 600 + ':a:1', 7, None, ['a:b:1'], {'a': 'b'},
             FAKE_SECRET, 'a:b:${v}', 'a:b:[1,2)', PARENT]
    assert _stored(items, 13) == {'coordinates': [PARENT], 'total': 13}


def test_nothing_valid_stores_nothing():
    assert _stored(['<script>', 'a:b']) is None
    assert _stored([]) is None


def test_a_missing_empty_oversized_or_malformed_field_stores_nothing():
    assert callback._missing_parents('Trivy', None, 2) is None
    assert callback._missing_parents('Trivy', '', 2) is None
    assert _stored('not json') is None
    assert _stored('{"a": 1}') is None
    assert _stored('"a:b:1"') is None
    assert _stored('[' * 100000) is None
    padded = json.dumps([PARENT] + ['x' * 100] * 200)
    assert len(padded) > 16 * 1024
    assert _stored(padded) is None
    assert callback._missing_parents('Trivy', 12345, 2) is None


def test_only_the_trivy_filesystem_scan_stores_a_list():
    assert callback._missing_parents('Semgrep', json.dumps([PARENT]), 1) is None
    assert callback._missing_parents('Trivy Image', json.dumps([PARENT]), 1) is None
    assert callback._missing_parents('Trivy', json.dumps([PARENT]), 1) == {'coordinates': [PARENT], 'total': 1}


# -- the callback -----------------------------------------------------------------------------------------------------

class _DeliveryHarness(ManualScanTestBase):
    """A dispatched Trivy task and the callback's real endpoint; no tests of its own."""

    def setUp(self):
        super().setUp()
        self.enable_manual_scans()
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scope_paths='services/api')
        result = scan_runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.task = self.job.tasks[0]
        self.token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']

    def _post(self, payload=TRIVY_REPORT, **fields):
        fields.setdefault('attempt', self.task.attempt)
        fields.setdefault('report_kind', 'trivy_report')
        fields.setdefault('exit_code', 0)
        fields.setdefault('checksum_sha256', hashlib.sha256(payload).hexdigest())
        return self.client.post(self.report_url(self.job.id, self.task.id),
                                data=self.multipart(payload, **fields),
                                headers={'Authorization': f'Bearer {self.token}'},
                                content_type='multipart/form-data')

    def _task(self):
        db.session.expire_all()
        return db.session.get(ManualScanTask, self.task.id)

    def _ok(self, **fields):
        response = self._post(**fields)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response


class MavenMissingParentsDeliveryTest(_DeliveryHarness):

    def test_a_valid_list_with_the_count_is_stored_and_the_task_stays_delivered(self):
        response = self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT, BOM]),
                            maven_missing_parents_total=2)
        self.assertIsNotNone(response.get_json()['import_id'])
        task = self._task()
        self.assertEqual(task.maven_missing_parents, {'coordinates': [BOM, PARENT], 'total': 2})
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertEqual(task.job.status, ms.SUCCEEDED)
        self.assertIn('Incomplete scan: Trivy could not determine the version of some Maven dependencies '
                      '(reported 3 times)', task.error)
        self.assertEqual(db.session.query(NativeFinding).count(), 1)

    def test_a_list_without_the_count_is_dropped(self):
        self._ok(maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        task = self._task()
        self.assertIsNone(task.maven_missing_parents)
        self.assertIsNone(task.error)

    def test_a_zero_count_drops_the_list_too(self):
        self._ok(maven_versions_unresolved=0, maven_missing_parents=json.dumps([PARENT]))
        self.assertIsNone(self._task().maven_missing_parents)

    def test_a_scanner_that_is_not_trivy_stores_nothing(self):
        # The task's scanner decides, not the form: a Semgrep task given the fields keeps NULL.
        self.task.scanner = 'Semgrep'
        db.session.commit()
        self.assertIsNone(callback._missing_parents(self._task().scanner, json.dumps([PARENT]), 1))

    def test_a_failing_exit_code_stores_nothing(self):
        response = self._ok(exit_code=2, scanner_error='boom', maven_versions_unresolved=3,
                            maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        self.assertIsNotNone(response)
        task = self._task()
        self.assertEqual(task.status, ManualScanTask.STATUS_FAILED)
        self.assertIsNone(task.maven_missing_parents)

    def test_a_clean_report_stores_nothing(self):
        self._ok()
        self.assertIsNone(self._task().maven_missing_parents)

    def test_invalid_items_are_dropped_and_valid_ones_kept_and_the_secret_never_leaves(self):
        items = ['<script>', 'a:b', 'a:b:c:d', 'org/../x:a:1', 'x' * 600 + ':a:1', 7, FAKE_SECRET, PARENT]
        self._ok(maven_versions_unresolved=2, maven_missing_parents=json.dumps(items), maven_missing_parents_total=8)
        task = self._task()
        self.assertEqual(task.maven_missing_parents, {'coordinates': [PARENT], 'total': 8})
        self.login(self.maintainer.id)
        shown = self.client.get(f'/scans/{self.job.id}/status.json').get_data(as_text=True)
        page = self.client.get(f'/scans/{self.job.id}').get_data(as_text=True)
        for text_ in (shown, page):
            self.assertNotIn(FAKE_SECRET, text_)
            self.assertNotIn('<script>org', text_)
        self.assertNotIn('org/../x', shown)

    def test_thirty_items_store_twenty_and_the_total_follows_the_runner_but_never_drops_below_the_kept_count(self):
        items = [f'org.example:lib-{i:02d}:1.0' for i in range(30)]
        self._ok(maven_versions_unresolved=30, maven_missing_parents=json.dumps(items),
                 maven_missing_parents_total=30)
        stored = self._task().maven_missing_parents
        self.assertEqual((len(stored['coordinates']), stored['total']), (20, 30))
        self._reset_for_retry()
        self._ok(maven_versions_unresolved=30, maven_missing_parents=json.dumps(items), maven_missing_parents_total=5,
                 attempt=self._task().attempt)
        self.assertEqual(self._task().maven_missing_parents['total'], 20)

    def test_an_oversized_or_malformed_field_stores_nothing_and_changes_neither_the_import_nor_the_answer(self):
        huge = json.dumps([PARENT] + ['x' * 100] * 200)
        self.assertGreater(len(huge), 17 * 1024)
        self._ok(maven_versions_unresolved=3, maven_missing_parents=huge, maven_missing_parents_total=201)
        task = self._task()
        self.assertIsNone(task.maven_missing_parents)
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)
        self.assertIn('Incomplete scan', task.error)
        self.assertEqual(db.session.query(NativeFinding).count(), 1)

    def test_a_field_that_is_not_json_stores_nothing(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents='org.example:a:1,org.example:b:1',
                 maven_missing_parents_total=2)
        task = self._task()
        self.assertIsNone(task.maven_missing_parents)
        self.assertEqual(task.status, ManualScanTask.STATUS_SUCCEEDED)

    def test_a_retry_that_delivers_no_list_clears_the_column(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        self.assertIsNotNone(self._task().maven_missing_parents)
        self._reset_for_retry()
        self._ok(maven_versions_unresolved=3)
        task = self._task()
        self.assertIsNone(task.maven_missing_parents)
        self.assertIn('Incomplete scan', task.error)

    def test_a_retry_clear_is_an_sql_null_not_a_json_null(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        self.assertIsNotNone(self._task().maven_missing_parents)
        self._reset_for_retry()
        self._ok(attempt=self._task().attempt)
        db.session.expire_all()
        task_id = self._task().id
        row = db.session.execute(
            text('SELECT maven_missing_parents IS NULL FROM manual_scan_task WHERE id = :id'), {'id': task_id}).scalar()
        self.assertTrue(row)

    def test_a_retry_that_resolved_everything_clears_the_column(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        self._reset_for_retry()
        self._ok(attempt=self._task().attempt)
        self.assertIsNone(self._task().maven_missing_parents)

    def test_the_manual_retry_reset_clears_the_column(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT]), maven_missing_parents_total=1)
        job = self._task().job
        job.status = ms.FAILED
        db.session.commit()
        self.assertTrue(ms.reset_for_manual_retry(db.session, job))
        self.assertIsNone(self._task().maven_missing_parents)

    def _reset_for_retry(self):
        """Make the task ready for another delivery of the same attempt: back to pending, its receipts gone (a delivery
        is stored under (task, attempt, kind)). The stored list is left alone on purpose: the next delivery is what
        has to clear or replace it."""
        task = self._task()
        task.status = ManualScanTask.STATUS_PENDING
        task.error = task.error_i18n = None
        task.job.status = ms.RUNNING
        db.session.commit()
        for report in list(task.reports):
            db.session.delete(report)
        db.session.commit()

    # -- status.json -----------------------------------------------------------------------------------------------

    def test_status_json_carries_the_field_beside_error(self):
        self._ok(maven_versions_unresolved=3, maven_missing_parents=json.dumps([PARENT, BOM]),
                 maven_missing_parents_total=4)
        self.login(self.maintainer.id)
        payload = self.client.get(f'/scans/{self.job.id}/status.json').get_json()
        task = payload['tasks'][0]
        self.assertEqual(task['maven_missing_parents'], {'coordinates': [BOM, PARENT], 'total': 4})
        self.assertIn('Incomplete scan', task['error'])

    def test_status_json_says_null_when_there_is_no_list(self):
        self._ok()
        self.login(self.maintainer.id)
        task = self.client.get(f'/scans/{self.job.id}/status.json').get_json()['tasks'][0]
        self.assertIn('maven_missing_parents', task)
        self.assertIsNone(task['maven_missing_parents'])

    # -- migration 239 ---------------------------------------------------------------------------------------------

    def _column_count(self):
        db.session.rollback()
        return db.session.execute(text(
            "SELECT count(*) FROM pg_attribute WHERE attrelid = to_regclass('manual_scan_task') "
            "AND attname = 'maven_missing_parents' AND attnum > 0 AND NOT attisdropped")).scalar()

    def test_migration_239_adds_the_column_once_and_a_rerun_issues_no_ddl(self):
        from services.migration_service import _migrate_239_manual_scan_task_maven_missing_parents as migrate
        self.assertEqual(self._column_count(), 1)
        db.session.rollback()
        db.session.execute(text('ALTER TABLE manual_scan_task DROP COLUMN maven_missing_parents'))
        db.session.commit()
        self.assertEqual(self._column_count(), 0)
        migrate(self.app)
        self.assertEqual(self._column_count(), 1)
        with sql_counter.statements(db.engine) as seen:
            migrate(self.app)
            migrate(self.app)
        self.assertEqual(self._column_count(), 1)
        self.assertFalse([s for s in seen if 'ALTER TABLE' in s.upper() or 'LOCK_TIMEOUT' in s.upper()])
        column = db.session.execute(text(
            "SELECT format_type(atttypid, atttypmod), attnotnull FROM pg_attribute "
            "WHERE attrelid = to_regclass('manual_scan_task') AND attname = 'maven_missing_parents'")).one()
        self.assertEqual((column[0], column[1]), ('json', False))

    def test_migration_239_is_listed_once_under_its_full_name(self):
        from services.migration_service import _migration_list
        names = [name for name, _fn in _migration_list()]
        self.assertEqual(names.count('239_manual_scan_task_maven_missing_parents'), 1)
        self.assertEqual([n for n in names if n.startswith('239_')], ['239_manual_scan_task_maven_missing_parents'])


# -- the page (step 3) ------------------------------------------------------------------------------------------------

LIST_SENTENCE = 'Maven repository does not have:'
OPERATOR_SENTENCE = 'MAVEN_POM_SEEDS'


class MavenMissingParentsPageTest(_DeliveryHarness):
    """The scan page: the list for everyone with access, the operator sentence and the copy chip for admin and
    sec_admin. Every user has a locale so no first-sign-in dialog changes the page between two renders."""

    def setUp(self):
        super().setUp()
        self.maintainer.locale = 'en'
        self.admin = self.make_user('user-admin', role='admin')
        self.sec_admin = self.make_user('user-sec-admin', role='sec_admin')
        for user in (self.admin, self.sec_admin):
            user.locale = 'en'
        db.session.commit()

    def _page(self, user, locale=None):
        if locale:
            who = db.session.get(type(user), user.id)
            who.locale = locale
            db.session.commit()
        self.login(user.id)
        response = self.client.get(f'/scans/{self.job.id}')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def _deliver(self, items=(PARENT, BOM), total=None, count=3):
        self._ok(maven_versions_unresolved=count, maven_missing_parents=json.dumps(list(items)),
                 maven_missing_parents_total=len(items) if total is None else total)

    def test_a_user_with_access_sees_the_list_and_neither_the_operator_sentence_nor_the_chip(self):
        self._deliver()
        html = self._page(self.maintainer)
        self.assertIn(LIST_SENTENCE, html)
        self.assertIn('data-maven-missing-parents', html)
        self.assertIn(f'<li>{PARENT}</li>', html)
        self.assertIn(f'<li>{BOM}</li>', html)
        self.assertLess(html.index(BOM), html.index(PARENT))                  # stored sorted
        self.assertNotIn(OPERATOR_SENTENCE, html)
        self.assertNotIn('data-maven-seed-operator', html)
        self.assertNotIn('data-copy-line', html)
        self.assertNotIn('Copy as seed line', html)

    def test_admin_and_sec_admin_see_the_sentence_and_the_chip_with_the_comma_joined_line(self):
        self._deliver()
        for user in (self.admin, self.sec_admin):
            html = self._page(user)
            self.assertIn(LIST_SENTENCE, html, user.role)
            self.assertIn(f'<li>{BOM}</li>', html, user.role)
            self.assertIn('data-maven-seed-operator', html, user.role)
            self.assertIn(OPERATOR_SENTENCE, html, user.role)
            self.assertIn('Copy as seed line', html, user.role)
            self.assertIn(f'data-copy="{BOM},{PARENT}"', html, user.role)
            self.assertIn('aria-label="Copy seed line"', html, user.role)

    def test_a_longer_list_than_was_kept_says_how_many_more(self):
        items = [f'org.example:lib-{i:02d}:1.0' for i in range(30)]
        self._deliver(items, total=34, count=34)
        html = self._page(self.maintainer)
        self.assertEqual(html.count('<li>org.example:lib-'), 20)
        self.assertIn('and 14 more (listed in the runner log)', html)

    def test_nothing_more_is_said_when_everything_is_listed(self):
        self._deliver()
        self.assertNotIn('data-maven-missing-more', self._page(self.maintainer))

    def test_a_task_without_a_list_shows_nothing_of_it(self):
        self._ok(maven_versions_unresolved=3)
        for user in (self.maintainer, self.admin):
            html = self._page(user)
            self.assertIn('Incomplete scan', html)
            self.assertNotIn('data-maven-missing-parents', html)
            self.assertNotIn('data-copy-line', html)

    def test_a_failed_task_shows_nothing_of_it_even_with_a_stored_list(self):
        self._deliver()
        task = self._task()
        task.status = ManualScanTask.STATUS_FAILED
        db.session.commit()
        for user in (self.maintainer, self.admin):
            html = self._page(user)
            self.assertNotIn('data-maven-missing-parents', html)
            self.assertNotIn(PARENT, html)

    def test_a_coordinate_is_autoescaped_never_markup(self):
        self._deliver()
        task = self._task()
        task.maven_missing_parents = {'coordinates': ['<script>alert(1)</script>:a:1', 'x"y:b:2'], 'total': 2}
        db.session.commit()
        for user in (self.maintainer, self.admin):
            html = self._page(user)
            self.assertNotIn('<script>alert(1)', html)
            self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;:a:1', html)
            self.assertIn('x&#34;y:b:2', html)

    def test_the_page_is_in_turkish_for_a_turkish_user(self):
        self._deliver(total=4)
        html = self._page(self.admin, locale='tr')
        self.assertIn("Maven deposunda bulunmayan parent POM'lar ve BOM'lar:", html)
        self.assertIn('ve 2 tane daha (çalıştırıcı günlüğünde listelenir)', html)
        self.assertIn('(MAVEN_POM_SEEDS) ekleyin.', html)
        self.assertIn('Tohum satırı olarak kopyala', html)
        self.assertIn('aria-label="tohum satırı kopyala"', html)
        self.assertNotIn(LIST_SENTENCE, html)

    # -- the contract with the runner (steps 1 and 2) ----------------------------------------------------------------

    def test_the_runners_real_upload_body_reaches_the_page(self):
        """`upload_report`'s own multipart body (step 1), posted unchanged to the callback (step 2), ends on the page
        (step 3): the field names, the JSON text and the number agree across the three."""
        import tempfile

        import pytest
        from tests.test_int_09_mvn_seeds_runner import _field, _runner, _upload
        with tempfile.TemporaryDirectory() as tmp, pytest.MonkeyPatch.context() as patch:
            body = _upload(_runner(), Path(tmp), patch,
                           {'exit_code': 0, 'scanner_version': '0.74.0', 'maven_versions_unresolved': 2,
                            'maven_missing_parents': [PARENT, BOM], 'maven_missing_parents_total': 2})
        self.assertEqual(json.loads(_field(body, 'maven_missing_parents')), [PARENT, BOM])
        boundary = body.split('\r\n', 1)[0][2:]
        response = self.client.post(self.report_url(self.job.id, self.task.id), data=body.encode('utf-8'),
                                    headers={'Authorization': f'Bearer {self.token}'},
                                    content_type=f'multipart/form-data; boundary={boundary}')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self._task().maven_missing_parents, {'coordinates': [BOM, PARENT], 'total': 2})
        html = self._page(self.admin)
        self.assertIn(f'<li>{BOM}</li>', html)
        self.assertIn(f'<li>{PARENT}</li>', html)
        self.assertIn(f'data-copy="{BOM},{PARENT}"', html)
