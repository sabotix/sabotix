"""INT-09-MVN-SEEDS step 4: the Job Health card "Maven parents missing in scans".

The card sums `manual_scan_task.maven_missing_parents` over the delivered scans of the last 30 days (at most 500 rows
read), once per coordinate: scans, distinct projects, last seen; the top 50 by scan count, and one copy line with exactly
those. Checked here:

- counts, distinct projects and last-seen over three tasks of two jobs and two projects with overlapping coordinates;
- a task older than 30 days, a failed task and a task with an SQL NULL (what a retry leaves) or a legacy JSON `null` are not counted;
- 60 coordinates: 50 rows, and the copy line carries exactly those 50 (the card says "top 50");
- the 500-row bound holds, and the rows that are not `{"coordinates": ...}` objects do not use it up;
- no rows: no card; a malformed stored value is skipped, a value that is not a plain coordinate never reaches the line;
- admin and sec_admin see the card, a `user` is turned away as before;
- the coordinates are autoescaped, and the Turkish page says it in Turkish.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import text  # noqa: E402

from models import db  # noqa: E402
from models.manual_scan import ManualScanJob, ManualScanTask  # noqa: E402
from models.native import NativeProject  # noqa: E402
from services import maven_seed_summary as summary  # noqa: E402
from tests.manual_scan_test_utils import ManualScanTestBase  # noqa: E402

PAGE = '/config/job-health'
SHA = 'a' * 40
PARENT = 'org.springframework.boot:spring-boot-starter-parent:3.2.5'
BOM = 'io.quarkus.platform:quarkus-bom:3.8.1'
OWN = 'com.example:company-parent:7'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class MavenParentsCardTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.admin = self.make_user('admin-seeds', role='admin')
        self.sec_admin = self.make_user('secadmin-seeds', role='sec_admin')
        self.developer = self.make_user('dev-seeds', role='user')
        self.other_project = NativeProject(name='other-service', prod_type_id=self.portfolio.id)
        db.session.add(self.other_project)
        db.session.commit()

    # -- seeding -----------------------------------------------------------------------------------------------------
    def job(self, project=None):
        job = ManualScanJob(environment_id=self.environment.id, project_id=(project or self.project).id,
                            status=ManualScanJob.STATUS_SUCCEEDED, requested_by_id=self.maintainer.id,
                            ref='main', commit_sha=SHA)
        db.session.add(job)
        db.session.flush()
        return job

    def task(self, job, stored, days_ago=1.0, status=ManualScanTask.STATUS_SUCCEEDED):
        # one Trivy task per job (`uq_manual_scan_task_job_scanner`): a second one goes to a new job of the same project
        if db.session.query(ManualScanTask.id).filter_by(job_id=job.id, scanner='Trivy').first() is not None:
            job = self.job(db.session.get(NativeProject, job.project_id))
        task =ManualScanTask(job_id=job.id, scanner='Trivy', status=status,
                              finished_at=_now() - timedelta(days=days_ago))
        task.maven_missing_parents = stored
        db.session.add(task)
        db.session.flush()
        return task

    @staticmethod
    def stored(*coordinates):
        return {'coordinates': list(coordinates), 'total': len(coordinates)}

    def page(self, user=None):
        self.login((user or self.admin).id)
        return self.client.get(PAGE)

    def html(self, user=None):
        response = self.page(user)
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    # -- the aggregate -----------------------------------------------------------------------------------------------
    def test_counts_distinct_projects_and_last_seen(self):
        first, second = self.job(), self.job()
        third = self.job(self.other_project)
        oldest = self.task(first, self.stored(BOM, PARENT), days_ago=5)
        self.task(second, self.stored(PARENT), days_ago=2)
        newest = self.task(third, self.stored(PARENT, OWN), days_ago=1)
        db.session.commit()

        result = summary.missing_parents_summary(db.session)
        rows = {row['coordinate']: row for row in result['rows']}

        self.assertEqual(set(rows), {PARENT, BOM, OWN})
        self.assertEqual((rows[PARENT]['scans'], rows[PARENT]['projects']), (3, 2))
        self.assertEqual((rows[BOM]['scans'], rows[BOM]['projects']), (1, 1))
        self.assertEqual((rows[OWN]['scans'], rows[OWN]['projects']), (1, 1))
        self.assertEqual(rows[PARENT]['last_seen'], newest.finished_at)
        self.assertEqual(rows[BOM]['last_seen'], oldest.finished_at)
        self.assertEqual(result['distinct'], 3)
        self.assertEqual(result['scans'], 3)
        # most scans first; the tie between BOM and OWN goes to the later last-seen
        self.assertEqual([row['coordinate'] for row in result['rows']], [PARENT, OWN, BOM])
        self.assertEqual(result['seed_line'], ','.join([PARENT, OWN, BOM]))

    def test_a_scan_older_than_thirty_days_a_failed_scan_and_a_json_null_are_not_counted(self):
        job = self.job()
        self.task(job, self.stored(BOM), days_ago=31)
        self.task(job, self.stored(OWN), status=ManualScanTask.STATUS_FAILED)
        # what a retry that resolved leaves behind: an SQL NULL (the column is JSON(none_as_null=True)) ...
        self.task(job, None)
        # ... and what older rows hold: a JSON `null`, which `json_typeof = 'object'` keeps out
        legacy = self.task(job, None)
        db.session.execute(text("UPDATE manual_scan_task SET maven_missing_parents = 'null'::json WHERE id = :id"),
                           {'id': legacy.id})
        self.task(job, self.stored(PARENT), days_ago=29)
        db.session.commit()

        result = summary.missing_parents_summary(db.session)

        self.assertEqual([row['coordinate'] for row in result['rows']], [PARENT])
        self.assertEqual(result['scans'], 1)

    def test_nothing_to_show_is_none(self):
        self.assertIsNone(summary.missing_parents_summary(db.session))
        self.task(self.job(), self.stored(BOM), days_ago=40)
        db.session.commit()
        self.assertIsNone(summary.missing_parents_summary(db.session))

    def test_sixty_coordinates_show_fifty_and_the_copy_line_carries_exactly_those(self):
        job = self.job()
        names = [f'com.example:lib-{index:02d}:1.0' for index in range(60)]
        # lib-00 .. lib-59: a scan each, plus a second scan for the first ten so the top is not a tie everywhere
        self.task(job, self.stored(*names))
        self.task(job, self.stored(*names[:10]))
        db.session.commit()

        result = summary.missing_parents_summary(db.session)

        self.assertEqual(len(result['rows']), 50)
        self.assertEqual(result['distinct'], 60)
        self.assertEqual(result['seed_line'].split(','), [row['coordinate'] for row in result['rows']])
        self.assertEqual(result['seed_line'].split(',')[:10], names[:10])
        self.assertEqual(result['seed_line'].split(',')[10:], names[10:50])

        html = self.html()
        self.assertIn('data-maven-missing-parents="50"', html)
        self.assertIn(f'data-copy="{result["seed_line"]}"', html)
        self.assertIn(names[49], html)
        self.assertNotIn(names[50], html)
        self.assertIn('Top 50 of 60 coordinates by number of scans.', html)

    def test_at_most_five_hundred_rows_are_read_and_junk_rows_do_not_use_them_up(self):
        job = self.job()
        for index in range(summary.ROW_LIMIT):
            self.task(job, None, days_ago=0.5)
        for index in range(summary.ROW_LIMIT + 20):
            self.task(job, self.stored(BOM), days_ago=2)
        db.session.commit()

        result = summary.missing_parents_summary(db.session)

        self.assertEqual(result['scans'], summary.ROW_LIMIT)
        self.assertEqual(result['rows'][0]['scans'], summary.ROW_LIMIT)

    def test_malformed_values_are_skipped_and_only_plain_coordinates_reach_the_line(self):
        job = self.job()
        self.task(job, {'coordinates': 'not-a-list', 'total': 1})
        self.task(job, {'total': 3})
        self.task(job, ['g:a:1'])
        self.task(job, {'coordinates': [BOM, 'a:b', 'x:y:z,w:v:1', 'org/../x:a:1', 5, None, '<script>:a:1'],
                        'total': 7})
        db.session.commit()

        result = summary.missing_parents_summary(db.session)

        self.assertEqual([row['coordinate'] for row in result['rows']], [BOM])
        self.assertEqual(result['seed_line'], BOM)

    # -- the page ----------------------------------------------------------------------------------------------------
    def test_the_card_shows_rows_and_a_copy_line_to_an_admin_and_a_sec_admin(self):
        first, second = self.job(), self.job(self.other_project)
        self.task(first, self.stored(PARENT, BOM))
        self.task(second, self.stored(PARENT))
        db.session.commit()

        for user in (self.admin, self.sec_admin):
            html = self.html(user)
            self.assertIn('Maven parents missing in scans', html)
            self.assertIn('data-maven-missing-parents="2"', html)
            self.assertIn(f'data-copy="{PARENT},{BOM}"', html)
            self.assertIn('Copy as seed line', html)
            self.assertIn('Coordinate', html)
            self.assertIn('MAVEN_POM_SEEDS', html)
            self.assertNotIn('Top 2 of', html)

    def test_no_rows_no_card(self):
        html = self.html()
        self.assertNotIn('data-maven-missing-parents', html)
        self.assertNotIn('Maven parents missing in scans', html)

    def test_a_user_is_turned_away_as_before(self):
        self.task(self.job(), self.stored(BOM))
        db.session.commit()

        response = self.page(self.developer)

        self.assertIn(response.status_code, (302, 403))
        self.assertNotIn(BOM, response.get_data(as_text=True))
        followed = self.client.get(PAGE, follow_redirects=True).get_data(as_text=True)
        self.assertNotIn(BOM, followed)
        self.assertNotIn('data-maven-missing-parents', followed)

    def test_a_value_that_slipped_into_the_column_is_not_shown(self):
        self.task(self.job(), {'coordinates': ['<script>alert(1)</script>:a:1', BOM], 'total': 2})
        db.session.commit()

        html = self.html()

        self.assertNotIn('alert(1)', html)
        self.assertIn(BOM, html)

    def test_the_turkish_page_says_it_in_turkish(self):
        self.task(self.job(), self.stored(BOM))
        self.admin.locale = 'tr'
        db.session.commit()

        html = self.html()

        self.assertIn('Taramalarda eksik Maven parent', html)
        self.assertIn('Tohum satırı olarak kopyala', html)
        self.assertNotIn('Maven parents missing in scans', html)
