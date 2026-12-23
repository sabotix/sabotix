"""SCANS-10: recording is isolated from the request, counts per hour, caps unauthenticated rows, and prunes."""
import io
import os
import sys
import unittest
from datetime import datetime, timedelta
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests import pg_support

V3 = '/api/v3/import-scan/'
NOW = datetime(2026, 9, 29, 10, 20, 0)


class _Token:
    def __init__(self, id, token_prefix):
        self.id, self.token_prefix = id, token_prefix


class UploadRejectionIsolationTestCase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.client = self.app.test_client()
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import db
        self.db = db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _rows(self):
        from models.dashboard import UploadRejection
        self.db.session.expire_all()
        return self.db.session.query(UploadRejection).order_by(UploadRejection.id).all()

    def _record(self, now=NOW, token=None, **fields):
        from services.upload_rejection_service import record_rejection
        return record_rejection(api_version='v3', endpoint='import', http_status=401 if token is None else 400,
                                error_code='auth_invalid' if token is None else 'missing_fields',
                                detail='d', token=token, fields=fields, now=now)

    def _post(self, **data):
        from flask import g
        g.pop('api_token', None)
        data.setdefault('file', (io.BytesIO(b'{"report": "bytes"}'), 'r.json'))
        return self.client.post(V3, data=data, content_type='multipart/form-data')

    # -- isolation ----------------------------------------------------------

    def test_the_request_session_rollback_does_not_take_the_row(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='SCANS10_PROBE', value='x'))
        self.db.session.flush()                      # an open transaction on the request's session
        self.assertTrue(self._record(project_name='p'))
        self.db.session.rollback()
        self.assertIsNone(self.db.session.get(SystemSetting, 'SCANS10_PROBE'))
        self.assertEqual(len(self._rows()), 1)

    def test_a_recording_failure_changes_neither_status_nor_body(self):
        baseline = self._post(product_name='x')
        with mock.patch('services.upload_rejection_service._write', side_effect=RuntimeError('db down')):
            failed = self._post(product_name='x')
        self.assertEqual((failed.status_code, failed.get_json()), (baseline.status_code, baseline.get_json()))
        self.assertEqual(self._rows()[0].occurrences, 1)   # only the first was recorded

    def test_a_missing_table_is_logged_not_raised(self):
        with self.db.engine.begin() as conn:
            conn.exec_driver_sql('DROP TABLE n_upload_rejection')
        resp = self._post(product_name='x')
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(self._record(project_name='p'))

    def test_a_refused_upload_is_parsed_without_buffering_the_report(self):
        from services import upload_rejection_service as svc
        probes = []

        class Probe(svc._DiscardedUpload):
            offered = 0

            def write(self, data):
                Probe.offered += len(data)
                return super().write(data)

            def close(self):
                probes.append(len(self.getvalue()))
                super().close()
        with mock.patch.object(svc, '_discarding_stream', lambda *a, **k: Probe()):
            resp = self._post(product_name='contoso', file=(io.BytesIO(b'X' * 200_000), 'big.json'))
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(Probe.offered, 200_000)   # the report went through the discarding stream ...
        self.assertEqual(probes, [0])              # ... and none of it was kept
        self.assertEqual(self._rows()[0].product_name, 'contoso')

    # -- counting -----------------------------------------------------------

    def test_same_hour_and_fingerprint_counts_up(self):
        token = _Token(7, 'sec_live_abc')
        self._record(token=token, project_name='p')
        self._record(now=NOW + timedelta(minutes=30), token=token, project_name='p')
        self._record(now=NOW + timedelta(hours=1), token=token, project_name='p')     # next hour
        self._record(token=token, project_name='other')                                 # other fingerprint
        rows = self._rows()
        self.assertEqual([r.occurrences for r in rows], [2, 1, 1])
        self.assertEqual(rows[0].first_at, NOW)
        self.assertEqual(rows[0].last_at, NOW + timedelta(minutes=30))
        self.assertEqual(rows[0].bucket_start, NOW.replace(minute=0, second=0))

    def test_unauthenticated_rows_are_capped_per_hour(self):
        from models.dashboard import SystemSetting
        self.db.session.add(SystemSetting(key='UPLOAD_REJECTION_ANON_ROWS_PER_HOUR', value='2'))
        self.db.session.commit()
        for name in ('a', 'b', 'c', 'd', 'a'):
            self._record(project_name=name)
        self._record(token=_Token(3, 'sec_live_x'), project_name='e')                    # not capped
        self._record(now=NOW + timedelta(hours=1), project_name='f')                    # a new hour
        rows = self._rows()
        by_code = [(r.error_code, r.project_name, r.occurrences) for r in rows]
        self.assertEqual(by_code, [('auth_invalid', 'a', 2), ('auth_invalid', 'b', 1), ('overflow', None, 2),
                                   ('missing_fields', 'e', 1), ('auth_invalid', 'f', 1)])
        self.assertIn('UPLOAD_REJECTION_ANON_ROWS_PER_HOUR', rows[2].detail)

    def test_legacy_api_key_is_named_not_capped(self):
        from services.api_token_service import LegacyTokenWrapper
        self._record(token=LegacyTokenWrapper(), project_name='p')
        row = self._rows()[0]
        self.assertEqual((row.api_token_id, row.api_token_prefix), (None, 'legacy'))

    # -- project and environment deletion -----------------------------------

    def test_deleting_a_project_keeps_the_rows_and_clears_what_they_resolved_to(self):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        from services.finding_deletion_service import delete_environments, delete_product
        portfolio = NativeProduct(name='del'); self.db.session.add(portfolio); self.db.session.flush()
        gone = NativeProject(name='gone-api', prod_type_id=portfolio.id)
        kept = NativeProject(name='kept-api', prod_type_id=portfolio.id)
        self.db.session.add_all([gone, kept]); self.db.session.flush()
        gone_env = NativeEnvironment(name='Nightly', product_id=gone.id)
        kept_env = NativeEnvironment(name='Nightly', product_id=kept.id)
        kept_env2 = NativeEnvironment(name='Tag', product_id=kept.id)
        self.db.session.add_all([gone_env, kept_env, kept_env2]); self.db.session.commit()
        self._record(project_name='gone-api', environment='Nightly')
        self._record(project_name='kept-api', environment='Nightly')
        self._record(project_name='kept-api', environment='Tag')
        self.assertEqual([(r.project_id, r.environment_id) for r in self._rows()],
                         [(gone.id, gone_env.id), (kept.id, kept_env.id), (kept.id, kept_env2.id)])

        result = delete_product(self.db.session, gone.id)
        delete_environments(self.db.session, [kept_env2.id], result)
        self.db.session.commit()
        rows = self._rows()
        self.assertEqual([(r.project_name, r.project_id, r.environment_id) for r in rows],
                         [('gone-api', None, None), ('kept-api', kept.id, kept_env.id), ('kept-api', kept.id, None)])
        self.assertEqual(result.rows_deleted['n_upload_rejection (project_id cleared)'], 1)
        self.assertEqual(result.rows_deleted['n_upload_rejection (environment_id cleared)'], 2)

    # -- retention ----------------------------------------------------------

    def test_prune_deletes_rows_last_seen_before_the_window(self):
        from services.upload_rejection_service import prune
        self._record(now=NOW - timedelta(days=40), project_name='old')
        self._record(now=NOW - timedelta(days=31), project_name='older-than-30')
        self._record(now=NOW - timedelta(days=5), project_name='recent')
        self.assertEqual(prune(self.db.session, now=NOW, batch=1), 2)
        self.assertEqual([r.project_name for r in self._rows()], ['recent'])

    def test_retention_setting(self):
        from services.upload_rejection_service import retention_days
        self.assertEqual(retention_days({'UPLOAD_REJECTION_RETENTION_DAYS': '7'}), 7)
        for bad in ('0', '-3', 'x', ''):
            self.assertEqual(retention_days({'UPLOAD_REJECTION_RETENTION_DAYS': bad}), 30)

    def test_daily_job_claims_once_and_records_job_health(self):
        from models import ScheduledJobRun
        from services.upload_rejection_service import PRUNE_JOB_NAME, run_daily
        self._record(now=datetime.now() - timedelta(days=60), project_name='old')
        self.assertEqual([run_daily(self.db.session), run_daily(self.db.session)], [True, False])   # two workers
        self.assertEqual(self._rows(), [])
        run = self.db.session.query(ScheduledJobRun).filter_by(job_name=PRUNE_JOB_NAME).one()
        self.assertEqual((run.status, run.finished_at is not None), ('success', True))

    def test_the_job_is_scheduled_at_07_15(self):
        """The time is in the timetable since OPS-02 part B (services/schedule.py); tests/test_ops_02_timetable.py
        checks app.py registers it from there."""
        from services import schedule
        self.assertEqual(schedule.clock('stream_upload_health_job'), '07:15')
        self.assertEqual(schedule.cadence('stream_upload_health_job'), 86400)
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app.py')) as f:
            source = f.read()
        self.assertIn("@_task('stream_upload_health_job')", source)
        self.assertIn('run_daily(db.session)', source)

    # -- migration ----------------------------------------------------------

    def test_migration_164_runs_twice_on_an_existing_table(self):
        from services.migration_service import _migrate_164_add_upload_rejection as m164
        self._record(project_name='kept')
        m164(self.app)
        m164(self.app)
        self.assertEqual([r.project_name for r in self._rows()], ['kept'])

    def test_migration_164_creates_the_table_and_indexes(self):
        from sqlalchemy import inspect
        from services.migration_service import _migrate_164_add_upload_rejection as m164
        with self.db.engine.begin() as conn:
            conn.exec_driver_sql('DROP TABLE n_upload_rejection')
        m164(self.app)
        insp = inspect(self.db.engine)
        self.assertLessEqual({'ix_n_upload_rejection_project_last', 'ix_n_upload_rejection_token_last',
                              'ix_n_upload_rejection_last'},
                             {i['name'] for i in insp.get_indexes('n_upload_rejection')})
        self.assertIn('uq_n_upload_rejection_bucket_fp',
                      {c['name'] for c in insp.get_unique_constraints('n_upload_rejection')})
        self.assertTrue(self._record(project_name='p'))


if __name__ == '__main__':
    unittest.main()
