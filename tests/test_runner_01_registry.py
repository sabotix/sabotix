"""RUNNER-01 part 1.1: the runner registry (`services/scan_runner_registry.py`).

- the raw token is returned once (`srt_` + 40 hex) and only its SHA-256 is stored; it is in no column and no audit row;
- an unknown, empty, foreign-prefixed or deleted runner's token does not resolve; a reset token invalidates the old one
  at once; a paused runner still resolves;
- tags: at most 20, each `^[a-z0-9][a-z0-9_-]{0,31}$`; names are bounded and free of control characters;
- the status is one of four words, computed from `last_contact_at` (and `created_at` for a runner never contacted);
- `touch_contact` writes at most once per interval, stores the reported fields and the address it was given, refuses an
  oversized or mistyped `info`, and drops an unknown key;
- create, update, token reset and delete each write their audit row in the same commit, and a failed audit write
  leaves the change undone; an update that changes nothing writes nothing;
- the table has no Product or Project column and no foreign key to either.
"""
import hashlib
import json
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text

from tests import pg_support

T0 = datetime(2026, 12, 1, 12, 0, 0)


class RegistryBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import User, db
        from services import scan_runner_registry as registry
        from utils.audit import human_actor, system_actor
        self.db = db
        self.registry = registry
        user = User(id='admin-1', name='Ada Admin', email='ada@example.com')
        user.role = 'admin'
        db.session.add(user)
        db.session.commit()
        self.user = user
        self.actor = human_actor(user)
        self.system = system_actor('scan_runner_bootstrap')

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def audit_rows(self, action=None):
        from models.dashboard import AuditLog
        query = self.db.session.query(AuditLog).filter(AuditLog.action.like('scan_runner_%'))
        if action:
            query = query.filter(AuditLog.action == action)
        return query.order_by(AuditLog.id).all()

    def make(self, name='build-box', **kwargs):
        return self.registry.create_runner(name=name, actor=self.actor, **kwargs)


class CreateAndTokenTest(RegistryBase):

    def test_the_token_is_returned_once_and_only_its_hash_is_stored(self):
        runner, raw = self.make(tags=['linux', 'dast'])
        self.assertRegex(raw, r'^srt_[0-9a-f]{40}$')
        self.assertEqual(runner.token_hash, hashlib.sha256(raw.encode()).hexdigest())
        self.assertEqual(runner.token_prefix, raw[:12])
        self.assertEqual(len(runner.token_prefix), 12)
        # Nowhere in the stored row, nor in any audit row.
        row = self.db.session.execute(text('SELECT t::text FROM scan_runner t')).scalar()
        self.assertNotIn(raw, row)
        for entry in self.audit_rows():
            self.assertNotIn(raw, entry.detail or '')
        self.assertIn(runner.token_prefix, self.audit_rows('scan_runner_created')[0].detail)

    def test_the_runner_is_an_instance_runner_made_by_the_actor(self):
        runner, _ = self.make(run_untagged=False)
        self.assertEqual(runner.created_by_user_id, 'admin-1')
        self.assertEqual(runner.created_by_email, 'ada@example.com')
        self.assertFalse(runner.run_untagged)
        self.assertFalse(runner.paused)
        self.assertEqual(runner.tag_list, [])
        self.assertIsNone(runner.last_contact_at)
        self.assertIsNone(runner.deleted_at)

    def test_a_system_actor_can_create_a_runner(self):
        runner, raw = self.registry.create_runner(name='compose-init', actor=self.system)
        self.assertIsNone(runner.created_by_user_id)
        self.assertEqual(runner.created_by_email, 'scan_runner_bootstrap')
        row = self.audit_rows('scan_runner_created')[0]
        self.assertEqual(row.actor_type, 'system')
        self.assertEqual(self.registry.resolve_runner_token(raw).id, runner.id)

    def test_an_actor_is_required(self):
        with self.assertRaises(TypeError):
            self.registry.create_runner(name='x', actor=self.user)
        with self.assertRaises(TypeError):
            self.registry.create_runner(name='x', actor='ada@example.com')
        self.assertEqual(self.audit_rows(), [])

    def test_two_runners_may_share_a_name_and_never_a_token(self):
        a, raw_a = self.make('same')
        b, raw_b = self.make('same')
        self.assertNotEqual(raw_a, raw_b)
        self.assertNotEqual(a.token_hash, b.token_hash)
        self.assertEqual(self.registry.resolve_runner_token(raw_a).id, a.id)
        self.assertEqual(self.registry.resolve_runner_token(raw_b).id, b.id)

    def test_a_bad_name_is_refused_and_nothing_is_written(self):
        from models.manual_scan import ScanRunner
        for bad in ('', '   ', 'x' * 101, 'two\nlines', 'tab\there', None, 5):
            with self.subTest(name=bad), self.assertRaises(self.registry.RunnerValidationError):
                self.registry.create_runner(name=bad, actor=self.actor)
        self.assertEqual(self.db.session.query(ScanRunner).count(), 0)
        self.assertEqual(self.audit_rows(), [])
        self.assertEqual(self.make('x' * 100)[0].name, 'x' * 100)

    def test_the_name_is_stripped(self):
        self.assertEqual(self.make('  padded  ')[0].name, 'padded')


class ResolveTest(RegistryBase):

    def test_the_issued_token_resolves(self):
        runner, raw = self.make()
        self.assertEqual(self.registry.resolve_runner_token(raw).id, runner.id)
        self.assertEqual(self.registry.resolve_runner_token(f'  {raw}\n').id, runner.id)

    def test_unknown_malformed_and_foreign_tokens_do_not_resolve(self):
        self.make()
        for token in (None, '', '   ', 'srt_' + '0' * 40, 'srt_', 'sec_live_' + '0' * 40, 'mscan_1_abc', 5, b'srt_x',
                      'srt_' + 'a' * 500):
            with self.subTest(token=str(token)[:20]):
                self.assertIsNone(self.registry.resolve_runner_token(token))

    def test_the_hash_of_a_token_is_not_a_token(self):
        runner, _ = self.make()
        self.assertIsNone(self.registry.resolve_runner_token(runner.token_hash))

    def test_a_deleted_runners_token_does_not_resolve(self):
        runner, raw = self.make()
        self.registry.delete_runner(runner, actor=self.actor)
        self.assertIsNone(self.registry.resolve_runner_token(raw))

    def test_a_reset_token_invalidates_the_old_one_at_once(self):
        runner, old = self.make()
        new = self.registry.reset_token(runner, actor=self.actor, now=T0)
        self.assertNotEqual(old, new)
        self.assertRegex(new, r'^srt_[0-9a-f]{40}$')
        self.assertIsNone(self.registry.resolve_runner_token(old))
        self.assertEqual(self.registry.resolve_runner_token(new).id, runner.id)
        self.assertEqual(runner.token_hash, hashlib.sha256(new.encode()).hexdigest())
        self.assertEqual(runner.token_prefix, new[:12])
        self.assertEqual(runner.token_rotated_at, T0)

    def test_a_paused_runner_still_resolves(self):
        runner, raw = self.make()
        self.registry.update_runner(runner, actor=self.actor, paused=True)
        self.assertEqual(self.registry.resolve_runner_token(raw).id, runner.id)


class TagTest(RegistryBase):

    def test_the_count_limit(self):
        twenty = [f't{i}' for i in range(20)]
        self.assertEqual(self.make(tags=twenty)[0].tag_list, twenty)
        with self.assertRaises(self.registry.RunnerValidationError):
            self.make(tags=twenty + ['t20'])

    def test_the_pattern(self):
        good = ['a', '0', 'dast', 'a_b-c', 'a' + '1' * 31]
        self.assertEqual(self.make(tags=good)[0].tag_list, good)
        for bad in ('', 'Upper', '-lead', '_lead', 'has space', 'dot.dot', 'a' * 33, 'tür', ' ', 'a\nb'):
            with self.subTest(tag=bad), self.assertRaises(self.registry.RunnerValidationError):
                self.registry.validate_tags([bad])

    def test_a_tag_list_must_be_a_list_of_text(self):
        for bad in ('linux', b'linux', 5, {'a': 1}, [1], [None], [['x']]):
            with self.subTest(tags=bad), self.assertRaises(self.registry.RunnerValidationError):
                self.registry.validate_tags(bad)

    def test_duplicates_are_dropped_in_order_and_none_is_empty(self):
        self.assertEqual(self.registry.validate_tags(['b', 'a', 'b']), ['b', 'a'])
        self.assertEqual(self.registry.validate_tags(None), [])
        self.assertEqual(self.registry.validate_tags([' linux ']), ['linux'])

    def test_an_update_validates_tags_too(self):
        runner, _ = self.make(tags=['linux'])
        with self.assertRaises(self.registry.RunnerValidationError):
            self.registry.update_runner(runner, actor=self.actor, tags=['BAD'])
        self.db.session.expire_all()
        self.assertEqual(runner.tag_list, ['linux'])


class StatusTest(RegistryBase):

    def runner_at(self, last_contact_at, created_at=T0 - timedelta(days=30)):
        from models.manual_scan import ScanRunner
        return ScanRunner(name='x', token_hash='h', token_prefix='srt_', last_contact_at=last_contact_at,
                          created_at=created_at)

    def test_the_four_words_follow_last_contact_at(self):
        r = self.registry
        now = T0
        cases = [
            (None, T0 - timedelta(days=1), r.STATUS_NEVER_CONTACTED),
            (None, T0 - timedelta(days=7, seconds=1), r.STATUS_STALE),
            (now, T0, r.STATUS_ONLINE),
            (now - timedelta(seconds=60), T0, r.STATUS_ONLINE),
            (now - timedelta(seconds=61), T0, r.STATUS_OFFLINE),
            (now - timedelta(days=7), T0, r.STATUS_OFFLINE),
            (now - timedelta(days=7, seconds=1), T0, r.STATUS_STALE),
        ]
        for last, created, expected in cases:
            with self.subTest(last=last, expected=expected):
                status = r.runner_status(self.runner_at(last, created), now=now)
                self.assertEqual(status, expected)
                self.assertIn(status, r.STATUSES)
        self.assertEqual(r.STATUSES, ('never contacted', 'online', 'offline', 'stale'))

    def test_an_aware_now_is_accepted(self):
        runner = self.runner_at(T0)
        self.assertEqual(self.registry.runner_status(runner, now=T0.replace(tzinfo=timezone.utc)),
                         self.registry.STATUS_ONLINE)

    def test_the_status_is_not_a_column(self):
        columns = {c['name'] for c in sa_inspect(self.db.engine).get_columns('scan_runner')}
        self.assertNotIn('status', columns)


class TouchContactTest(RegistryBase):

    def test_the_first_touch_writes_what_the_runner_reported(self):
        runner, _ = self.make()
        info = {'name': 'box', 'version': '2026.12.1', 'revision': 'abc123', 'platform': 'linux',
                'architecture': 'amd64', 'executor': 'in-process', 'contract': 1,
                'features': {'scanners': {'Trivy': '0.77.0'}, 'tags_supported': ['dast'],
                             'scanner_data': 'cache', 'isolation': 'uid'}}
        self.assertTrue(self.registry.touch_contact(runner, remote_addr='10.1.2.3', info=info, now=T0))
        self.db.session.expire_all()
        self.assertEqual(runner.last_contact_at, T0)
        self.assertEqual(runner.last_contact_addr, '10.1.2.3')
        self.assertEqual(runner.executor, 'in-process')
        self.assertEqual(runner.version, '2026.12.1')
        self.assertEqual(runner.revision, 'abc123')
        self.assertEqual(runner.contract, 1)
        self.assertEqual(runner.info, info)
        self.assertEqual(self.registry.runner_status(runner, now=T0 + timedelta(seconds=5)),
                         self.registry.STATUS_ONLINE)

    def test_it_does_not_write_more_often_than_its_interval(self):
        runner, _ = self.make()
        interval = self.registry.CONTACT_WRITE_INTERVAL
        self.assertEqual(interval, timedelta(seconds=20))
        self.assertTrue(self.registry.touch_contact(runner, remote_addr='10.0.0.1', version='1', now=T0))
        self.assertFalse(self.registry.touch_contact(
            runner, remote_addr='10.0.0.2', version='2', now=T0 + interval - timedelta(seconds=1)))
        self.db.session.expire_all()
        self.assertEqual(runner.last_contact_at, T0)
        self.assertEqual(runner.last_contact_addr, '10.0.0.1')
        self.assertEqual(runner.version, '1')
        self.assertTrue(self.registry.touch_contact(runner, remote_addr='10.0.0.2', version='2', now=T0 + interval))
        self.db.session.expire_all()
        self.assertEqual(runner.last_contact_at, T0 + interval)
        self.assertEqual(runner.last_contact_addr, '10.0.0.2')
        self.assertEqual(runner.version, '2')

    def test_a_touch_without_info_keeps_the_stored_info(self):
        runner, _ = self.make()
        self.registry.touch_contact(runner, remote_addr='10.0.0.1', info={'version': '1'}, now=T0)
        self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=T0 + timedelta(minutes=1))
        self.db.session.expire_all()
        self.assertEqual(runner.info, {'version': '1'})
        self.assertEqual(runner.version, '1')

    def test_an_oversized_info_is_refused_and_nothing_is_written(self):
        runner, _ = self.make()
        limit = self.registry.INFO_MAX_BYTES
        self.assertEqual(limit, 16 * 1024)
        for now in (T0, T0 + timedelta(minutes=5)):   # inside and outside the interval: it is checked first
            with self.assertRaises(self.registry.RunnerValidationError):
                self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=now,
                                            info={'features': {'scanners': {'x': 'y' * limit}}})
        self.db.session.expire_all()
        self.assertIsNone(runner.last_contact_at)
        self.assertIsNone(runner.info)
        # The largest allowed one is accepted.
        padding = limit - len(json.dumps({'name': ''}, separators=(',', ':')))
        self.assertTrue(self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=T0,
                                                    info={'name': 'z' * padding}))

    def test_an_unknown_key_is_dropped_not_stored(self):
        runner, _ = self.make()
        self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=T0, info={
            'version': '1', 'secret_thing': 'x', 'features': {'scanner_data': 'none', 'future_flag': True}})
        self.db.session.expire_all()
        self.assertEqual(runner.info, {'version': '1', 'features': {'scanner_data': 'none'}})

    def test_a_mistyped_known_key_is_refused(self):
        runner, _ = self.make()
        for info in ({'contract': 'one'}, {'contract': True}, {'executor': 'docker'}, {'features': []},
                     {'features': {'scanner_data': 'tape'}}, {'features': {'isolation': 'vm'}},
                     {'features': {'scanners': {'Trivy': 1}}}, {'features': {'tags_supported': 'dast'}},
                     {'version': 5}, 'text', ['list']):
            with self.subTest(info=str(info)), self.assertRaises(self.registry.RunnerValidationError):
                self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=T0, info=info)
        with self.assertRaises(self.registry.RunnerValidationError):
            self.registry.touch_contact(runner, remote_addr='10.0.0.1', now=T0, executor='docker')
        self.db.session.expire_all()
        self.assertIsNone(runner.last_contact_at)

    def test_the_address_is_the_one_passed_in_and_fits_its_column(self):
        runner, _ = self.make()
        self.registry.touch_contact(runner, remote_addr='2001:db8::' + 'f' * 100, now=T0)
        self.db.session.expire_all()
        self.assertEqual(len(runner.last_contact_addr), self.registry.ADDRESS_MAX_LENGTH)
        self.assertTrue(self.registry.touch_contact(runner, remote_addr=None, now=T0 + timedelta(minutes=1)))
        self.db.session.expire_all()
        self.assertIsNone(runner.last_contact_addr)


class AuditedChangeTest(RegistryBase):

    def test_create_writes_its_row_with_the_change(self):
        runner, _ = self.make('alpha', tags=['linux'])
        rows = self.audit_rows('scan_runner_created')
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row.target_type, row.target_id), ('scan_runner', str(runner.id)))
        self.assertEqual((row.actor_type, row.user_id, row.user_email), ('human', 'admin-1', 'ada@example.com'))
        self.assertIn('alpha', row.detail)
        self.assertIn('linux', row.detail)

    def test_update_writes_one_row_naming_what_changed(self):
        runner, _ = self.make('alpha', tags=['linux'])
        self.registry.update_runner(runner, actor=self.actor, name='beta', tags=['linux', 'dast'],
                                    run_untagged=False, paused=True)
        self.db.session.expire_all()
        self.assertEqual((runner.name, runner.tag_list, runner.run_untagged, runner.paused),
                         ('beta', ['linux', 'dast'], False, True))
        rows = self.audit_rows('scan_runner_updated')
        self.assertEqual(len(rows), 1)
        for fragment in ("'alpha' -> 'beta'", 'dast', 'run untagged jobs true -> false', 'paused false -> true'):
            self.assertIn(fragment, rows[0].detail)

    def test_an_update_that_changes_nothing_writes_nothing(self):
        runner, _ = self.make('alpha', tags=['linux'])
        self.registry.update_runner(runner, actor=self.actor, name='alpha', tags=['linux'], paused=False)
        self.registry.update_runner(runner, actor=self.actor)
        self.assertEqual(self.audit_rows('scan_runner_updated'), [])

    def test_reset_token_writes_both_prefixes_and_no_token(self):
        runner, old = self.make()
        old_prefix = runner.token_prefix
        new = self.registry.reset_token(runner, actor=self.actor)
        rows = self.audit_rows('scan_runner_token_reset')
        self.assertEqual(len(rows), 1)
        self.assertIn(old_prefix, rows[0].detail)
        self.assertIn(new[:12], rows[0].detail)
        self.assertNotIn(old, rows[0].detail)
        self.assertNotIn(new, rows[0].detail)

    def test_a_system_actor_can_reset_a_token(self):
        runner, old = self.make()
        from utils.audit import system_actor
        new = self.registry.reset_token(runner, actor=system_actor('scan_runner'))
        self.assertEqual(self.audit_rows('scan_runner_token_reset')[0].actor_type, 'system')
        self.assertIsNone(self.registry.resolve_runner_token(old))
        self.assertEqual(self.registry.resolve_runner_token(new).id, runner.id)

    def test_delete_is_soft_and_counts_the_jobs_it_held(self):
        runner, _ = self.make('alpha')
        env_id = self.job_for(runner, 'running')
        self.job_for(runner, 'succeeded', env_id=env_id)
        self.assertEqual(self.registry.held_job_count(runner), 1)
        held = self.registry.delete_runner(runner, actor=self.actor, now=T0)
        self.assertEqual(held, 1)
        self.db.session.expire_all()
        self.assertEqual(runner.deleted_at, T0)
        from models.manual_scan import ScanRunner
        self.assertEqual(self.db.session.query(ScanRunner).count(), 1)
        rows = self.audit_rows('scan_runner_deleted')
        self.assertEqual(len(rows), 1)
        self.assertIn('alpha', rows[0].detail)
        self.assertIn('1 job', rows[0].detail)

    def test_a_deleted_runner_cannot_be_changed_again(self):
        runner, _ = self.make()
        self.registry.delete_runner(runner, actor=self.actor)
        for call in (lambda: self.registry.delete_runner(runner, actor=self.actor),
                     lambda: self.registry.reset_token(runner, actor=self.actor),
                     lambda: self.registry.update_runner(runner, actor=self.actor, name='again')):
            with self.assertRaises(self.registry.RunnerDeletedError):
                call()
        self.assertEqual(len(self.audit_rows('scan_runner_deleted')), 1)

    def job_for(self, runner, status, env_id=None):
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        from models.manual_scan import ManualScanJob
        if env_id is None:
            product = NativeProduct(name='contoso')
            self.db.session.add(product)
            self.db.session.flush()
            project = NativeProject(name='contoso-api', prod_type_id=product.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            self.db.session.add(env)
            self.db.session.flush()
            env_id = env.id
        job = ManualScanJob(environment_id=env_id, status=status, ref='main', commit_sha='a' * 40,
                            runner_id=runner.id)
        self.db.session.add(job)
        self.db.session.commit()
        return env_id

    # A failed audit write leaves no change: the decision and its row commit together.

    def failing_audit(self):
        return mock.patch('utils.audit.build_audit_entry', side_effect=RuntimeError('audit down'))

    def test_a_failed_audit_write_leaves_no_runner(self):
        from models.manual_scan import ScanRunner
        with self.failing_audit(), self.assertRaises(RuntimeError):
            self.make('ghost')
        self.db.session.rollback()
        self.assertEqual(self.db.session.query(ScanRunner).count(), 0)

    def test_a_failed_audit_write_leaves_an_update_undone(self):
        runner, _ = self.make('alpha', tags=['linux'])
        with self.failing_audit(), self.assertRaises(RuntimeError):
            self.registry.update_runner(runner, actor=self.actor, name='beta', paused=True)
        self.db.session.expire_all()
        self.assertEqual((runner.name, runner.paused), ('alpha', False))
        self.assertEqual(self.audit_rows('scan_runner_updated'), [])

    def test_a_failed_audit_write_leaves_the_old_token_valid(self):
        runner, old = self.make()
        old_hash = runner.token_hash
        with self.failing_audit(), self.assertRaises(RuntimeError):
            self.registry.reset_token(runner, actor=self.actor)
        self.db.session.expire_all()
        self.assertEqual(runner.token_hash, old_hash)
        self.assertIsNone(runner.token_rotated_at)
        self.assertEqual(self.registry.resolve_runner_token(old).id, runner.id)

    def test_a_failed_audit_write_leaves_the_runner_undeleted(self):
        runner, raw = self.make()
        with self.failing_audit(), self.assertRaises(RuntimeError):
            self.registry.delete_runner(runner, actor=self.actor)
        self.db.session.expire_all()
        self.assertIsNone(runner.deleted_at)
        self.assertEqual(self.registry.resolve_runner_token(raw).id, runner.id)


class NoScopeTest(RegistryBase):

    def test_the_table_has_no_product_or_project_column_nor_foreign_key(self):
        inspector = sa_inspect(self.db.engine)
        names = {c['name'] for c in inspector.get_columns('scan_runner')}
        self.assertEqual(names, {
            'id', 'name', 'token_hash', 'token_prefix', 'token_rotated_at', 'tag_list', 'run_untagged', 'paused',
            'executor', 'version', 'revision', 'contract', 'info', 'last_contact_at', 'last_contact_addr',
            'created_by_user_id', 'created_by_email', 'created_at', 'deleted_at'})
        for name in names:
            self.assertNotIn('product', name)
            self.assertNotIn('project', name)
            self.assertNotIn('scope', name)
        referred = {fk['referred_table'] for fk in inspector.get_foreign_keys('scan_runner')}
        self.assertEqual(referred, {'dashboard_user'})


if __name__ == '__main__':
    unittest.main()
