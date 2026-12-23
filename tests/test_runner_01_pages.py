"""RUNNER-01 part 1.2: Settings > Runners (`routes/scan_runners.py`, `templates/scan_runners/`).

Run with `vm_pytest.sh --guard-lite <wt> runner01-p12 tests/test_runner_01_pages.py -q -n 2`.

- only `admin` opens and writes the page: `sec_admin` and a plain user get 403 on every route, GET and POST, and no
  runner is made or changed by such a request; the Settings link is drawn for `admin` only;
- a new token is in exactly one response (the POST that made it), `Cache-Control: no-store`; the list, the form, the
  confirmation pages and the session's flashes never carry it, and only its hash is stored;
- the list is built with a number of SELECTs that does not grow with the number of runners;
- what a runner reported (version, platform, scanner names) is escaped, never marked safe;
- pause, resume, token reset and delete each write their audit row and change what the registry says; the delete
  confirmation names how many jobs the runner holds;
- a refused name or tag shows the registry's fixed sentence and creates nothing; an unexpected failure shows a fixed
  message with a reference and none of the exception's text;
- the Turkish page shows Turkish.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')

from tests import pg_support, sql_counter

TOKEN = re.compile(r'srt_[0-9a-f]{40}')
USERS = (('rp-admin', 'admin', 'en'), ('rp-admin-tr', 'admin', 'tr'), ('rp-secadmin', 'sec_admin', 'en'),
         ('rp-manager', 'manager', 'en'), ('rp-user', 'user', 'en'))


class RunnerPagesBase(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False, SESSION_PROTECTION=None)
        self.ctx = self.app.app_context()
        self.ctx.push()
        from models import NativeAppUser, User, db
        from services import scan_runner_registry as registry
        self.db = db
        self.registry = registry
        for uid, role, locale in USERS:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            user.locale = locale
            db.session.add(user)
            db.session.add(NativeAppUser(email=user.email, first_name=uid, last_name='', username=uid))
        db.session.commit()
        from utils.audit import human_actor
        self.actor = human_actor(db.session.get(User, 'rp-admin'))

    def tearDown(self):
        self.db.session.rollback()
        self.db.session.remove()
        self.ctx.pop()

    def client_as(self, uid):
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client

    def open(self, uid, method, path, **kwargs):
        # The locale is cached on `g`, which this test's app context shares with the requests it makes.
        from flask_babel import refresh
        refresh()
        response = getattr(self.client_as(uid), method)(path, **kwargs)
        self.db.session.remove()
        return response

    def get(self, path, uid='rp-admin'):
        return self.open(uid, 'get', path)

    def post(self, path, data=None, uid='rp-admin'):
        return self.open(uid, 'post', path, data=data or {})

    def make(self, name='build-box', **kwargs):
        runner, raw = self.registry.create_runner(name=name, actor=self.actor, **kwargs)
        runner_id = runner.id            # read while the session still holds the row (the commit expired it)
        self.db.session.remove()
        return runner_id, raw

    def runner(self, runner_id):
        from models.manual_scan import ScanRunner
        self.db.session.remove()
        return self.db.session.get(ScanRunner, runner_id)

    def audit(self, action):
        from sqlalchemy import text
        self.db.session.remove()
        rows = self.db.session.execute(text('SELECT user_id, target_type, target_id, detail FROM audit_log '
                                            'WHERE action = :a ORDER BY id'), {'a': action}).all()
        return [tuple(row) for row in rows]

    def runner_count(self):
        from models.manual_scan import ScanRunner
        self.db.session.remove()
        return self.db.session.query(ScanRunner).count()

    def hold_a_job(self, runner_id, status='running'):
        from models.manual_scan import ManualScanJob
        from models.native import NativeEnvironment, NativeProduct, NativeProject
        env = self.db.session.query(NativeEnvironment).filter_by(name='Tag Release').first()
        if env is None:
            product = NativeProduct(name='contoso')
            self.db.session.add(product)
            self.db.session.flush()
            project = NativeProject(name='contoso-api', prod_type_id=product.id)
            self.db.session.add(project)
            self.db.session.flush()
            env = NativeEnvironment(name='Tag Release', product_id=project.id)
            self.db.session.add(env)
            self.db.session.flush()
        self.db.session.add(ManualScanJob(environment_id=env.id, status=status, ref='main', commit_sha='a' * 40,
                                          runner_id=runner_id))
        self.db.session.commit()
        self.db.session.remove()


class AccessTest(RunnerPagesBase):

    def every_route(self, runner_id):
        base = '/config/runners'
        return [('get', f'{base}/'), ('get', f'{base}/new'), ('post', f'{base}/new'),
                ('get', f'{base}/{runner_id}/edit'), ('post', f'{base}/{runner_id}/edit'),
                ('post', f'{base}/{runner_id}/pause'), ('post', f'{base}/{runner_id}/resume'),
                ('get', f'{base}/{runner_id}/reset-token'), ('post', f'{base}/{runner_id}/reset-token'),
                ('get', f'{base}/{runner_id}/delete'), ('post', f'{base}/{runner_id}/delete')]

    def test_only_admin_opens_any_route_and_nobody_else_changes_anything(self):
        runner_id, raw = self.make(tags=['linux'])
        before = self.runner(runner_id).token_hash
        for uid in ('rp-secadmin', 'rp-manager', 'rp-user'):
            for method, path in self.every_route(runner_id):
                with self.subTest(user=uid, method=method, path=path):
                    data = {'name': 'taken over', 'tags': 'x', 'run_untagged': '1'}
                    response = self.open(uid, method, path, **({'data': data} if method == 'post' else {}))
                    self.assertEqual(response.status_code, 403)
                    self.assertNotIn(raw, response.get_data(as_text=True))
        row = self.runner(runner_id)
        self.assertEqual((row.name, row.token_hash, row.paused, row.deleted_at), ('build-box', before, False, None))
        self.assertEqual(self.runner_count(), 1)
        self.assertEqual(self.audit('scan_runner_updated'), [])

    def test_admin_opens_the_list_and_the_forms(self):
        runner_id, _raw = self.make()
        for path in ('/config/runners/', '/config/runners/new', f'/config/runners/{runner_id}/edit',
                     f'/config/runners/{runner_id}/reset-token', f'/config/runners/{runner_id}/delete'):
            with self.subTest(path=path):
                self.assertEqual(self.get(path).status_code, 200)

    def test_a_deleted_or_unknown_runner_is_not_found(self):
        runner_id, _raw = self.make()
        self.assertEqual(self.get('/config/runners/9999/edit').status_code, 404)
        self.assertEqual(self.post(f'/config/runners/{runner_id}/delete').status_code, 302)
        for method, path in (('get', f'/config/runners/{runner_id}/edit'), ('post', f'/config/runners/{runner_id}/pause'),
                             ('get', f'/config/runners/{runner_id}/delete')):
            with self.subTest(path=path):
                self.assertEqual(self.open('rp-admin', method, path).status_code, 404)

    def test_the_settings_link_is_drawn_for_admin_only(self):
        link = '/config/runners/'
        from flask import url_for
        with self.app.test_request_context():
            neutral = url_for('whats_new.page')
        self.assertIn(f'href="{link}', self.get(neutral).get_data(as_text=True))
        for uid in ('rp-secadmin', 'rp-manager', 'rp-user'):
            with self.subTest(user=uid):
                self.assertNotIn(f'href="{link}', self.get(neutral, uid=uid).get_data(as_text=True))


class TokenShownOnceTest(RunnerPagesBase):

    def test_create_shows_the_token_in_one_no_store_response_and_nowhere_else(self):
        from flask_babel import refresh
        client = self.client_as('rp-admin')
        refresh()
        response = client.post('/config/runners/new', data={'name': 'build-box', 'tags': 'linux, dast',
                                                            'run_untagged': '1'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        html = response.get_data(as_text=True)
        tokens = set(TOKEN.findall(html))
        self.assertEqual(len(tokens), 1)
        raw = tokens.pop()
        self.assertIn('data-token-issued', html)
        # Not in a redirect address, a cookie, a flash or the session.
        self.assertNotIn(raw, ' '.join(response.headers.getlist('Set-Cookie') + response.headers.getlist('Location')))
        with client.session_transaction() as sess:
            self.assertFalse(sess.get('_flashes'))
            self.assertNotIn(raw, repr(dict(sess)))
        from models.manual_scan import ScanRunner
        self.db.session.remove()
        row = self.db.session.query(ScanRunner).one()
        row_id = row.id
        self.assertEqual(row.tag_list, ['linux', 'dast'])
        self.assertTrue(row.run_untagged)
        self.assertEqual(row.token_hash, self.registry.hash_token(raw))
        self.assertEqual(row.token_prefix, raw[:12])
        self.assertEqual(self.registry.resolve_runner_token(raw).id, row_id)
        for path in ('/config/runners/', '/config/runners/new', f'/config/runners/{row_id}/edit',
                     f'/config/runners/{row_id}/reset-token', f'/config/runners/{row_id}/delete'):
            with self.subTest(path=path):
                later = self.get(path)
                self.assertNotIn(raw, later.get_data(as_text=True))
                self.assertNotIn('data-token-issued', later.get_data(as_text=True))
        created = self.audit('scan_runner_created')
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][0], 'rp-admin')
        self.assertNotIn(raw, created[0][3])
        self.assertIn(raw[:12], created[0][3])

    def test_a_reset_shows_the_new_token_once_and_the_old_one_stops_working(self):
        runner_id, old = self.make()
        confirm = self.get(f'/config/runners/{runner_id}/reset-token')
        self.assertEqual(confirm.status_code, 200)
        self.assertEqual(TOKEN.findall(confirm.get_data(as_text=True)), [])
        self.assertIn(old[:12], confirm.get_data(as_text=True))
        response = self.post(f'/config/runners/{runner_id}/reset-token')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        found = TOKEN.findall(response.get_data(as_text=True))
        self.assertEqual(len(set(found)), 1)
        new = found[0]
        self.assertNotEqual(new, old)
        self.assertIsNone(self.registry.resolve_runner_token(old))
        self.assertEqual(self.registry.resolve_runner_token(new).id, runner_id)
        rows = self.audit('scan_runner_token_reset')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 'rp-admin')
        self.assertNotIn(new, rows[0][3])
        self.assertNotIn(old, rows[0][3])
        self.assertNotIn(new, self.get('/config/runners/').get_data(as_text=True))

    def test_an_unexpected_failure_on_create_leaks_no_text_and_no_token(self):
        with mock.patch.object(self.registry, 'create_runner', side_effect=RuntimeError('db password hunter2')):
            response = self.post('/config/runners/new', {'name': 'build-box'})
        self.assertEqual(response.status_code, 302)
        page = self.get('/config/runners/').get_data(as_text=True)
        self.assertNotIn('hunter2', page)
        self.assertEqual(self.runner_count(), 0)
        self.assertEqual(TOKEN.findall(page), [])


class ListTest(RunnerPagesBase):

    def test_an_empty_list_says_what_a_runner_is(self):
        html = self.get('/config/runners/').get_data(as_text=True)
        self.assertIn('No runner yet', html)
        self.assertIn('pulls scan jobs from this dashboard', html)
        self.assertNotIn('data-runner-row', html)

    def test_the_list_shows_each_runner_with_status_in_words_and_the_jobs_in_its_hands(self):
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        online_id, _a = self.make('online-one', tags=['linux'], run_untagged=False)
        never_id, _b = self.make('never-one')
        paused_id, _c = self.make('paused-one')
        stale_id, _d = self.make('stale-one')
        self.hold_a_job(online_id)
        self.hold_a_job(online_id, status='queued')
        from models.manual_scan import ScanRunner
        self.db.session.query(ScanRunner).filter_by(id=online_id).update({'last_contact_at': now - timedelta(seconds=5)})
        self.db.session.query(ScanRunner).filter_by(id=stale_id).update({'last_contact_at': now - timedelta(days=30)})
        self.db.session.commit()
        self.registry.update_runner(self.runner(paused_id), actor=self.actor, paused=True)
        html = self.get('/config/runners/').get_data(as_text=True)
        rows = {int(i): chunk for i, chunk in re.findall(r'data-runner-row="(\d+)"(.*?)</tr>', html, re.S)}
        self.assertEqual(set(rows), {online_id, never_id, paused_id, stale_id})
        self.assertRegex(html, rf'data-runner-row="{online_id}" data-status="online"')
        self.assertRegex(html, rf'data-runner-row="{never_id}" data-status="never contacted"')
        self.assertRegex(html, rf'data-runner-row="{stale_id}" data-status="stale"')
        self.assertIn('Online', rows[online_id])
        self.assertIn('Never contacted', rows[never_id])
        self.assertIn('Stale', rows[stale_id])
        self.assertIn('Just now', rows[online_id])
        self.assertIn('Paused', rows[paused_id])
        self.assertNotIn('data-runner-paused', rows[never_id])
        self.assertRegex(rows[online_id], r'data-runner-held>1<')      # the queued job is not in its hands
        self.assertRegex(rows[never_id], r'data-runner-held>0<')
        self.assertIn('linux', rows[online_id])
        self.assertIn('Runs only jobs with its tags', rows[online_id])
        self.assertIn('rp-admin@example.com', rows[online_id])
        self.assertIn('Pause', rows[online_id])
        self.assertIn('Resume', rows[paused_id])

    def test_the_build_sandbox_tag_is_flagged_only_on_a_runner_that_ignores_it(self):
        from models.manual_scan import ScanRunner
        sentence = 'so the build-sandbox tag has no effect'
        ignored_id, _a = self.make('in-process-box', tags=['build-sandbox'])
        pod_id, _b = self.make('pod-box', tags=['build-sandbox'])
        silent_id, _c = self.make('silent-box', tags=['build-sandbox'])        # has not reported an executor yet
        plain_id, _d = self.make('plain-box', tags=['linux'])
        self.db.session.query(ScanRunner).filter_by(id=ignored_id).update({'executor': 'in-process'})
        self.db.session.query(ScanRunner).filter_by(id=plain_id).update({'executor': 'in-process'})
        self.db.session.query(ScanRunner).filter_by(id=pod_id).update({'executor': 'kubernetes'})
        self.db.session.commit()
        html = self.get('/config/runners/').get_data(as_text=True)
        rows = {int(i): chunk for i, chunk in re.findall(r'data-runner-row="(\d+)"(.*?)</tr>', html, re.S)}
        self.assertIn(sentence, rows[ignored_id])
        self.assertIn('data-runner-sandbox-warning', rows[ignored_id])
        for runner_id in (pod_id, silent_id, plain_id):
            self.assertNotIn(sentence, rows[runner_id])
            self.assertNotIn('data-runner-sandbox-warning', rows[runner_id])

    def test_the_form_names_the_two_tags_the_dashboard_understands(self):
        html = self.get('/config/runners/new').get_data(as_text=True)
        self.assertIn('data-runner-tags-meaning', html)
        meaning = html.split('data-runner-tags-meaning>', 1)[1].split('</div>', 1)[0]
        self.assertIn('"dast"', meaning)                     # a translated sentence: the template does not escape it
        self.assertIn('"build-sandbox"', meaning)

    def test_the_number_of_selects_does_not_grow_with_the_number_of_runners(self):
        for index in range(2):
            self.make(f'few-{index}', tags=['a'])
        self.get('/config/runners/')              # warm up what is cached across requests
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as few:
            self.assertEqual(self.get('/config/runners/').status_code, 200)
        for index in range(12):
            runner_id, _raw = self.make(f'many-{index}', tags=['a', 'b'])
            self.hold_a_job(runner_id)
        with sql_counter.statements(self.db.engine, kinds=('select', 'with')) as many:
            html = self.get('/config/runners/').get_data(as_text=True)
        self.assertEqual(html.count('data-runner-row='), 14)
        self.assertEqual(len(many), len(few), (len(few), len(many)))

    def test_what_a_runner_reported_is_escaped(self):
        runner_id, _raw = self.make('reporter')
        from models.manual_scan import ScanRunner
        self.db.session.query(ScanRunner).filter_by(id=runner_id).update({
            'version': '<script>alert(1)</script>', 'executor': 'in-process',
            'info': {'platform': '<img src=x onerror=alert(2)>', 'architecture': 'amd64',
                     'features': {'scanners': {'<b>trivy</b>': '<i>0.50</i>'}}}})
        self.db.session.commit()
        html = self.get('/config/runners/').get_data(as_text=True)
        for raw in ('<script>alert(1)</script>', '<img src=x', '<b>trivy</b>', '<i>0.50</i>'):
            self.assertNotIn(raw, html)
        self.assertIn('&lt;script&gt;alert(1)&lt;/script&gt;', html)
        self.assertIn('&lt;b&gt;trivy&lt;/b&gt;', html)

    def test_a_runner_name_is_escaped_in_the_list_and_in_a_flash(self):
        runner_id, _raw = self.make('<u>sneaky</u>')
        html = self.get('/config/runners/').get_data(as_text=True)
        self.assertNotIn('<u>sneaky</u>', html)
        self.assertIn('&lt;u&gt;sneaky&lt;/u&gt;', html)
        client = self.client_as('rp-admin')
        response = client.post(f'/config/runners/{runner_id}/pause', follow_redirects=True)
        self.assertNotIn('<u>sneaky</u>', response.get_data(as_text=True))


class ChangeTest(RunnerPagesBase):

    def test_pause_and_resume_change_the_runner_and_write_their_rows(self):
        runner_id, _raw = self.make()
        self.assertEqual(self.post(f'/config/runners/{runner_id}/pause').status_code, 302)
        self.assertTrue(self.runner(runner_id).paused)
        # A paused runner still resolves: it stays connected and takes no new job (plan 5.4).
        self.assertIn('data-runner-paused', self.get('/config/runners/').get_data(as_text=True))
        self.assertEqual(self.post(f'/config/runners/{runner_id}/resume').status_code, 302)
        self.assertFalse(self.runner(runner_id).paused)
        rows = self.audit('scan_runner_updated')
        self.assertEqual(len(rows), 2)
        self.assertEqual({row[0] for row in rows}, {'rp-admin'})
        self.assertIn('paused false -> true', rows[0][3])
        self.assertIn('paused true -> false', rows[1][3])

    def test_edit_changes_name_tags_and_run_untagged_with_one_audit_row(self):
        runner_id, _raw = self.make(tags=['linux'])
        response = self.post(f'/config/runners/{runner_id}/edit', {'name': 'renamed', 'tags': 'dast  build-sandbox'})
        self.assertEqual(response.status_code, 302)
        row = self.runner(runner_id)
        self.assertEqual((row.name, row.tag_list, row.run_untagged), ('renamed', ['dast', 'build-sandbox'], False))
        rows = self.audit('scan_runner_updated')
        self.assertEqual(len(rows), 1)
        self.assertIn('renamed', rows[0][3])

    def test_delete_confirmation_names_the_jobs_held_and_delete_writes_its_row(self):
        runner_id, raw = self.make()
        self.hold_a_job(runner_id, 'running')
        self.hold_a_job(runner_id, 'importing')
        self.hold_a_job(runner_id, 'succeeded')
        confirm = self.get(f'/config/runners/{runner_id}/delete').get_data(as_text=True)
        self.assertIn('data-held-jobs="2"', confirm)
        self.assertIn('This runner holds 2 jobs now.', confirm)
        self.assertIsNone(self.runner(runner_id).deleted_at)
        response = self.post(f'/config/runners/{runner_id}/delete')
        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(self.runner(runner_id).deleted_at)
        self.assertIsNone(self.registry.resolve_runner_token(raw))
        rows = self.audit('scan_runner_deleted')
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 'rp-admin')
        self.assertIn('2 job(s) in its hands', rows[0][3])
        self.assertNotIn('data-runner-row', self.get('/config/runners/').get_data(as_text=True))

    def test_a_failed_audit_write_leaves_the_runner_unchanged_and_shows_no_exception_text(self):
        from flask_babel import refresh
        runner_id, _raw = self.make()
        client = self.client_as('rp-admin')
        refresh()
        with mock.patch('utils.audit.build_audit_entry', side_effect=RuntimeError('audit down')):
            response = client.post(f'/config/runners/{runner_id}/pause', follow_redirects=True)
        html = response.get_data(as_text=True)
        self.assertNotIn('audit down', html)
        self.assertIn('could not be changed', html)
        self.assertFalse(self.runner(runner_id).paused)


class RefusalTest(RunnerPagesBase):

    def test_a_bad_name_shows_the_fixed_sentence_and_creates_nothing(self):
        response = self.post('/config/runners/new', {'name': '   ', 'tags': ''})
        self.assertEqual(response.status_code, 400)
        html = response.get_data(as_text=True)
        self.assertIn('The runner name is required.', html)
        self.assertEqual(TOKEN.findall(html), [])
        self.assertEqual(self.runner_count(), 0)
        self.assertEqual(self.audit('scan_runner_created'), [])

    def test_a_bad_tag_shows_the_fixed_sentence_keeps_the_input_and_creates_nothing(self):
        response = self.post('/config/runners/new', {'name': 'build-box', 'tags': 'Linux UPPER'})
        self.assertEqual(response.status_code, 400)
        html = response.get_data(as_text=True)
        self.assertIn('A tag is 1 to 32 characters', html)
        self.assertIn('value="build-box"', html)
        self.assertEqual(self.runner_count(), 0)

    def test_a_refused_edit_changes_nothing(self):
        runner_id, _raw = self.make(tags=['linux'])
        response = self.post(f'/config/runners/{runner_id}/edit', {'name': 'x' * 101, 'tags': 'linux'})
        self.assertEqual(response.status_code, 400)
        self.assertIn('The runner name is at most 100 characters.', response.get_data(as_text=True))
        self.assertEqual(self.runner(runner_id).name, 'build-box')
        self.assertEqual(self.audit('scan_runner_updated'), [])

    def test_too_many_tags_is_refused(self):
        tags = ' '.join(f't{i}' for i in range(21))
        response = self.post('/config/runners/new', {'name': 'build-box', 'tags': tags})
        self.assertEqual(response.status_code, 400)
        self.assertIn('A runner has at most 20 tags.', response.get_data(as_text=True))
        self.assertEqual(self.runner_count(), 0)

    def test_every_sentence_the_registry_can_raise_has_a_translation_entry(self):
        from routes.scan_runners import _REFUSALS
        samples = [lambda: self.registry.validate_name(5), lambda: self.registry.validate_name(' '),
                   lambda: self.registry.validate_name('x' * 101), lambda: self.registry.validate_name('a\x01'),
                   lambda: self.registry.validate_tags('a'), lambda: self.registry.validate_tags([1]),
                   lambda: self.registry.validate_tags(['Bad']),
                   lambda: self.registry.validate_tags([f't{i}' for i in range(21)])]
        for sample in samples:
            with self.assertRaises(self.registry.RunnerValidationError) as caught:
                sample()
            self.assertIn(str(caught.exception), _REFUSALS)
        self.assertIn('The runner is deleted.', _REFUSALS)
        self.assertIn('The runner is already deleted.', _REFUSALS)


class TurkishTest(RunnerPagesBase):

    def test_the_turkish_page_shows_turkish(self):
        html = self.get('/config/runners/', uid='rp-admin-tr').get_data(as_text=True)
        self.assertIn('Henüz runner yok', html)
        self.assertIn('Runner oluştur', html)
        self.assertNotIn('No runner yet', html)
        self.assertNotIn('Create a runner', html)

    def test_the_turkish_list_and_refusal_show_turkish(self):
        runner_id, _raw = self.make('kutu')
        html = self.get('/config/runners/', uid='rp-admin-tr').get_data(as_text=True)
        self.assertIn('Hiç bağlanmadı', html)
        self.assertIn('Son bağlantı', html)
        self.assertNotIn('Never contacted', html)
        response = self.post('/config/runners/new', {'name': ' '}, uid='rp-admin-tr')
        self.assertEqual(response.status_code, 400)
        self.assertIn('Runner adı gerekli.', response.get_data(as_text=True))
        self.assertNotIn('The runner name is required.', response.get_data(as_text=True))
        confirm = self.get(f'/config/runners/{runner_id}/delete', uid='rp-admin-tr').get_data(as_text=True)
        self.assertIn('Bu runner şu an 0 iş tutuyor.', confirm)


if __name__ == '__main__':
    unittest.main()
