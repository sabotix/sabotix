"""INTG-09 part E: a push or tag webhook starts a manual scan (plan §3.7; K39 a, K32 a).

- The repository in the event only *selects* among the Environments' own stored addresses: an Environment matches
  when its `source_code_management_uri` resolves (`manual_scan_service.resolve_scm_target`) to this connection and
  names that repository. Nothing in the body is fetched; the scan clones the Environment's own address.
- K39 a: a branch push scans the Environments whose last scanned ref is that branch, by name; a tag push scans the
  Environments whose last scanned ref was a tag, with the new tag. A deleted ref starts nothing.
- One active job per Environment: an Environment with an active job is skipped and counted, never queued twice.
- `MANUAL_SCAN_ENABLED` off, the installation switch off, the connection's switch off or its scan switch off: nothing
  is queued and nothing is asked of the source code host.
- At most WEBHOOK_SCANS_PER_HOUR scans per connection per hour, claimed with one atomic UPDATE (two dispatchers never
  pass the cap together); the same commit on the same Environment within ten minutes is skipped.
- The audit actor is the webhook (a system actor naming the connection), never a person.
- The scan switch on the Webhooks card: admin only, audited, with a sentence on what it does.
"""
import json
import threading
import unittest
from datetime import date, datetime, timedelta, timezone

from tests.intg09_webhook_support import GITLAB_SIGNING_TOKEN, PROJECT, WebhookCase, sign_gitlab
from tests.manual_scan_test_utils import ENABLED_SETTINGS, FakeGitLabService

SHA = 'b' * 40
ZERO = '0' * 40
REPO_URI = f'https://gitlab.example.com/{PROJECT}'


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def push_body(ref='refs/heads/main', *, project=PROJECT, project_id=77, after=SHA, **extra):
    doc = {'object_kind': 'tag_push' if ref.startswith('refs/tags/') else 'push', 'ref': ref, 'after': after,
           'project': {'id': project_id, 'path_with_namespace': project, **extra.pop('project_extra', {})}}
    doc.update(extra)
    return json.dumps(doc).encode('utf-8')


class _ScanTriggerCase(WebhookCase):

    def setUp(self):
        super().setUp()
        self.set_inbound(True)
        self.connection = self.gitlab_connection(name='Corp GitLab')
        self.connection.scm_enabled = True
        self.db.session.commit()
        self.secret, self.path = self.arm(self.connection, scan_trigger=True, signing_token=GITLAB_SIGNING_TOKEN)
        self.enable_manual_scans()
        self.scm = FakeGitLabService(sha=SHA)
        self._deliveries = 0
        self._project = None

    # -- fixtures --

    def enable_manual_scans(self, on=True):
        settings = self.app.config['SETTINGS_SERVICE']
        for key, value in ENABLED_SETTINGS.items():
            if key != 'GITLAB_URL':
                settings.set(key, value)
        settings.set('MANUAL_SCAN_ENABLED', 'true' if on else 'false')

    def project(self):
        from models.native import NativeProduct, NativeProject
        if self._project is None:
            portfolio = NativeProduct(name='intg09e portfolio')
            self.db.session.add(portfolio)
            self.db.session.flush()
            self._project = NativeProject(name='intg09e-project', prod_type_id=portfolio.id)
            self.db.session.add(self._project)
            self.db.session.commit()
        return self._project

    def environment(self, name, *, uri=REPO_URI, last_ref=None, status='active', repository_id=None):
        """An Environment of the project; `last_ref` is the ref of its newest successful import."""
        from models.native import NativeEnvironment, NativeScanTool, NativeTest, NativeTestImport
        env = NativeEnvironment(name=name, product_id=self.project().id, source_code_management_uri=uri,
                                status=status, scm_repository_id=repository_id)
        self.db.session.add(env)
        self.db.session.flush()
        if last_ref is not None:
            tool = self.db.session.query(NativeScanTool).filter_by(name='intg09e tool').first()
            if tool is None:
                tool = NativeScanTool(name='intg09e tool')
                self.db.session.add(tool)
                self.db.session.flush()
            test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today(),
                              branch_tag=last_ref)
            self.db.session.add(test)
            self.db.session.flush()
            self.db.session.add(NativeTestImport(test_id=test.id, status='ok'))
        self.db.session.commit()
        return env

    def deliver(self, body, *, event='Push Hook'):
        self._deliveries += 1
        headers = sign_gitlab(body, GITLAB_SIGNING_TOKEN, webhook_id=f'push-{self._deliveries}', event=event)
        response = self.post(self.path, body, headers)
        self.assertEqual(response.status_code, 202, response.get_data(as_text=True))
        self.assertEqual(response.get_json()['status'], 'queued')

    def dispatch(self, **kwargs):
        from services.integrations.webhooks.service import dispatch_webhook_events
        from services.job_health_service import JobOutcome
        outcome = JobOutcome()
        kwargs.setdefault('scm_client', self.scm)
        counts = dispatch_webhook_events(self.app, outcome=outcome, **kwargs)
        return counts, outcome

    def jobs(self, environment=None):
        from models.manual_scan import ManualScanJob
        self.db.session.expire_all()
        query = self.db.session.query(ManualScanJob)
        if environment is not None:
            query = query.filter_by(environment_id=environment.id)
        return query.order_by(ManualScanJob.id).all()

    def connection_now(self):
        return self.connection_row(self.connection.id)


class SelectionTest(_ScanTriggerCase):
    """K39 a: which Environments a branch or a tag push scans, and with which ref."""

    def setUp(self):
        super().setUp()
        self.on_main = self.environment('main env', last_ref='main')
        self.on_develop = self.environment('develop env', last_ref='develop')
        self.on_tag = self.environment('release env', last_ref='v1.2.0')
        self.never_scanned = self.environment('never scanned')

    def test_a_branch_push_scans_the_environments_on_that_branch_by_name(self):
        self.deliver(push_body('refs/heads/main'))
        counts, outcome = self.dispatch()
        (job,) = self.jobs()
        self.assertEqual((job.environment_id, job.ref, job.commit_sha), (self.on_main.id, 'main', SHA))
        self.assertEqual(self.scm.resolved, [(PROJECT, 'main')])
        self.assertEqual((counts['scans_started'], counts['scans_skipped']), (1, 0))
        self.assertEqual(outcome.succeeded, 1)
        self.assertEqual(self.hooks()[0].status, 'delivered')
        connection = self.connection_now()
        self.assertEqual(connection.webhook_last_outcome, 'processed')
        self.assertIn('1 scan started', connection.webhook_last_detail)

    def test_a_ref_written_in_full_matches_too(self):
        stored = self.environment('full ref env', last_ref='refs/heads/develop')
        self.deliver(push_body('refs/heads/develop'))
        self.dispatch()
        self.assertEqual(sorted(j.environment_id for j in self.jobs()), sorted([self.on_develop.id, stored.id]))
        self.assertEqual({j.ref for j in self.jobs()}, {'develop'})

    def test_a_tag_push_scans_the_environments_last_scanned_on_a_tag_with_the_new_tag(self):
        self.deliver(push_body('refs/tags/v1.3.0'), event='Tag Push Hook')
        counts, _outcome = self.dispatch()
        (job,) = self.jobs()
        self.assertEqual((job.environment_id, job.ref), (self.on_tag.id, 'v1.3.0'))
        self.assertEqual(self.scm.resolved, [(PROJECT, 'v1.3.0')])
        self.assertEqual(counts['scans_started'], 1)

    def test_a_push_to_another_branch_scans_nothing(self):
        self.deliver(push_body('refs/heads/feature/x'))
        counts, _outcome = self.dispatch()
        self.assertEqual((self.jobs(), self.scm.resolved), ([], []))
        self.assertEqual(counts['scans_started'], 0)
        connection = self.connection_now()
        self.assertEqual(connection.webhook_last_outcome, 'ignored')
        self.assertIn('no Environment', connection.webhook_last_detail)

    def test_a_deleted_branch_or_tag_scans_nothing(self):
        self.deliver(push_body('refs/heads/main', after=ZERO))
        self.deliver(push_body('refs/tags/v1.2.0', after=ZERO), event='Tag Push Hook')
        self.dispatch()
        self.assertEqual((self.jobs(), self.scm.resolved), ([], []))

    def test_an_archived_environment_is_not_scanned(self):
        archived = self.environment('archived env', last_ref='main', status='archived')
        self.deliver(push_body('refs/heads/main'))
        self.dispatch()
        self.assertNotIn(archived.id, [j.environment_id for j in self.jobs()])


class RepositoryTest(_ScanTriggerCase):
    """The event selects among the Environments' own addresses; it never names what is fetched."""

    def test_a_repository_that_is_not_on_the_connection_starts_nothing(self):
        self.environment('other host', uri='https://gitlab.other.example/grp/app', last_ref='main')
        self.environment('other repo', uri='https://gitlab.example.com/grp/other', last_ref='main')
        self.deliver(push_body('refs/heads/main', project='grp/unknown', project_id=4242))
        counts, _outcome = self.dispatch()
        self.assertEqual((self.jobs(), self.scm.resolved), ([], []))
        self.assertEqual(counts['scans_started'], 0)

    def test_an_address_in_the_event_is_never_fetched(self):
        env = self.environment('main env', last_ref='main')
        body = push_body('refs/heads/main', project_extra={
            'web_url': 'https://evil.example/grp/app', 'git_http_url': 'https://evil.example/grp/app.git',
            'git_ssh_url': 'git@evil.example:grp/app.git'},
            repository={'url': 'https://evil.example/grp/app.git', 'homepage': 'https://evil.example/grp/app'})
        self.deliver(body)
        self.dispatch()
        (job,) = self.jobs()
        self.assertEqual((job.environment_id, job.scm_host, job.scm_uri, job.scm_project_path),
                         (env.id, 'gitlab.example.com', REPO_URI, PROJECT))
        self.assertEqual(self.scm.resolved, [(PROJECT, 'main')])
        self.assertNotIn('evil', json.dumps(self.hooks()[0].payload_json))

    def test_the_repository_is_matched_by_its_id_after_a_rename(self):
        env = self.environment('renamed', uri='https://gitlab.example.com/grp/app', last_ref='main',
                               repository_id='77')
        self.deliver(push_body('refs/heads/main', project='grp/app-renamed', project_id=77))
        self.dispatch()
        (job,) = self.jobs()
        self.assertEqual((job.environment_id, job.scm_project_path), (env.id, PROJECT))

    def test_a_bitbucket_cloud_push_names_its_repository_and_refs(self):
        from services.integrations.webhooks import parse, scan_trigger
        from services.manual_scan_service import get_settings
        connection = self.bitbucket_cloud_connection()
        env = self.environment('bb env', uri='https://bitbucket.org/octo/app', last_ref='main')
        self.environment('bb other', uri='https://bitbucket.org/octo/other', last_ref='main')
        doc = {'repository': {'uuid': '{abc}', 'full_name': 'octo/app'},
               'push': {'changes': [
                   {'new': {'type': 'branch', 'name': 'main', 'target': {'hash': SHA}}},
                   {'new': {'type': 'tag', 'name': 'v2.0.0', 'target': {'hash': SHA}}},
                   {'new': None, 'old': {'type': 'branch', 'name': 'gone'}}]}}
        kind, _event, hint = parse.classify('bitbucket', {'X-Event-Key': 'repo:push'}, doc)
        self.assertEqual(kind, parse.KIND_PUSH)
        changes = scan_trigger.ref_changes(hint)
        self.assertEqual([(c.kind, c.name, c.deleted) for c in changes],
                         [('branch', 'main', False), ('tag', 'v2.0.0', False), ('branch', 'gone', True)])
        matched = scan_trigger.matching_environments(self.db.session, connection, hint, get_settings(self.app))
        self.assertEqual([e.id for e, _target in matched], [env.id])

    def test_a_bitbucket_data_center_push_names_its_refs(self):
        from services.integrations.webhooks import parse, scan_trigger
        doc = {'repository': {'id': 5, 'slug': 'app', 'project': {'key': 'SEC'}},
               'changes': [{'ref': {'id': 'refs/heads/main', 'displayId': 'main', 'type': 'BRANCH'},
                            'toHash': SHA, 'type': 'UPDATE'},
                           {'ref': {'id': 'refs/tags/v3', 'displayId': 'v3', 'type': 'TAG'},
                            'toHash': ZERO, 'type': 'DELETE'}]}
        _kind, _event, hint = parse.classify('bitbucket', {'X-Event-Key': 'repo:refs_changed'}, doc)
        self.assertIn('SEC/app', hint['repository_refs'])
        self.assertEqual([(c.kind, c.name, c.after, c.deleted) for c in scan_trigger.ref_changes(hint)],
                         [('branch', 'main', SHA, False), ('tag', 'v3', None, True)])

    def test_an_azure_devops_push_names_its_project_repository_and_every_ref(self):
        from services.integrations.webhooks import parse, scan_trigger
        doc = {'eventType': 'git.push', 'resource': {
            'repository': {'id': 'guid-1', 'name': 'app', 'project': {'name': 'Payments'},
                           'remoteUrl': 'https://evil.example/x'},
            'refUpdates': [{'name': 'refs/heads/main', 'newObjectId': SHA},
                           {'name': 'refs/tags/v1.0', 'newObjectId': SHA}]}}
        _kind, _event, hint = parse.classify('azure_devops', {}, doc)
        self.assertEqual(hint['repository_project'], 'Payments')
        self.assertNotIn('evil', json.dumps(hint))
        self.assertEqual([(c.kind, c.name) for c in scan_trigger.ref_changes(hint)],
                         [('branch', 'main'), ('tag', 'v1.0')])

    def test_a_github_create_event_is_left_to_the_push_event(self):
        from services.integrations.webhooks import scan_trigger
        hint = {'event': 'create', 'repository_refs': ['octo/app'], 'ref': 'refs/tags/v1', 'after': None}
        self.assertEqual(scan_trigger.ref_changes(hint), [])


class SkipTest(_ScanTriggerCase):

    def test_an_environment_with_an_active_job_is_skipped_and_counted(self):
        from services import manual_scan_scm_service as scm
        env = self.environment('busy env', last_ref='main')
        free = self.environment('free env', last_ref='main')
        first = scm.prepare_and_enqueue(self.db.session, env, ref='main', gitlab_service=self.scm)
        asked = list(self.scm.resolved)
        self.deliver(push_body('refs/heads/main'))
        counts, outcome = self.dispatch()
        self.assertEqual([j.id for j in self.jobs(env)], [first.id])
        self.assertEqual(len(self.jobs(free)), 1)
        self.assertEqual(self.scm.resolved, asked + [(PROJECT, 'main')], 'the busy Environment asks nothing')
        self.assertEqual((counts['scans_started'], counts['scans_skipped']), (1, 1))
        self.assertEqual((outcome.succeeded, outcome.skipped), (1, 1))
        self.assertIn('1 skipped', self.connection_now().webhook_last_detail)
        self.assertEqual(self.connection_now().webhook_hour_scans, 1, 'a skipped Environment spends no slot')

    def test_the_same_commit_within_ten_minutes_is_skipped(self):
        from models.manual_scan import ManualScanJob
        env = self.environment('main env', last_ref='main')
        self.db.session.add(ManualScanJob(environment_id=env.id, project_id=self.project().id, ref='main',
                                          commit_sha=SHA, status=ManualScanJob.STATUS_SUCCEEDED,
                                          queued_at=_now() - timedelta(minutes=3)))
        self.db.session.commit()
        self.deliver(push_body('refs/heads/main'))
        counts, _outcome = self.dispatch()
        self.assertEqual(len(self.jobs(env)), 1)
        self.assertEqual((counts['scans_started'], counts['scans_skipped'], self.scm.resolved), (0, 1, []))

    def test_manual_scans_off_queues_nothing_and_records_the_push_as_skipped(self):
        self.environment('main env', last_ref='main')
        self.enable_manual_scans(False)
        self.deliver(push_body('refs/heads/main'))
        counts, outcome = self.dispatch()
        self.assertEqual((self.jobs(), self.scm.resolved), ([], []))
        self.assertEqual(self.hooks()[0].status, 'delivered')
        connection = self.connection_now()
        self.assertEqual(connection.webhook_last_outcome, 'ignored')
        self.assertIn('skipped', connection.webhook_last_detail)
        self.assertIn('MANUAL_SCAN_ENABLED', connection.webhook_last_detail)
        self.assertEqual((counts['scans_started'], outcome.skipped), (0, 1))

    def test_every_gate_off_gives_no_scan(self):
        from models.native import NativeIntegrationConnection as C
        self.environment('main env', last_ref='main')
        gates = {
            'installation switch': lambda: self.set_inbound(False),
            'connection switch': lambda: self._set(webhook_enabled=False),
            'connection disabled': lambda: self._set(enabled=False),
            'scan switch': lambda: self._set(webhook_scan_trigger=False),
            'MANUAL_SCAN_ENABLED': lambda: self.enable_manual_scans(False),
        }
        for name, turn_off in gates.items():
            with self.subTest(gate=name):
                self.set_inbound(True)
                self.enable_manual_scans(True)
                self._set(webhook_enabled=True, enabled=True, webhook_scan_trigger=True)
                self.deliver(push_body('refs/heads/main'))
                turn_off()
                self.dispatch()
                self.assertEqual((self.jobs(), self.scm.resolved), ([], []))
                self.assertEqual({r.status for r in self.hooks()}, {'delivered'})
        self.assertEqual(self.db.session.query(C).get(self.connection.id).webhook_hour_scans, 0)

    def _set(self, **values):
        from models.native import NativeIntegrationConnection as C
        self.db.session.execute(self.db.update(C).where(C.id == self.connection.id).values(**values))
        self.db.session.commit()


class HourlyLimitTest(_ScanTriggerCase):

    def _hour(self, scans, started_at):
        from models.native import NativeIntegrationConnection as C
        self.db.session.execute(self.db.update(C).where(C.id == self.connection.id).values(
            webhook_hour_scans=scans, webhook_hour_started_at=started_at))
        self.db.session.commit()

    def test_the_twenty_first_scan_in_an_hour_is_skipped(self):
        from services.integrations.webhooks.scan_trigger import WEBHOOK_SCANS_PER_HOUR
        self.assertEqual(WEBHOOK_SCANS_PER_HOUR, 20)
        self.environment('first', last_ref='main')
        self.environment('second', last_ref='main')
        self._hour(19, _now().replace(minute=0, second=0, microsecond=0))
        self.deliver(push_body('refs/heads/main'))
        counts, _outcome = self.dispatch()
        self.assertEqual(len(self.jobs()), 1)
        self.assertEqual((counts['scans_started'], counts['scans_skipped']), (1, 1))
        self.assertEqual(self.connection_now().webhook_hour_scans, 20)
        self.assertIn('hourly limit', self.connection_now().webhook_last_detail)

    def test_a_new_hour_starts_from_zero(self):
        self.environment('first', last_ref='main')
        self._hour(20, _now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=1))
        self.deliver(push_body('refs/heads/main'))
        self.dispatch()
        self.assertEqual(len(self.jobs()), 1)
        connection = self.connection_now()
        self.assertEqual(connection.webhook_hour_scans, 1)
        self.assertEqual(connection.webhook_hour_started_at, _now().replace(minute=0, second=0, microsecond=0))

    def test_a_scan_that_is_refused_gives_its_slot_back(self):
        self.environment('first', last_ref='main')
        self.scm.resolvable = False
        self.deliver(push_body('refs/heads/main'))
        counts, _outcome = self.dispatch()
        self.assertEqual((self.jobs(), counts['scans_skipped']), ([], 1))
        self.assertEqual(self.connection_now().webhook_hour_scans, 0)

    def test_two_dispatchers_never_pass_the_cap_together(self):
        from services.integrations.webhooks import scan_trigger
        now = _now()
        self._hour(17, now.replace(minute=0, second=0, microsecond=0))
        barrier = threading.Barrier(2, timeout=10)
        granted, errors = [], []

        from sqlalchemy import text
        from sqlalchemy.orm import Session
        engine, app, connection_id = self.db.engine, self.app, self.connection.id

        def dispatcher():
            try:
                with app.app_context(), Session(engine) as session:
                    session.execute(text("SET statement_timeout = '10s'"))
                    session.commit()
                    barrier.wait()
                    for _ in range(3):
                        granted.append(scan_trigger.claim_hourly_scan(session, connection_id, now))
            except Exception as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=dispatcher) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(granted.count(True), 3)
        self.assertEqual(granted.count(False), 3)
        self.assertEqual(self.connection_now().webhook_hour_scans, 20)


class AuditTest(_ScanTriggerCase):

    def test_the_actor_is_the_webhook_not_a_person(self):
        self.environment('main env', last_ref='main')
        self.deliver(push_body('refs/heads/main'))
        self.dispatch()
        (job,) = self.jobs()
        self.assertEqual((job.requested_by_actor_type, job.requested_by_name, job.requested_by_id),
                         ('system', 'Webhook Corp GitLab', f'webhook:{self.connection.id}'))
        (entry,) = self.audits('webhook_scan_enqueued')
        self.assertEqual((entry.actor_type, entry.user_name, entry.user_id), ('system', 'Webhook Corp GitLab', None))
        self.assertEqual((entry.target_type, entry.target_id), ('manual_scan_job', str(job.id)))
        self.assertIn('push to main', entry.detail)


class SwitchTest(_ScanTriggerCase):

    def setUp(self):
        super().setUp()
        self._set_trigger(False)

    def _set_trigger(self, on):
        self.connection.webhook_scan_trigger = on
        self.db.session.commit()

    def url(self):
        return f'/config/integrations/{self.connection.id}/webhook/scan-trigger'

    def test_an_admin_turns_it_on_and_it_is_audited(self):
        response = self.admin_client().post(self.url(), data={'webhook_scan_trigger': '1'})
        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.connection_now().webhook_scan_trigger)
        (entry,) = self.audits('integration_webhook_scan_trigger_changed')
        self.assertIn('scan trigger on', entry.detail)
        self.assertEqual(entry.user_id, self.admin.id)
        response = self.admin_client().post(self.url(), data={})
        self.assertFalse(self.connection_now().webhook_scan_trigger)
        self.assertEqual(len(self.audits('integration_webhook_scan_trigger_changed')), 2)

    def test_other_roles_cannot_turn_it_on(self):
        from models import User
        for role in ('sec_admin', 'user'):
            with self.subTest(role=role):
                person = User(id=f'intg09e-{role}', name=role, email=f'{role}@example.com')
                person.role = role
                self.db.session.add(person)
                self.db.session.commit()
                self.client_for(person).post(self.url(), data={'webhook_scan_trigger': '1'})
                self.assertFalse(self.connection_now().webhook_scan_trigger)
        self.assertEqual(self.audits('integration_webhook_scan_trigger_changed'), [])

    def test_the_card_offers_the_switch_with_a_sentence_on_what_it_does(self):
        html = self.admin_client().get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
        start = html.index('data-webhook-scan-switch')
        card = html[start:html.index('</form>', start)]
        self.assertNotRegex(card, r'id="webhook-scan-trigger"[^>]*disabled')
        self.assertIn('A push to a branch scans the Environments last scanned on that branch', card)
        self.assertIn('20', card)

    def test_the_card_keeps_the_switch_disabled_while_the_installation_is_off(self):
        self.set_inbound(False)
        html = self.admin_client().get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
        start = html.index('id="webhooks"')
        card = html[start:html.index('data-github-app-setup', start)]
        self.assertRegex(card, r'id="webhook-scan-trigger"[^>]*disabled')

    def test_the_card_shows_the_last_scan_from_a_webhook(self):
        self._set_trigger(True)
        env = self.environment('main env', last_ref='main')
        self.deliver(push_body('refs/heads/main'))
        self.dispatch()
        html = self.admin_client().get(f'/config/integrations/{self.connection.id}/edit').get_data(as_text=True)
        start = html.index('data-webhook-last-scan')
        line = html[start:html.index('</div>', start)]
        self.assertIn(env.name, line)
        self.assertIn('main', line)
        self.assertIn('1 of 20 this hour', line)


if __name__ == '__main__':
    unittest.main()
