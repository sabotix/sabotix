"""MS-PUBLIC-01 follow-up: a runner image older than the checkout's `--anonymous` flag.

An older image's argument parser refuses the flag and its checkout step ends with exit code 2. When the job froze a clone
without a token (`clone_anonymous`) the failure carries one fixed sentence that names the likely cause and what to do;
a job cloned with a token, another exit code and another step keep the sentences they had. The dead letter of such a job
says the same sentence instead of blaming the repository.
"""
from models import db
from models.manual_scan import ManualScanTask
from services import manual_scan_service as ms
from services import scan_diagnostics_service as diagnostics
from tests.test_ms_public_01_dispatch import _Base
from utils.errors import LocalizedError

OLD_RUNNER = diagnostics.ANONYMOUS_CLONE_RUNNER_TOO_OLD


def _msgids(errors):
    return [error.msgid for error in errors]


class OldRunnerSentenceTestCase(_Base):

    def token_job(self):
        job = self.enqueue(environment=self.new_environment('https://gitlab.example.com/secops/x'))
        self.assertFalse(ms.clone_is_anonymous(job))
        return job

    def test_the_sentence_appears_for_an_anonymous_clone_and_checkout_exit_2(self):
        job = self.anonymous_job()
        failure = diagnostics.ContainerFailure('checkout', exit_code=2, reason='Error')
        errors = failure.sentences(job)
        self.assertEqual(_msgids(errors), [OLD_RUNNER])
        self.assertEqual(errors[0].params, {'host': 'github.com'})
        self.assertIn('usually a scan runner image older than this version', str(errors[0]))
        self.assertIn('github.com', str(errors[0]))
        self.assertIn('Integrations › Connections', str(errors[0]))

    def test_the_sentence_does_not_appear_for_a_token_clone(self):
        failure = diagnostics.ContainerFailure('checkout', exit_code=2, reason='Error')
        self.assertNotIn(OLD_RUNNER, _msgids(failure.sentences(self.token_job())))

    def test_the_sentence_does_not_appear_for_another_exit_code(self):
        job = self.anonymous_job()
        for code in (1, 3, 128, 137):
            failure = diagnostics.ContainerFailure('checkout', exit_code=code, reason='Error')
            self.assertNotIn(OLD_RUNNER, _msgids(failure.sentences(job)), code)

    def test_the_sentence_does_not_appear_for_another_step_or_a_container_that_did_not_start(self):
        job = self.anonymous_job()
        for name in ('uploader', 'scanner-trivy', 'build-sandbox'):
            failure = diagnostics.ContainerFailure(name, exit_code=2, reason='Error')
            self.assertNotIn(OLD_RUNNER, _msgids(failure.sentences(job)), name)
        waiting = diagnostics.ContainerFailure('checkout', reason='ImagePullBackOff', waiting=True)
        self.assertNotIn(OLD_RUNNER, _msgids(waiting.sentences(job)))

    def test_a_runner_job_names_it_on_the_job_and_on_each_task(self):
        job = self.anonymous_job()
        job.stage_timeline = {'checkout': {'started_at': '2026-12-22T10:00:00+00:00',
                                           'finished_at': '2026-12-22T10:00:01+00:00', 'exit_code': 2,
                                           'reason': 'Error'}}
        db.session.commit()
        diagnosis = diagnostics.diagnose_runner_failure(job)
        self.assertIn(OLD_RUNNER, _msgids(diagnosis.job_errors()))
        for task in job.tasks:
            self.assertIn(OLD_RUNNER, _msgids(diagnosis.task_errors(task)))

    def test_a_runner_job_with_a_token_clone_does_not_name_it(self):
        job = self.token_job()
        job.stage_timeline = {'checkout': {'started_at': '2026-12-22T10:00:00+00:00',
                                           'finished_at': '2026-12-22T10:00:01+00:00', 'exit_code': 2,
                                           'reason': 'Error'}}
        db.session.commit()
        diagnosis = diagnostics.diagnose_runner_failure(job)
        self.assertNotIn(OLD_RUNNER, _msgids(diagnosis.job_errors()))

    def failed(self, job, *extra):
        job.status = ms.FAILED
        for task in job.tasks:
            task.status = ManualScanTask.STATUS_FAILED
            ms.set_error(task, [LocalizedError(diagnostics.SCAN_ENDED_BEFORE_SCANNER, scanner=task.scanner,
                                               container='checkout'), *extra])
        db.session.commit()
        return job

    def test_the_dead_letter_says_the_same_sentence_and_is_not_retried(self):
        job = self.failed(self.anonymous_job(), LocalizedError(OLD_RUNNER, host='github.com'))
        self.assertTrue(ms.dead_letter_refused_login(db.session, job, now=ms._now()))
        db.session.commit()
        job = self.fresh(job.id)
        self.assertEqual(job.status, ms.DEAD_LETTER)
        self.assertIn('usually a scan runner image older than this version', job.error)
        self.assertNotIn('it is private, was removed', job.error)

    def test_the_dead_letter_of_another_checkout_failure_keeps_its_sentence(self):
        job = self.failed(self.anonymous_job())
        self.assertTrue(ms.dead_letter_refused_login(db.session, job, now=ms._now()))
        db.session.commit()
        self.assertEqual(self.fresh(job.id).error, 'The repository could not be cloned without a token: it is private, '
                                                   'was removed or renamed, or the host did not answer. The scan was '
                                                   'not retried.')
