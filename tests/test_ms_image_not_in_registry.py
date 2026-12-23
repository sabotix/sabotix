"""MS-IMAGE-NOT-FOUND (RUNNER-01 cluster acceptance, job 54): a Trivy Image scan of an image the registry does not have.

Before: the task read "Trivy failed (exit code 1): ... its vulnerability database could not be downloaded ... The registry
did not serve the image: it needs a credential ...", and both attempts were spent on the same missing image. Now the
dashboard (no runner change: the runner already reports exit code 1 and the redacted last output) reads
`MANIFEST_UNKNOWN` / `NAME_UNKNOWN` as "the registry has no such image", says so in one fixed sentence with the host of
the scan definition's image, and ends the job in dead letter at once (`ms.dead_letter_refused_login`).

Pinned here:

- the sentences: a missing tag, a missing repository and a missing digest give the not-found sentence alone (no database
  sentence, no registry text, no host from the output);
- the other failures keep what they had: a wrong password (UNAUTHORIZED), a refused access (DENIED, 403), a database
  failure, an unreachable registry, a TLS error, a signal, another scanner;
- the database: the callback's failed task dead-letters its job at once with the reasons and one attempt spent; the other
  failures leave the job `failed` with a retry available, and the sweep dispatches it again.
"""
import hashlib
from datetime import timedelta
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from models import db  # noqa: E402
from models.manual_scan import ManualScanJob, ManualScanTask  # noqa: E402
from services import manual_scan_service as ms  # noqa: E402
from services import scan_diagnostics_service as diag  # noqa: E402
from services import scan_runner_service as scan_runner  # noqa: E402
from tests.manual_scan_test_utils import FakeK8sTransport, ManualScanTestBase  # noqa: E402

HOST = 'registry.k44-images.test'
DIGEST = 'sha256:' + 'c' * 64
IMAGE = f'{HOST}/k44/f7-missing@{DIGEST}'
NOT_FOUND = (f'The image or its tag was not found in the registry {HOST}, or the registry login in use cannot see it. '
             'Check the image address in the scan definition.')
NO_RETRY = ('This scan was not retried: the same image would be missing again. Correct the image address or the '
            'registry login, then run the scan again.')
REFUSAL = ('The registry did not serve the image: it needs a credential this installation does not have for '
           f'{HOST}, or refused the one it has. Add or check the registry under Package Registries.')
DB_SENTENCE = 'most often because its vulnerability database could not be downloaded or read'

# The tail of a failed `trivy image` run as the runner keeps it (the last 300 characters): job 54's shape, then the
# other registries' wording of the same fact.
MISSING = [
    # a missing digest (job 54) and a missing tag, from a registry that answers with the distribution error code
    f'* podman error: no such image * remote error: GET https://{HOST}/v2/k44/f7-missing/manifests/{DIGEST}: '
    'MANIFEST_UNKNOWN: manifest unknown; map[]',
    f'* remote error: GET https://{HOST}/v2/k44/f7-missing/manifests/v9: MANIFEST_UNKNOWN: manifest unknown',
    # a missing repository
    f'* remote error: GET https://{HOST}/v2/k44/nope/manifests/v1: NAME_UNKNOWN: repository name not known to registry',
    # the registries that print a human text
    'remote error: name unknown: The repository with name k44/nope does not exist in the registry',
    'remote error: manifest unknown',
]
# failures that are not this one and keep their sentence and their retry
OTHER = [
    ('wrong password', f'remote error: GET https://{HOST}/v2/k44/valkey/manifests/{DIGEST}: UNAUTHORIZED: '
                       'authentication required'),
    ('denied', f'remote error: GET https://{HOST}/v2/k44/valkey/manifests/{DIGEST}: DENIED: requested access to the '
              'resource is denied'),
    ('forbidden', f'GET https://{HOST}/v2/k44/valkey/manifests/{DIGEST}: unexpected status code 403 Forbidden'),
    ('a refusal next to a not-found', 'UNAUTHORIZED: authentication required; MANIFEST_UNKNOWN: manifest unknown'),
    ('registry unreachable', f'remote error: Get "https://{HOST}/v2/": dial tcp 10.0.0.9:443: connect: connection refused'),
    ('TLS', f'remote error: Get "https://{HOST}/v2/": tls: failed to verify certificate: x509: certificate signed by '
            'unknown authority'),
    ('database', 'FATAL init error: DB error: failed to download vulnerability DB: OCI artifact error: GET '
                 'https://ghcr.io/v2/aquasecurity/trivy-db/manifests/2: MANIFEST_UNKNOWN: manifest unknown'),
    ('java database', 'failed to download java DB: GET https://mirror.example/v2/trivy-java-db/manifests/1: '
                      'MANIFEST_UNKNOWN: manifest unknown'),
    ('nothing to read', ''),
]


def _job(**snapshot):
    return SimpleNamespace(config_snapshot=dict({'image_target': IMAGE}, **snapshot), tasks=[])


def _task(scanner='Trivy Image'):
    return SimpleNamespace(scanner=scanner, image=None, image_digest=None,
                           scope_paths=[IMAGE] if scanner == 'Trivy Image' else [], error_i18n=None)


def _messages(errors):
    return [error.user_message() if hasattr(error, 'user_message') else str(error) for error in errors]


@pytest.mark.parametrize('output', MISSING)
def test_a_missing_image_gets_the_not_found_sentence_alone(output):
    messages = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert messages == [NOT_FOUND]
    # neither the database sentence nor the registry's own text reaches the person
    assert not any(DB_SENTENCE in message or 'MANIFEST' in message or 'manifests' in message for message in messages)


def test_the_sentence_names_the_host_of_the_definition_never_one_from_the_output():
    output = 'GET https://evil.example/v2/x/manifests/v1: MANIFEST_UNKNOWN: manifest unknown'
    messages = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert messages == [NOT_FOUND]
    assert not any('evil.example' in message for message in messages)
    error = diag.image_not_found(_job(), _task(), 1, output)
    assert error.i18n['msgid'] == diag.IMAGE_NOT_FOUND
    assert error.i18n['params'] == {'host': HOST}


@pytest.mark.parametrize('label, output', OTHER)
def test_every_other_failure_keeps_its_sentence(label, output):
    assert diag.image_not_found(_job(), _task(), 1, output) is None
    messages = _messages(diag.scanner_failure_errors(_job(), _task(), 1, output=output))
    assert NOT_FOUND not in messages
    assert any(DB_SENTENCE in message for message in messages), label        # the exit code's own sentence stays
    if label in ('wrong password', 'denied', 'forbidden', 'a refusal next to a not-found'):
        assert REFUSAL in messages


@pytest.mark.parametrize('scanner, code, output', [
    ('Trivy', 1, MISSING[0]),                                          # another scanner
    ('Trivy Image', 0, MISSING[0]),                                    # not a failure
    ('Trivy Image', None, MISSING[0]),
    ('Trivy Image', 137, MISSING[0]),                                  # a signal has its own sentence
    ('Trivy Image', 143, MISSING[0]),
    ('Trivy Image', 'x', MISSING[0]),
])
def test_nothing_else_gets_the_not_found_sentence(scanner, code, output):
    assert diag.image_not_found(_job(), _task(scanner), code, output) is None
    assert NOT_FOUND not in _messages(diag.scanner_failure_errors(_job(), _task(scanner), code, output=output))


def test_the_no_retry_errors_are_read_from_what_the_task_stored():
    stored = [{'msgid': diag.IMAGE_NOT_FOUND, 'params': {'host': HOST}}]
    job = SimpleNamespace(tasks=[SimpleNamespace(scanner='Trivy Image', error_i18n=stored)])
    assert _messages(diag.image_not_found_no_retry_errors(job)) == [NOT_FOUND, NO_RETRY]
    refusal = [{'msgid': diag.IMAGE_REGISTRY_REFUSAL, 'params': {'host': HOST}}]
    for tasks in ([SimpleNamespace(scanner='Trivy Image', error_i18n=refusal)],
                  [SimpleNamespace(scanner='Trivy Image', error_i18n=None)],
                  [SimpleNamespace(scanner='Trivy', error_i18n=stored)],
                  # A job that also has a task which failed for another reason keeps its retry.
                  [SimpleNamespace(scanner='Trivy Image', error_i18n=stored),
                   SimpleNamespace(scanner='Trivy', error_i18n=None)],
                  [SimpleNamespace(scanner='Trivy Image', error_i18n=stored),
                   SimpleNamespace(scanner='Trivy Image', error_i18n=refusal)],
                  []):
        assert diag.image_not_found_no_retry_errors(SimpleNamespace(tasks=tasks)) is None
    both = [SimpleNamespace(scanner='Trivy Image', error_i18n=stored)] * 2
    assert _messages(diag.image_not_found_no_retry_errors(SimpleNamespace(tasks=both))) == [NOT_FOUND, NO_RETRY]


# -- the database: the callback, the dead letter, the retry --------------------------------------------------------------

class ImageNotFoundJobTest(ManualScanTestBase):

    def setUp(self):
        super().setUp()
        self.enable_manual_scans(MANUAL_SCAN_SCANNERS='Trivy,Trivy Image', MANUAL_SCAN_IMAGE_SCAN_ENABLED='true')
        self.transport = FakeK8sTransport()
        self.k8s = self.k8s_client(self.transport)
        self.job = self.enqueue(scanners=['Trivy Image'], image_ref=IMAGE)
        self.assertEqual(self.job.max_attempts, 2)
        result = scan_runner.dispatch_job(db.session, self.job, k8s_client=self.k8s)
        self.assertTrue(result['dispatched'], result)
        self.job_id = self.job.id
        self.task_id = self.job.tasks[0].id
        self.token = self.transport.secret_data(f'mscan-callback-{self.job.id}-{self.job.attempt}')['token']

    def deliver(self, output, exit_code=1):
        task = db.session.get(ManualScanTask, self.task_id)
        payload = b''
        response = self.client.post(
            self.report_url(self.job_id, self.task_id),
            data=self.multipart(payload, attempt=task.attempt, report_kind=task.expected_report_kinds[0],
                                checksum_sha256=hashlib.sha256(payload).hexdigest(), exit_code=exit_code,
                                scanner_error=output),
            headers={'Authorization': f'Bearer {self.token}'}, content_type='multipart/form-data')
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        db.session.expire_all()
        return db.session.get(ManualScanJob, self.job_id), db.session.get(ManualScanTask, self.task_id)

    def test_a_missing_image_ends_the_job_at_once_with_one_attempt_spent(self):
        job, task = self.deliver(MISSING[0])
        self.assertEqual((job.status, job.attempt, task.status), (ms.DEAD_LETTER, 1, ManualScanTask.STATUS_FAILED))
        self.assertFalse(ms.retry_available(job))
        self.assertEqual(task.exit_code, 1)
        self.assertIn(NOT_FOUND, task.error)
        self.assertNotIn(DB_SENTENCE, task.error)
        self.assertNotIn('MANIFEST_UNKNOWN', task.error)
        self.assertEqual([item['msgid'] for item in job.error_i18n],
                         [diag.IMAGE_NOT_FOUND, diag.IMAGE_NOT_FOUND_NO_RETRY])
        self.assertIn(NO_RETRY, job.error)
        self.assertEqual(job.error_i18n[0]['params'], {'host': HOST})

    def test_the_sweep_sends_nothing_for_it_and_a_person_may_still_retry(self):
        job, _ = self.deliver(MISSING[0])
        self.assertEqual(job.status, ms.DEAD_LETTER)
        sent = scan_runner.dispatch_pending_jobs(db.session, k8s_client=self.k8s)
        self.assertEqual([item for item in sent if item.get('dispatched')], [])
        db.session.expire_all()
        self.assertEqual(db.session.get(ManualScanJob, self.job_id).attempt, 1)
        self.assertTrue(ms.reset_for_manual_retry(db.session, db.session.get(ManualScanJob, self.job_id)))

    def test_a_dispatch_of_a_failed_job_that_stored_the_sentence_ends_it_instead(self):
        """A job parked `failed` by a path that did not apply the rule (the state before this change) ends at dispatch."""
        job, task = self.deliver(MISSING[0])
        job.status, job.error, job.error_i18n, job.finished_at = ms.FAILED, None, None, None
        db.session.commit()
        result = scan_runner.dispatch_job(db.session, db.session.get(ManualScanJob, self.job_id),
                                          k8s_client=self.k8s)
        self.assertFalse(result['dispatched'])
        self.assertEqual(result['reason'], 'the image was not found in its registry; not retried')
        self.assertEqual(db.session.get(ManualScanJob, self.job_id).status, ms.DEAD_LETTER)

    def test_a_signal_is_not_a_missing_image(self):
        job, task = self.deliver(MISSING[0], exit_code=137)
        self.assertEqual(job.status, ms.FAILED)
        self.assertNotIn(NOT_FOUND, task.error)


def _other_failure_test(label, output):
    def test(self):
        job, task = self.deliver(output)
        self.assertEqual((job.status, job.attempt), (ms.FAILED, 1), label)
        self.assertTrue(ms.retry_available(job), label)
        self.assertNotIn(NOT_FOUND, task.error)
        self.assertIn(DB_SENTENCE, task.error)
        # The retry is sent once the first attempt's dispatch lease has run out (before that the sweep answers
        # "lease held by another worker").
        later = ms.as_utc(job.lease_expires_at) + timedelta(seconds=1) if job.lease_expires_at else None
        sent = scan_runner.dispatch_pending_jobs(db.session, k8s_client=self.k8s, now=later)
        self.assertTrue(any(item.get('dispatched') for item in sent), (label, sent))
    return test


# one test (one schema) per failure that is not a missing image: the job stays `failed` and the sweep sends attempt 2
for _label, _output in OTHER:
    setattr(ImageNotFoundJobTest, 'test_other_failure_keeps_its_retry_' + _label.replace(' ', '_').replace('-', '_'),
            _other_failure_test(_label, _output))
