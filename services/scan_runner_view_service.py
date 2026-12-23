"""RUNNER-01 part 1.5: what the scan page says about the runner of a scan job (plan 0.2, 4.6, 5.2).

Three things, each a fixed sentence or a stored fact, never text a runner wrote:

- **held**: which runner took the job (its name; a runner an administrator deleted keeps its name and is marked) and when
  the job was handed to it (`ms.handed_over_at`, the lease). Runner names are the administrator's own words and are shown
  to everyone who can see the scan; the template escapes them.
- **waiting**: a queued job in `runner` mode and why it has not been taken, chosen from what the dashboard can know
  cheaply: one statement reads the runners that are not paused, and the job's own tags and scanners decide the rest
  with the routing rule of `runner_lease_service`. Then the moment the job stops waiting (its deadline).
- **failure**: the sentence of `runner_lease_service.RUNNER_FAILURE_SENTENCES` for the failure word the dashboard stored
  (`runner_failure_reason`), or the sentence for "failed, no word". The runner's own text is never read here.

A page of a job the direct path ran gets `None`: it renders as it did. The link to the Runners page is `admin` only (the
page answers 403 to everyone else) and the sentences name no runner.
"""
from flask_babel import gettext

from models.manual_scan import ScanRunner
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_diagnostics_service as diagnostics
from services import scan_job_plan
from services import scan_runner_registry as registry

#: The status words of the waiting reasons, for the template's `data-` attribute and the tests (not shown).
WAIT_NO_RUNNER_ONLINE = 'no_runner_online'
WAIT_NO_TAG = 'no_tag'
WAIT_NO_SCANNER = 'no_scanner'
WAIT_NO_SCANNER_DATA = 'no_scanner_data'
#: F9: the online runners that could take the job announce the data components they hold, and none holds every
#: component its scanners read (or, a `cache` runner, leaves a scanner out because it lacks that scanner's data).
WAIT_NO_DATA_COMPONENT = 'no_data_component'
WAIT_EXPECTED = 'expected'

#: The statuses in which a job waits for a runner to ask: queued, and failed with an attempt left (parked).
_WAITING_STATUSES = (ms.QUEUED, ms.FAILED)


def _held(session, job):
    """Which runner took the current attempt and when, or None for a job no runner took. One primary-key read at most
    (the identity map already holds the row once the page touched it)."""
    if not ms.runner_attempt(job):
        return None
    runner = session.get(ScanRunner, job.runner_id) if job.runner_id else None
    return {
        # A runner whose row is gone (the foreign key sets it to NULL) is shown as deleted, without a name.
        'name': runner.name if runner is not None else None,
        'deleted': runner is None or runner.deleted_at is not None,
        'handed_over_at': ms.handed_over_at(job),
    }


def _failure_sentence(job):
    """The fixed sentence for a runner job that ended on a failure the runner reported, or None."""
    if not ms.runner_attempt(job) or job.runner_state != protocol.STATE_FAILED or ms.runner_holds(job):
        return None
    stuck = diagnostics.runner_start_failure(job)
    if stuck is not None:
        return stuck.sentences(job)[0].user_message()
    sentence = lease.RUNNER_FAILURE_SENTENCES.get(job.runner_failure_reason) or lease.RUNNER_FAILED_UNSAID
    return gettext(sentence)


def _features(runner):
    found = (runner.info or {}).get('features') if isinstance(runner.info, dict) else None
    return found if isinstance(found, dict) else {}


def _carried(runner):
    return set(_features(runner).get('scanners') or {})


def _needs_volume(job, settings):
    try:
        return scan_job_plan.needs_scanner_data_volume(job, settings)
    except ms.ManualScanError:
        return True                    # a volume setting nobody can read is the strict side, as the lease reads it


def waiting_reason(session, job, settings):
    """`(word, sentence)` for a job waiting for a runner. One statement (the runners that are not deleted or paused); the
    job's tags and scanners come from its own rows, and the data-volume rule from its snapshot (the live setting only
    for a snapshot without the key). The first rule that fails, in the order a runner is chosen: online, tags, scanners,
    scanner data (the volume, then, F9, the data components a runner announces: `scan_job_plan.missing_data_components`,
    the lease's own rule). A `cache` runner that leaves a scanner out for want of its data gets the data sentence."""
    active = (session.query(ScanRunner)
              .filter(ScanRunner.deleted_at.is_(None), ScanRunner.paused.is_(False)).all())
    online = [runner for runner in active if registry.runner_status(runner) == registry.STATUS_ONLINE]
    if not online:
        return WAIT_NO_RUNNER_ONLINE, gettext('No scan runner is online. This scan waits until one connects.')
    tags = scan_job_plan.job_tags(job)
    if tags:
        tagged = [runner for runner in online if tags <= lease.effective_tags(runner, runner.info)]
        if not tagged:
            return WAIT_NO_TAG, gettext('No online scan runner carries the tag this scan needs: %(tags)s.',
                                        tags=', '.join(sorted(tags)))
    else:
        tagged = [runner for runner in online if runner.run_untagged]
        if not tagged:
            return WAIT_NO_TAG, gettext('No online scan runner takes untagged scans.')
    scanners = {task.scanner for task in job.tasks}
    equipped = [runner for runner in tagged if scanners <= _carried(runner)]
    if not equipped:
        fewest = min(tagged, key=lambda runner: (len(scanners - _carried(runner)), runner.id))
        absent = scanners - _carried(fewest)
        if all(scan_job_plan.runner_lacks_data_for(scanner, fewest.info) for scanner in absent):
            # A `cache` runner leaves out a scanner whose data it does not hold (not complete yet, or outside its
            # `data_scanners`): the scanner is there, its data is not.
            return WAIT_NO_DATA_COMPONENT, _no_data_sentence(absent)
        return WAIT_NO_SCANNER, gettext('No online scan runner has the scanner this scan needs: %(scanners)s.',
                                        scanners=', '.join(sorted(absent)))
    if _needs_volume(job, settings):
        equipped = [runner for runner in equipped if _features(runner).get('scanner_data') == 'volume']
        if not equipped:
            return WAIT_NO_SCANNER_DATA, gettext('This scan reads scanner data from a volume or the intel feed, and no '
                                                 'online scan runner reports access to it.')

    def missing(runner):
        return scan_job_plan.missing_data_components(job, runner.info, settings)

    if not [runner for runner in equipped if not missing(runner)]:
        fewest = min(equipped, key=lambda runner: (len(missing(runner)), runner.id))
        lacking = missing(fewest)
        return WAIT_NO_DATA_COMPONENT, _no_data_sentence(
            scanner for scanner in scanners if lacking & set(protocol.SCANNER_DATA_COMPONENTS.get(scanner, ())))
    return WAIT_EXPECTED, gettext('A scan runner is expected to take this scan.')


def _no_data_sentence(scanners):
    return gettext('No online scan runner holds the scanner data this scan needs: %(scanners)s.',
                   scanners=', '.join(sorted(set(scanners))))


def _waiting(session, job, settings):
    if job.status not in _WAITING_STATUSES:
        return None
    if job.status == ms.FAILED and not ms.retry_available(job):
        return None
    if settings.dispatch_mode != ms.DISPATCH_MODE_RUNNER:
        return None
    word, sentence = waiting_reason(session, job, settings)
    return {'reason': word, 'sentence': sentence, 'deadline_at': job.deadline_at}


def runner_block(session, job, settings, *, is_admin):
    """What the scan page shows of the runner side of `job`, or None when there is nothing to show (a direct job, and a
    queued job in `direct` mode). Keys: `held` (`name`, `deleted`, `handed_over_at`) or None, `waiting` (`reason`,
    `sentence`, `deadline_at`) or None, `failure` (a sentence) or None, `runners_link` (the Runners page, administrators
    only). At most two statements: the held runner's row and the runners that wait could take the job."""
    held = _held(session, job)
    waiting = _waiting(session, job, settings)
    failure = _failure_sentence(job)
    if held is None and waiting is None and failure is None:
        return None
    return {'held': held, 'waiting': waiting, 'failure': failure, 'runners_link': bool(is_admin)}
