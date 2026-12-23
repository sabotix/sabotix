"""RUNNER-01 part 3.2 (plan 5.2, 5.3, 7.2): the runners a DAST scan could go to, read once per request.

`dast_scan_service.not_running_reason` (the gate) and `scan_readiness_service` (the `runner` and `zap_image` rows) both
need "which runners exist and which of them take a DAST scan". This module reads the `scan_runner` rows that are not
deleted in one statement and keeps them, for the rest of the request, as plain values (never ORM objects: a commit in
the middle of a request expires those and every later attribute read would be a statement of its own). Outside a
request (a schedule, a job, a script) nothing is kept: each caller reads afresh, so a change is always seen.

A runner **fits** a DAST scan when it is not paused, its effective tags (`runner_lease_service.effective_tags`, the one
rule of routing) hold `dast`, and the scanners it last reported hold ZAP. Whether it is online is not asked here: a
runner that fits but is offline makes a scan wait (the scan page says why), it does not make the definition unrunnable.
"""
from itertools import chain
from types import SimpleNamespace

from flask import has_request_context, request
from sqlalchemy import event
from sqlalchemy.orm import Session

from models import db
from models.manual_scan import ScanRunner
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_job_plan

ZAP = 'ZAP'
#: Where the request keeps what it read (on the request object, which ends with the request; a test's long-lived
#: application context cannot carry it into the next request).
_MEMO_ATTR = '_scan_runner_request_memo'
_FIELDS = ('id', 'name', 'tag_list', 'run_untagged', 'paused', 'executor', 'info', 'last_contact_at', 'created_at')


def _memo():
    return getattr(request, _MEMO_ATTR, None) if has_request_context() else None


def forget_request_memo():
    """Drop what this request read of the runners (a flush that touches a `ScanRunner` row does it by itself)."""
    if has_request_context() and getattr(request, _MEMO_ATTR, None) is not None:
        setattr(request, _MEMO_ATTR, None)


@event.listens_for(Session, 'after_flush')
def _forget_on_flush(session, flush_context):
    if not has_request_context() or getattr(request, _MEMO_ATTR, None) is None:
        return
    if any(isinstance(obj, ScanRunner) for obj in chain(session.new, session.dirty, session.deleted)):
        forget_request_memo()


def _snapshot(runner):
    values = {field: getattr(runner, field) for field in _FIELDS}
    values['tag_list'] = list(values['tag_list'] or [])
    values['deleted_at'] = None
    return SimpleNamespace(**values)


def runners(session=None):
    """The runners that are not deleted, as plain values with the attributes the routing helpers read (`id`, `name`,
    `tag_list`, `run_untagged`, `paused`, `executor`, `info`, `last_contact_at`, `created_at`). One statement per
    request, however many callers ask."""
    memo = _memo()
    if memo is not None:
        return memo
    rows = ((session if session is not None else db.session).query(ScanRunner)
            .filter(ScanRunner.deleted_at.is_(None)).order_by(ScanRunner.id).all())
    found = [_snapshot(row) for row in rows]
    if has_request_context():
        setattr(request, _MEMO_ATTR, found)
    return found


def features(runner):
    found = (runner.info or {}).get(protocol.INFO_FEATURES) if isinstance(runner.info, dict) else None
    return found if isinstance(found, dict) else {}


def reported_scanners(runner):
    found = features(runner).get(protocol.FEATURE_SCANNERS)
    return set(found) if isinstance(found, (dict, list, tuple)) else set()


def fits_dast(runner):
    """Not paused, carries `dast` as routing reads the tags, and reported ZAP."""
    return (not runner.paused
            and scan_job_plan.TAG_DAST in lease.effective_tags(runner, runner.info)
            and ZAP in reported_scanners(runner))


def dast_runners(session=None):
    return [runner for runner in runners(session) if fits_dast(runner)]


def executor_of(runner):
    return runner.executor or (runner.info or {}).get(protocol.INFO_EXECUTOR)


def needs_zap_image_setting(runner):
    """Only an `in-process` runner keeps the ZAP image in its own configuration (the Compose file pins it); any other
    executor (a runner that never said, too: the strict side) takes the image from the job answer, which comes from
    the dashboard setting. The same rule `scan_job_plan.build_plan` applies when it writes the answer (part 3.1)."""
    return not scan_job_plan.runner_keeps_zap_image(executor_of(runner))
