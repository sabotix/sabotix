"""RUNNER-01 part 1.3: the pull runner's endpoints 1 to 3 (plan 4.1), under `/api/runner/v1/`.

* `POST /runners/verify` -- the runner checks its token and learns its name, tags, the contract range and feed mode.
* `POST /runners/reset_authentication_token` -- the runner replaces its own token (the old one stops at once).
* `POST /jobs/request` -- the runner asks for a job (`runner_lease_service.request_job`).
* `PUT /jobs/<id>` -- part 1.4: the state report (`runner_lease_service.update_job`, plan 4.4), the job token in the
  JSON body.
* `PATCH /jobs/<id>/trace?stage=<step>` -- part 1.4: one chunk of a step's log (`runner_lease_service.append_trace`,
  plan 4.5), the job token in the `JOB-TOKEN` header, the offsets in `Content-Range`, the body plain text.

Every path, header, status code and refusal word is in `services/runner_protocol.py`. No session and no CSRF token (the
blueprint is exempted in app.py, like the token APIs): every request is authorized by the runner token in its JSON
body (plan 4.1, as GitLab Runner's endpoints are); never in the URL. The token is neither logged nor echoed. The
client address is `request.remote_addr` only (SEC-03).

Answers: a fixed JSON body `{"error": "<code>"}` for every refusal (no exception text, SEC-07/SEC-10), and
`Cache-Control: no-store` on every answer (a job answer carries credentials, plan 9.7). Sizes (plan 4.11): a body over
`REQUEST_BODY_MAX_BYTES` is refused with 413 before it is parsed (`info` itself is at most 16 KiB,
`scan_runner_registry.sanitize_info`). Job requests are limited per runner (`REQUEST_JOB_LIMIT`, keyed by the runner id
once the token is resolved); a failed token check is counted per address by the shared authentication-failure guard
(SEC-12), and its 403 is the same whether the token is unknown, malformed or a deleted runner's.

The licence gate (plan 7.4 rule 8): the three endpoints are under `/api/`, so a locked installation answers each of
them with the gate's JSON 403 (`licence_not_valid`) before the view, as every token API, and an unreadable licence with
its 503; none of them is added to an exempt list. `request_job` asks `licence_gate.locked` again itself (204), for a
caller that reaches the service another way.
"""
import json
import logging

from flask import Blueprint, jsonify, make_response, request
from werkzeug.exceptions import RequestEntityTooLarge

from models import db
from services import manual_scan_service as ms
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from services.rate_limiter import limiter, record_and_check_auth_failure
from utils.audit import system_actor
from utils.errors import internal_error_response_class_only

logger = logging.getLogger(__name__)

runner_api_bp = Blueprint('runner_api', __name__, url_prefix=protocol.API_PREFIX)


def _answer(body, status, headers=None):
    response = make_response(jsonify(body) if body is not None else '', status)
    for name, value in (headers or {}).items():
        response.headers[name] = value
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Pragma'] = 'no-cache'
    return response


def _error(code, status, headers=None):
    return _answer({protocol.FIELD_ERROR: code}, status, headers)


def _internal_error(log_tag, exc):
    # Class only: the failing span may hold a credential (a token being resolved or reset, a job answer being built).
    db.session.rollback()
    response, status = internal_error_response_class_only(log_tag, exc, what='the runner request')
    response.headers['Cache-Control'] = 'no-store'
    return response, status


class _Refused(Exception):
    def __init__(self, response):
        super().__init__('refused')
        self.response = response


def _raw_body(limit):
    """The request body, at most `limit` bytes; `_Refused` with 413 otherwise (read no further than the limit)."""
    request.max_content_length = limit
    declared = request.content_length
    if declared is not None and declared > limit:
        raise _Refused(_error(protocol.ERROR_TOO_LARGE, protocol.STATUS_TOO_LARGE))
    try:
        raw = request.get_data(cache=True)
    except RequestEntityTooLarge:
        raise _Refused(_error(protocol.ERROR_TOO_LARGE, protocol.STATUS_TOO_LARGE)) from None
    if len(raw) > limit:
        raise _Refused(_error(protocol.ERROR_TOO_LARGE, protocol.STATUS_TOO_LARGE))
    return raw


def _body(limit=protocol.REQUEST_BODY_MAX_BYTES):
    """The JSON object of the request; `_Refused` with 413 (too large) or 400 (not a JSON object) otherwise."""
    raw = _raw_body(limit)
    try:
        body = json.loads(raw.decode('utf-8')) if raw else None
    except (UnicodeDecodeError, ValueError):
        body = None
    if not isinstance(body, dict):
        raise _Refused(_error(protocol.ERROR_INVALID_REQUEST, protocol.STATUS_BAD_REQUEST))
    return body


def _runner(body):
    """The runner the body's token belongs to; `_Refused` with 403 (429 after too many failures) otherwise."""
    token = body.get(protocol.FIELD_TOKEN)
    runner = registry.resolve_runner_token(token) if isinstance(token, str) else None
    if runner is None:
        allowed, _message = record_and_check_auth_failure(request.remote_addr)
        if not allowed:
            raise _Refused(_error(protocol.ERROR_TOO_MANY_FAILURES, protocol.STATUS_TOO_MANY))
        raise _Refused(_error(protocol.ERROR_FORBIDDEN, protocol.STATUS_FORBIDDEN))
    return runner


def _system_id(body):
    value = body.get(protocol.FIELD_SYSTEM_ID)
    if not lease.valid_system_id(value):
        raise _Refused(_error(protocol.ERROR_INVALID_SYSTEM_ID, protocol.STATUS_BAD_REQUEST))
    return value


def _info(body):
    info = body.get(protocol.FIELD_INFO)
    if info is None:
        return {}
    try:
        return registry.sanitize_info(info)
    except registry.RunnerValidationError:
        raise _Refused(_error(protocol.ERROR_INVALID_INFO, protocol.STATUS_BAD_REQUEST)) from None


def _contact(runner, info, system_id):
    """Record the contact. It commits, so it runs before (and outside) any lease transaction."""
    lease.record_contact(runner, info=info, system_id=system_id, remote_addr=request.remote_addr)


@runner_api_bp.route(protocol.PATH_VERIFY, methods=[protocol.METHOD_VERIFY])
def verify():
    try:
        body = _body()
        runner = _runner(body)
        system_id = _system_id(body)
        info = _info(body)
        _contact(runner, info, system_id)
        low, high = lease.contract_range()
        feed = lease.feed_mode_flag(ms.get_settings())
        payload = {protocol.VERIFY_ID: runner.id, protocol.VERIFY_NAME: runner.name,
                   protocol.VERIFY_TAG_LIST: list(runner.tag_list or []),
                   protocol.VERIFY_RUN_UNTAGGED: bool(runner.run_untagged), protocol.VERIFY_CONTRACT_MIN: low,
                   protocol.VERIFY_CONTRACT_MAX: high, protocol.VERIFY_FEED_MODE: feed == '1'}
    except _Refused as refused:
        return refused.response
    except Exception as exc:
        return _internal_error('RUNNER_VERIFY', exc)
    return _answer(payload, protocol.STATUS_OK, {protocol.HEADER_FEED_MODE: feed})


@runner_api_bp.route(protocol.PATH_RESET_TOKEN, methods=[protocol.METHOD_RESET_TOKEN])
def reset_authentication_token():
    try:
        body = _body()
        runner = _runner(body)
        raw_token = registry.reset_token(runner, actor=system_actor(lease.ACTOR_NAME))
    except _Refused as refused:
        return refused.response
    except registry.RunnerDeletedError:
        db.session.rollback()
        return _error(protocol.ERROR_FORBIDDEN, protocol.STATUS_FORBIDDEN)
    except Exception as exc:
        return _internal_error('RUNNER_TOKEN_RESET', exc)
    return _answer({protocol.RESET_TOKEN: raw_token}, protocol.STATUS_OK)


def _runner_key(runner):
    return lambda: f'runner-{runner.id}'


@runner_api_bp.route(protocol.PATH_REQUEST_JOB, methods=[protocol.METHOD_REQUEST_JOB])
def request_job():
    try:
        body = _body()
        runner = _runner(body)
        system_id = _system_id(body)
        info = _info(body)
    except _Refused as refused:
        return refused.response
    except Exception as exc:
        return _internal_error('RUNNER_JOB_REQUEST', exc)
    # Plan 4.11: per runner, once the token is known (a decorator would run first and key by address). Over the limit
    # Flask-Limiter answers 429.
    with limiter.shared_limit(protocol.REQUEST_JOB_LIMIT, scope='runner_job_request', key_func=_runner_key(runner)):
        pass
    try:
        _contact(runner, info, system_id)
        answer = lease.request_job(runner, info, system_id=system_id, remote_addr=request.remote_addr)
    except registry.RunnerValidationError:
        db.session.rollback()
        return _error(protocol.ERROR_INVALID_INFO, protocol.STATUS_BAD_REQUEST)
    except Exception as exc:
        return _internal_error('RUNNER_JOB_REQUEST', exc)
    if answer.status == protocol.STATUS_JOB:
        return _answer(answer.body, protocol.STATUS_JOB, answer.headers)
    if answer.status == protocol.STATUS_LEASE_RACE:
        return _error(protocol.ERROR_LEASE_RACE, protocol.STATUS_LEASE_RACE, answer.headers)
    return _answer(None, protocol.STATUS_NO_JOB, answer.headers)


# -- Part 1.4: the job calls (plan 4.4, 4.5) ----------------------------------------------------------------------------

def _job_refusal(refused):
    """The answer to a refused job call: the same 403 body for every token that does not hold the job (plan 9.5); an
    unknown token counts as an authentication failure of the address (429 past the shared limit). A refusal after the
    job was resolved carries the job's answer headers (plan 4.1)."""
    headers = lease.job_headers(refused.job) if refused.job is not None else None
    db.session.rollback()
    if refused.unknown_token:
        allowed, _message = record_and_check_auth_failure(request.remote_addr)
        if not allowed:
            return _error(protocol.ERROR_TOO_MANY_FAILURES, protocol.STATUS_TOO_MANY)
    return _error(refused.code, refused.status, headers)


@runner_api_bp.route(protocol.flask_rule(protocol.PATH_JOB), methods=[protocol.METHOD_UPDATE_JOB])
def update_job(job_id):
    try:
        body = _body(protocol.UPDATE_BODY_MAX_BYTES)
        answer = lease.update_job(db.session, job_id, body)
    except _Refused as refused:
        return refused.response
    except lease.JobCallRefused as refused:
        return _job_refusal(refused)
    except Exception as exc:
        return _internal_error('RUNNER_JOB_UPDATE', exc)
    return _answer(answer.body, answer.status, answer.headers)


@runner_api_bp.route(protocol.flask_rule(protocol.PATH_TRACE), methods=[protocol.METHOD_TRACE])
def append_trace(job_id):
    def read_data():
        try:
            return _raw_body(protocol.TRACE_PATCH_MAX_BYTES)
        except _Refused:
            raise lease.JobCallRefused(protocol.STATUS_TOO_LARGE, protocol.ERROR_TOO_LARGE) from None

    try:
        answer = lease.append_trace(db.session, job_id, request.headers.get(protocol.HEADER_JOB_TOKEN),
                                    stage=request.args.get(protocol.TRACE_STAGE_PARAM),
                                    content_range=request.headers.get(protocol.HEADER_CONTENT_RANGE),
                                    read_data=read_data)
    except lease.JobCallRefused as refused:
        return _job_refusal(refused)
    except Exception as exc:
        return _internal_error('RUNNER_JOB_TRACE', exc)
    return _answer(answer.body, answer.status, answer.headers)
