"""PROD-05 (K18 b): an installation without a valid licence opens only the licence page.

Plan: section 8.3 of internal plan PROD-02, internal plan PROD-05.

**All of it is behind `SECOPS_LICENCE_REQUIRED`.** With the flag unset `locked()` answers None on its first line,
the request hook returns on its first line, and a scheduled job runs as it always did: no query, no cache read, no
change to any response. The flag is the customer chart's; our own installation does not set it.

When it applies, the installation is **locked** when all three hold:
1. the deployment requires a licence (`licence_service.licence_required()`),
2. the application trusts at least one licence key (`LICENCE_KEYS` is not empty; otherwise no licence can ever be
   installed and the gate would lock everyone out for good: it stays open and says so in the log, once per process),
3. the licence state is not `active` (`not_installed`, `expired`, `not_yet_valid`, `invalid`, `inactive`).

What a locked installation does:
- **Pages.** One `before_request` hook (`enforce`), default deny: only the endpoints in `EXEMPT_ENDPOINTS` and the
  blueprints in `EXEMPT_BLUEPRINTS` pass. A signed-in person is sent to the licence page (their `next` kept through
  `safe_local_path`); a person who is not signed in goes to the sign-in page; there the page tells an administrator
  how to install a licence and everyone else to ask one.
- **Machines.** `/api/*` answers a JSON `403` (`licence_not_valid`, with the state and a fixed sentence; not the
  licence's kind). Nothing is queued, nothing is half written.
- **The manual scan callback** (`CHECKED_BY_VIEW`) is let through to its view, which checks the runner's job-scoped
  credential first and only then asks `locked()`: a delivery with a valid credential ends its job as `dead_letter` (the
  report is not kept) and gets the same JSON `403`; one without gets the view's own `401`, as on an open installation
  (plan section 8.3, PROD-05 review L1). A licence that cannot be read is still the `503` here, before the view.
- **The webhook intake** answers the same `404` as every other closed hook (INTG-09: an unauthenticated caller cannot
  tell a locked installation, a switched-off intake and a wrong address apart), also when the licence cannot be read.
  Nothing is queued and no rejection is counted: the answer comes before the view.
- **The scheduler.** `gated_job` wraps every job `app.py` registers: a locked installation returns before the job
  takes its claim, so the day's slot is not used up and the job runs the same day once a licence is installed. The
  jobs in `LICENCE_EXEMPT_JOBS` run locked too. The intel chain is one of them for its first step only: the feed
  asks for a renewed licence first, so a renewal arrives by itself (`intel_chain_service`).
- **A licence that cannot be read** is not "no licence": the answer is `503` with a generic page or body, the log
  gets an ERROR, and nothing opens (`UNREADABLE`).
"""
import logging
from functools import wraps

from services import licence_keys, licence_service

logger = logging.getLogger(__name__)

#: Endpoints that pass a locked installation: static files and the probes, the logo and favicon (the sign-in page draws
#: them), the one place a licence is installed from outside the licence page (the old Vuln Intelligence form) and the
#: language switch the licence page offers.
EXEMPT_ENDPOINTS = frozenset({
    'static', 'health', 'ready', 'branding.get_logo', 'branding.get_favicon',
    'config.upload_licence', 'preferences.set_locale',
})
#: Blueprints that pass: the sign-in (an administrator must be able to sign in to install a licence; the identity is
#: still only Keycloak's) and the licence page itself.
EXEMPT_BLUEPRINTS = frozenset({'auth', 'licence'})

#: Machine endpoints that are not under /api/ but answer a machine, not a person.
MACHINE_ENDPOINTS = frozenset({'integration_webhooks.receive'})
#: Machine endpoints whose every closed path answers one 404 (INTG-09, "Tracker polling and webhooks"): while locked,
#: or when the licence cannot be read, they answer that same 404, never the licence 403 or 503 (PROD-05 review M1).
CLOSED_AS_NOT_FOUND = frozenset({'integration_webhooks.receive'})
#: Path prefixes whose requests are machines' (the REST APIs, the manual scan callback).
MACHINE_PREFIXES = ('/api/',)
#: Machine endpoints that ask `locked()` themselves, after their own credential check, because a locked answer changes
#: state they own (PROD-05 review L1): the manual scan callback ends its job as `dead_letter`. While locked the hook
#: lets them through; a licence that cannot be read is still answered here (503).
CHECKED_BY_VIEW = frozenset({'manual_scans.submit_report'})

#: Scheduler job ids (services/schedule.py TIMETABLE) that run while the installation is locked, and why. Every other
#: job is skipped before its claim. tests/test_prod_05_gate.py holds this to the timetable.
LICENCE_EXEMPT_JOBS = {
    'intel_chain_job': 'its first step asks the feed service for a renewed licence, so payment or a renewal reopens '
                       'the installation by itself; the other steps are skipped while locked '
                       '(intel_chain_service.run_intel_chain)',
    'manual_scan_reconcile_job': 'cleanup of running Jobs, Secrets and credentials: no orphan is left behind, '
                                 'locked or not',
    'scheduler_watchdog_job': 'the scheduler liveness tick',
    'login_probe_job': 'sign-in health: an administrator must still be able to sign in',
    'db_connection_watch_job': 'database connection headroom',
    'prune_snapshots_job': 'retention: deletes old snapshots and job runs, keeps the tables small',
    'scan_report_maintenance_job': 'retention of scan report files',
    'licence_lock_mail_job': 'the daily e-mail to the administrators while locked (PROD-05-C2): it has work only '
                             'while locked and returns before its claim otherwise '
                             '(licence_lock_mail_service.run_daily)',
}

#: The intel chain steps that run while locked (the others are skipped).
LICENCE_EXEMPT_CHAIN_STEPS = frozenset({'intel_feed_fetch'})

#: The reasons a locked answer names. `unreadable` is the 503.
UNREADABLE = 'unreadable'
_NO_KEYS_LOGGED = False


def _keys_present() -> bool:
    """Whether this version trusts any licence key. With none, no licence can be installed and the gate stays open."""
    global _NO_KEYS_LOGGED
    if licence_keys.LICENCE_KEYS:
        return True
    if not _NO_KEYS_LOGGED:
        _NO_KEYS_LOGGED = True
        logger.error('[LICENCE] SECOPS_LICENCE_REQUIRED is set but this version trusts no licence key, so no '
                     'licence can be installed; the licence gate stays open.')
    return False


def locked_state(state) -> bool:
    """Whether a `licence_status` state locks the installation: the deployment requires a licence, a key is trusted,
    and the state is not `active`."""
    return bool(state['required'] and _keys_present() and state['status'] != licence_service.ACTIVE)


def locked(session=None, *, now=None):
    """None when the installation is open; else the licence state (`licence_service.licence_status`) that locks it.

    Raises when the licence cannot be read: the caller answers 503 (`enforce`) or skips the job (`jobs_allowed`).
    """
    if not licence_service.licence_required():
        return None
    if not _keys_present():
        return None
    state = licence_service.licence_status(session, now=now)
    return None if state['status'] == licence_service.ACTIVE else state


def jobs_allowed(session=None) -> bool:
    """Whether scheduled jobs may run now: the installation is open. A licence that cannot be read closes them (the
    safe side) and is logged."""
    try:
        return locked(session) is None
    except Exception:
        logger.error('[LICENCE] the licence could not be read; scheduled jobs are held back', exc_info=True)
        return False


def gated_job(app, job_id, function):
    """`function` as the scheduler should call it: a locked installation returns before the job does anything, in
    particular before it takes its claim. `LICENCE_EXEMPT_JOBS` run as they are. With the flag unset this adds one
    environment read per run. The scheduler calls a job outside any app context, so the check makes its own on `app`
    and leaves the session as it found it for the job's context."""
    if job_id in LICENCE_EXEMPT_JOBS:
        return function

    @wraps(function)
    def wrapper(*args, **kwargs):
        from models import db
        if licence_service.licence_required():
            with app.app_context():
                try:
                    allowed = jobs_allowed(db.session)
                finally:
                    db.session.remove()
            if not allowed:
                logger.info('[LICENCE] job %s skipped: the installation has no valid licence', job_id)
                return None
        return function(*args, **kwargs)
    return wrapper


def chain_step_allowed(name) -> bool:
    """Whether an intel chain step runs now: always without the flag; locked, only `LICENCE_EXEMPT_CHAIN_STEPS`."""
    if name in LICENCE_EXEMPT_CHAIN_STEPS:
        return True
    return jobs_allowed()


# ---------------------------------------------------------------------------
# The request hook
# ---------------------------------------------------------------------------

def is_machine_request(request) -> bool:
    path = request.path or ''
    return path.startswith(MACHINE_PREFIXES) or request.endpoint in MACHINE_ENDPOINTS


def _is_exempt(request) -> bool:
    endpoint = request.endpoint
    if endpoint is None:
        return True                              # no such address: the ordinary 404, which says nothing
    if endpoint in EXEMPT_ENDPOINTS:
        return True
    return request.blueprint in EXEMPT_BLUEPRINTS


#: The fixed sentence per state a machine reads (never the licence's own words).
def _machine_message(status):
    from flask_babel import force_locale
    with force_locale('en'):
        from flask_babel import gettext
        return {
            licence_service.NOT_INSTALLED: gettext('This installation has no licence. Ask an administrator to install '
                                                   'one.'),
            licence_service.EXPIRED: gettext('The licence of this installation has expired. Ask an administrator to '
                                             'install a renewed one.'),
            licence_service.NOT_YET_VALID: gettext('The licence of this installation is not valid yet.'),
            licence_service.INVALID: gettext('The licence of this installation is not valid. Ask an administrator '
                                             'to install a new one.'),
            licence_service.INACTIVE: gettext('The licence of this installation is not active. Contact support.'),
        }.get(status, gettext('This installation has no valid licence.'))


def _clock_message():
    from flask_babel import force_locale
    with force_locale('en'):
        from flask_babel import gettext
        return gettext("The licence of this installation cannot be judged: the server's clock is behind the time of "
                       'its licence, its feed or its own earlier reading. Ask an administrator to correct the clock of '
                       'the server.')


def machine_body(state) -> dict:
    """The JSON body of a machine's 403: stable keys, a fixed sentence, nothing of the licence file. The state is named
    (a CI needs the reason); the licence's kind is not (Q6, the reviewer default): the caller may not be signed in. A
    clock that is behind (PROD-05-F) is told apart by its sentence only: `reason` stays the state.

    **Naming the state to a caller who has not authenticated is deliberate** (PROD-05 review I2): plan section 8.3 asks
    for the reason so a CI job can print why its upload was refused, and an API caller's token is checked only after the
    gate. What it gives away is that this installation is this product and its licence state, nothing of the licence
    itself. The webhook intake is different on purpose (`CLOSED_AS_NOT_FOUND`, review M1): INTG-09 promises that every
    closed hook answers the same 404, and a sender there is a third-party system that has no use for the reason, so it
    gets that 404 and nothing that tells a locked installation apart. Do not "fix" one to look like the other."""
    message = (_clock_message() if state['status'] == licence_service.INVALID
               and state.get('reason') == licence_service.CLOCK_ROLLBACK else _machine_message(state['status']))
    return {'error': 'licence_not_valid', 'reason': state['status'], 'message': message}


def enforce():
    """The `before_request` hook. Returns None to let the request through, else the response."""
    from flask import current_app, redirect, request, url_for
    from flask_login import current_user
    from models import db
    if not licence_service.licence_required():
        return None
    if _is_exempt(request):
        return None
    try:
        state = locked(db.session)
    except Exception:
        db.session.rollback()
        logger.error('[LICENCE] the licence could not be read; the request is refused', exc_info=True)
        if request.endpoint in CLOSED_AS_NOT_FOUND:
            return _closed_not_found()
        return unreadable_response(request)
    if state is None:
        return None
    if request.endpoint in CLOSED_AS_NOT_FOUND:
        return _closed_not_found()
    if request.endpoint in CHECKED_BY_VIEW:
        return None                              # the view checks its credential, then asks locked() (review L1)
    if is_machine_request(request):
        return machine_response(state)
    if not getattr(current_user, 'is_authenticated', False):
        return current_app.login_manager.unauthorized()
    from utils.safe_redirect import safe_local_path
    target = safe_local_path(request.full_path.rstrip('?')) if request.method == 'GET' else None
    return redirect(url_for('licence.page', next=target) if target else url_for('licence.page'))


def machine_response(state):
    """A machine's JSON 403 for a locked `state` (`machine_body`)."""
    from flask import jsonify
    response = jsonify(machine_body(state))
    response.status_code = 403
    return response


def _closed_not_found():
    """The webhook intake's own answer for a closed path (`routes/integration_webhooks._not_found`), byte for byte."""
    from routes.integration_webhooks import _not_found
    return _not_found()


def unreadable_response(request):
    """The 503 for a licence that cannot be read: a JSON body for a machine, a short page for a person."""
    from flask import jsonify
    if is_machine_request(request):
        response = jsonify({'error': 'licence_check_unavailable',
                            'message': 'The licence cannot be checked right now.'})
        response.status_code = 503
        return response
    return ('The licence cannot be checked right now. Try again in a moment.', 503,
            {'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store'})


def register(app):
    """Register the hook on `app`. Called once by `create_app`, after the blueprints."""
    app.before_request(enforce)
