"""RUNNER-01 part 1.2: Settings > Runners, where an administrator creates and manages the scan runners of this
installation. Plan: internal plan RUNNER-01 (0.3, 3.1, 5.1, 5.3, 5.4, 5.5).

Thin: every rule (validation, token, status, audit row in the same commit) is `services/scan_runner_registry.py`'s.

- `GET /config/runners/` the list; `GET|POST /config/runners/new` the create form; `GET|POST /config/runners/<id>/edit`
  the name, tags and "run untagged jobs"; `POST /<id>/pause` and `/<id>/resume`; `GET|POST /<id>/reset-token` and
  `GET|POST /<id>/delete` (the GET is the confirmation page, the POST does it).
- Who: `admin` only. `sec_admin` and every other role get 403, reads included (plan 5.1, owner decision K1). There is
  no scope: every runner is the installation's, and no Product or Project page lists runners.
- A new or reset token is shown once, in the response of the POST that made it (`render_template`, never a redirect),
  with `Cache-Control: no-store`. It is not flashed, not in the session, not in a URL, not logged: the same shape as the
  API token page (`routes/config.py` `create_api_token_route`). A reload of that page asks the browser to send the POST
  again, which makes a different token; a plain GET of the address shows the confirmation or the form, never a token.
- A refusal is the registry's fixed sentence, translated here; an unexpected failure is a fixed message with a
  correlation reference (`utils/errors.py`), never the exception's text.
"""
from datetime import datetime, timezone
from functools import wraps

from flask import Blueprint, abort, flash, make_response, redirect, render_template, request, url_for
from flask_babel import gettext, lazy_gettext
from flask_login import current_user, login_required

from models import db
from models.manual_scan import ScanRunner
from services import runner_lease_service as lease
from services import runner_protocol as protocol
from services import scan_runner_registry as registry
from utils.audit import human_actor
from utils.cache_headers import no_store
from utils.errors import internal_error_flash, internal_error_flash_class_only
from utils.roles import ADMIN, role_of

scan_runners_bp = Blueprint('scan_runners', __name__, url_prefix='/config/runners')

#: The words of plan 5.3, as a person reads them, and one line of what each means (the badge's tooltip).
STATUS_LABELS = {
    registry.STATUS_ONLINE: lazy_gettext('Online'),
    registry.STATUS_OFFLINE: lazy_gettext('Offline'),
    registry.STATUS_STALE: lazy_gettext('Stale'),
    registry.STATUS_NEVER_CONTACTED: lazy_gettext('Never contacted'),
}
STATUS_HINTS = {
    registry.STATUS_ONLINE: lazy_gettext('It contacted the dashboard in the last minute.'),
    registry.STATUS_OFFLINE: lazy_gettext('No contact for more than a minute.'),
    registry.STATUS_STALE: lazy_gettext('No contact for more than 7 days.'),
    registry.STATUS_NEVER_CONTACTED: lazy_gettext('It has not contacted the dashboard yet.'),
}
#: The design-token colour of the badge's dot and its icon; the word is always shown, colour is never alone.
STATUS_DOTS = {
    registry.STATUS_ONLINE: 'var(--ok)',
    registry.STATUS_OFFLINE: 'var(--warning)',
    registry.STATUS_STALE: 'var(--sev-medium)',
    registry.STATUS_NEVER_CONTACTED: 'var(--ink-4)',
}
STATUS_ICONS = {
    registry.STATUS_ONLINE: 'circle-check',
    registry.STATUS_OFFLINE: 'circle-x',
    registry.STATUS_STALE: 'clock',
    registry.STATUS_NEVER_CONTACTED: 'circle-alert',
}

#: The registry's fixed sentences, and the translation of each, built where the refusal is shown (a lazy string must
#: not take parameters). A sentence that is not here (it should not happen) is shown as a generic refusal, never as the
#: exception's own text.
_REFUSALS = {
    'The runner name must be text.': lambda: gettext('The runner name must be text.'),
    'The runner name is required.': lambda: gettext('The runner name is required.'),
    f'The runner name is at most {registry.NAME_MAX_LENGTH} characters.':
        lambda: gettext('The runner name is at most %(num)s characters.', num=registry.NAME_MAX_LENGTH),
    'The runner name has a control character.': lambda: gettext('The runner name has a control character.'),
    'The tags must be a list.': lambda: gettext('The tags must be a list.'),
    'A tag must be text.': lambda: gettext('A tag must be text.'),
    'A tag is 1 to 32 characters: lowercase letters, digits, "_" and "-", starting with a letter or digit.':
        lambda: gettext('A tag is 1 to 32 characters: lowercase letters, digits, "_" and "-", starting with a letter '
                        'or digit.'),
    f'A runner has at most {registry.MAX_TAGS} tags.':
        lambda: gettext('A runner has at most %(num)s tags.', num=registry.MAX_TAGS),
    'The runner is deleted.': lambda: gettext('The runner is deleted.'),
    'The runner is already deleted.': lambda: gettext('The runner is already deleted.'),
}


def refusal_text(exc):
    """The translated sentence for a `RunnerValidationError`; the exception's text is only a lookup key."""
    translate = _REFUSALS.get(str(exc))
    return translate() if translate else gettext('The runner could not be saved.')


def admin_only(view):
    """403 for everyone but `admin` (reads and writes alike); the login check runs first."""
    @wraps(view)
    @login_required
    def guarded(*args, **kwargs):
        if role_of(current_user) != ADMIN:
            abort(403)
        return view(*args, **kwargs)
    return guarded


def _runner_or_404(runner_id):
    runner = db.session.get(ScanRunner, runner_id)
    if runner is None or runner.deleted_at is not None:
        abort(404)
    return runner


def _utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def parse_tags(raw):
    """The tags field as a list: separated by commas or white space; empty pieces are dropped."""
    return [piece for piece in (raw or '').replace(',', ' ').split() if piece]


def ago(moment, now):
    """`(unit, number)` for how long ago `moment` was (`('now', 0)` under a minute), or None when there is none."""
    if moment is None:
        return None
    seconds = max(0, int((now - moment).total_seconds()))
    if seconds < 60:
        return 'now', 0
    if seconds < 3600:
        return 'minute', seconds // 60
    if seconds < 86400:
        return 'hour', seconds // 3600
    return 'day', seconds // 86400


def _short(value, limit=60):
    return str(value)[:limit]


def reported(runner):
    """What the runner last said about itself, as short plain strings the template prints escaped.

    `info` is JSON a runner sent and the registry trimmed to known keys, but a row can hold anything, so each value is
    checked for its type and cut; nothing here is markup and the template never marks it safe.
    """
    info = runner.info if isinstance(runner.info, dict) else {}
    features = info.get('features') if isinstance(info.get('features'), dict) else {}
    scanners = features.get('scanners') if isinstance(features.get('scanners'), dict) else {}
    platform = ' / '.join(_short(info[key], 40) for key in ('platform', 'architecture')
                          if isinstance(info.get(key), str) and info.get(key))
    return {
        'executor': _short(runner.executor, 20) if runner.executor else '',
        'version': _short(runner.version, 40) if runner.version else '',
        'platform': platform,
        'scanners': [f'{_short(name, 40)} {_short(version, 40)}'.strip() for name, version in list(scanners.items())[:12]],
        'any': bool(runner.executor or runner.version or platform or scanners),
    }


#: The tag that means something only to a runner whose executor is `kubernetes` (plan 5.2, 7.3).
BUILD_SANDBOX_TAG = 'build-sandbox'


def build_sandbox_ignored(runner):
    """True when the runner carries the `build-sandbox` tag and routing ignores it: the runner reported the `in-process`
    executor (`runner_lease_service.effective_tags` drops the tag then). A runner that has not reported an executor yet
    gets no warning: the tag may well count once it does."""
    if runner.executor != protocol.EXECUTOR_IN_PROCESS or BUILD_SANDBOX_TAG not in (runner.tag_list or []):
        return False
    info = runner.info if isinstance(runner.info, dict) else {}
    info = dict(info, **{protocol.INFO_EXECUTOR: runner.executor})
    return BUILD_SANDBOX_TAG not in lease.effective_tags(runner, info)


def runner_row(runner, held, now):
    status = registry.runner_status(runner, now)
    return {
        'runner': runner,
        'held': held,
        'status': status,
        'status_label': STATUS_LABELS[status],
        'status_hint': STATUS_HINTS[status],
        'status_dot': STATUS_DOTS[status],
        'status_icon': STATUS_ICONS[status],
        'ago': ago(runner.last_contact_at, now),
        'reported': reported(runner),
        'sandbox_ignored': build_sandbox_ignored(runner),
    }


def _form_values(runner=None):
    if runner is None:
        return {'name': '', 'tags': '', 'run_untagged': True}
    return {'name': runner.name, 'tags': ' '.join(runner.tag_list or []), 'run_untagged': bool(runner.run_untagged)}


def _posted_values():
    return {'name': request.form.get('name', ''), 'tags': request.form.get('tags', ''),
            'run_untagged': request.form.get('run_untagged') == '1'}


def _render_form(runner, values, error=None, status=200):
    return render_template('scan_runners/form.html', runner=runner, values=values, error=error,
                           name_max=registry.NAME_MAX_LENGTH, max_tags=registry.MAX_TAGS), status


def _render_token(runner, raw_token, *, reset):
    """The one response that carries a token. `no-store` keeps it out of the browser cache and history."""
    return no_store(make_response(render_template('scan_runners/token_once.html', runner=runner, token=raw_token,
                                                  reset=reset)))


@scan_runners_bp.route('/')
@admin_only
def list_runners():
    now = _utcnow()
    rows = [runner_row(runner, held, now) for runner, held in registry.list_runners_with_held_jobs()]
    return render_template('scan_runners/list.html', rows=rows, now=now)


@scan_runners_bp.route('/new', methods=['GET', 'POST'])
@admin_only
def new_runner():
    if request.method == 'GET':
        return _render_form(None, _form_values())
    values = _posted_values()
    try:
        runner, raw_token = registry.create_runner(
            name=values['name'], tags=parse_tags(values['tags']), run_untagged=values['run_untagged'],
            actor=human_actor(current_user))
    except registry.RunnerValidationError as exc:
        db.session.rollback()
        return _render_form(None, values, error=refusal_text(exc), status=400)
    except Exception as exc:  # noqa: BLE001 -- the text of an unexpected error never reaches the page
        db.session.rollback()
        internal_error_flash_class_only('SCAN_RUNNER_CREATE', exc, gettext('The runner could not be created.'))
        return redirect(url_for('scan_runners.list_runners'))
    return _render_token(runner, raw_token, reset=False)


@scan_runners_bp.route('/<int:runner_id>/edit', methods=['GET', 'POST'])
@admin_only
def edit_runner(runner_id):
    runner = _runner_or_404(runner_id)
    if request.method == 'GET':
        return _render_form(runner, _form_values(runner))
    values = _posted_values()
    try:
        registry.update_runner(runner, actor=human_actor(current_user), name=values['name'],
                               tags=parse_tags(values['tags']), run_untagged=values['run_untagged'])
    except registry.RunnerValidationError as exc:
        db.session.rollback()
        return _render_form(runner, values, error=refusal_text(exc), status=400)
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        internal_error_flash('SCAN_RUNNER_UPDATE', exc, gettext('The runner could not be saved.'))
        return redirect(url_for('scan_runners.list_runners'))
    flash(gettext('The runner was saved.'), 'success')
    return redirect(url_for('scan_runners.list_runners'))


def _set_paused(runner_id, paused):
    runner = _runner_or_404(runner_id)
    try:
        registry.update_runner(runner, actor=human_actor(current_user), paused=paused)
    except registry.RunnerValidationError as exc:
        db.session.rollback()
        flash(refusal_text(exc), 'danger')
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        internal_error_flash('SCAN_RUNNER_PAUSE', exc, gettext('The runner could not be changed.'))
    else:
        if paused:
            flash(gettext('%(name)s is paused. It stays connected and takes no new job.', name=runner.name), 'success')
        else:
            flash(gettext('%(name)s is resumed.', name=runner.name), 'success')
    return redirect(url_for('scan_runners.list_runners'))


@scan_runners_bp.route('/<int:runner_id>/pause', methods=['POST'])
@admin_only
def pause_runner(runner_id):
    return _set_paused(runner_id, True)


@scan_runners_bp.route('/<int:runner_id>/resume', methods=['POST'])
@admin_only
def resume_runner(runner_id):
    return _set_paused(runner_id, False)


@scan_runners_bp.route('/<int:runner_id>/reset-token', methods=['GET', 'POST'])
@admin_only
def reset_runner_token(runner_id):
    runner = _runner_or_404(runner_id)
    if request.method == 'GET':
        return render_template('scan_runners/confirm_reset.html', runner=runner)
    try:
        raw_token = registry.reset_token(runner, actor=human_actor(current_user))
    except registry.RunnerValidationError as exc:
        db.session.rollback()
        flash(refusal_text(exc), 'danger')
        return redirect(url_for('scan_runners.list_runners'))
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        internal_error_flash_class_only('SCAN_RUNNER_TOKEN_RESET', exc, gettext('The token could not be reset.'))
        return redirect(url_for('scan_runners.list_runners'))
    return _render_token(runner, raw_token, reset=True)


@scan_runners_bp.route('/<int:runner_id>/delete', methods=['GET', 'POST'])
@admin_only
def delete_runner(runner_id):
    runner = _runner_or_404(runner_id)
    if request.method == 'GET':
        return render_template('scan_runners/confirm_delete.html', runner=runner,
                               held=registry.held_job_count(runner))
    name = runner.name
    try:
        registry.delete_runner(runner, actor=human_actor(current_user))
    except registry.RunnerValidationError as exc:
        db.session.rollback()
        flash(refusal_text(exc), 'danger')
    except Exception as exc:  # noqa: BLE001
        db.session.rollback()
        internal_error_flash('SCAN_RUNNER_DELETE', exc, gettext('The runner could not be deleted.'))
    else:
        flash(gettext('%(name)s was deleted. Its token no longer works.', name=name), 'success')
    return redirect(url_for('scan_runners.list_runners'))
