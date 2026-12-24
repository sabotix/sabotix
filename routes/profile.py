"""PROFILE-01 / PROFILE-02: the personal Profile page, for every signed-in person.

One page, GitLab-like: an identity card on the left and five tabs on the right. Overview is the person's own
numbers (open work, contributions, a 12-month calendar, the last 20 actions, the Account lists); Preferences holds
the language, e-mail notification and hint forms that used to live on `/preferences/`; API tokens is TOK-SELF-01's section;
Security links to Keycloak's account console (no identity input of ours). Every panel is rendered by the server in one
request (the tab bar only shows one of them), and each old section keeps its id so `/profile/#hints` and the
redirects of `routes/preferences.py` still land on the right place. The numbers come from
`services/profile_metrics_service.py`; the page reads nothing from the request but the signed-in person and
`notify_project`, the project whose e-mail notification form opens filled in.

PROFILE-02 part 3: `/profile/<user_id>` shows another person's identity card and Overview to an administrator or a
security administrator, and to no one else (see `person_profile`).

PROFILE-02 follow-up (0.9.3): the developer scorecard (`/developer/<id>`, which now redirects here) is the Scorecard tab
of the own page and a block of the administrator's view. Its access rule is the one the old page had: a person's own,
admin and sec_admin anyone's, a 404 for everyone else.
"""
from datetime import datetime, timedelta, timezone

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import gettext
from flask_login import current_user, login_required

from models import User, db
from services import (access_service, api_token_service, demo_mode, hints, notification_pref_service,
                      profile_metrics_service, profile_scorecard_service, profile_service, scope_options_service)
from utils.audit import human_actor, log_action
from utils.helpers import ascii_int
from utils.roles import is_read_only
from utils.safe_redirect import safe_local_path

profile_bp = Blueprint('profile', __name__, url_prefix='/profile')


def _overview_context(subject, viewer):
    """What the identity card and the Overview tab draw for `subject`, as seen by `viewer`.

    The feed's links follow `viewer`'s access, not `subject`'s (an administrator looking at another person passes
    themself as `viewer`). The caller adds the Preferences, API tokens and Security data.
    """
    now = datetime.now(timezone.utc)
    # The person's access map is read by the feed's link check and by open work (and, for the signed-in person, by
    # the sidebar's badge): keep it for the rest of the request, so it is one read, not three.
    access_service.remember_project_access_map(subject)
    access = profile_service.account_access(subject)
    actions = profile_metrics_service.recent_actions(subject, viewer)
    for row in actions:
        row['sentence'] = profile_metrics_service.sentence_for(row['action'])
        row['icon'] = profile_metrics_service.FAMILY_ICONS.get(row['family'], 'history')
    today = profile_metrics_service.local_today(now)
    return {
        'subject': subject,
        'role_label': profile_service.role_label(subject.role),
        'access': access,
        'product_count': len(access['products']) + access['more_products'],
        'project_count': len(access['projects']) + access['more_projects'],
        'first_sign_in': profile_metrics_service.first_sign_in(subject),
        'work': profile_metrics_service.open_work(subject),
        'counters': profile_metrics_service.contribution_counters(subject, now=now)['counters'],
        'contribution_tiles': profile_metrics_service.CONTRIBUTION_TILES,
        'calendar': profile_metrics_service.activity_calendar(subject, now=now),
        'actions': actions,
        'today': today,
        'yesterday': today - timedelta(days=1),
    }


def _scorecard_context(subject):
    """What the Scorecard draws for `subject` (the page `/developer/<id>` used to be): grade, totals, the 12-week trend
    and the assigned Projects, from `services/profile_scorecard_service.py`. Kept apart from `_overview_context` so the
    Overview's own statement budget does not move."""
    from routes.dashboard import _product_link_gitlab_url
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    gitlab_url = _product_link_gitlab_url(current_app.config.get('SETTINGS_SERVICE'))
    return {'scorecard': profile_scorecard_service.scorecard(subject, findings_service, gitlab_url=gitlab_url)}


def _notification_context(user):
    """What the E-mail notifications card draws (NOTIF-01). A read-only role gets the weekly manager report and nothing
    about projects, so it has no project part. `notify_project` of a project the person holds no grant on is ignored."""
    settings = notification_pref_service.settings_of(user)
    context = {'settings': settings, 'reports_only': is_read_only(user), 'projects': None, 'chosen': None}
    if not context['reports_only']:
        context['projects'] = scope_options_service.options_for(user, 'view')
        wanted = ascii_int(request.args.get('notify_project'), minimum=1)
        context['marked'] = {p.project_id: {'suffix': gettext('has its own setting')} for p in settings.projects}
        name = next((p.name for p in context['projects'].projects if p.id == wanted), None)
        if name is not None:
            context['chosen'] = {'id': wanted, 'name': name, 'setting': settings.project(wanted)}
    return context


#: Who may open another person's profile (owner decision PROFILE-02 Q1: nobody else, a manager included).
ADMIN_VIEW_ROLES = ('admin', 'sec_admin')


@profile_bp.route('/', methods=['GET'])
@login_required
def index():
    seen, dismissed = hints.counts(current_user)
    return render_template('profile.html',
                           **_overview_context(current_user, current_user),
                           **_scorecard_context(current_user),
                           own=True,
                           account_console_url=profile_service.account_console_url(),
                           # TOK-SELF-01: the "My API tokens" section (None: not shown, and no tab for it).
                           my_tokens=api_token_service.my_tokens_context(current_user),
                           hint_prefs=hints.preferences(current_user),
                           hints_on_for_instance=hints.instance_enabled(),
                           default_frequency=hints.default_frequency(),
                           frequencies=hints.FREQUENCIES, frequency_labels=hints.FREQUENCY_LABELS,
                           kinds=hints.KINDS, kind_labels=hints.KIND_LABELS,
                           hints_seen=seen, hints_dismissed=dismissed,
                           notifications=_notification_context(current_user))


@profile_bp.route('/<string:user_id>', methods=['GET'])
@login_required
def person_profile(user_id):
    """Another person's identity card and Overview, for an administrator or a security administrator.

    Anyone else, and an id that matches no one, gets the same 404: this page is not a way to find out who exists
    (`/developer/<id>` follows the same rule). A person's own id, whatever their role, goes to their own Profile,
    which has the tabs this page does not show (Preferences, API tokens and Security are the person's alone). Opening someone else's profile
    reads a year of their activity, so each view writes one `profile_viewed` audit row (a read, so the best-effort
    `log_action`; its SIEM delivery is the audit outbox's). The feed's links follow the viewer's access, not the
    person's.
    """
    if str(current_user.id) == str(user_id):
        return redirect(safe_local_path(url_for('profile.index')) or '/profile/')
    if current_user.role not in ADMIN_VIEW_ROLES:
        abort(404)
    subject = db.session.get(User, str(user_id))
    if subject is None:
        abort(404)
    if not demo_mode.is_shared_account(current_user):   # a demo's visitor opens invented people's only, and writes no row
        log_action('profile_viewed', target_type='user', target_id=subject.id,
                   detail='Opened the profile overview of another person', actor=human_actor(current_user))
    return render_template('profile_person.html', **_overview_context(subject, current_user),
                           **_scorecard_context(subject), own=False)
