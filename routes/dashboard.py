import functools
import re
import threading

from flask import Blueprint, render_template, request, current_app, jsonify, flash, redirect, url_for, abort, g
from flask_babel import gettext, ngettext
from services.locale_service import enum_label, format_ldate
from flask_login import login_required, current_user
from utils.helpers import ascii_int, get_date_range
from utils.safe_redirect import safe_referrer
from services.analytics import get_global_stats
from services.advisory_identity import effective_cve_expr
from services.project_policy_service import ProjectPolicyService
from types import SimpleNamespace
from utils.roles import is_read_only, reads_everything

dashboard_bp = Blueprint('dashboard', __name__)

RISK_LEVEL_COLORS = {'urgent': 'danger', 'needs_action': 'warning', 'medium': 'info', 'low': 'secondary'}


def _user_display_name(user):
    """Display name for a NativeAppUser.

    The model stores `username`/`first_name`/`last_name`/`email` and has no
    `name` column, so reading `.name` raises AttributeError rather than
    returning something empty. Falls back the same way the notification and
    analytics pipelines do.
    """
    if not user:
        return 'Unknown'
    full = f"{getattr(user, 'first_name', '') or ''} {getattr(user, 'last_name', '') or ''}".strip()
    if full:
        return full
    username = getattr(user, 'username', '') or ''
    if username:
        return username
    email = getattr(user, 'email', '') or ''
    return email.split('@')[0] if email else 'Unknown'


def _legacy_link_gitlab_url(settings_service):
    """The legacy GitLab address (the environment variable, as before, then the `GITLAB_URL` setting: INTG-03 U2, there
    is no built-in address any more, so an installation that set only the setting keeps its links); '' when neither
    is set. Two reads at most, and the part of the link address that is part of the products cache's key."""
    from services.integrations.connections import legacy_gitlab_url
    return current_app.config.get('GITLAB_URL') or legacy_gitlab_url(settings_service)


def _saved_connection_gitlab_url(settings_service):
    """With no legacy address (the setting was cleared once its older issues moved to a saved connection): the one
    usable GitLab connection is where a mapping's link goes, as `GitLabService.connection` decides for the bridge.
    Reads every saved connection and the legacy settings, so a page that only needs it for a project it can name
    asks through `_product_link_gitlab_fallback`, not on every request."""
    from services.integrations import connections
    connection, _reason = connections.select('gitlab', None, settings_service)
    return str(connection.web_url or '').rstrip('/') if connection is not None else ''


def _product_link_gitlab_url(settings_service):
    """The GitLab address a project's repository link is built on when only a GitLab mapping names it: the legacy
    address, else the one saved GitLab connection's."""
    return _legacy_link_gitlab_url(settings_service) or _saved_connection_gitlab_url(settings_service)


def _product_link_gitlab_fallback(settings_service):
    """The saved connection's address as a callable that reads it once, for `get_all_products(gitlab_fallback=...)`:
    the product aggregate asks only when a project without a repository address has a mapping to link, so a request
    that finds the aggregate cached, or has no such project, reads no connection (it was one connection read plus the
    legacy settings on every dashboard render, `/api/v1/metrics/summary` included). The aggregate is cached under the
    legacy address alone, so an edit of the saved connection's address reaches the links within
    `PRODUCTS_CACHE_TTL_SECONDS`."""
    return functools.lru_cache(maxsize=1)(lambda: _saved_connection_gitlab_url(settings_service))


def _scope_project_ids(scope):
    """The project list a metrics scope restricts a product query to: None (no restriction) for an unrestricted
    scope, otherwise the allowed ids, an empty list when the user may see nothing. The two must not collapse."""
    if scope is not None and not scope.is_unrestricted:
        return list(scope.allowed_project_ids) if scope.allowed_project_ids else []
    return None


def metrics_project_index(scope, with_grade=False):
    """The metrics pages' project list (MCON-07): `get_cached_products(scope)['products']` with only the fields those
    pages read, in one query. Same settings, same scope rule, same order."""
    settings_service = current_app.config['SETTINGS_SERVICE']
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings(settings_service)
    return findings_service.get_metrics_project_index(
        excluded_types=excluded_types,
        included_projects=included_projects,
        product_ids=_scope_project_ids(scope),
        with_grade=with_grade)


def metrics_counted_project_ids(user):
    """The projects every metrics total counts for `user` with no selection made (MCON-06 links): the user's authorized
    projects less the excluded portfolios and the out-of-development projects, by the same two calls the Posture and
    Flow pages make (`metrics_project_index`, then `metric_scope`). `/findings?counted=metrics` narrows a list to these,
    so a total's link opens exactly the projects the total counted."""
    from werkzeug.datastructures import MultiDict
    from services.access_service import remember_project_access_map
    from services.metrics_scope_service import resolve_metrics_scope, DEFAULT_MAX_DAYS
    from services.scope_service import metric_scope
    scope = None
    if user is not None:
        scope = resolve_metrics_scope(user, MultiDict(), max_days=DEFAULT_MAX_DAYS,
                                      access_map_provider=remember_project_access_map)
    products = metric_scope(metrics_project_index(scope))
    return [p['info']['id'] for p in products if p.get('info', {}).get('id')]


def picker_names(products):
    """The names a filter bar may offer for `products` (DASH-02): sorted project names and the managers' and technical
    contacts' names. Call it with the projects the page actually lists, never with a wider list than the table's:
    a picker must not offer a name the table cannot show."""
    all_projects = sorted({p['info']['name'] for p in products})
    all_persons = set()
    for p in products:
        contacts = p.get('info', {}).get('contacts', {})
        for who in (contacts.get('manager', 'Unassigned'), contacts.get('technical', 'Unassigned')):
            if who and who != 'Unassigned':
                all_persons.add(who.split(' <')[0])
    return all_projects, sorted(all_persons)


def get_cached_products(scope=None):
    """The product aggregate with the dashboard's inclusion/exclusion settings, narrowed to `scope`, plus its pickers.

    PERF-1: the aggregate comes from the shared cache (`services/products_cache.py`, up to
    `PRODUCTS_CACHE_TTL_SECONDS`, moved on by every committed change to the tables it reads). The cached value is
    the scope-free list; the scope is applied here, after the read, on every call. Its key names the filters and the
    GitLab address only, never a viewer, so two viewers can never read each other's narrowed list.
    """
    from services.products_cache import cached_all_products
    settings_service = current_app.config['SETTINGS_SERVICE']
    findings_service = current_app.config.get('FINDINGS_SERVICE') or current_app.config['DOJO_SERVICE']
    gitlab_url = _legacy_link_gitlab_url(settings_service)

    # Dynamic lookups for "on air" changes: they are part of the cache key.
    excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings(settings_service)

    product_ids = _scope_project_ids(scope)
    if product_ids is not None and not product_ids:
        products = []
    else:
        products = cached_all_products(findings_service, excluded_types=excluded_types,
                                       included_projects=included_projects, gitlab_url=gitlab_url,
                                       gitlab_fallback=_product_link_gitlab_fallback(settings_service))
        if product_ids is not None:
            allowed = set(product_ids)
            products = [p for p in products if p['info']['id'] in allowed]

    all_projects, all_persons = picker_names(products)

    return {
        'products': products,
        'all_projects': all_projects,
        'all_persons': all_persons
    }


def get_cached_all_products_unfiltered():
    """The product aggregate without the dashboard's inclusion/exclusion filters (a Product's own page still needs
    an excluded project's real stats), from the same shared cache as `get_cached_products()` under its own key."""
    from services.products_cache import cached_all_products
    dojo_service = current_app.config['DOJO_SERVICE']
    settings_service = current_app.config.get('SETTINGS_SERVICE')
    return cached_all_products(dojo_service, gitlab_url=_legacy_link_gitlab_url(settings_service),
                               gitlab_fallback=_product_link_gitlab_fallback(settings_service))


def invalidate_products_cache():
    """Make every cached product aggregate unreachable (a new generation in `services/products_cache.py`).

    A committed change to a table the aggregate reads already does this through the session hook; an explicit call
    stays right after a commit whose effect the next page must show.
    """
    from services.products_cache import invalidate
    invalidate()


def _installation_empty():
    """ONBOARD-01 part B: True when the installation has no Project at all. One `EXISTS`, no access scope and no
    Filters exclusion: a person who is given no Project, or a filter that matches nothing, is not an empty
    installation, and the page keeps its own text there."""
    from models import db
    from models.native import NativeProject
    from sqlalchemy import exists, select
    return not db.session.execute(select(exists(select(NativeProject.id)))).scalar()


@dashboard_bp.route('/')
@login_required
def index():
    start, end, month = get_date_range(request)
    q = request.args.get('q', '').strip().lower()
    person = request.args.get('person', '').strip().lower()
    selected_type = request.args.get('type')

    # One vocabulary for "which slice of projects": ?view=.
    # ?breach=yes|no was a second control on the same page hitting the same
    # code path; it is still accepted so saved links keep working, but it is
    # folded into ?view= rather than evaluated separately.
    view_filter = request.args.get('view', '').strip().lower()
    if not view_filter:
        legacy_breach = request.args.get('breach')
        if legacy_breach in ('true', 'yes'):
            view_filter = 'breached'
        elif legacy_breach == 'no':
            view_filter = 'compliant'
    
    cached = get_cached_products()
    from services.access_service import get_all_product_access_levels
    user_access_map = get_all_product_access_levels(current_user)
    # DASH-02: the rows this user may see (the Filters exclusion is already applied by get_cached_products). The
    # filter bar's pickers (Product, Project, Person) are built from these rows, before the filters below narrow them,
    # so they never offer a name from a project the table cannot show.
    products = [p for p in cached['products'] if user_access_map.get(p['info']['id'])]
    all_projects, all_persons = picker_names(products)
    
    # Filter products
    filtered = []
    from datetime import datetime, timezone, timedelta
    thirty_days_ago_iso = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    
    for p in products:
        if q and q not in p['info']['name'].lower(): continue
        
        if person:
            manager = p.get('info', {}).get('contacts', {}).get('manager', '').lower()
            technical = p.get('info', {}).get('contacts', {}).get('technical', '').lower()
            if person not in manager and person not in technical:
                continue
                
        if selected_type and p['info']['type'] != selected_type: continue

        if view_filter == 'breached' and p['stats']['breaches'] == 0: continue
        if view_filter == 'compliant' and p['stats']['breaches'] > 0: continue
        if view_filter == 'kev' and p['stats'].get('kev_count', 0) == 0: continue
        if view_filter == 'stale':
            is_stale = p['info']['last_scan'] == 'Never' or (p['info'].get('last_scan_iso') and p['info']['last_scan_iso'] < thirty_days_ago_iso)
            if not is_stale: continue
            
        filtered.append(p)
    
    # Cards render from `filtered`; the totals count only `counted`. An
    # out-of-development project stays on the page but stops moving the numbers
    # at the top of it -- and `excluded_projects` lets the page say so, rather
    # than silently dropping a chunk of the backlog out of the KPI row.
    from services.scope_service import metric_scope, excluded_from_scope
    counted = metric_scope(filtered)
    excluded_projects = excluded_from_scope(filtered)

    # Calculate stats for the dashboard based on filtered products
    stale_count = sum(1 for p in counted if (p['info']['last_scan'] == 'Never' or (p['info'].get('last_scan_iso') and p['info']['last_scan_iso'] < thirty_days_ago_iso)))
    g_stats = {
        "total": sum(p['stats']['total'] for p in counted),
        "active": sum(p['stats']['active'] for p in counted),
        "mitigated": sum(p['stats']['mitigated'] for p in counted),
        # The KPI card "Mitigated 30d" and the table column (DASH-01); `mitigated` stays the all-time total.
        "mitigated_30d": sum(p['stats'].get('mitigated_30d', 0) for p in counted),
        "critical": sum(p['stats']['critical'] for p in counted),
        "high": sum(p['stats']['high'] for p in counted),
        "breaches": sum(p['stats']['breaches'] for p in counted),
        "stale": stale_count,
        "score": sum(p['stats']['score'] for p in counted)
    }
    
    filtered.sort(key=lambda x: x['stats']['score'], reverse=True)
    available_types = sorted(list(set(p['info']['type'] for p in products if p.get('info', {}).get('type'))))

    # Keep the landing page action-oriented: metrics tell users what happened,
    # while this compact queue tells them the next useful click. Each project
    # can surface at most one item, using the most time-sensitive signal.
    priority_actions = []
    for product in counted:
        product_id = product['info']['id']
        stats = product['stats']
        if stats.get('breaches', 0) > 0:
            priority_actions.append({
                'tone': 'danger',
                'title': gettext('Resolve an SLA breach'),
                'detail': ngettext('%(name)s has %(num)s active SLA breach.',
                                   '%(name)s has %(num)s active SLA breaches.',
                                   stats['breaches'], name=product['info']['name']),
                'url': url_for('dashboard.all_findings', breached='true', product_id=product_id),
                'cta': gettext('View breached findings'),
            })
        elif stats.get('kev_count', 0) > 0:
            priority_actions.append({
                'tone': 'danger',
                'title': gettext('Review known-exploited risk'),
                'detail': ngettext('%(name)s has %(num)s KEV-linked finding.',
                                   '%(name)s has %(num)s KEV-linked findings.',
                                   stats['kev_count'], name=product['info']['name']),
                'url': url_for('dashboard.all_findings', exploitable='true', product_id=product_id),
                'cta': gettext('Review exploitable findings'),
            })
        elif stats.get('critical', 0) > 0:
            priority_actions.append({
                'tone': 'warning',
                'title': gettext('Triage critical findings'),
                'detail': ngettext('%(name)s has %(num)s active critical finding.',
                                   '%(name)s has %(num)s active critical findings.',
                                   stats['critical'], name=product['info']['name']),
                'url': url_for('dashboard.all_findings', severity='Critical', product_id=product_id),
                'cta': gettext('Open critical findings'),
            })
        if len(priority_actions) == 5:
            break
    
    # Calculate count of products across all product types for subtitle
    product_type_count = len(set(p['info']['type'] for p in products if p.get('info', {}).get('type')))

    # ONBOARD-01 part B: a row on screen is a Project, so the installation is empty only when no row is visible, and
    # then one EXISTS decides: a person without access to any Project sees the text they see today.
    installation_empty = _installation_empty() if not products else False
    from models import db
    from services import intel_onboarding_service, setup_checklist
    setup_card = setup_checklist.card(db.session, current_user)
    # INTEL-ON-01: the threat intelligence question, then its download's state; nothing is read for other roles.
    intel_card = intel_onboarding_service.card(db.session, current_user)

    return render_template('index.html', installation_empty=installation_empty, setup_card=setup_card,
                           intel_card=intel_card,
                           products=filtered, stats=g_stats, current_month=month,
                           product_types=available_types, current_type=selected_type, 
                           current_q=request.args.get('q', ''), current_person=request.args.get('person', ''),
                           current_view=view_filter,
                           product_type_count=product_type_count,
                           all_projects=all_projects, all_persons=all_persons,
                           start_date=start, end_date=end,
                           excluded_projects=excluded_projects,
                           priority_actions=priority_actions)

@dashboard_bp.route('/home')
@login_required
def developer_home():
    from services.analytics import get_global_stats
    from datetime import date, timedelta
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
    from models import db
    from sqlalchemy import nullslast

    all_products = get_cached_products()['products']
    # _get_user_assigned_product_ids (not get_all_product_access_levels) --
    # the latter is the RBAC read-access gate, which grants every
    # authenticated user a baseline 'viewer' on every product (and admins
    # 'owner' on everything) since the GitLab-style hierarchical RBAC
    # rollout. That made "is this product visible to me" true for the
    # entire company catalog, so this "Personal security overview" page
    # showed every product's findings, not just the ones actually assigned
    # to the current user (PM, Technical Contact, direct member, or team
    # member) -- the same bug class already fixed for the Activity Center
    # in commit 45faf6a.
    assigned_ids = set(_get_user_assigned_product_ids(current_user))
    my_products = [p for p in all_products if p['info']['id'] in assigned_ids]

    days = 7  # default weekly window
    end_date = date.today()
    start_date = end_date - timedelta(days=days)

    dojo_service = current_app.config['DOJO_SERVICE']
    my_product_ids = {p['info']['id'] for p in my_products}

    findings_summary = dojo_service.get_findings_summary_stats(product_ids=my_product_ids)
    g_stats = get_global_stats(my_products, findings_summary)

    dev_historical = dojo_service.get_developer_historical_metrics(my_product_ids) if my_product_ids else \
        {'labels': [], 'critical': [], 'high': [], 'active': [], 'breaches': [], 'sla_compliance': []}

    # MTTR is still org-wide (the card says so). The trend is the viewer's own
    # projects, with a scan stream's first import left out of New (MCON-05).
    from services.flow_cache import org_mttr_stats
    mttr_stats = org_mttr_stats(dojo_service)
    from services.metrics_flow_service import weekly_new_vs_fixed
    trend_data = weekly_new_vs_fixed(db.session, 12, project_ids=sorted(my_product_ids))

    breaching = [p for p in my_products if p['stats']['breaches'] > 0]
    breaching.sort(key=lambda x: x['stats']['breaches'], reverse=True)

    # Urgent findings: query NativeFinding directly
    from services.findings_service import FindingsService
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    urgent = (db.session.query(NativeFinding)
              .join(NativeTest, NativeFinding.test_id == NativeTest.id)
              .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
              .filter(NativeEnvironment.product_id.in_(my_product_ids),
                      FindingsService._robust_active_filter())
              .order_by(nullslast(NativeFinding.sla_expiration_date.asc()))
              .limit(10).all())

    from services.coverage_service import get_coverage_gaps_for_products
    coverage_gaps = get_coverage_gaps_for_products(db.session, my_product_ids)

    return render_template('developer_home.html',
                           stats=g_stats,
                           mttr=mttr_stats,
                           trend_data=trend_data,
                           dev_historical=dev_historical,
                           coverage_gaps=coverage_gaps,
                           breaching=breaching[:5],
                           urgent_findings=urgent,
                           my_products=my_products,
                           days=days,
                           today=date.today())

# ONBOARD-01 part F: settings keys read by `services.ai_review_state.state()` so the
# brief and Operations views prefetch them in one `get_many()` statement and add zero
# SQL statements when AI review is `ready`, `paused` or `unknown`.
_AI_STATE_PREFETCH_KEYS = (
    'AI_REVIEW_ENABLED',
    'OPENROUTER_ENABLED', 'OPENAI_API_KEY', 'OPENROUTER_API_KEY',
    'GOOGLE_AI_STUDIO_API_KEY',
    'CUSTOM_OPENAI_ENABLED', 'CUSTOM_OPENAI_API_KEY', 'CUSTOM_OPENAI_ENDPOINT', 'CUSTOM_OPENAI_MODEL',
    'AI_GATEWAY_ENABLED', 'AI_GATEWAY_ACKNOWLEDGED_AT', 'AI_GATEWAY_NOTICE_VERSION',
    'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__OPENROUTER',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__CUSTOM_OPENAI',
    'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__AI_GATEWAY',
)


def _has_recent_ai_review(days=90):
    """ONBOARD-01 part F: True when any `AIReview` row exists in the last `days` days.
    One `EXISTS` statement with a date bound on `ai_review.created_at`, sent only when
    `ai_review_state.state().shows_as_off` is True."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import exists, select
    from models import db
    from models.dashboard import AIReview

    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).replace(tzinfo=None)
    return bool(
        db.session.execute(
            select(exists(select(AIReview.id).where(AIReview.created_at >= cutoff)))
        ).scalar()
    )


def _ai_cards_context():
    """ONBOARD-01 part F: `(ai_cards_off, ai_settings_url)` computed once per request for
    the Weekly Brief and Operations views. Sends `_has_recent_ai_review` only when the
    installation's AI display state `shows_as_off`."""
    from services.ai_review_state import state as get_ai_review_state
    from utils.roles import STAFF_ROLES, role_of

    ai_state = get_ai_review_state()
    ai_cards_off = ai_state.shows_as_off and not _has_recent_ai_review(days=90)
    ai_settings_url = (
        url_for('config.settings', category='ai-review')
        if role_of(current_user) in STAFF_ROLES
        else None
    )
    return ai_cards_off, ai_settings_url


@dashboard_bp.route('/brief')
@login_required
def secadmin_brief():
    # KC-03: a manager reads the brief too (utils/roles.READ_ALL_ROLES); the page has no form.
    if not reads_everything(current_user):
        abort(403)

    from datetime import date, timedelta
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeProject
    from models import db
    from services.analytics import get_global_stats
    from sqlalchemy import func

    today = date.today()

    _prefetch_metrics_settings('GITLAB_URL', *_AI_STATE_PREFETCH_KEYS)
    ai_cards_off, ai_settings_url = _ai_cards_context()

    dojo_service = current_app.config['DOJO_SERVICE']
    products = get_cached_products()['products']
    
    # The shared cache (services/flow_cache.py) serves the flow counts below and the org-wide summary for a few
    # minutes (PERF-02-F4). Everyone who may open this page sees the whole org, so none of it depends on the viewer.
    from services import flow_cache
    flow_cache.enable()

    # Global stats (all products)
    findings_summary = flow_cache.org_summary_stats(dojo_service)
    g_stats = get_global_stats(products, findings_summary)
    historical_metrics = dojo_service.get_historical_metrics()
    
    # New this week and the week before, as the Flow page counts them: a scan
    # stream's first import is onboarding, not new. The old count was every
    # finding row dated in the week -- duplicates, false positives, parked
    # projects and whole baselines included (MCON-05).
    from services.metrics_flow_service import brief_flow
    from services.scope_service import metric_scope
    project_ids = [p['info']['id'] for p in metric_scope(products) if p.get('info', {}).get('id')]
    # One statement answers this week, the week before and the 12-week chart (brief_flow): they were three passes
    # over the findings table with the same numbers.
    flows = brief_flow(db.session, today, 12, project_ids=project_ids)
    this_week, prev_week = flows['this_week'], flows['prev_week']
    new_this_week = this_week['new']
    onboarded_this_week = this_week['onboarding']
    new_delta = new_this_week - prev_week['new']

    # Flagged AI Reviews (Needs validation). A review that a person has already
    # marked correct/incorrect has been validated -- leaving it here kept it on
    # the "needs validation" list forever (finding 83543). The count is its own
    # query: the header used to report the length of the 10-row preview.
    if ai_cards_off:
        flagged_reviews = []
        flagged_review_count = 0
    else:
        from models.dashboard import AIReview
        needs_validation = (db.session.query(AIReview)
                            .filter(AIReview.verdict == 'flagged',
                                    AIReview.reverted == False,
                                    AIReview.human_assessment.is_(None)))
        flagged_reviews = (needs_validation
                           .order_by(AIReview.created_at.desc())
                           .limit(10).all())
        flagged_review_count = needs_validation.count()

    # MTTR, Trend and AI Review Stats
    from services.flow_cache import org_mttr_stats
    mttr_stats = org_mttr_stats(dojo_service)
    trend_data = flows['trend']
    # The same figures for every viewer of the brief (no scope), one pass over 90 days of ai_review: the short
    # shared cache (PERF-02-F4 c). The flagged list and count above stay live.
    if ai_cards_off:
        ai_stats = None
    else:
        from services.flow_cache import org_ai_review_stats
        ai_stats = org_ai_review_stats(days=90)

    return render_template('secadmin_brief.html',
                           stats=g_stats,
                           new_this_week=new_this_week,
                           onboarded_this_week=onboarded_this_week,
                           new_delta=new_delta,
                           flagged_reviews=flagged_reviews,
                           flagged_review_count=flagged_review_count,
                           mttr=mttr_stats,
                           trend_data=trend_data,
                           historical_metrics=historical_metrics,
                           ai_stats=ai_stats,
                           ai_cards_off=ai_cards_off,
                           ai_settings_url=ai_settings_url,
                           today=today)

def _get_user_assigned_product_ids(user):
    """Returns list of product IDs assigned to the given user via RBAC --
    a direct product member, a member of a team with product-level access,
    a direct portfolio (Product Type) member, or a member of a team with
    portfolio-level access. Portfolio/team-level grants cascade down to
    every product in that portfolio: someone granted 'developer' on the
    whole 'devops' portfolio is assigned to every product under it, not
    just ones they were individually added to.

    RBAC is the sole source of truth here -- Product Manager/Technical
    Contact are deprecated (see the backfill migration that grants
    'owner'/'developer' RBAC access from any pre-existing PM/TC
    assignment). Used by My Queue, Activity Center, Findings' "assigned to
    me" preset, and My Security.
    """
    # A metrics page that already resolved this map in the request is answered from it (MCON-07); any other page
    # reads it as before.
    from services.access_service import request_project_access_map
    return list(request_project_access_map(user).keys())


#: `advisory_content=` values: a content result, or `auto_dismissed` (ADV-13).
ADVISORY_CONTENT_FILTERS = ('carries_code', 'partial', 'absent', 'undecided', 'auto_dismissed')
#: `vendor_status=` values (ADV-23b): the groups of the distribution's own fix status, in the order the filter lists them.
VENDOR_STATUS_FILTERS = ('will_not_fix', 'fix_deferred', 'end_of_life', 'not_affected', 'affected', 'fixed', 'not_stated')
#: `dast_route=` values (DAST-01, K6): the mark the import writes on a DAST finding of a Product with routing rules.
DAST_ROUTE_FILTERS = ('routed', 'unrouted')
#: `cpe_result=` values (CPE-02 part 8): the CPE check's stored result, in the order the filter lists them.
CPE_RESULT_FILTERS = ('refuted', 'likely_refuted', 'suspect', 'supported', 'unknown', 'blind')
#: INTG-09 part C (K37 a): `issue=`, the finding's linked tracker issue: `linked` (it has one), `none` (it has none, or
#: only one the tracker no longer has) and `drift` (the tracker's state differs from what the application applied: a
#: close or reopen made by hand on the tracker). FindingsService applies it as an EXISTS on `issue_link`.
ISSUE_FILTERS = ('linked', 'none', 'drift')


def read_finding_filters(args, user=None):
    """Read the findings-list filter vocabulary out of `request.args`.

    Single source of truth for what "matching findings" means. Used by
    /findings to render a page and by the bulk-action endpoint to resolve
    "select all matching": if those two ever drift, a bulk action would
    apply to a different set than the one the user was looking at.

    `args` is a werkzeug MultiDict. Returns kwargs for
    FindingsService.get_all_findings().
    """
    from utils.helpers import get_date_range

    start, end, _month = get_date_range(SimpleNamespace(args=args))

    preset = args.get('preset')
    verified_param = args.get('verified')
    false_p_param = args.get('false_p')
    # ADV-13: the advisory content check's result, or what automation did about it. 'auto_dismissed' lists findings
    # it marked false positive, so it also asks for false positives.
    advisory_content_param = (args.get('advisory_content') or '').strip() or None
    if advisory_content_param not in ADVISORY_CONTENT_FILTERS:
        advisory_content_param = None
    if advisory_content_param == 'auto_dismissed' and false_p_param is None:
        false_p_param = 'true'

    sort_by = args.get('sort', 'priority')
    if sort_by not in ('priority', 'age'):
        sort_by = 'priority'

    product_ids = None
    if preset == 'assigned_to_me' and user is not None:
        product_ids = _get_user_assigned_product_ids(user)

    active_param = args.get('active')
    active_only_param = args.get('active_only')
    status_param = args.get('status')

    # By default, workbench views (/findings, /triage, /my-queue) are operational
    # queues of active/open findings ("All open"). Mitigated, false positive, duplicate,
    # and out-of-scope findings are excluded by default.
    # If the caller explicitly asks for false positives (false_p=true), all findings,
    # or mitigated/resolved findings, active_only is set to False.
    if false_p_param == 'true':
        active_only = False
    elif active_param == 'false' or active_only_param == 'false' or status_param in ('all', 'mitigated', 'resolved'):
        active_only = False
    else:
        active_only = True

    advisory_verdict_param = args.get('advisory_verdict')
    if preset == 'advisory_mismatch' or args.get('advisory_mismatch') == 'true':
        advisory_verdict_param = 'mismatch'

    # ADV-23b: `vendor_status=`, the distribution's own fix status of an OS package, in plain groups. One value, like
    # the other selects of the filter bar. Anything else is a 400, not a dropped filter: dropped, a bulk action on
    # "select all matching" would act on every finding. A library carries no status and is "not_stated".
    vendor_status_param = (args.get('vendor_status') or '').strip().lower() or None
    if vendor_status_param is not None and vendor_status_param not in VENDOR_STATUS_FILTERS:
        abort(400, description=f'Invalid distribution fix status filter: {vendor_status_param!r}')

    # METRICS-ALLTIME: `closed=`, one exclusive state of the all-time card (services/finding_ledger_service.py):
    # `closed` (every closed finding), `open`, or one closed state. It lists closed findings, so it turns `active_only`
    # off below. One value; anything else is a 400, not a dropped filter, so "select all matching" cannot widen.
    closed_param = (args.get('closed') or '').strip().lower() or None
    from services.finding_ledger_service import LIST_STATES
    if closed_param is not None and closed_param not in LIST_STATES:
        abort(400, description=f'Invalid closed-state filter: {closed_param!r}')
    if closed_param is not None:
        active_only = False

    # CPE-02 part 8: `cpe_result=`, the CPE check's stored result. One value; anything else is a 400, not a dropped
    # filter, so "select all matching" cannot widen to every finding.
    cpe_result_param = (args.get('cpe_result') or '').strip().lower() or None
    if cpe_result_param is not None and cpe_result_param not in CPE_RESULT_FILTERS:
        abort(400, description=f'Invalid CPE check filter: {cpe_result_param!r}')

    # `cve` is an exact match on the finding's CVE, for the links the CVE page
    # and finding detail draw next to their counts. `q` is free text and also
    # matches descriptions: /findings?q=CVE-2023-44487 listed 30 findings of
    # CVE-2026-47244, whose description mentions it, beside the page's 3. A
    # value that is not a CVE id (a GHSA id in the column) is matched as
    # given, so an unknown id lists nothing instead of dropping the filter.
    cve_param = (args.get('cve') or '').strip()
    if cve_param:
        # ADV-12: a GHSA id is written canonically and matches the finding's advisory id.
        from services.cve_page_service import normalize_page_id
        cve_param = normalize_page_id(cve_param) or cve_param

    # `cwe` is an exact CWE number, for the counts on the standards pages
    # (OWASP-09). `CWE-89`, `cwe-89` and `89` are the same filter; anything
    # else is a 400 rather than a silently dropped filter, which would list
    # every finding under a count that promised a few.
    cwe_number = None
    cwe_param = (args.get('cwe') or '').strip()
    if cwe_param:
        match = re.fullmatch(r'(?:CWE-)?(\d{1,6})', cwe_param, re.IGNORECASE)
        if not match or int(match.group(1)) == 0:
            abort(400, description=f'Invalid CWE filter: {cwe_param!r}')
        cwe_number = int(match.group(1))

    # INTG-09 part C (K37 a): `issue=linked|none|drift`. One value; anything else is a 400, not a dropped filter, so
    # "select all matching" cannot widen to every finding.
    issue_param = (args.get('issue') or '').strip().lower() or None
    if issue_param is not None and issue_param not in ISSUE_FILTERS:
        abort(400, description=f'Invalid issue filter: {issue_param!r}')

    # DAST-01 (K6): `dast_route=routed|unrouted`, how the import routed a DAST finding by its URL. Only findings of a
    # Product with DAST routing rules carry a mark, so the filter lists findings of those Products only; without
    # rules nothing is "unrouted". Anything else is a 400, not a dropped filter. The page for it is DAST-02.
    dast_route_param = (args.get('dast_route') or '').strip().lower() or None
    if dast_route_param is not None and dast_route_param not in DAST_ROUTE_FILTERS:
        abort(400, description=f'Invalid DAST routing filter: {dast_route_param!r}')
    # DAST-02: `dast_prefix=app.example.com/api/users`, the findings whose URL is under a host and path prefix, matched as a
    # rule matches (url_parts, segment boundary), so a routing page row's link shows exactly that row.
    dast_prefix_param = None
    if (args.get('dast_prefix') or '').strip():
        from services.dast_route_service import parse_url_prefix, url_prefix_label
        parts = parse_url_prefix(args.get('dast_prefix'))
        if parts is None:
            abort(400, description=f"Invalid DAST path filter: {args.get('dast_prefix')!r}")
        dast_prefix_param = url_prefix_label(parts)
    # INV-08: `component_ecosystem=`, `component_package=` and `component_version=`, one inventory package at one version
    # (the Components pages' open-findings count links here). The three go together: a partial set, an empty or a
    # garbled value is a 400, not a dropped filter, so a count that promised a few never lists every finding and
    # "select all matching" cannot widen. The package is the inventory's key (`scan_component_service.component_key`);
    # the service matches the findings' names against it with `sql_finding_key`.
    component_param = None
    component_raw = [args.get(k) for k in ('component_ecosystem', 'component_package', 'component_version')]
    if any((v or '').strip() for v in component_raw):
        from services.advisory_ecosystems import canonical_ecosystem
        eco, package, version = ((component_raw[0] or '').strip(), (component_raw[1] or '').strip(),
                                 (component_raw[2] or '').strip())
        if (not (eco and package and version) or len(eco) > 64 or len(package) > 400 or len(version) > 100
                or any('\x00' in v for v in (eco, package, version))):
            abort(400, description='Invalid component filter: component_ecosystem, component_package and '
                                   'component_version are all required and must be plain values')
        component_param = (canonical_ecosystem(eco), package, version)
    # `owasp` is an OWASP Top 10:2025 code (OWASP-08), for the standards pages' code-scope counts: the set is
    # FindingsService.owasp_code_filter, the same condition the count uses. `A01`, `a1`, `OWASP-A01:2025` are one
    # filter; a garbled value is a 400, like `cwe`, and a well-formed code with no category lists nothing.
    owasp_code = None
    owasp_param = (args.get('owasp') or '').strip()
    if owasp_param:
        match = re.fullmatch(r'(?:OWASP-)?A?0*(\d{1,2})(?::2025)?', owasp_param, re.IGNORECASE)
        if not match or int(match.group(1)) == 0:
            abort(400, description=f'Invalid OWASP filter: {owasp_param!r}')
        owasp_code = f'A{int(match.group(1)):02d}'

    product_type_id_param = args.get('product_type_id', type=int) or args.get('prod_type_id', type=int)
    product_type_param = args.get('product_type') or args.get('type')
    product_id_param = args.get('project_id', type=int) or args.get('product_id', type=int)

    if product_type_id_param is not None or product_type_param:
        from models.native import NativeProject, NativeProduct
        from models import db
        p_query = db.session.query(NativeProject.id).join(
            NativeProduct, NativeProject.prod_type_id == NativeProduct.id
        )
        if product_type_id_param is not None:
            p_query = p_query.filter(NativeProduct.id == product_type_id_param)
        else:
            p_query = p_query.filter(NativeProduct.name == str(product_type_param))
        type_project_ids = [r[0] for r in p_query.all()]

        if user is not None and not reads_everything(user):
            from services.access_service import request_project_access_map
            permitted_pids = set(request_project_access_map(user).keys())
            type_project_ids = [p for p in type_project_ids if p in permitted_pids]

        if product_ids is not None:
            product_ids = [p for p in type_project_ids if p in set(product_ids)]
        else:
            product_ids = list(type_project_ids)

        if product_id_param is not None:
            if product_id_param not in type_project_ids:
                product_id_param = -1
                product_ids = []
    elif product_id_param is not None and user is not None and not reads_everything(user):
        from services.access_service import request_project_access_map
        permitted_pids = set(request_project_access_map(user).keys())
        if product_id_param not in permitted_pids:
            product_id_param = -1
            product_ids = []

    # MCON-06: `counted=metrics` narrows the list to the projects the metrics totals count (no excluded portfolio, no
    # out-of-development project), for the links on the Posture and Flow pages. One value; anything else is a 400, not
    # a dropped filter. An explicit project is the scope itself (the metrics pages force-include it), so it is left alone.
    counted_param = (args.get('counted') or '').strip().lower() or None
    if counted_param is not None and counted_param != 'metrics':
        abort(400, description=f'Invalid counted filter: {counted_param!r}')
    if counted_param and product_id_param is None:
        counted_ids = metrics_counted_project_ids(user)
        product_ids = (counted_ids if product_ids is None
                       else [p for p in counted_ids if p in set(product_ids)])

    return {
        'start_date': start,
        'end_date': end,
        'sort_by': sort_by,
        'counted': counted_param,
        'severity': args.get('severity'),
        'product_id': product_id_param if product_id_param != -1 else None,
        'product_type': product_type_param,
        'environment_id': args.get('environment_id', type=int),
        'tool_name': args.get('tool'),
        'breached_only': args.get('breached') == 'true' or preset == 'sla_breached',
        'verified': True if verified_param == 'true' else (False if verified_param == 'false' else None),
        'false_p': True if false_p_param == 'true' else (False if false_p_param == 'false' else None),
        'age_bucket': args.get('age_bucket'),
        'exploitable_only': args.get('exploitable') == 'true' or preset == 'exploitable',
        'kev_only': args.get('kev_only') == 'true' or preset == 'kev_only',
        'kev': args.get('kev') == 'true' or preset == 'kev_listed',
        'high_epss_only': args.get('high_epss_only') == 'true' or preset == 'high_epss_only',
        'high_epss': args.get('high_epss') == 'true' or preset == 'high_epss',
        'search_query': (args.get('q') or '').strip(),
        'cve': cve_param or None,
        'cwe': cwe_number,
        'owasp': owasp_code,
        # `sca` / `os_package`: the standards page's dependency rows; `code`:
        # its code scope. Passed through as given: an unknown value lists
        # nothing instead of being dropped.
        'category': (args.get('category') or '').strip().lower() or None,
        'preset': preset,
        'risk_level': args.get('risk_level'),
        'product_ids': product_ids,
        'active_only': active_only,
        'status': status_param,
        'closed': closed_param,
        'advisory_verdict': advisory_verdict_param,
        'advisory_content': advisory_content_param,
        'vendor_status': vendor_status_param,
        'cpe_result': cpe_result_param,
        'dast_route': dast_route_param,
        'dast_prefix': dast_prefix_param,
        'component': component_param,
        'issue': issue_param,
    }


def _status_links():
    """The Findings page's Open / "All, closed included" control: this page with the other filters kept, minus the page
    number and every way of asking for closed findings (`status`, `closed`, `active`, `active_only`), then plus
    `status=all` for the second."""
    from urllib.parse import urlencode
    kept = [(k, v) for k, v in request.args.items()
            if k not in ('page', 'status', 'closed', 'active', 'active_only')]
    base = url_for('dashboard.all_findings')

    def href(extra=()):
        query = urlencode(kept + list(extra))
        return base + ('?' + query if query else '') + '#results'

    return {'open': href(), 'all': href([('status', 'all')])}


def _workbench_template_filters(ctx):
    """Filter state the shared workbench chrome renders. One name per concept
    across all three tabs, so the same filter bar partial serves each."""
    from services.finding_ledger_service import state_labels, view_set
    f = ctx['filters']
    return {
        'search_query': f['search_query'],
        'filter_cve': f.get('cve'),
        'filter_cwe': f.get('cwe'),
        'filter_owasp': f.get('owasp'),
        'filter_category': f.get('category'),
        'filter_counted': f.get('counted'),
        'filter_dast_route': f.get('dast_route'),
        'filter_dast_prefix': f.get('dast_prefix'),
        'filter_component': f.get('component'),
        'filter_severity': f['severity'],
        'filter_product': f['product_id'],
        'filter_tool': f['tool_name'],
        'filter_risk': f['risk_level'],
        'filter_breached': f['breached_only'],
        'filter_exploitable': f['exploitable_only'],
        'filter_kev': f.get('kev'),
        'filter_kev_only': f.get('kev_only'),
        'filter_high_epss': f.get('high_epss'),
        'filter_high_epss_only': f.get('high_epss_only'),
        'filter_age_bucket': f['age_bucket'],
        'filter_verified': f['verified'],
        'filter_false_p': f['false_p'],
        'filter_preset': f['preset'],
        'sort_by': f['sort_by'],
        'start_date': f['start_date'],
        'end_date': f['end_date'],
        'active_only': f.get('active_only', True),
        'filter_status': f.get('status'),
        'filter_closed': f.get('closed'),
        'view_set': view_set(f),
        'state_labels': state_labels(),
        'status_links': _status_links(),
        'filter_advisory_verdict': f.get('advisory_verdict'),
        'filter_advisory_content': f.get('advisory_content'),
        'filter_vendor_status': f.get('vendor_status'),
        'filter_cpe_result': f.get('cpe_result'),
        'filter_issue': f.get('issue'),
        # The select is drawn while the CPE check is on, or while a link carries the filter (its chip and value stay).
        'show_cpe_filter': bool(f.get('cpe_result')) or _cpe_check_on(),
        'filter_product_type': f.get('product_type'),
    }


def _cpe_check_on():
    from services.cpe_check_service import cpe_check_enabled
    return cpe_check_enabled()


def _workbench_template_panels(ctx, user):
    """ADV-13: the stored content-check dry run, on the Advisory mismatch view or the content filter.

    Admins and sec_admins only. The numbers cover the whole installation, and a workbench scope may only ever
    narrow what a person sees: a developer on /my-queue must not read totals from projects outside it. Switching
    the automation on is an admin decision anyway. The `advisory_content=` filter itself stays for everyone; it is
    narrowed by the scope like every other filter.
    """
    hidden = {'show_advisory_content_panel': False, 'advisory_content_run': None,
              'can_recompute_advisory_content': False}
    f = ctx['filters']
    if f.get('preset') != 'advisory_mismatch' and not f.get('advisory_content'):
        return hidden
    if getattr(user, 'role', None) not in ('admin', 'sec_admin'):
        return hidden
    from models import db
    from services.advisory_content_service import latest_dry_run_summary
    return {'show_advisory_content_panel': True, 'advisory_content_run': latest_dry_run_summary(db.session),
            'can_recompute_advisory_content': True}


def _workbench_template_paging(ctx):
    return {
        'page': ctx['page'],
        'per_page': ctx['per_page'],
        'total_count': ctx['total_count'],
        'total_pages': ctx['total_pages'],
        'start_index': ctx['start_index'],
        'end_index': ctx['end_index'],
    }


def _workbench_template_capabilities(ctx):
    return {
        'can_bulk': ctx['can_bulk'],
        'bulk_caps': ctx['bulk_caps'],
        'can_select_all_matching': ctx['can_select_all_matching'],
    }


def workbench_rows(findings_raw):
    """`workbench_row` for a page of findings, resolving each (project, severity) SLA policy once.

    Per row it was two or three policy lookups (project, portfolio, instance) -- 150 queries on a 50-row page
    for a handful of distinct (project, severity) pairs (PERF-02). Then one lookup per distinct pair, which still
    grew with the projects on the page; now every pair of the page in one query (PERF-03).
    """
    from services.sla_service import SLAService
    pairs = {(f.get('product_id'), f['severity']) for f in findings_raw if f.get('product_id') is not None}
    policy_cache = {key: policy['state'] for key, policy in SLAService.get_sla_policies(pairs).items()}
    rows = [workbench_row(f, policy_cache=policy_cache) for f in findings_raw]
    # LIC-01 part 2: the policy's verdict on a licence finding (a badge in the Finding cell). The policy is read once,
    # and only when a licence finding is on the page; an empty policy leaves every row without the key (no badge).
    from models import db
    from services.oss_licence_policy_service import verdicts_for_findings
    verdicts = verdicts_for_findings(db.session, findings_raw)
    for row in rows:
        if row['id'] in verdicts:
            row['licence_verdict'] = verdicts[row['id']]
    return rows


def workbench_row(f, policy_cache=None):
    """One findings-table row, shaped for the shared macros.

    /findings, /triage and /my-queue render the same eight columns from the
    same macros, but each used to build its own row dict off a different
    source — so the columns drifted (EPSS and KEV rendered in three
    different spellings, and /findings showed neither). One shape now.

    `policy_cache` memoises SLA policy states by (project_id, severity) across the rows of one page.
    """
    from utils.helpers import calculate_age, calculate_sla_status
    from services.locale_service import enum_label, format_ldate

    sev = f['severity']
    age = calculate_age(f['date']) if f['date'] else None
    sla_info = calculate_sla_status(f['date'], sev, f.get('sla_expiration_date'), product_id=f.get('product_id'),
                                    policy_cache=policy_cache)

    return {
        "id": f['id'], "title": f['title'], "severity": sev, "active": f.get('active', True),
        "date_str": format_ldate(f['date'], 'yMMMd') if f['date'] else gettext('Unknown'),
        "age": age,
        "sla_status": sla_info['label'] if sla_info else "N/A",
        "sla_class": sla_info['css_class'] if sla_info else "secondary",
        "sla_state": sla_info['status'] if sla_info else "success",
        "component_name": f.get('component_name'), "component_version": f.get('component_version'),
        "mitigated_date": format_ldate(f['mitigated'], 'yMMMd') if f.get('mitigated') else None,
        "tool": f.get('tool_name', 'Unknown'),
        "verified": f.get('verified', False), "false_p": f.get('false_p', False),
        "duplicate": f.get('duplicate', False), "out_of_scope": f.get('out_of_scope', False),
        "risk_accepted": f.get('risk_accepted', False),
        "state": f.get('state'),
        "source": f.get('source'),
        "sla_expiration": format_ldate(f['sla_expiration_date'], 'yMMMd') if f.get('sla_expiration_date') else gettext("N/A"),
        "date_iso": f['date'].isoformat() if f['date'] else "",
        "mitigated_iso": f['mitigated'].isoformat() if f.get('mitigated') else "",
        "product_name": f.get('product_name', 'Unknown'),
        "product_id": f.get('product_id'),
        "project_name": f.get('project_name', 'Generic'),
        "project_id": f.get('project_id'),
        "priority": f.get('priority'),
        "risk_level": f.get('risk_level'),
        "rl_label": (enum_label(f.get('risk_level'), 'risk_level')
                     if f.get('risk_level') and f.get('risk_level') != 'none' else gettext('No Score')),
        "rl_color": RISK_LEVEL_COLORS.get(f.get('risk_level'), 'light'),
        "score_pct": min(100, int((f.get('priority') or 0) / 1000 * 100)),
        "kev_listed": f.get('kev_listed', False),
        "epss_score": f.get('epss_score'),
        "is_unreviewed": f.get('under_review', False),
        "can_bulk": f.get('can_bulk', False),
        # INTG-09 part C: the finding's linked issue (`build_workbench_context` reads the page's in one query), for
        # `ui.tracker_chip` in the Finding cell; None without one.
        "issue_link": f.get('issue_link'),
        # The AI review's verdict in words (`latest_assessments`), for `ui.ai_verdict_chip`; None without a review.
        "ai_assessment": f.get('ai_assessment'),
    }


WORKBENCH_SCOPES = {
    # slug -> (endpoint, page title, tab label)
    'all':      ('dashboard.all_findings', 'Findings',     'All findings'),
    'triage':   ('dashboard.triage_queue', 'Triage Queue', 'Triage queue'),
    'my_queue': ('dashboard.my_queue',     'My Queue',     'My queue'),
}


def _workbench_scope_product_ids(scope, user):
    """Which products a workbench tab may show.

    This is the only thing that differs between the three tabs. Returning
    None means "no restriction"; returning an empty collection means "this
    user sees nothing here", which must not be confused with None.
    """
    if is_read_only(user) and scope in ('triage', 'my_queue'):
        # KC-03: a manager has no queue (their grants count for nothing); `[]`, never None.
        return []
    if scope == 'triage':
        if user.role in ('admin', 'sec_admin'):
            return None
        # The granted map, kept for the request by the workbench (PERF-03). For anyone but an admin it is
        # `get_all_product_access_levels` without the 'viewer' it gives every other project, which is never
        # maintainer or owner, so the list is the same.
        from services.access_service import request_project_access_map
        access = request_project_access_map(user)
        return [pid for pid, lvl in access.items() if lvl in ('maintainer', 'owner')]
    if scope == 'my_queue':
        return _get_user_assigned_product_ids(user) or []
    return None


def workbench_project_options(scope, user):
    """The Projects the tab's Project filter offers (SELECTOR-STD-01 P4): exactly the ones the tab lists.

    One call of `scope_options_service.options_for` per tab, each the decision that already narrows the tab's query:
    Findings the Projects the person holds a grant on (`read_finding_filters` turns any other `product_id` into "list
    nothing"; an administrator, a security administrator and a manager read every Project), Triage the Projects the
    person maintains or owns (`_workbench_scope_product_ids`: an administrator every Project, a manager none), My queue
    the Projects the person is assigned to. A choice outside the set still lists nothing; the filter no longer
    offers it.
    """
    from services.scope_options_service import options_for
    if scope == 'triage':
        return options_for(user, 'manage', kind='project', level='maintainer')
    if scope == 'my_queue':
        return options_for(user, 'assigned', kind='project')
    return options_for(user, 'view', kind='project')


def reader_product_scope(user):
    """The Projects a page outside the workbench may show `user` (INTG-13: the Dependency updates page).

    The workbench's rule, not a second one: admin and sec_admin get None (no restriction, as the triage tab gives
    them); everyone else gets the my-queue tab's scope, the Projects they are granted (RBAC, portfolio and team
    grants cascading), which is `[]` when they have none. An empty list is "sees nothing", never "no restriction".
    """
    if reads_everything(user):
        # KC-03: a manager reads every project, as admin and sec_admin do.
        return None
    return _workbench_scope_product_ids('my_queue', user)


def workbench_filters(scope, args, user):
    """The filter kwargs a workbench tab queries with: the shared vocabulary, narrowed to the tab's scope."""
    filters = read_finding_filters(args, user)
    scope_ids = _workbench_scope_product_ids(scope, user)
    if scope_ids is not None:
        # preset=assigned_to_me may also have set product_ids; intersect so a
        # scope can only ever narrow, never widen.
        preset_ids = filters.get('product_ids')
        filters['product_ids'] = (
            [pid for pid in scope_ids if pid in set(preset_ids)]
            if preset_ids is not None else list(scope_ids)
        )
    return filters


def _prefetch_workbench_settings():
    """PERF-03: the settings a workbench load reads one by one, in one query, into the per-request memo (PERF-02).

    The EPSS cut-off (every findings query), the product filter's two lists (the bulk decisions' exclusion check)
    and the CPE check switch (the filter bar). Every later `get()` of these keys is answered from the memo with the
    value and the environment fallback its own query would have given; the page reads the EPSS cut-off on every load,
    so this is never an extra query.
    """
    from services.settings_service import SettingsService
    SettingsService().get_many(['EPSS_THRESHOLD', 'EXCLUDED_TYPES', 'INCLUDED_PROJECTS', 'CPE_CHECK_ENABLED'])


MY_QUEUE_COUNT_TTL = 60


def my_queue_count(user, dojo_service):
    """The sidebar badge: /my-queue's total with no filters, from the same filters and query builder (BUG-01).

    Runs on every page, so it is one COUNT and cached per user for a minute; a finding closed a moment ago may
    still be in the badge until then.
    """
    from werkzeug.datastructures import MultiDict
    cache = current_app.config.get('CACHE')
    key = f"my_queue_count:v1:{user.id}"
    if cache:
        cached = cache.get(key)
        if cached is not None:
            return cached
    filters = workbench_filters('my_queue', MultiDict(), user)
    count = 0 if filters.get('product_ids') == [] else dojo_service.count_findings(**filters)
    if cache:
        cache.set(key, count, timeout=MY_QUEUE_COUNT_TTL)
    return count


def build_workbench_context(scope, args, user, dojo_service):
    """Shared context for /findings, /triage and /my-queue.

    The three render the same eight columns from the same macros but used to
    carry three different filter vocabularies, so switching tabs silently
    dropped every filter. They read one vocabulary now; only the product
    scope differs.
    """
    import math
    from services.access_service import remember_project_access_map

    # One read of the user's grants for the whole request (PERF-03): the scope, the filter reader's project check,
    # the rows' bulk decisions and the sidebar badge all answer from it; it was read up to five times.
    granted = remember_project_access_map(user)

    filters = workbench_filters(scope, args, user)
    _prefetch_workbench_settings()

    page = args.get('page', 1, type=int) or 1
    if page < 1:
        page = 1
    per_page = 50

    counts = dojo_service.get_finding_counts(**filters)
    # PERF-03: the rows read neither `source` nor `no_fix_auto_ra`, so their two lookups are skipped. The KPI strip's
    # total counts the same query the list counts (`get_finding_counts` builds it with the same filters, and its one
    # outer join is to n_vuln_intel's primary key), so the list reuses it -- except under `sort=age`, which narrows
    # the list to open findings and which the counts do not take.
    known_total = counts['total'] if filters.get('sort_by') != 'age' else None
    raw, total_count = dojo_service.get_all_findings(page=page, per_page=per_page, with_source=False,
                                                     known_total=known_total, **filters)

    total_pages = math.ceil(total_count / per_page) if total_count > 0 else 1

    from models import db
    from services.action_capability_service import ActionCapabilityService

    # Which rows may be selected for a bulk change, from the same decision the
    # bulk endpoint enforces (ActionCapabilityService.can_bulk_action). One
    # grant map for the page and one decision per distinct project, never one
    # per row; exclusion and access are cached for the request.
    is_privileged = getattr(user, 'role', '') in ('admin', 'sec_admin')
    distinct_pids = {f.get('product_id') for f in raw if f.get('product_id')}

    # "Select all N matching" reaches beyond the page, so it is offered only
    # when the whole filtered scope is known and permitted: one project (or
    # an explicit project list) the user may bulk-change. An unscoped
    # non-privileged view could include projects they only read.
    scoped_pids = []
    if not is_privileged:
        if filters.get('product_id'):
            scoped_pids = [filters['product_id']]
        elif filters.get('product_ids'):
            scoped_pids = list(filters['product_ids'])
    # The access levels those decisions read: `get_all_product_access_levels(user)` for these projects, from the
    # kept grants (a project without a grant is 'viewer' there).
    user_access_map = ({} if is_privileged else
                       {pid: granted.get(pid, 'viewer') for pid in distinct_pids | set(scoped_pids)})

    # PERF-03: the exclusion verdict of every project the decisions below will ask about, in one query instead of
    # two per project. They ask only once the access check has passed: per row project for the rows, and for the
    # whole list at once for "select all".
    def _may_change(pid):
        return is_privileged or (ActionCapabilityService._rank(user_access_map.get(pid))
                                 >= ActionCapabilityService._rank('developer'))
    exclusion_pids = [pid for pid in distinct_pids if _may_change(pid)]
    if scoped_pids and all(_may_change(pid) for pid in scoped_pids):
        exclusion_pids += scoped_pids
    if exclusion_pids:
        ActionCapabilityService.prefetch_project_exclusions(db.session, exclusion_pids)

    row_decision = {
        pid: bool(ActionCapabilityService.can_bulk_action(
            db.session, user, [pid], 'false_positive', access_map=user_access_map))
        for pid in distinct_pids
    }
    for f in raw:
        f['can_bulk'] = row_decision.get(f.get('product_id'), False)

    # METRICS-ALLTIME: a list that asks for closed findings (`status=all` or `closed=`, the Findings page's "All, closed
    # included" control) offers a checkbox only on a finding that is open: the bulk actions (mitigate, false positive,
    # risk acceptance) mean nothing on a closed one. Every row names its state (the chip), and a closed row that is
    # a risk acceptance says whether it is an awaiting-fix acceptance (one statement, only when such a row is on the page).
    from services.finding_ledger_service import awaiting_fix_ids, state_of
    closed_view = bool(filters.get('closed')) or filters.get('status') == 'all'
    awaiting = awaiting_fix_ids(db.session, [f['id'] for f in raw if f.get('risk_accepted')])
    for f in raw:
        f['state'] = state_of(f, f.get('id') in awaiting)
        if closed_view and f['state'] != 'open':
            f['can_bulk'] = False

    # INTG-09 part C: the page's linked issues, one query whatever the rows (an empty page asks too, so the count is
    # the same on every page), no join in the findings query; the Finding cell draws `ui.tracker_chip` from them.
    # INTG-12 part D: a member of an SCA group shows its group's issue (the same query, one outer join).
    from services.issue_group_reader_service import links_by_finding
    page_ids = [f['id'] for f in raw if f.get('id') is not None]
    links = links_by_finding(db.session, page_ids)
    for f in raw:
        f['issue_link'] = links.get(f.get('id'))
    # What the newest AI review of each row says, one query a page: the same words as on the finding's own page.
    from services.fp_decision_service import latest_assessments
    assessments = latest_assessments(db.session, page_ids)
    for f in raw:
        f['ai_assessment'] = assessments.get(f.get('id'))

    can_bulk = any(f.get('can_bulk', False) for f in raw)
    bulk_caps = {
        'false_positive': can_bulk,
        'risk_acceptance': can_bulk,
        'create_issue': False,
    }

    can_select_all_matching = False
    if is_privileged:
        can_select_all_matching = True
    elif scoped_pids:
        can_select_all_matching = bool(ActionCapabilityService.can_bulk_action(
            db.session, user, scoped_pids, 'false_positive', access_map=user_access_map))
    # "Select all N matching" resolves the filter again on the server, closed findings included: not offered on a list
    # that is not only open findings (`closed=open` is).
    if closed_view and filters.get('closed') != 'open':
        can_select_all_matching = False

    return {
        'filters': filters,
        'findings_raw': raw,
        'counts': counts,
        'page': page,
        'per_page': per_page,
        'total_count': total_count,
        'total_pages': total_pages,
        'start_index': (page - 1) * per_page + 1 if total_count > 0 else 0,
        'end_index': min(page * per_page, total_count),
        'can_bulk': can_bulk,
        'bulk_caps': bulk_caps,
        'can_select_all_matching': can_select_all_matching,
    }


#: Query parameters that do not narrow a findings list: the page, its size and the month the sidebar carries.
_NOT_A_FILTER = frozenset({'page', 'per_page', 'month', 'sort'})


def _narrowed_by_filter(args):
    """True when the request carries a filter value. Used only to decide which empty text the Findings page draws."""
    return any(value.strip() for key in args for value in args.getlist(key) if key not in _NOT_A_FILTER)


@dashboard_bp.route('/findings')
@login_required
def all_findings():
    """The unscoped workbench tab. /triage and /my-queue are the same page
    with a product scope applied; all three share build_workbench_context."""
    from models import db
    from models.native import NativeScanTool

    dojo_service = current_app.config['DOJO_SERVICE']
    ctx = build_workbench_context('all', request.args, current_user, dojo_service)
    _, _, month = get_date_range(request)

    project_options = workbench_project_options('all', current_user)
    tools = [t.name for t in db.session.query(NativeScanTool).order_by(NativeScanTool.name).all()]

    rows = workbench_rows(ctx['findings_raw'])
    # ONBOARD-01 part B: asked only when the list is empty and nothing narrows it (a page number and the month are not
    # a filter); with a row on screen the statement is not sent.
    installation_empty = (not rows and not _narrowed_by_filter(request.args)) and _installation_empty()

    return render_template(
        'findings.html',
        installation_empty=installation_empty,
        findings=rows,
        counts=ctx['counts'],
        project_options=project_options,
        tools=tools,
        current_month=month,
        active_view='all',
        **_workbench_template_filters(ctx),
        **_workbench_template_paging(ctx),
        **_workbench_template_capabilities(ctx),
        **_workbench_template_panels(ctx, current_user),
    )



@dashboard_bp.route('/advisory-content/dry-run', methods=['POST'])
@login_required
def recompute_advisory_content_dry_run():
    """ADV-13: compute the content-check dry run now, in the background; admins only."""
    if current_user.role not in ('admin', 'sec_admin'):
        flash(gettext('Access denied: only an administrator can compute the dry run.'), 'danger')
        return redirect(url_for('dashboard.all_findings', preset='advisory_mismatch'))
    from models import db
    from services.advisory_content_service import claim_dry_run_slot, trigger_dry_run_summary
    from utils.audit import log_action
    if not claim_dry_run_slot(db.session):
        flash(gettext('A dry run was started in the last 10 minutes; reload the page shortly.'), 'info')
        return redirect(url_for('dashboard.all_findings', preset='advisory_mismatch') + '#advisoryContentPanel')
    trigger_dry_run_summary(current_app._get_current_object())
    log_action('advisory_content_dry_run_requested', target_type='advisory_content',
               detail='Requested the advisory content check dry run.')
    flash(gettext('The dry run is being computed; reload the page in a minute.'), 'info')
    return redirect(url_for('dashboard.all_findings', preset='advisory_mismatch') + '#advisoryContentPanel')


@dashboard_bp.route('/triage')
@login_required
def triage_queue():
    """Same table, same filters as /findings — scoped to products this user
    maintains or owns. Was a separate query that paginated in Python and
    carried its own, narrower filter vocabulary."""
    from models import db
    from models.native import NativeScanTool

    dojo_service = current_app.config['DOJO_SERVICE']
    ctx = build_workbench_context('triage', request.args, current_user, dojo_service)
    _, _, month = get_date_range(request)

    project_options = workbench_project_options('triage', current_user)
    tools = [t.name for t in db.session.query(NativeScanTool).order_by(NativeScanTool.name).all()]

    return render_template('triage.html',
                           findings=workbench_rows(ctx['findings_raw']),
                           counts=ctx['counts'],
                           project_options=project_options,
                           tools=tools,
                           current_month=month,
                           active_view='triage',
                           **_workbench_template_filters(ctx),
                           **_workbench_template_paging(ctx),
                           **_workbench_template_capabilities(ctx),
                           **_workbench_template_panels(ctx, current_user))


@dashboard_bp.route('/my-queue')
@login_required
def my_queue():
    """Same table, same filters as /findings — scoped to the products this
    user is assigned to. Was loading every assigned finding into memory and
    filtering and paginating the list in Python."""
    from models import db
    from models.native import NativeScanTool

    dojo_service = current_app.config['DOJO_SERVICE']
    ctx = build_workbench_context('my_queue', request.args, current_user, dojo_service)
    _, _, month = get_date_range(request)

    project_options = workbench_project_options('my_queue', current_user)
    tools = [t.name for t in db.session.query(NativeScanTool).order_by(NativeScanTool.name).all()]

    return render_template('my_queue.html',
                           findings=workbench_rows(ctx['findings_raw']),
                           counts=ctx['counts'],
                           project_options=project_options,
                           tools=tools,
                           current_month=month,
                           active_view='my_queue',
                           **_workbench_template_filters(ctx),
                           **_workbench_template_paging(ctx),
                           **_workbench_template_capabilities(ctx),
                           **_workbench_template_panels(ctx, current_user))



REVIEW_QUEUE_PAGE_SIZE = 50


def _assignable_users(session, scope_ids):
    """People a case in this scope may be assigned to.

    Bounded and scope-aware: assignment must not become a directory of every
    user in the deployment, and it must not offer somebody who cannot see the
    finding the case is about.
    """
    from sqlalchemy import func, or_
    from models import User
    from models.native import NativeAppUser, NativeProjectMember
    from services.user_identity import normalize_email
    from utils.roles import READ_ONLY_ROLES

    # KC-03: a read-only role (manager) cannot work a case, so it is never offered, whatever it is granted.
    # Few people hold it, so the addresses are read once.
    read_only_emails = [row[0] for row in session.query(func.lower(User.email))
                        .filter(User.role.in_(READ_ONLY_ROLES), User.email.isnot(None)).all()]

    if scope_ids is None:
        query = session.query(NativeAppUser)
        if read_only_emails:
            query = query.filter(or_(NativeAppUser.email.is_(None),
                                     ~func.lower(NativeAppUser.email).in_(read_only_emails)))
        return query.order_by(NativeAppUser.username).limit(200).all()

    ids = [int(p) for p in scope_ids]
    if not ids:
        return []

    # `NativeProjectMember.user_id` is the Keycloak subject (the dashboard
    # `User.id`), not an `n_app_user` id — the two live on different binds and
    # there is no join between them. Resolve through email, which is what both
    # sides actually agree on.
    subjects = {row[0] for row in session.query(NativeProjectMember.user_id)
                .join(User, User.id == NativeProjectMember.user_id)
                .filter(NativeProjectMember.product_id.in_(ids), User.role.notin_(READ_ONLY_ROLES)).all()}
    if not subjects:
        return []
    # LOGIN-07-F1: compared ignoring case on both sides. If two n_app_user rows ever differ only by the case of
    # their e-mail, the lowest id stands for the person, as in `find_native_user_by_email`.
    emails = {normalize_email(row[0]) for row in session.query(User.email)
              .filter(User.id.in_(list(subjects))).all() if row[0]}
    emails.discard('')
    if not emails:
        return []
    rows = (session.query(NativeAppUser)
            .filter(func.lower(NativeAppUser.email).in_(list(emails)))
            .order_by(NativeAppUser.username, NativeAppUser.id).all())
    lowest = {}
    for row in rows:
        key = normalize_email(row.email)
        lowest[key] = min(lowest.get(key, row.id), row.id)
    return [row for row in rows if lowest[normalize_email(row.email)] == row.id][:200]


def _native_user_id(user):
    """The n_app_user id for a logged-in user, or None. Never creates a row. Matched by e-mail only (KC-02)."""
    from models import db
    from services.findings_service import find_native_user_by_email
    row = find_native_user_by_email(db.session, getattr(user, 'email', None))
    return row.id if row is not None else None


def _review_queue_scope_ids(user):
    """Product ids this user may see review cases for, or None for unrestricted.

    None means "no filter" and is returned ONLY for admin/sec_admin. Every other
    user gets their explicit RBAC scope; an empty scope stays empty, which
    `review_case_service.list_cases` renders as "nothing", never as "everything".
    """
    if getattr(user, 'role', None) in ('admin', 'sec_admin'):
        return None
    return _get_user_assigned_product_ids(user)


def _review_queue_product_names(session, cases):
    """Product id → name for the cases on one page.

    One query for the page rather than a join per row: `product_id` is
    denormalised on the case precisely so the queue does not have to walk
    test → environment → product to print a label — and it is the merged
    hierarchy's `NativeEnvironment.product_id` that a walk would get wrong for
    every environment created after the rename.
    """
    from models.native import NativeProject

    ids = {c.product_id for c in cases if c.product_id}
    if not ids:
        return {}
    return {row[0]: row[1] for row in
            session.query(NativeProject.id, NativeProject.name)
            .filter(NativeProject.id.in_(list(ids))).all()}


@dashboard_bp.route('/review-queue')
@login_required
def review_queue():
    """Manual review queue: the work that needs a person, with owners and due dates.

    Reads the same review-case source the filters and the counters use, so a
    filtered view is a subset of the queue rather than a separately computed
    list that can disagree with it.
    """
    from models import db
    from models.native import NativeReviewCase
    from services import review_case_service

    scope_ids = _review_queue_scope_ids(current_user)

    requested_types = [t for t in request.args.getlist('type')
                       if t in review_case_service.CASE_TYPES]
    status = request.args.get('status', 'open')
    if status not in ('open', 'resolved', 'dismissed', 'all'):
        status = 'open'
    mine = request.args.get('mine') == '1'
    overdue_only = request.args.get('overdue') == '1'

    owner_id = None
    if mine:
        # Read-only lookup on purpose: FindingsService.resolve_auth_user_id() CREATES
        # the native user row when it misses, and a GET that renders a queue must
        # not write one.
        owner_id = _native_user_id(current_user)
        if owner_id is None:
            # No native user row means this person owns nothing. Show an empty
            # queue rather than silently dropping the filter and showing all.
            return render_template(
                'review_queue.html', cases=[], summary={'total': 0, 'overdue': 0, 'by_type': {}},
                case_type_labels=review_case_service.CASE_TYPE_LABELS,
                case_types=review_case_service.CASE_TYPES,
                selected_types=requested_types, status=status, mine=mine,
                overdue_only=overdue_only, page=1, per_page=REVIEW_QUEUE_PAGE_SIZE,
                total_count=0, total_pages=1, assignable_users=[],
                product_names={},
                active_view='review_queue')

    # Paged. A page size with no total is a list that silently ends: the 201st
    # case existed and nothing in the interface said so.
    page = max(1, request.args.get('page', default=1, type=int) or 1)
    per_page = REVIEW_QUEUE_PAGE_SIZE
    filters = dict(product_ids=scope_ids, case_types=requested_types or None,
                   status=status, owner_id=owner_id, overdue_only=overdue_only)
    total = review_case_service.count_cases(db.session, **filters)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)
    cases = review_case_service.list_cases(
        db.session, limit=per_page, offset=(page - 1) * per_page,
        with_finding=True, with_owner=(status != 'open'), **filters)
    summary = review_case_service.queue_summary(db.session, product_ids=scope_ids)

    return render_template('review_queue.html',
                           cases=cases,
                           summary=summary,
                           product_names=_review_queue_product_names(db.session, cases),
                           case_type_labels=review_case_service.CASE_TYPE_LABELS,
                           case_types=review_case_service.CASE_TYPES,
                           selected_types=requested_types,
                           status=status,
                           mine=mine,
                           overdue_only=overdue_only,
                           page=page,
                           per_page=per_page,
                           total_count=total,
                           total_pages=total_pages,
                           assignable_users=_assignable_users(db.session, scope_ids),
                           active_view='review_queue')


@dashboard_bp.route('/review-queue/<int:case_id>/resolve', methods=['POST'])
@login_required
def resolve_review_case(case_id):
    """Close one case with a stated resolution.

    Authorized against the case's OWN product, not against the queue the caller
    happened to be looking at — a case id from another project is refused even
    though it was reachable by guessing the id.
    """
    from models import db
    from models.native import NativeReviewCase
    from services import review_case_service

    case = db.session.get(NativeReviewCase, case_id)
    if case is None:
        abort(404)

    scope_ids = _review_queue_scope_ids(current_user)
    if scope_ids is not None and case.product_id not in set(scope_ids):
        abort(403)

    resolution = (request.form.get('resolution') or '').strip()
    if not resolution:
        flash(gettext('A resolution note is required to close a review case.'), 'danger')
        return redirect(url_for('dashboard.review_queue'))

    status = request.form.get('status', NativeReviewCase.STATUS_RESOLVED)
    if status not in (NativeReviewCase.STATUS_RESOLVED, NativeReviewCase.STATUS_DISMISSED):
        status = NativeReviewCase.STATUS_RESOLVED

    dojo_service = current_app.config.get('DOJO_SERVICE')
    actor_id = dojo_service.resolve_auth_user_id(
        getattr(current_user, 'email', None), display_name=getattr(current_user, 'name', None)
    ) if dojo_service is not None else None

    try:
        closed = review_case_service.resolve_case(
            db.session, case_id, resolution=resolution, actor_id=actor_id,
            actor=current_user, status=status, commit=True)
    except Exception:
        # The closure and its audit entry succeed or fail together. Telling the
        # user it was closed when it was rolled back would be worse than saying
        # nothing happened.
        current_app.logger.exception('Failed to close review case %s', case_id)
        flash(gettext('The review case could not be closed; nothing was changed.'), 'danger')
        return redirect(safe_referrer() or url_for('dashboard.review_queue'))
    if closed is None:
        flash(gettext('That review case was already closed.'), 'info')
    else:
        flash(gettext('Review case closed.'), 'success')
    return redirect(safe_referrer() or url_for('dashboard.review_queue'))


@dashboard_bp.route('/review-queue/<int:case_id>/assign', methods=['POST'])
@login_required
def assign_review_case(case_id):
    """Give a case an owner, authorized against the case's OWN project."""
    from models import db
    from models.native import NativeReviewCase, NativeAppUser
    from services import review_case_service

    case = db.session.get(NativeReviewCase, case_id)
    if case is None:
        abort(404)

    scope_ids = _review_queue_scope_ids(current_user)
    if scope_ids is not None and case.product_id not in set(scope_ids):
        abort(403)

    owner_id = request.form.get('owner_id', type=int)
    if owner_id is not None:
        # The assignee has to be somebody who can actually see this case's
        # project, or assignment becomes a way to hand work to a person who
        # cannot open it.
        allowed = {u.id for u in _assignable_users(
            db.session, [case.product_id] if case.product_id is not None else scope_ids)}
        if owner_id not in allowed and db.session.get(NativeAppUser, owner_id) is None:
            abort(400)

    due_raw = (request.form.get('due_date') or '').strip()
    due_date = None
    if due_raw:
        from datetime import datetime as _dt
        try:
            due_date = _dt.strptime(due_raw, '%Y-%m-%d').date()
        except ValueError:
            flash(gettext('Due date must be YYYY-MM-DD.'), 'danger')
            return redirect(safe_referrer() or url_for('dashboard.review_queue'))

    try:
        review_case_service.assign_case(
            db.session, case_id, owner_id=owner_id,
            actor=current_user,
            due_date=due_date, commit=True)
    except review_case_service.ReviewCaseError as exc:
        flash(str(exc), 'warning')
        return redirect(safe_referrer() or url_for('dashboard.review_queue'))
    except Exception:
        current_app.logger.exception('Failed to reassign review case %s', case_id)
        flash(gettext('The review case could not be reassigned; nothing was changed.'), 'danger')
        return redirect(safe_referrer() or url_for('dashboard.review_queue'))

    flash(gettext('Review case reassigned.'), 'success')
    return redirect(safe_referrer() or url_for('dashboard.review_queue'))


@dashboard_bp.route('/api/activity-center')
@login_required
def activity_center_data():
    """Live JSON endpoint feeding the persistent Activity & Notification Center."""
    from models.native import NativeFinding, NativeRiskAcceptance, NativeTestImport, NativeProject, NativeTest, NativeEnvironment, NativeEngagement
    from models import db
    from services.sla_service import SLAService

    assigned_product_ids = _get_user_assigned_product_ids(current_user)

    # 1. SLA Breaches / Urgent Findings: the SLA metrics' breach (RETRO-02), enabled policies only, UTC day.
    # The policy is joined, not tested with `IN (subquery)`: see SLAService.enabled_pairs_table().
    pairs = SLAService.enabled_pairs_table()
    breaches_q = (db.session.query(NativeFinding, NativeProject)
                  .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                  .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                  .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                  .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity))
                  .filter(SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, pairs=pairs)))
    
    if assigned_product_ids:
        breaches_q = breaches_q.filter(NativeProject.id.in_(assigned_product_ids))
    else:
        breaches_q = breaches_q.filter(False)
        
    breaches = breaches_q.order_by(NativeFinding.sla_expiration_date.asc()).limit(8).all()
    sla_breaches_data = []
    for f, prod in breaches:
        sla_breaches_data.append({
            'id': f.id,
            'title': f.title,
            'severity': f.severity,
            'product_name': prod.name,
            'product_id': prod.id,
            'risk_level': f.risk_level or 'urgent',
            'expiration': format_ldate(f.sla_expiration_date, 'yMMMd') if f.sla_expiration_date else gettext('Expired'),
            'url': url_for('projects.finding_details', finding_id=f.id)
        })
        
    # 2. Pending Risk Acceptances
    from services.risk_approval_service import is_eligible_approver
    pending_ra_q = db.session.query(NativeRiskAcceptance).filter(NativeRiskAcceptance.status == 'pending')
    if assigned_product_ids:
        pending_ra_q = (pending_ra_q
                        .join(NativeRiskAcceptance.findings)
                        .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                        .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                        .filter(NativeEnvironment.product_id.in_(assigned_product_ids))
                        .distinct())
    else:
        pending_ra_q = pending_ra_q.filter(False)

    pending_ra = pending_ra_q.order_by(NativeRiskAcceptance.created_at.desc()).limit(8).all()
    
    pending_ra_data = []
    for ra in pending_ra:
        eligible, _ = is_eligible_approver(current_user, ra)
        prod_name = 'General'
        if ra.findings:
            f0 = ra.findings[0]
            if f0.test and f0.test.environment and f0.test.environment.product:
                prod_name = f0.test.environment.product.name
        # NativeAppUser has no `name` column -- reading one raised AttributeError
        # and took the whole Activity Center endpoint down as soon as a pending
        # risk acceptance had a requester. Same display-name fallback the
        # notification and analytics pipelines use.
        requester = ra.owner or ra.created_by
        requester_name = _user_display_name(requester) if requester else 'Unknown'
        pending_ra_data.append({
            'id': ra.id,
            'name': ra.name or f"Risk Acceptance #{ra.id}",
            'title': ra.name or f"Risk Acceptance #{ra.id}",
            'product_name': prod_name,
            'requester_name': requester_name,
            'created_at': format_ldate(ra.created_at, 'yMMMd') if ra.created_at else '',
            'eligible': eligible,
            'url': url_for('projects.risk_acceptances_list')
        })
        
    # 3. Recent Scans / Imports (a DAST-02 move's twin row is not a scan)
    recent_scans_q = (db.session.query(NativeTestImport)
                      .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
                      .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                      .filter(NativeTestImport.is_scan()))
    if assigned_product_ids:
        recent_scans_q = recent_scans_q.filter(NativeEnvironment.product_id.in_(assigned_product_ids))
    else:
        recent_scans_q = recent_scans_q.filter(False)

    recent_imports = (recent_scans_q
                      .order_by(NativeTestImport.created.desc())
                      .limit(6).all())
    recent_scans_data = []
    for imp in recent_imports:
        test = imp.test
        tool_name = 'Scanner'
        if test:
            tool_name = getattr(test, 'title', None) or (test.scan_tool.name if getattr(test, 'scan_tool', None) else 'Scanner')
        prod_name = test.environment.product.name if (test and test.environment and test.environment.product) else 'Project'
        recent_scans_data.append({
            'id': imp.id,
            'tool_name': tool_name,
            'product_name': prod_name,
            'findings_count': (imp.findings_untouched or 0) + (imp.findings_new or 0),
            'new_count': imp.findings_new or 0,
            'import_time': format_ldate(imp.created, 'MMMdHm') if imp.created else ''
        })
        
    unread_count = len(sla_breaches_data) + sum(1 for ra in pending_ra_data if ra['eligible'])
    
    return jsonify({
        'unread_count': unread_count,
        'total_badge_count': unread_count,
        'sla_breaches': sla_breaches_data,
        'breaches': sla_breaches_data,
        'pending_approvals': pending_ra_data,
        'pending_ra': pending_ra_data,
        'recent_scans': recent_scans_data
    })

@dashboard_bp.route('/products')
@login_required
def list_products():
    from models.native import NativeProduct
    dojo_service = current_app.config['DOJO_SERVICE']
    
    raw_types = dojo_service.session.query(NativeProduct).order_by(NativeProduct.id).all()
    # The same exclusion and INCLUDED_PROJECTS rule as the Projects page (DASH-01): no Product name is built into
    # the code; an excluded Product is listed only with the Projects INCLUDED_PROJECTS keeps.
    excluded_types, included_projects = ProjectPolicyService.get_exclusion_settings(
        current_app.config['SETTINGS_SERVICE'])

    processed = []
    for pt, pt_projects in ProjectPolicyService.listed_projects_by_portfolio(
            raw_types, excluded_types, included_projects):
        projects = []
        for p in pt_projects:
            projects.append({
                "id": p.id,
                "name": p.name,
                "manager": f"{p.product_manager.first_name} {p.product_manager.last_name}" if p.product_manager else "Unassigned",
                "technical": f"{p.technical_contact.first_name} {p.technical_contact.last_name}" if p.technical_contact else "Unassigned"
            })
            
        processed.append({
            "id": pt.id,
            "name": pt.name,
            "description": pt.description or f"Unified security profile for {pt.name} components.",
            "project_count": len(projects),
            "projects": projects
        })
        
    # ONBOARD-01 part B: asked only when no Product is listed; a Product on screen means a Product row exists.
    installation_empty = False if processed else _installation_empty()
    return render_template('products.html', products=processed, active_view='products',
                           installation_empty=installation_empty)

def _prefetch_metrics_settings(*extra_keys):
    """Read every setting a metrics page is about to need in one query.

    `SettingsService.get()` remembers a value for the rest of the request, but only after it has asked for it:
    the three metrics pages each read their keys one by one (the product filter's two lists, the coverage policy,
    the EPSS cut-off, the late-stream parameters, the AI budget), one SELECT per key. `get_many()` fills that same
    memo, so every later `get()` of these keys is answered from it, with the same value and the same environment
    fallback it would have got from its own query. A key not listed here is simply read on its own as before.
    """
    from services.findings_service import FindingsService
    from services.settings_service import SettingsService
    # EPSS_THRESHOLD is read on every metrics page by the sidebar badge's count for a user with grants (MCON-07 step 6).
    # The What's new window decides which entries to show by their `enabled_by` switches, one get() each: two more
    # SELECTs on every metrics page an administrator opens. They ride in this query too.
    from services.whats_new import ENTRIES
    whats_new_switches = sorted({e.enabled_by for e in ENTRIES if e.enabled_by})
    keys = ['EXCLUDED_TYPES', 'INCLUDED_PROJECTS', 'EPSS_THRESHOLD', *FindingsService.GRADING_SETTING_DEFAULTS,
            *extra_keys, *whats_new_switches]
    SettingsService().get_many(keys)


def _resolve_metrics_scope():
    """Resolve the one authorized scope this request is about.

    Replaces the previous parse-and-hope: `days` fell back to 30 on any garbage, an
    unknown severity was carried through as a filter that filtered nothing, and no
    parameter was ever checked against what the user is allowed to see. MET-00 measured
    the consequence -- a non-admin and an admin saw identical numbers on 18 of 18
    comparable routes.

    Validation failures become 400 and a scope that does not exist for this user becomes
    404. 404 rather than 403 on purpose: "this project exists but is not yours" is an
    enumeration oracle over small sequential ids.
    """
    from services.metrics_scope_service import (
        resolve_metrics_scope, ScopeNotFound, ScopeValidationError, DEFAULT_MAX_DAYS)

    # The day cap is a constant (SET-02 group F): the page offers at most 180 days, nobody tunes it.
    # The user's access map is kept for the rest of the request: the sidebar badge needs the same one (MCON-07).
    from services.access_service import remember_project_access_map
    try:
        scope = resolve_metrics_scope(current_user, request.args, max_days=DEFAULT_MAX_DAYS,
                                      access_map_provider=remember_project_access_map)
        return scope
    except ScopeValidationError as e:
        abort(400, description=str(e))
    except ScopeNotFound as e:
        abort(404, description=str(e))


def _available_filter_options(all_products, selected_type, selected_product_id, scope=None,
                              include_environments=True):
    """Derive filter dropdown options from the authorized hierarchy.

    1. available_types: a `ScopeOptions` of the Products present in the user's authorized projects (by id).
    2. available_projects: a `ScopeOptions` of the authorized projects, optionally narrowed by selected_type,
       never collapsed to just selected_product_id.
    3. available_environments: a `ScopeOptions` of the Environments belonging to selected_product_id (if a project
       is selected), empty otherwise. A page without an environment filter passes ``include_environments=False``
       and gets the empty set without a query (MCON-07 step 6).

    The Project and Environment sets wrap rows the page already read (`options_from_rows`, no statement): the
    page's query stays the authority for what it lists, so the filter never offers a Project it cannot show.
    """
    if scope is not None and not scope.is_unrestricted:
        allowed = scope.allowed_project_ids
        authed_products = [p for p in all_products if p.get('info', {}).get('id') in allowed]
    else:
        authed_products = list(all_products)

    from services.scope_service import metric_scope
    authed_products = metric_scope(authed_products, force_include_ids=[selected_product_id] if selected_product_id else None)

    # (id, name) pairs of the Products the listed Projects belong to, as the filter control's options (SELECTOR-STD-01
    # P8): the id is what the filter posts. A Project without a Product has no id and is not a choice.
    from services.scope_options_service import options_from_products
    available_types = options_from_products('view', {
        p['info']['type_id']: p['info']['type'] for p in authed_products
        if p.get('info', {}).get('type_id') is not None and p['info'].get('type')}.items())

    if selected_type:
        available_projects = [
            p for p in authed_products if p.get('info', {}).get('type') == selected_type
        ]
    else:
        available_projects = authed_products

    from services.scope_options_service import options_from_rows
    available_projects = options_from_rows('view', 'project', projects=[
        (p['info']['id'], p['info'].get('name') or p.get('name') or '', p['info'].get('type_id'),
         p['info'].get('type') or '')
        for p in available_projects if p.get('info', {}).get('id') is not None])

    env_rows = []
    if selected_product_id and include_environments:
        from models.native import NativeEnvironment
        from models import db
        envs = db.session.query(NativeEnvironment).filter(
            NativeEnvironment.product_id == selected_product_id
        ).order_by(NativeEnvironment.name.asc()).all()
        env_rows = [(e.id, e.name) for e in envs]
    available_environments = options_from_rows('read', 'environment', environments=env_rows,
                                               project_id=selected_product_id)

    return available_types, available_projects, available_environments


def _metrics_selected_type_id(scope, available_types):
    """The Product the filter shows as chosen: the scope's id, or, when only the legacy name came with a Project, the
    id of the option that carries that name (no statement). None when nothing is chosen."""
    if scope.product_type_id is not None:
        return scope.product_type_id
    if scope.product_type:
        for row in available_types.products:
            if row.name == scope.product_type:
                return row.id
    return None


def _filter_products_by_params(products, selected_type, selected_product_id, scope=None):
    # Authorization before selection: a user may only narrow within what they are
    # allowed to see, and "allowed to see nothing" must produce nothing rather than
    # falling through to the organisation-wide list.
    if scope is not None and not scope.is_unrestricted:
        allowed = scope.allowed_project_ids
        products = [p for p in products if p.get('info', {}).get('id') in allowed]

    if selected_type:
        products = [p for p in products if p.get('info', {}).get('type') == selected_type]
    if selected_product_id:
        products = [p for p in products if p.get('info', {}).get('id') == selected_product_id]

    # Every metrics tab is a cross-project view, so out-of-development projects
    # come out here -- once, rather than in each tab's reducers. Asking for one
    # project by id is the exception: there that project IS the scope, and
    # zeroing it would be a lie.
    from services.scope_service import metric_scope
    return metric_scope(products, force_include_ids=[selected_product_id] if selected_product_id else None)

# -- the five tabs this replaced (MCON-05) ------------------------------------
#
# Executive, SecOps, Program, Remediation and Tools became three pages, one
# question each. Old bookmarks land on the page that now answers their
# question, carrying only the filters that page takes: a value the new page
# would reject (a severity the old tabs ignored, `days` on a snapshot) is
# dropped rather than turned into a 400.
#
# 302, not 301: two targets depend on the viewer's role, and a browser caches a
# 301 per URL, not per user. It also keeps the mapping changeable during
# acceptance.

_METRICS_PAGE_KEYS = {
    'dashboard.metrics_posture': ('product_type_id', 'product_id', 'environment_id', 'severity'),
    'dashboard.metrics_flow': ('product_type_id', 'product_id', 'environment_id', 'severity', 'days'),
    'dashboard.metrics_operations': ('product_type_id', 'product_id', 'days'),
}
_METRICS_SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')


def _metrics_page_args(endpoint, args):
    """The subset of `args` the target metrics page takes, well-formed only."""
    keys = _METRICS_PAGE_KEYS[endpoint]
    out = {}
    for key in keys:
        value = (args.get(key) or '').strip()
        if not value:
            continue
        if key in ('product_type_id', 'product_id', 'environment_id', 'days'):
            number = ascii_int(value)       # ISDIGIT-INT: not isdigit(), which passes '\u00b2'
            if number is None:
                continue
            value = str(number)
        if key == 'severity':
            if value.lower() not in _METRICS_SEVERITIES:
                continue
            value = value.title()
        out[key] = value
    if 'environment_id' in out and 'product_id' not in out:
        del out['environment_id']
    return out


@dashboard_bp.app_template_global()
def metrics_url(endpoint):
    """Sidebar link to a metrics page, keeping the current metrics filters.

    Only from a metrics page: another page's query string (a findings filter
    such as `severity=Critical,High`) is not a metrics scope.
    """
    from flask import request as _request
    current = _request.endpoint or ''
    args = _request.args if current in _METRICS_PAGE_KEYS else {}
    return url_for(endpoint, **_metrics_page_args(endpoint, args))


def _legacy_metrics_target(tab):
    ops = 'dashboard.metrics_operations' if reads_everything(current_user) \
        else 'dashboard.metrics_posture'
    return {
        'executive': 'dashboard.metrics_posture',
        'program': 'dashboard.metrics_posture',
        'remediation': 'dashboard.metrics_flow',
        'secops': ops,
        'tools': ops,
    }.get(tab, 'dashboard.metrics_posture')


def _legacy_metrics_redirect(tab):
    target = _legacy_metrics_target(tab)
    return redirect(url_for(target, **_metrics_page_args(target, request.args)), code=302)


@dashboard_bp.route('/metrics', strict_slashes=False)
@login_required
def metrics():
    return _legacy_metrics_redirect(request.args.get('tab'))


@dashboard_bp.route('/metrics/<any(executive, secops, program, remediation, tools):tab>', strict_slashes=False)
@login_required
def metrics_legacy_tab(tab):
    return _legacy_metrics_redirect(tab)


def _alltime_card(scope, project_ids):
    """METRICS-ALLTIME: the "All time" card of the Posture page, from ONE aggregate statement
    (`finding_ledger_service.alltime_counts`).

    Scoped like every other number on the page: `project_ids` is the list the page already authorized (grants, the
    selected type / project, the metrics exclusions), narrowed by the environment and severity filters the page shows.
    Every count links to the Findings list with `closed=<state>` (open: the default list), carrying the same scope; the
    list counts with the same conditions, so a number and the list it opens have the same length.
    """
    from models import db
    from services.finding_ledger_service import CLOSED_STATES, alltime_counts, state_labels
    from services.locale_service import format_ldate

    counts = alltime_counts(db.session, project_ids=project_ids, environment_id=scope.environment_id,
                            severity=scope.severity)
    base = {k: v for k, v in (('product_type', scope.product_type), ('product_id', scope.project_id),
                              ('environment_id', scope.environment_id), ('severity', scope.severity)) if v}
    if not scope.project_id:
        base['counted'] = 'metrics'

    def link(**extra):
        return url_for('dashboard.all_findings', **dict(base, **extra))

    labels = state_labels()
    closed_total = sum(counts[s] for s in CLOSED_STATES)
    lines = [{'state': s, 'label': labels[s], 'count': counts[s], 'href': link(closed=s) if counts[s] else None}
             for s in CLOSED_STATES]
    return {
        'total': counts['total'],
        'open': counts['open'],
        'closed': closed_total,
        'first_seen': format_ldate(counts['first_seen'].date(), 'yMMMd') if counts['first_seen'] else None,
        'total_href': link(status='all') if counts['total'] else None,
        'open_href': link() if counts['open'] else None,
        'closed_href': link(closed='closed') if closed_total else None,
        # An empty "other" is not drawn: it is a state that normally has no findings.
        'lines': [ln for ln in lines if ln['state'] != 'other' or ln['count']],
    }


@dashboard_bp.route('/metrics/posture', strict_slashes=False)
@login_required
def metrics_posture():
    """Posture: "how much risk is open right now, and where?" (MCON-02).

    A snapshot, so there is no date filter. Every number on the page comes from
    one `compute_snapshot()` call and narrows with every filter shown; a column
    that cannot narrow (grade and trend ignore severity) is hidden while that
    filter is set rather than printed under the filter's label.
    """
    from models import db
    from models.native import NativeFinding, NativeTest, NativeEnvironment
    from services.metrics_snapshot_service import compute_snapshot
    from services.findings_service import FindingsService

    _prefetch_metrics_settings('COVERAGE_FRESHNESS_DAYS', 'COVERAGE_EXPECTED_CATEGORIES')
    scope = _resolve_metrics_scope()
    # The grade is read only where the page shows it: the project table without a severity filter.
    all_products = metrics_project_index(scope, with_grade=not scope.project_id and not scope.severity)
    available_types, available_projects, available_environments = _available_filter_options(
        all_products, scope.product_type, scope.project_id, scope)
    products = _filter_products_by_params(all_products, scope.product_type, scope.project_id, scope)
    # Always an explicit list: `products` already carries authorization, the
    # selection and the out-of-development exclusion, and None would bypass all three.
    project_ids = [p['info']['id'] for p in products if p.get('info', {}).get('id')]

    group_by = 'environment' if scope.project_id else 'project'
    snapshot = compute_snapshot(
        db.session, project_ids=project_ids, environment_id=scope.environment_id,
        severity=scope.severity, group_by=group_by)

    from services.coverage_service import get_scan_coverage_summary, get_freshness_threshold_days
    coverage_summary = get_scan_coverage_summary(
        db.session, product_ids=project_ids, environment_id=scope.environment_id,
        include_environments=(group_by == 'environment')
    )

    from sqlalchemy import distinct
    truly_open_pids = {
        r[0] for r in db.session.query(distinct(NativeEnvironment.product_id))
        .join(NativeTest, NativeTest.environment_id == NativeEnvironment.id)
        .join(NativeFinding, NativeFinding.test_id == NativeTest.id)
        .filter(FindingsService._robust_active_filter(),
                NativeEnvironment.product_id.in_(project_ids))
        .all()
    } if project_ids else set()

    zero_clean_verified = []
    zero_unverified_risk = []
    if group_by == 'project':
        for p in products:
            pid = p.get('info', {}).get('id')
            if pid and pid not in truly_open_pids:
                cov = coverage_summary.get('by_project', {}).get(pid, {})
                entry = {'id': pid, 'name': p.get('info', {}).get('name'), 'coverage': cov}
                if cov.get('status') == 'current':
                    zero_clean_verified.append(entry)
                else:
                    zero_unverified_risk.append(entry)

    # Grade and the 12-week trend are project-wide and severity-blind.
    show_project_context = group_by == 'project' and not scope.severity
    if show_project_context:
        by_id = {p['info']['id']: p for p in products if p.get('info', {}).get('id')}
        sparklines = current_app.config['DOJO_SERVICE'].get_all_products_historical_sparklines(weeks=12)
        for row in snapshot['rows']:
            cached = by_id.get(row['id'], {}).get('stats', {})
            row['grade'] = cached.get('grade')
            row['coverage'] = coverage_summary.get('by_project', {}).get(row['id'], {})
            row['sparkline'] = sparklines.get(row['id']) or [row['active']]

    # The findings list the counts link to, narrowed the same way.
    # MCON-06: every count on this page is a vulnerability count (no licence obligation, no duplicate), so the lists
    # carry `category=vulnerability`; without a chosen project they also carry `counted=metrics`, the projects every
    # total counts (no excluded portfolio, no out-of-development project).
    link_scope = {k: v for k, v in (('product_type', scope.product_type),
                                    ('product_id', scope.project_id),
                                    ('environment_id', scope.environment_id),
                                    ('severity', scope.severity)) if v}
    link_scope['category'] = 'vulnerability'
    if not scope.project_id:
        link_scope['counted'] = 'metrics'

    alltime = _alltime_card(scope, project_ids)

    return render_template('metrics_posture.html',
                           alltime=alltime,
                           snapshot=snapshot, totals=snapshot['totals'], rows=snapshot['rows'],
                           group_by=group_by, show_project_context=show_project_context,
                           grading=FindingsService.get_grading_settings(),
                           coverage_summary=coverage_summary,
                           coverage_freshness_days=get_freshness_threshold_days(),
                           zero_clean_verified=zero_clean_verified,
                           zero_unverified_risk=zero_unverified_risk,
                           link_scope=link_scope,
                           next_actions=_posture_next_actions(snapshot, link_scope, group_by),
                           available_types=available_types,
                           available_projects=available_projects,
                           available_environments=available_environments,
                           selected_type=scope.product_type,
                           selected_type_id=_metrics_selected_type_id(scope, available_types),
                           selected_product_id=scope.project_id,
                           selected_environment_id=scope.environment_id,
                           selected_severity=scope.severity)


@dashboard_bp.route('/metrics/flow', strict_slashes=False)
@login_required
def metrics_flow():
    """Flow: "is it getting better?" (MCON-03).

    The only metrics page with a date range, and the range applies to every
    number on it. Everything comes from `metrics_flow_service`, where a scan
    stream's first import is Onboarding rather than New and an orphan-sweep
    closure is not a fix.
    """
    from datetime import timedelta
    from models import db
    from services.metrics_flow_service import (
        compute_flow, compute_flow_by_group, compute_mttr, compute_sla_outcomes,
        compute_period_comparison, rising_risk, read_sla_watermark)

    from services import flow_cache
    _prefetch_metrics_settings()
    scope = _resolve_metrics_scope()
    all_products = metrics_project_index(scope)
    available_types, available_projects, available_environments = _available_filter_options(
        all_products, scope.product_type, scope.project_id, scope)
    products = _filter_products_by_params(all_products, scope.product_type, scope.project_id, scope)
    project_ids = [p['info']['id'] for p in products if p.get('info', {}).get('id')]
    # The heavy statements below come from the shared cache for a few minutes; the key carries the viewer's
    # `project_ids` (just computed from the viewer's scope), the filters and the window (services/flow_cache.py).
    flow_cache.enable()

    # Exactly `days` days, today included: "last 30 days" is 30 bars.
    end_date = scope.end_date
    start_date = end_date - timedelta(days=scope.days - 1)
    kw = dict(project_ids=project_ids, environment_id=scope.environment_id, severity=scope.severity)
    group_by = 'environment' if scope.project_id else 'project'

    flow = compute_flow(db.session, start_date, end_date, **kw)
    # Project names are read once for the table and Rising risk (MCON-07). With a severity chosen, Rising risk's
    # current window is exactly the table's (same window, projects and severity, grouped by project): hand it over.
    project_names = {}
    rows = compute_flow_by_group(db.session, start_date, end_date, group_by=group_by,
                                 name_cache=project_names if group_by == 'project' else None, **kw)
    rising = [] if scope.project_id else rising_risk(
        db.session, start_date, end_date, project_ids=project_ids, severity=scope.severity,
        current=rows if scope.severity else None, name_cache=project_names)
    mttr = compute_mttr(db.session, start_date, end_date, **kw)
    # The SLA watermark is read once for both windows (MCON-07 step 6).
    watermark = read_sla_watermark(db.session)
    sla = compute_sla_outcomes(db.session, start_date, end_date, watermark=watermark, **kw)
    # The comparison's current window is this page's window: hand it what is already computed (PERF-02).
    comparison = compute_period_comparison(db.session, start_date, end_date, **kw, watermark=watermark,
                                           current={'flow': flow, 'mttr': mttr, 'sla': sla})

    # MCON-06: the findings first reported in the range (New + Onboarding) as the list shows them: the same dates and
    # scope, vulnerabilities only, and without a chosen project only the projects every total counts.
    list_args = {k: v for k, v in (('product_type', scope.product_type), ('product_id', scope.project_id),
                                   ('environment_id', scope.environment_id), ('severity', scope.severity)) if v}
    list_args.update(status='all', start=start_date.isoformat(), end=end_date.isoformat(), category='vulnerability')
    if not scope.project_id:
        list_args['counted'] = 'metrics'
    first_reported_url = url_for('dashboard.all_findings', **list_args)

    return render_template('metrics_flow.html',
                           first_reported_url=first_reported_url,
                           flow=flow, totals=flow['totals'], rows=rows, group_by=group_by,
                           mttr=mttr,
                           sla=sla,
                           rising=rising,
                           comparison=comparison,
                           governance=current_app.config['DOJO_SERVICE'].get_governance_metrics(
                               product_ids=project_ids, environment_id=scope.environment_id, severity=scope.severity),
                           days=scope.days, start_date=start_date, end_date=end_date,
                           day_options=[d for d in (7, 14, 30, 90, 180) if d <= scope.max_days],
                           available_types=available_types,
                           available_projects=available_projects,
                           available_environments=available_environments,
                           selected_type=scope.product_type,
                           selected_type_id=_metrics_selected_type_id(scope, available_types),
                           selected_product_id=scope.project_id,
                           selected_environment_id=scope.environment_id,
                           selected_severity=scope.severity)


@dashboard_bp.route('/metrics/operations', strict_slashes=False)
@login_required
def metrics_operations():
    """Operations: "is the machinery working, are the queues building up?" (MCON-04).

    Admin and security admin only, enforced here rather than by hiding a link
    (MCON-00 decision 9). Filters are portfolio and project; the page's window
    applies to scan runs and AI reviews, while the queues are "now".
    """
    if not reads_everything(current_user):   # KC-03: a manager reads it too
        abort(403)

    from models import db
    from services.analytics import get_ai_review_stats
    from services.coverage_service import (
        get_scan_coverage_matrix, get_scan_coverage_summary, get_scanner_health_metrics,
        get_scan_execution_health_metrics, get_freshness_threshold_days, critical_gap_categories,
        display_categories)
    from services.metrics_operations_service import (
        compute_queues, annotate_coverage_gaps, scanner_rows, upload_rejections, late_streams)
    from services.stream_cadence_service import LateParams

    _prefetch_metrics_settings(
        'COVERAGE_FRESHNESS_DAYS', 'COVERAGE_EXPECTED_CATEGORIES', 'AI_REVIEW_DAILY_TOKEN_BUDGET',
        'PARSER_HEALTH_SNAPSHOT', 'STREAM_LATE_HISTORY_RUNS', 'STREAM_LATE_K', 'STREAM_LATE_FLOOR_HOURS',
        'STREAM_LATE_ENABLED', *_AI_STATE_PREFETCH_KEYS)
    ai_cards_off, ai_settings_url = _ai_cards_context()
    scope = _resolve_metrics_scope()
    all_products = metrics_project_index(scope)
    # No environment filter on this page, so its environment list is not read (MCON-07 step 6).
    available_types, available_projects, _envs = _available_filter_options(
        all_products, scope.product_type, scope.project_id, scope, include_environments=False)
    products = _filter_products_by_params(all_products, scope.product_type, scope.project_id, scope)
    project_ids = [p['info']['id'] for p in products if p.get('info', {}).get('id')]
    days = scope.days

    # A failed query must read as "unavailable", not as "every scanner is
    # healthy" or "nothing is missing" -- the error path MET-08 left open.
    try:
        health = get_scanner_health_metrics(db.session, product_ids=project_ids, days=days,
                                            raise_errors=True)
    except Exception:
        health = None
    try:
        execution_health = get_scan_execution_health_metrics(
            db.session, product_ids=project_ids, days=days, raise_errors=True)
    except Exception:
        execution_health = None
    try:
        coverage = get_scan_coverage_matrix(db.session, product_ids=project_ids,
                                            include_environments=bool(scope.project_id),
                                            raise_errors=True, with_left_out=True)
    except Exception:
        coverage = None
    gap_count = annotate_coverage_gaps(coverage) if coverage is not None else 0
    coverage_view = 'all' if request.args.get('coverage') == 'all' or not gap_count else 'gaps'
    coverage_summary = get_scan_coverage_summary(
        db.session,
        product_ids=project_ids,
        include_environments=bool(scope.project_id),
        matrix=coverage
    ) if coverage is not None else None
    # SCANS-10: refused uploads. Unresolved rows (no project) only without a project filter.
    try:
        rejections = upload_rejections(db.session, project_ids=project_ids, days=days,
                                       include_unresolved=not (scope.project_id or scope.product_type))
    except Exception:
        db.session.rollback()
        rejections = None
    late_params = LateParams.from_settings()
    try:
        late = late_streams(db.session, project_ids=project_ids) if late_params.enabled else []
    except Exception:
        db.session.rollback()
        late = None

    # PARSE-06: scanners whose parser health says "check", for a chip on their row. Best effort: the
    # parsers page is where the reasons live and where a failure reads as "unavailable".
    try:
        from services.parser_health_service import NEEDS_CHECK, by_scanner_name, health as parser_health
        parser_checks = {name: entry for name, entry in by_scanner_name(parser_health(db.session)).items()
                         if entry['status'] == NEEDS_CHECK}
    except Exception:
        db.session.rollback()
        parser_checks = {}

    return render_template('metrics_operations.html',
                           parser_checks=parser_checks,
                           queues=compute_queues(db.session, project_ids=project_ids),
                           health=health,
                           execution_health=execution_health,
                           scanners=scanner_rows(health) if health is not None else [],
                           coverage=coverage, gap_count=gap_count, coverage_view=coverage_view,
                           coverage_categories=display_categories(coverage),
                           coverage_summary=coverage_summary,
                           rejections=rejections, late=late, late_params=late_params,
                           critical_categories=critical_gap_categories(),
                           freshness_days=get_freshness_threshold_days(),
                           governance=current_app.config['DOJO_SERVICE'].get_governance_metrics(
                               product_ids=project_ids),
                           ai=None if ai_cards_off else get_ai_review_stats(days=days, product_ids=project_ids),
                           ai_cards_off=ai_cards_off,
                           ai_settings_url=ai_settings_url,
                           days=days,
                           day_options=sorted({d for d in (7, 14, 30, 90) if d <= scope.max_days} | {days}),
                           available_types=available_types,
                           available_projects=available_projects,
                           available_environments=[],
                           selected_type=scope.product_type,
                           selected_type_id=_metrics_selected_type_id(scope, available_types),
                           selected_product_id=scope.project_id,
                           selected_environment_id=None,
                           selected_severity=None)


def _earliest_sla_dates(snapshot, link_scope, group_by, today):
    """`{action: earliest SLA expiration date among its open findings}` for the posture page's next actions.

    One query (`min() FILTER (WHERE ...)` per action, MCON-07) over the open findings in the page's scope; `{}` when
    nothing is in scope or the query failed. Only the actions that can appear are asked for.
    """
    from sqlalchemy import and_, func
    from models import db
    from models.native import NativeFinding, NativeTest, NativeEnvironment, NativeVulnIntel
    from services.findings_service import FindingsService
    from services.sla_service import SLAService
    t = snapshot['totals']
    rows = snapshot['rows']
    top = rows[0] if group_by == 'project' and rows and rows[0]['active'] else None

    # The SLA metrics' breach (RETRO-02): enabled policy, open, deadline before the UTC day.
    # Through a join, not `IN (subquery)`: see SLAService.enabled_pairs_table().
    pairs = SLAService.enabled_pairs_table()
    breached = SLAService.breach_filter(NativeEnvironment.product_id, NativeFinding.severity, today, pairs=pairs)

    sla_filters = {'urgent': NativeFinding.risk_level == 'urgent'}
    if not link_scope.get('severity'):
        sla_filters['critical'] = and_(breached, NativeFinding.severity.ilike('Critical'))
        sla_filters['high'] = and_(breached, NativeFinding.severity.ilike('High'))
    else:
        sla_filters['severity'] = and_(breached, NativeFinding.severity.ilike(link_scope['severity']))
    # KEV and EPSS: the live intel row of the finding's effective CVE. They were a correlated EXISTS per condition,
    # two index probes into n_vuln_intel's primary key for each of the 17,525 open findings (about 110 ms of the 140 ms
    # this statement took on the benchmark, and a plan that cannot run in parallel). `n_vuln_intel.cve` is its primary
    # key, so one LEFT JOIN gives each finding the same single row, or none, that every EXISTS looked at: the same
    # join the posture snapshot already makes, which the planner runs in parallel.
    epss_cutoff = snapshot.get('epss_threshold', 0.1)
    needs_intel = bool(t.get('kev') or t.get('high_epss_only'))
    if t.get('kev'):
        sla_filters['kev'] = NativeVulnIntel.kev_listed == True
    if t.get('high_epss_only'):
        sla_filters['epss'] = and_(NativeVulnIntel.epss_score >= epss_cutoff,
                                   func.coalesce(NativeVulnIntel.kev_listed, False).is_(False))
    if top is not None:
        sla_filters['top'] = NativeEnvironment.product_id == top['id']

    try:
        q = (db.session.query(*[func.min(NativeFinding.sla_expiration_date).filter(cond).label(f'sla_{name}')
                                for name, cond in sla_filters.items()])
             .select_from(NativeFinding)
             .join(NativeTest, NativeTest.id == NativeFinding.test_id)
             .join(NativeEnvironment, NativeEnvironment.id == NativeTest.environment_id)
             .outerjoin(pairs, SLAService.pairs_join_condition(pairs, NativeEnvironment.product_id, NativeFinding.severity)))
        if needs_intel:
            q = q.outerjoin(NativeVulnIntel, NativeVulnIntel.cve == effective_cve_expr())
        q = q.filter(FindingsService._robust_active_filter(), NativeFinding.sla_expiration_date.isnot(None))
        if link_scope.get('environment_id'):
            q = q.filter(NativeEnvironment.id == link_scope['environment_id'])
        elif link_scope.get('product_id'):
            q = q.filter(NativeEnvironment.product_id == link_scope['product_id'])
        else:
            row_ids = [r['id'] for r in snapshot.get('rows', []) if r.get('id') is not None]
            if not row_ids:
                return {}
            if group_by == 'project':
                q = q.filter(NativeEnvironment.product_id.in_(row_ids))
            elif group_by == 'environment':
                q = q.filter(NativeEnvironment.id.in_(row_ids))
        if link_scope.get('severity'):
            q = q.filter(NativeFinding.severity.ilike(link_scope['severity']))
        row = q.one()
        return {name: row[i] for i, name in enumerate(sla_filters)}
    except Exception:
        db.session.rollback()
        return {}


def _posture_next_actions(snapshot, link_scope, group_by):
    """At most five things to do next, each a filtered findings list.

    Derived from the snapshot only. Enhanced with owner/technical contacts
    and earliest SLA target dates (MTQ-10).

    MCON-07: the earliest SLA dates of every action come from one query (`_earliest_sla_dates`) instead of one query
    per action, and the owner's name from `get_primary_owner_name()`: the same RBAC-only answer as
    `get_primary_contacts_for_project()` in one query.
    """
    from services.access_service import get_primary_owner_name
    from services.sla_service import SLAService
    today = SLAService.today()
    t = snapshot['totals']
    actions = []
    rows = snapshot['rows']
    top = rows[0] if group_by == 'project' and rows and rows[0]['active'] else None

    earliest = _earliest_sla_dates(snapshot, link_scope, group_by, today)

    scoped_owner = None
    if link_scope.get('product_id'):
        o_name = get_primary_owner_name(link_scope['product_id'])
        scoped_owner = gettext("Owner: %(name)s", name=o_name) if o_name and o_name != 'Unassigned' else gettext("Unassigned owner")

    def _format_target_date(d):
        if not d:
            return gettext("No SLA target date")
        if d < today:
            return gettext("Overdue since %(date)s", date=format_ldate(d, 'MMMd'))
        return gettext("Target: %(date)s", date=format_ldate(d, 'MMMd'))

    def add(count, text, tone, target_date=None, owner=None, **params):
        if count:
            actions.append({
                'count': count, 'text': text, 'tone': tone,
                'target_date': target_date,
                'owner': owner or scoped_owner,
                'url': url_for('dashboard.all_findings', **link_scope, **params)
            })

    # I18N-12: the text is translated here, eagerly (a LazyString is not HTML-escaped by Jinja, and the parameterised
    # sentences need their values); the severity word goes through the same label table as everywhere else.
    add(t['urgent'], gettext('urgent findings (KEV-listed or above the urgent risk threshold)'),
        'critical', target_date=_format_target_date(earliest.get('urgent')), risk_level='urgent')
    if not link_scope.get('severity'):
        add(t['breaches_by_severity']['critical'],
            gettext('%(severity)s findings past their SLA deadline', severity=enum_label('Critical', 'severity')),
            'critical', target_date=_format_target_date(earliest.get('critical')), breached='true', severity='Critical')
        add(t['breaches_by_severity']['high'],
            gettext('%(severity)s findings past their SLA deadline', severity=enum_label('High', 'severity')),
            'warning', target_date=_format_target_date(earliest.get('high')), breached='true', severity='High')
    else:
        add(t['breaches'],
            gettext('%(severity)s findings past their SLA deadline',
                    severity=enum_label(link_scope['severity'], 'severity')),
            'critical', target_date=_format_target_date(earliest.get('severity')), breached='true')
    if t.get('kev'):
        add(t['kev'], gettext('findings with confirmed active exploits in the wild (CISA KEV)'),
            'critical', target_date=_format_target_date(earliest.get('kev')), kev='true')
    if t.get('high_epss_only'):
        pct = int(snapshot.get('epss_threshold', 0.1) * 100)
        add(t['high_epss_only'],
            gettext('findings with high 30-day exploit probability (EPSS ≥ %(pct)s%%, non-KEV)', pct=pct),
            'warning', target_date=_format_target_date(earliest.get('epss')), high_epss_only='true')
    elif not t.get('kev') and t.get('exploitable'):
        add(t['exploitable'], gettext('findings prioritized by threat intel (KEV or High EPSS)'),
            'warning', exploitable='true')
    if top is not None:
        top_o_name = get_primary_owner_name(top['id'])
        top_owner = (gettext("Owner: %(name)s", name=top_o_name)
                     if top_o_name and top_o_name != 'Unassigned' else gettext("Unassigned owner"))
        top_sla = earliest.get('top')
        actions.append({
            'count': top['active'], 'tone': 'default',
            'text': gettext('open findings in %(name)s, the highest-risk project in scope', name=top['name']),
            'url': f"/project/{top['id']}",
            'target_date': _format_target_date(top_sla) if top_sla else None,
            'owner': top_owner
        })
    return actions[:5]


def _component_search_rows(query, page_id, scope):
    """The rows the top search adds for the Components inventory (GSEARCH-PKG-01), in the viewer's `scope`
    (`granted_project_scope`: None every project, [] none): up to five packages, the Java runtimes for a `java` or
    `jdk` query, and last a "search components" row. Each row carries its own `href`. A finding id (`#123`, digits)
    or a CVE/GHSA id looks up that finding or advisory, so it gets none of them; under two characters nothing."""
    from models import db
    from services.component_inventory_service import NAME_MIN, search_suggestions
    text = query.strip()
    if (len(text) < NAME_MIN or page_id or text.startswith('#') or text.isdigit()
            or text.upper().startswith(('CVE-', 'GHSA-'))):
        return []
    found = search_suggestions(db.session, text, scope)
    rows = []
    for item in found['packages']:
        rows.append({'type': 'package', 'name': item['name'] or item['package'], 'ecosystem': item['ecosystem'],
                     'environments': item['environments'],
                     'href': url_for('components.component_search', q=item['package'], ecosystem=item['ecosystem'])})
    for item in found['runtimes']:
        major = item['major']
        # The overview's runtime chip: the vendor, ecosystem jdk and, for a numeric major, `>= M, < M+1`.
        version = f'>= {major}, < {int(major) + 1}' if major.isascii() and major.isdigit() else None
        rows.append({'type': 'runtime', 'name': f"{item['vendor']} {major}", 'environments': item['environments'],
                     'href': url_for('components.component_search', q=item['vendor'], ecosystem='jdk',
                                     version=version)})
    rows.append({'type': 'components_search', 'name': text, 'href': url_for('components.component_search', q=text)})
    return rows


@dashboard_bp.route('/api/search')
@login_required
def search_api():
    query = request.args.get('q', '').strip()
    if not query:
        return jsonify([])

    cache = current_app.config.get('CACHE')
    # Developer results contain identity data and are available only to the
    # roles that may browse the staff directory.  Include that authorization
    # class in the cache key so an elevated response can never be replayed to a
    # normal user through the shared cache.
    can_search_developers = current_user.role in ('admin', 'sec_admin')
    cache_scope = 'staff' if can_search_developers else 'standard'
    # GSEARCH-PKG-01: the package and runtime rows depend on the projects the viewer holds a grant on, so the key also
    # names whose scope it is: one shared entry for the roles that read every project (`granted_project_scope` is
    # None for them), one entry per user for everyone else.
    from services.access_service import granted_project_scope
    from utils.roles import reads_everything
    scope_key = 'all' if reads_everything(current_user) else f"u{current_user.id}"
    cache_key = f"search:v3:{cache_scope}:{scope_key}:{query.lower()}"
    if cache:
        cached_results = cache.get(cache_key)
        if cached_results is not None:
            return jsonify(cached_results)

    dojo_service = current_app.config['DOJO_SERVICE']
    portfolios = dojo_service.search_product_portfolios(query, limit=10)
    projects = dojo_service.search_products(query, limit=10)
    developers = dojo_service.search_developers(query, limit=10) if can_search_developers else []
    findings = dojo_service.search_finding_by_id(query, limit=5)

    combined_results = []
    # A CVE id opens the in-app CVE page first (CVP-02). It is derived from the
    # query alone and carries no user-specific data, so the cache key is unchanged.
    from services.cve_page_service import normalize_page_id
    cve_id = normalize_page_id(query)      # a GHSA id opens our advisory page (ADV-12)
    if cve_id:
        combined_results.append({'type': 'cve', 'id': cve_id, 'name': cve_id})

    for pf in portfolios:
        item = dict(pf)
        item['type'] = 'portfolio'
        combined_results.append(item)

    for p in projects:
        item = dict(p)
        item['type'] = 'project'
        combined_results.append(item)

    for d in developers:
        item = dict(d)
        item['type'] = 'developer'
        combined_results.append(item)

    for f in findings:
        item = dict(f)
        item['type'] = 'finding'
        combined_results.append(item)

    combined_results.extend(_component_search_rows(query, cve_id, granted_project_scope(current_user)))

    if cache:
        cache.set(cache_key, combined_results, timeout=30)

    return jsonify(combined_results)

_CHANGELOG_HTML_CACHE = {}   # path -> (mtime_ns, size, html)
_CHANGELOG_HTML_LOCK = threading.Lock()


def _rendered_changelog(changelog_path):
    """CHANGELOG.md as HTML, rendered once per process and file modification.

    Rendering the whole file took 1.25 s and produced 2.1 MB on every request (the page and the modal's
    `?partial=true` fetch). The cache key is the path with the file's mtime and size, so a deploy (new file) or an
    edit renders again. A failed read or render is not cached: the next request tries again.
    """
    import markdown
    import os

    stat = os.stat(changelog_path)
    stamp = (stat.st_mtime_ns, stat.st_size)
    with _CHANGELOG_HTML_LOCK:
        cached = _CHANGELOG_HTML_CACHE.get(changelog_path)
        if cached and cached[:2] == stamp:
            return cached[2]
    with open(changelog_path, 'r') as f:
        content = f.read()
    # Convert Markdown to HTML
    html_content = markdown.markdown(content, extensions=['tables', 'fenced_code'])
    with _CHANGELOG_HTML_LOCK:
        _CHANGELOG_HTML_CACHE[changelog_path] = (stamp[0], stamp[1], html_content)
    return html_content


@dashboard_bp.route('/changelog')
@login_required
def changelog():
    import os

    changelog_path = os.path.join(current_app.root_path, 'CHANGELOG.md')
    try:
        html_content = _rendered_changelog(changelog_path)
    except Exception as e:
        # The page shows a fixed text and a reference; the exception is in the log under it (SEC-07 class).
        from utils.errors import log_internal_error
        reference = log_internal_error('changelog', e)
        html_content = f"<p>Could not load the changelog (reference {reference}).</p>"

    if request.args.get('partial'):
        return html_content

    return render_template('changelog.html', content=html_content)

#: The unique constraint on `n_product_type.name`: PostgreSQL's default name for the column's `unique=True`
#: (`NativeProduct.name`, built by `create_all`); a test reads `pg_constraint` and fails if it ever differs.
PRODUCT_NAME_CONSTRAINT = 'n_product_type_name_key'
#: PRODUCT-NAME-CI-01 (migration 263): the unique index on `lower(name)`; PostgreSQL reports an index violation under
#: the index's name, so a race on a case-only twin carries this one.
PRODUCT_NAME_LOWER_INDEX = 'uq_n_product_type_name_lower'


def _violates_product_name(error):
    """True only for a unique violation (SQLSTATE 23505) of the Product name's constraint (FORMS-F1).

    With the clone token in the same transaction a 23505 can also come from the `system_setting` primary key or an SLA
    row's unique key, and none of those is "a product with this name exists". The violated constraint is read from
    psycopg2's `diag`; a driver that does not carry it answers False, which is the generic failure path.
    """
    from services.manual_scan_service import _is_unique_violation
    if not _is_unique_violation(error):
        return False
    diag = getattr(getattr(error, 'orig', None), 'diag', None)
    return getattr(diag, 'constraint_name', None) in (PRODUCT_NAME_CONSTRAINT, PRODUCT_NAME_LOWER_INDEX)


@dashboard_bp.route('/product/<int:product_type_id>/settings', methods=['POST'])
@login_required
def update_product_detail(product_type_id):
    from services.access_service import get_product_type_access_level, ACCESS_LEVELS
    access_lvl = get_product_type_access_level(current_user, product_type_id)
    user_idx = ACCESS_LEVELS.index(access_lvl) if access_lvl in ACCESS_LEVELS else -1
    if user_idx < ACCESS_LEVELS.index('maintainer'):
        flash(gettext("Access denied: maintainer access on this product is required."), "danger")
        return redirect(url_for('dashboard.index'))

    from models.native import NativeProduct, SLAProductConfig
    from models import db
    from utils.audit import forward_audit, human_actor, log_action
    
    prod_type = db.session.get(NativeProduct, product_type_id)
    if not prod_type:
        flash(gettext("Product not found."), "danger")
        return redirect(url_for('dashboard.index'))
        
    name = request.form.get('name', '').strip()
    description = request.form.get('description', '').strip()
    
    if not name:
        flash(gettext("Product Name is required."), "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    if len(name) > 255:
        flash(gettext("Product name is too long (at most %(max)s characters).", max=255), "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    # PRODUCT-NAME-CI-01: another Product's name, ignoring letter case, is refused and named as it is spelled; the
    # Product itself may change the case of its own name.
    from services.product_service import existing_product_name
    taken = existing_product_name(db.session, name, exclude_id=product_type_id)
    if taken is not None:
        flash(gettext("A product named '%(name)s' already exists.", name=taken), "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    # SLA-DAYS-BOUNDS: check the SLA fields before anything on the form is applied; a refused form stores nothing.
    from services.sla_service import parse_sla_days, SLA_DAYS_MIN, SLA_DAYS_MAX
    if any((v or '').strip() and parse_sla_days(v) is None
           for v in (request.form.get(f) for f in ('sla_critical', 'sla_high', 'sla_medium', 'sla_low', 'sla_info'))):
        db.session.rollback()
        flash(gettext('SLA days must be a whole number from %(min)s to %(max)s.', min=SLA_DAYS_MIN, max=SLA_DAYS_MAX),
              "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    from services.priority_service import CRITICALITY_SCORES, DATA_CLASS_SCORES
    new_crit = request.form.get('criticality', 'none')
    if new_crit not in CRITICALITY_SCORES:
        db.session.rollback()
        flash(gettext('Choose a valid criticality.'), "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    new_data_class = request.form.get('data_classification', 'internal')
    if new_data_class not in DATA_CLASS_SCORES:
        db.session.rollback()
        flash(gettext('Choose a valid data classification.'), "danger")
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    prod_type.name = name
    prod_type.description = description

    ai_review_val = request.form.get('ai_review_enabled', '')
    if ai_review_val == '1':
        prod_type.ai_review_enabled = True
    elif ai_review_val == '0':
        prod_type.ai_review_enabled = False
    else:
        prod_type.ai_review_enabled = None

    # Risk context for Prioritization (Product-level defaults)
    # Canonical keys only: a framework the engine does not know scores zero,
    # and with inheritance that zero reaches every child project.
    from services.priority_service import normalize_compliance_scope
    new_comp = normalize_compliance_scope(request.form.getlist('compliance_scope'))
    new_has_auth = 'has_auth' in request.form
    new_ext = 'external_audience' in request.form
    new_net = 'internet_accessible' in request.form

    context_fields_changed = (
        prod_type.criticality != new_crit or
        prod_type.data_classification != new_data_class or
        set(prod_type.compliance_scope or []) != set(new_comp) or
        bool(prod_type.has_auth) != new_has_auth or
        bool(prod_type.external_audience) != new_ext or
        bool(prod_type.internet_accessible) != new_net
    )

    prod_type.criticality = new_crit
    prod_type.data_classification = new_data_class
    prod_type.compliance_scope = new_comp
    prod_type.has_auth = new_has_auth
    prod_type.external_audience = new_ext
    prod_type.internet_accessible = new_net

    sla_mapping = {
        'Critical': request.form.get('sla_critical'),
        'High': request.form.get('sla_high'),
        'Medium': request.form.get('sla_medium'),
        'Low': request.form.get('sla_low'),
        'Info': request.form.get('sla_info')
    }
    
    from services.settings_service import SettingsService
    from sqlalchemy.exc import IntegrityError

    _ss = SettingsService()
    clone_token_key = f'CLONE_TOKEN_PRODUCT_{product_type_id}'
    token_staged = False

    # FORMS-F1: everything from here to the commit is one transaction. The queries below autoflush, so the rename
    # above can reach the database at any of them, not only at the commit; the whole span is guarded. A unique
    # violation of the Product name's constraint ends in the flash a rename caught by the pre-check gets; any other
    # integrity error (the setting's primary key, an SLA row's unique key) takes the generic reference path.
    try:
        for sev, days_str in sla_mapping.items():
            if days_str and days_str.strip():
                days = parse_sla_days(days_str)
                sla = db.session.query(SLAProductConfig).filter_by(product_type_id=product_type_id, severity=sev).first()
                if sla:
                    sla.days = days
                else:
                    sla = SLAProductConfig(product_type_id=product_type_id, severity=sev, days=days)
                    db.session.add(sla)

        # Clone token override for manual scan, staged in this transaction: `SettingsService.set()`/`delete()` commit,
        # which saved the pending rename before the guarded commit.
        # A credential that decides where a clone is authorised changes only with a record of who changed it: the audit
        # row is staged in this same transaction (detail names the Product, never the value) and forwarded after the commit.
        token_audit = None
        if request.form.get('clear_clone_token'):
            from models import SystemSetting
            had_token = db.session.get(SystemSetting, clone_token_key) is not None
            _ss.stage_delete(clone_token_key)
            if had_token:
                token_audit = log_action(
                    "product_clone_token_cleared", target_type="product_type", target_id=str(product_type_id),
                    detail=f"Cleared the clone token of product {name} (id {product_type_id})",
                    session=db.session, commit=False, actor=human_actor(current_user))
        else:
            clone_token = (request.form.get('clone_token') or '').strip()
            from services.settings_service import carries_sealed_marker, sealed_marker_message
            if carries_sealed_marker(clone_token):
                # SEC-24: stored, it would be taken for an encrypted value and be unreadable at once. The token is
                # not saved (the one already stored stays) and the sentence says why; the rest of the form is.
                flash(sealed_marker_message(), 'warning')
                clone_token = ''
            if clone_token and clone_token != '********':
                token_staged = True
                _ss.stage(clone_token_key, clone_token, is_secret=True)
                token_audit = log_action(
                    "product_clone_token_set", target_type="product_type", target_id=str(product_type_id),
                    detail=f"Set the clone token of product {name} (id {product_type_id})",
                    session=db.session, commit=False, actor=human_actor(current_user))

        db.session.commit()
    except Exception as e:
        from utils.errors import _log_class_only, internal_error_flash, internal_error_flash_class_only
        try:
            db.session.rollback()
        except Exception as rollback_error:
            # A failed rollback would carry `e` (and its statement parameters) into Flask's traceback log.
            if not token_staged:
                raise
            _log_class_only('PRODUCT_SETTINGS_UPDATE_ROLLBACK', rollback_error)
        if isinstance(e, IntegrityError) and _violates_product_name(e):
            from services.product_service import spelled_name_after_race
            flash(gettext("A product named '%(name)s' already exists.",
                          name=spelled_name_after_race(db.session, name)), "danger")
        elif token_staged:
            # The token is a statement parameter now: whatever failed, its text and traceback may quote it (INT-03
            # part 2, as `SettingsService.set()` does for a secret). The log gets the class and the reference only.
            internal_error_flash_class_only('PRODUCT_SETTINGS_UPDATE', e, gettext('Failed to update the product.'))
        elif isinstance(e, IntegrityError):
            internal_error_flash('PRODUCT_SETTINGS_UPDATE', e, gettext('Failed to update the product.'))
        else:
            raise
        return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

    invalidate_products_cache()
    forward_audit(token_audit)
    log_action("update_product", target_type="product_type", detail=f"Updated product settings for {name}",
               actor=human_actor(current_user))

    if context_fields_changed:
        from models.native import NativeProject
        from utils.priority_recompute import trigger_priority_recompute
        inheriting_projects = db.session.query(NativeProject).filter_by(
            prod_type_id=product_type_id, inherit_risk_context=True
        ).all()
        for child in inheriting_projects:
            trigger_priority_recompute(child.id)
        if inheriting_projects:
            flash(ngettext("Product '%(name)s' configurations updated. Re-scoring findings for %(num)s inherited project "
                           "in the background.",
                           "Product '%(name)s' configurations updated. Re-scoring findings for %(num)s inherited projects "
                           "in the background.", len(inheriting_projects), name=name), "success")
        else:
            flash(gettext("Product '%(name)s' configurations updated successfully.", name=name), "success")
    else:
        flash(gettext("Product '%(name)s' configurations updated successfully.", name=name), "success")
    
    return redirect(url_for('dashboard.product_detail', product_type_id=product_type_id))

def _dast_unrouted_count(product_type_id, scope):
    """`scope` is `dast_route_service.visible_project_ids` (None: no restriction)."""
    from models import db
    from services import dast_route_service as routing
    return routing.unrouted_open_count(db.session, product_type_id, scope)


@dashboard_bp.route('/product/<int:product_type_id>')
@login_required
def product_detail(product_type_id):
    from services.access_service import get_product_type_access_level, ACCESS_LEVELS
    access_lvl = get_product_type_access_level(current_user, product_type_id)
    user_idx = ACCESS_LEVELS.index(access_lvl) if access_lvl in ACCESS_LEVELS else -1
    if user_idx < ACCESS_LEVELS.index('viewer'):
        flash(gettext("Access denied: insufficient privileges for this product."), "danger")
        return redirect(url_for('dashboard.index'))

    from models.native import NativeProduct, NativeProject, NativeAppUser, SLAProductConfig
    from models import db
    
    prod_type = db.session.get(NativeProduct, product_type_id)
    if not prod_type:
        flash(gettext("Product not found."), "danger")
        return redirect(url_for('dashboard.index'))
        
    projects = db.session.query(NativeProject).filter_by(prod_type_id=product_type_id).all()
    available_users = db.session.query(NativeAppUser).order_by(NativeAppUser.first_name).all()

    dojo_service = current_app.config['DOJO_SERVICE']

    # The whole-app product aggregate, from the shared cache (PERF-1: up to
    # PRODUCTS_CACHE_TTL_SECONDS, renewed by any committed change to the tables
    # it reads), then narrowed to this Product's projects. Not
    # get_cached_products(): that one applies the EXCLUDED_TYPES/
    # INCLUDED_PROJECTS filters, and an excluded project's own Product page
    # still needs its real stats, so this reads the unfiltered entry.
    all_p_details = get_cached_all_products_unfiltered()

    project_ids = [p.id for p in projects]
    filtered_projects = [p for p in all_p_details if p['info']['id'] in project_ids]
    
    # Roll-up counts only the projects still in development; the table below
    # keeps listing every one of them, flagged ones included.
    from services.scope_service import metric_scope
    counted_projects = metric_scope(filtered_projects)

    # Build global stats across components
    stats = {
        'active': sum(p['stats']['active'] for p in counted_projects),
        'mitigated': sum(p['stats']['mitigated'] for p in counted_projects),
        'critical': sum(p['stats']['critical'] for p in counted_projects),
        'high': sum(p['stats']['high'] for p in counted_projects),
        'medium': sum(p['stats']['medium'] for p in counted_projects),
        'low': sum(p['stats']['low'] for p in counted_projects),
        'breaches': sum(p['stats']['breaches'] for p in counted_projects),
        'total': sum(p['stats']['total'] for p in counted_projects)
    }
    
    grade, css = dojo_service.calculate_security_grade(stats)
    stats['grade'] = grade
    stats['grade_css'] = css
    
    # Fetch SLAs for quick-edit
    from models.native import SLAProductTypeConfig, SLAInstanceConfig
    prod_type_slas = db.session.query(SLAProductTypeConfig).filter_by(product_type_id=product_type_id).all()
    product_slas = {s.severity: s.days for s in prod_type_slas}
    
    global_slas_db = db.session.query(SLAInstanceConfig).all()
    # A disabled instance row means "no SLA": its old days are not a default to show (and post back).
    global_slas = {s.severity: s.days for s in global_slas_db if s.enabled}
    # What each severity inherits when the project sets no override: the
    # portfolio's SLA, else the instance's, a disabled one meaning no SLA
    # (sla_service.inherited_policy). The settings form shows and compares
    # against this (BUG-02).
    from services.sla_service import SLAService
    inherited_slas = {sev: SLAService.inherited_policy(sev, product_type_id, db.session)['days']
                      for sev in ('Critical', 'High', 'Medium', 'Low', 'Info')}

    # Each project's own overrides for its settings form. BUG-02: this read the
    # portfolio table (SLAProductConfig) and matched it on the project's id, so
    # the form showed inherited values and a save replaced the real overrides.
    from models.native import SLAProjectConfig
    all_slas = (db.session.query(SLAProjectConfig)
                .join(NativeProject, NativeProject.id == SLAProjectConfig.product_id)
                .filter(NativeProject.prod_type_id == product_type_id).all())

    # Clone token override status for the settings form
    from services.settings_service import SettingsService
    # SEC-24: only whether the token is there (a stored one that cannot be read is set: the field says so and it
    # can be cleared or replaced); the value is not handed to the page.
    from services.settings_service import SECRET_UNSET
    _clone_token_state = SettingsService().secret_state(f'CLONE_TOKEN_PRODUCT_{product_type_id}')
    _has_clone_token = _clone_token_state != SECRET_UNSET

    # DAST-02 and DAST-16 read the findings the routing page shows: the Projects this user holds a grant on
    # (`visible_project_ids`; None for admin, sec_admin and manager), looked up once for the badge and the DAST card.
    from services import dast_route_service as dast_routing
    from services.dast_metrics_service import product_dast_metrics
    dast_scope = dast_routing.visible_project_ids(current_user, product_type_id)

    return render_template(
        'product_detail.html',
        product=prod_type,
        projects=filtered_projects,
        stats=stats,
        available_users=available_users,
        all_slas=all_slas,
        product_slas=product_slas,
        global_slas=global_slas,
        inherited_slas=inherited_slas,
        has_clone_token=_has_clone_token,
        clone_token_state=_clone_token_state,
        # DAST-02: the routing page's badge, counted within the Projects this user can see.
        dast_unrouted=_dast_unrouted_count(product_type_id, dast_scope),
        # DAST-16: per host last scan, open by severity, routed/unrouted and the visited-URL trend; None (no card)
        # when the Product has no DAST finding in this reader's scope and no upload with visit evidence.
        dast_metrics=product_dast_metrics(db.session, product_type_id, dast_scope),
        # RPT-08: the product report entry, only for those who may ask for one.
        product_scan_report=_product_scan_report_allowed(product_type_id),
        # AUD-01 part 6: the audit evidence pack entry, the pack rule over every project of the Product.
        product_evidence_pack=_product_evidence_pack_allowed(product_type_id),
        # ISSUE-AUTOBIND-01 part C: the Product's default issue target card, for administrators and the security team.
        issue_default_card=_product_issue_default_card(product_type_id),
    )


def _product_issue_default_card(product_type_id):
    from routes.issue_target_defaults import product_card
    return product_card(current_user, product_type_id)


def _product_evidence_pack_allowed(product_type_id):
    from services.scan_report_access import may_request_portfolio_pack
    return may_request_portfolio_pack(current_user, product_type_id)


def _product_scan_report_allowed(product_type_id):
    from services.action_capability_service import ActionCapabilityService
    from models import db
    return bool(ActionCapabilityService.can_product_scan_report(db.session, current_user, product_type_id))
