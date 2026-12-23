"""Links for the audit log page (AUDIT-11 part A): a row's target and the ids in its detail text become links.

Rendering only. A row's stored `target_type`, `target_id` and `detail` are historical facts and are never changed;
the CSV export and the SIEM outbox read the stored text and stay plain. A link grants nothing: every page it opens
does its own access check.

One registry, `TARGET_PAGES`, says which target type opens which page, and it serves both the list and the detail
window ("Recorded event"). A type is linked only when its page is addressable by the stored id, and only when every
writer of the type means the same object by it (checked against the `log_action` writers, 2026-10-27):

- `product` is a Project (`NativeProject`, table `n_product`), the pre-rename name; two actions write a Product
  portfolio id under it (`ACTION_PAGES`). `project` is a Project too. `product_type` is a Product portfolio
  (`NativeProduct`, table `n_product_type`).
- `user` ids are a mix of account ids and e-mail addresses, so `user` opens the user list, as before.
- `environment` and `scan_stream` (`env:<id>`) open their Project's page on that environment; `ai_review` opens its
  finding. Those need the environment's Project or the review's finding: `build_target_links` reads them in one
  query per type for the whole page. `review_case` and `test_import` use the context the page already loads
  (`audit_log_service.build_detail_contexts`).

Every other type stays plain text: it has no page of its own (settings, tokens, registries, bindings, issue groups),
or its id is not a single object (`26594-28665`, `104:Critical`, `move:<id>`).

The detail text is untrusted (scanner and finding text reach it). `detail_html` never passes any of it through as
HTML: the raw text is split on the known patterns, every piece is escaped, and only the anchors are built here, their
addresses from `url_for` or, for a URL in the text, through `safe_href` (http and https only).
"""
import re

from flask import url_for
from markupsafe import Markup, escape
from werkzeug.routing import BuildError

from utils.helpers import ascii_int

#: target_type -> (endpoint, url argument). The stored id must be a plain number.
TARGET_PAGES = {
    'finding': ('projects.finding_details', 'finding_id'),
    'product': ('projects.project_page', 'project_id'),          # a Project, under its pre-rename name
    'project': ('projects.project_page', 'project_id'),
    'project_member': ('projects.project_page', 'project_id'),   # the Project's id (its access panel)
    'project_team': ('projects.project_page', 'project_id'),
    'product_type': ('dashboard.product_detail', 'product_type_id'),
    'product_type_member': ('dashboard.product_detail', 'product_type_id'),
    'product_type_team': ('teams.team_detail', 'id'),            # the team's id on the team page's writes
    'risk_acceptance': ('projects.edit_risk_acceptance', 'ra_id'),
    'manual_scan_job': ('manual_scans.job_detail', 'job_id'),
    'scan_report': ('reports.scan_report_detail', 'report_id'),
    'issue_rule': ('issue_rules.rule_detail', 'rule_id'),
    'team': ('teams.team_detail', 'id'),
    'team_member': ('teams.team_detail', 'id'),
    'product_team': ('teams.team_detail', 'id'),
    'integration_connection': ('integration_connections.edit_connection', 'connection_id'),
    'internal_advisory': ('internal_advisories.detail', 'internal_id'),
    'prioritization_engine': ('config.edit_prioritization_engine', 'id'),
}

#: (action, target_type) -> page, where a writer means another object than the type's usual one.
ACTION_PAGES = {
    ('scan_report_requested', 'product'): ('dashboard.product_detail', 'product_type_id'),   # a portfolio report
    ('dast_route_marks_cleared', 'product'): ('dashboard.product_detail', 'product_type_id'),
    ('grant_product_type_team', 'product_type_team'): ('dashboard.product_detail', 'product_type_id'),
    ('revoke_product_type_team', 'product_type_team'): ('dashboard.product_detail', 'product_type_id'),
}

_SCAN_STREAM_ID = re.compile(r'^env:(\d{1,9})$')


def _url(endpoint, **values):
    try:
        return url_for(endpoint, **values)
    except BuildError:      # an endpoint not registered in this app (a trimmed test app): no link
        return None


def target_href(action, target_type, target_id, resolved=None):
    """The address of a row's target, or None when it stays text. `resolved` is what `build_target_links` read for
    the types whose page needs it (`project_id`, `environment_id`, `finding_id`)."""
    if not target_type or target_id in (None, ''):
        return None
    raw = str(target_id).strip()
    page = ACTION_PAGES.get((action, target_type)) or TARGET_PAGES.get(target_type)
    if page is not None:
        number = ascii_int(raw)
        if number is None:
            return None
        endpoint, argument = page
        return _url(endpoint, **{argument: number})
    if target_type == 'user':
        return _url('config.users')
    if target_type == 'cve':
        from services.cve_page_service import normalize_page_id
        page_id = normalize_page_id(raw)
        return _url('cve.cve_detail', cve_id=page_id) if page_id else None
    resolved = resolved or {}
    if resolved.get('finding_id'):
        return _url('projects.finding_details', finding_id=resolved['finding_id'])
    if resolved.get('project_id'):
        if resolved.get('environment_id'):
            return _url('projects.project_page', project_id=resolved['project_id'],
                        environment_id=resolved['environment_id'])
        return _url('projects.project_page', project_id=resolved['project_id'])
    return None


def build_target_links(session, logs, contexts=None):
    """{log id: address} for the rows on one page whose target has a page. At most one query for the environments
    (`environment` and `scan_stream` targets) and one for the AI reviews, whatever the number of rows."""
    from models.dashboard import AIReview
    from models.native import NativeEnvironment

    contexts = contexts or {}
    env_of_log, review_of_log = {}, {}
    for log in logs:
        raw = str(log.target_id or '').strip()
        if log.target_type == 'environment':
            env_id = ascii_int(raw)
        elif log.target_type == 'scan_stream':
            match = _SCAN_STREAM_ID.match(raw)
            env_id = int(match.group(1)) if match else None
        else:
            env_id = None
        if env_id is not None:
            env_of_log[log.id] = env_id
        if log.target_type == 'ai_review' and ascii_int(raw) is not None:
            review_of_log[log.id] = ascii_int(raw)

    project_of_env = {}
    if env_of_log:
        project_of_env = dict(session.query(NativeEnvironment.id, NativeEnvironment.product_id)
                              .filter(NativeEnvironment.id.in_(sorted(set(env_of_log.values())))).all())
    finding_of_review = {}
    if review_of_log:
        finding_of_review = dict(session.query(AIReview.id, AIReview.finding_id)
                                 .filter(AIReview.id.in_(sorted(set(review_of_log.values())))).all())

    links = {}
    for log in logs:
        resolved = None
        if log.id in env_of_log:
            env_id = env_of_log[log.id]
            if project_of_env.get(env_id):
                resolved = {'project_id': project_of_env[env_id], 'environment_id': env_id}
        elif log.id in review_of_log:
            if finding_of_review.get(review_of_log[log.id]):
                resolved = {'finding_id': finding_of_review[review_of_log[log.id]]}
        elif log.target_type in ('review_case', 'test_import'):
            ctx = contexts.get(log.id) or {}
            if ctx.get('available'):
                resolved = {'finding_id': ctx.get('finding_id')} if log.target_type == 'review_case' \
                    else {'project_id': ctx.get('project_id'), 'environment_id': ctx.get('environment_id')}
        href = target_href(log.action, log.target_type, log.target_id, resolved)
        if href:
            links[log.id] = href
    return links


# --- Detail text ------------------------------------------------------------------------------------------------

#: The id references the writers put in a detail (`finding #12`, `rule #2`, ...), by the noun before the number.
#: `rule #N` is an issue rule only in an issue action's row (`issue_*`); elsewhere it is an automatic risk
#: acceptance rule, which has no page of its own. `issue group #N`, `import #N`, `issue #N` (the tracker's number),
#: `product #N` (both a Project and a portfolio, by writer) and the rest stay text.
_REFERENCE_PAGES = {
    'finding': ('projects.finding_details', 'finding_id'),
    'project': ('projects.project_page', 'project_id'),
    'portfolio': ('dashboard.product_detail', 'product_type_id'),
    'risk acceptance': ('projects.edit_risk_acceptance', 'ra_id'),
    'manual scan': ('manual_scans.job_detail', 'job_id'),
    'rule': ('issue_rules.rule_detail', 'rule_id'),
}

_TOKEN = re.compile(
    r'(?P<url>\bhttps?://[^\s<>"\'`]+)'
    r'|(?P<ref>\b(?P<noun>finding|project|portfolio|risk acceptance|manual scan|rule) #(?P<num>\d{1,9})\b)'
    r'|(?P<cve>\bCVE-\d{4}-\d{4,7}\b)'
    r'|(?P<ghsa>\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b)'
    r'|(?P<cwe>\bCWE-(?P<cwe_num>\d{1,5})\b)',
    re.IGNORECASE,
)

#: Punctuation that ends a sentence after a URL rather than belonging to it.
_URL_TAIL = '.,;:!?)]}\''


def _anchor(href, label, external=False):
    if external:
        return Markup('<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>').format(href, label)
    return Markup('<a href="{}">{}</a>').format(href, label)


def detail_html(text, action=None):
    """`text` escaped, with its known references as links; a Markup. None or '' gives ''."""
    from utils.safe_links import safe_href

    if not text:
        return Markup('')
    text = str(text)
    issue_action = str(action or '').startswith('issue_')
    out = []
    position = 0
    for match in _TOKEN.finditer(text):
        start, end = match.span()
        piece, tail, href, external = match.group(0), '', None, False
        if match.group('url'):
            stripped = piece.rstrip(_URL_TAIL)
            tail, piece = piece[len(stripped):], stripped
            candidate = safe_href(piece)
            if candidate != '#' and candidate.lower().startswith(('http://', 'https://')):
                href, external = candidate, True
        elif match.group('ref'):
            noun = ' '.join(match.group('noun').lower().split())
            if noun != 'rule' or issue_action:
                endpoint, argument = _REFERENCE_PAGES[noun]
                href = _url(endpoint, **{argument: int(match.group('num'))})
        elif match.group('cve') or match.group('ghsa'):
            from services.cve_page_service import normalize_page_id
            page_id = normalize_page_id(piece)
            href = _url('cve.cve_detail', cve_id=page_id) if page_id else None
        elif match.group('cwe'):
            href = _url('cwe.cwe_detail', n=int(match.group('cwe_num')))
        out.append(escape(text[position:start]))
        out.append(_anchor(href, piece, external) if href else escape(piece))
        out.append(escape(tail))
        position = end
    out.append(escape(text[position:]))
    return Markup('').join(out)
