"""DAST-01: which Project a DAST finding belongs to, by its URL.

A DAST or pentest scan is run against one URL (`https://app.example.com`) and uploaded to one Project, but the URL can
front several services behind a gateway. A Product's rules, "host + path prefix -> Project", send each finding to the
Project that owns the path (internal plan).

- The longest matching prefix wins; a host-only rule (`path_prefix` '') is the shortest.
- **A prefix covers only its own subtree:** `/api/billing` takes `/api/billing` and `/api/billing/...`, never
  `/api/billingx`. The package-registry routes matched a plain `startswith` and swallowed names that were not theirs
  (internal plan); this is the same idea with that lesson built in.
- Scheme, query and fragment are ignored; the host is compared lower-cased, with the scheme's default port dropped.
  Path case is kept (URI paths are case-sensitive).
- **Host-only scanners (DAST-18, Nessus and OpenVAS)** report a host and a port, not a URL path. They are routed by
  host rules only: a rule with `path_prefix` '' (a host-wide rule) on their host. The port is not part of the match,
  and a rule with a path never takes one of their findings (`match_host`).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import urlsplit

from flask_babel import gettext

from utils.errors import AdminInputError

_DEFAULT_PORTS = {'http': 80, 'https': 443}
#: DAST-catalog scanners that report hosts, not URLs (infrastructure scans). DAST-01 left them out (decision K3);
#: DAST-18 routes them by host: a host-wide rule (`path_prefix` '') takes their findings, a rule with a path never does.
HOST_ONLY_SCANNERS = frozenset({'Tenable Scan', 'OpenVAS Parser'})
#: The routing page's path key for a host-only row ("the host as a whole"): not a path, since a stored prefix is
#: '' or starts with '/'. `dast_prefix=<host>/*` is its findings-list filter.
HOST_ONLY_PREFIX = '*'
_PROTOCOLS = frozenset({'tcp', 'udp', 'icmp', 'sctp'})
_HOST_CHARS = re.compile(r'^[a-z0-9._:%-]+$')
HOST_MAX = 255
PREFIX_MAX = 1024


class DastRouteError(AdminInputError):
    """A rule this service refuses, with a message for the admin who wrote it."""


def _host_with_port(hostname: str, port: Optional[int], scheme: Optional[str]) -> str:
    try:
        host = hostname.encode('idna').decode('ascii').lower() if hostname else ''
    except UnicodeError:
        host = hostname.lower()
    if port and port != _DEFAULT_PORTS.get(scheme or '', None) and not (scheme is None and port in (80, 443)):
        return f'[{host}]:{port}' if ':' in host else f'{host}:{port}'
    return host


def normalize_host(value) -> str:
    """A rule's host as stored: lower case, IDN in punycode, 80/443 dropped, any other port kept."""
    text = str(value or '').strip()
    if not text or '/' in text or '@' in text or any(ch.isspace() for ch in text):
        raise DastRouteError(gettext('Enter a host name or IP address, optionally with a port (app.example.com, '
                                     '10.0.0.5, app.example.com:8443).'))
    try:
        parts = urlsplit(f'//{text}')
        hostname, port = parts.hostname, parts.port
    except ValueError:
        raise DastRouteError(gettext('Enter a valid host and port.')) from None
    if not hostname:
        raise DastRouteError(gettext('Enter a valid host and port.'))
    host = _host_with_port(hostname, port, None)
    if len(host) > HOST_MAX:
        raise DastRouteError(gettext('The host is longer than %(max)s characters.', max=HOST_MAX))
    return host


def normalize_prefix(value) -> str:
    """A rule's path prefix as stored: leading '/', no trailing '/', no '//'; '' (or '/') covers the whole host."""
    text = str(value or '').strip()
    if any(ch in text for ch in '?#') or any(ch.isspace() for ch in text):
        raise DastRouteError(gettext('A path prefix is a path only, without a query, a fragment or spaces.'))
    segments = [segment for segment in text.split('/') if segment]
    if any(segment in ('.', '..') for segment in segments):
        raise DastRouteError(gettext('A path prefix cannot contain "." or ".." segments.'))
    prefix = '/' + '/'.join(segments) if segments else ''
    if len(prefix) > PREFIX_MAX:
        raise DastRouteError(gettext('The path prefix is longer than %(max)s characters.', max=PREFIX_MAX))
    return prefix


def url_parts(url) -> Optional[tuple[str, str]]:
    """(host, path) of an absolute http(s) URL, normalised like the rules; None for anything else.

    The one normaliser (DAST-03 review note 1): the rules match on it, and a finding's URL and a visited URL are
    compared by it. The host is lower-cased with the scheme's default port dropped; query and fragment go; empty
    segments go, so `/api/billing/` is `/api/billing` and the root is `/`. The method is not part of it.
    """
    text = str(url or '').strip()
    try:
        parts = urlsplit(text)
        if parts.scheme.lower() not in _DEFAULT_PORTS or not parts.hostname:
            return None
        host = _host_with_port(parts.hostname, parts.port, parts.scheme.lower())
    except ValueError:
        return None
    path = '/' + '/'.join(segment for segment in parts.path.split('/') if segment)
    return host, path


def finding_url(finding) -> Optional[str]:
    """The URL a DAST finding was observed at: its structured evidence (FDI-05), else an absolute URL in file_path."""
    evidence = getattr(finding, 'dast_evidence', None) or {}
    uri = evidence.get('uri') if isinstance(evidence, dict) else None
    if uri and url_parts(uri):
        return uri
    file_path = getattr(finding, 'file_path', None)
    return file_path if file_path and url_parts(file_path) else None


def host_only_location(text) -> Optional[str]:
    """The host of a host-only scanner's location, normalised like a rule's host (without a port); None when `text` is
    not one. Nessus writes `host`, or `host:port/protocol`; OpenVAS `host:port/protocol` or `host`. The host is the
    target as the scan named it (an address or a name). With a `/protocol` the last colon starts the port, so an
    IPv6 address keeps its colons; without one, two or more colons are an IPv6 address."""
    text = str(text or '').strip()
    if not text or '://' in text or '@' in text or any(ch.isspace() for ch in text):
        return None
    head, slash, protocol = text.rpartition('/')
    if slash:
        if protocol.lower() not in _PROTOCOLS or '/' in head:
            return None
        text = head
    host, port = text, ''
    if slash or text.count(':') == 1 or text.startswith('['):
        if text.startswith('['):
            closing = text.find(']')
            if closing < 0:
                return None
            host, port = text[1:closing], text[closing + 1:].lstrip(':')
        elif ':' in text:
            host, _sep, port = text.rpartition(':')
        if port and not port.isdigit():
            return None
    host = host.strip('[]')
    if not host:
        return None
    host = _host_with_port(host, None, None)
    return host if len(host) <= HOST_MAX and _HOST_CHARS.match(host) else None


def host_only_key(finding) -> Optional[tuple[str, str]]:
    """(host, HOST_ONLY_PREFIX) of a host-only scanner's finding: its structured evidence address, else its file path
    (both hold the same `host[:port/protocol]`). None when neither names a host."""
    evidence = getattr(finding, 'dast_evidence', None) or {}
    uri = evidence.get('uri') if isinstance(evidence, dict) else None
    for text in (uri, getattr(finding, 'file_path', None)):
        host = host_only_location(text) if text else None
        if host:
            return host, HOST_ONLY_PREFIX
    return None


def prefix_covers(prefix: str, path: str) -> bool:
    """Whether a normalised `prefix` covers a normalised `path`: itself or below it, on a segment boundary."""
    return not prefix or path == prefix or path.startswith(prefix + '/')


def match(routes: Iterable, url) -> Optional[object]:
    """The enabled rule with the longest prefix covering `url` on its host; None when none does."""
    parts = url_parts(url)
    return None if parts is None else match_key(routes, parts)


def match_key(routes: Iterable, key: tuple[str, str]) -> Optional[object]:
    """`match` for a URL already normalised by `url_parts`."""
    host, path = key
    best = None
    for route in routes:
        if not getattr(route, 'enabled', True) or route.host != host or not prefix_covers(route.path_prefix, path):
            continue
        if best is None or len(route.path_prefix) > len(best.path_prefix):
            best = route
    return best


def match_host(routes: Iterable, host: str) -> Optional[object]:
    """The enabled host-wide rule (`path_prefix` '') on `host`, for a host-only scanner's finding (DAST-18); None when
    there is none. A rule with a path never takes such a finding: it has no path."""
    for route in routes:
        if getattr(route, 'enabled', True) and route.host == host and not route.path_prefix:
            return route
    return None


@dataclass(frozen=True)
class RouteDecision:
    """Where one finding goes: `route` is None when it stays in the uploaded Project, `reason` says why."""
    route: Optional[object]
    reason: Optional[str]      # None when routed; 'no_url' / 'no_matching_rule' otherwise


def decide(routes: list, finding, host_only: bool = False) -> RouteDecision:
    """Where `finding` goes. `host_only`: it is a host-only scanner's finding (DAST-18), routed by host rule alone."""
    if host_only:
        key = host_only_key(finding)
        if key is None:
            return RouteDecision(None, 'no_url')
        route = match_host(routes, key[0])
        return RouteDecision(route, None) if route is not None else RouteDecision(None, 'no_matching_rule')
    url = finding_url(finding)
    if url is None:
        return RouteDecision(None, 'no_url')
    route = match(routes, url)
    return RouteDecision(route, None) if route is not None else RouteDecision(None, 'no_matching_rule')


def is_routed_scanner(tool) -> bool:
    """Whether a scanner's findings are routed: a DAST scanner (FDI-01 category). One that reports URLs is routed by
    host and path; a host-only one (`is_host_only_scanner`, DAST-18) by host rules alone.

    A row a v2 upload created has no category until the catalog writes its defaults (`ensure_defaults`, run when the
    catalog is read), so a missing category falls back to the built-in default of that name.
    """
    if tool is None:
        return False
    category = getattr(tool, 'category', None)
    if category is None:
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        category = next((default[2] for default in DEFAULT_SCANNERS if default[0] == tool.name), None)
    return (category or '').lower() == 'dast'


def is_host_only_scanner(tool) -> bool:
    """Whether a scanner reports hosts, not URLs (Nessus, OpenVAS): its findings are routed by host rules only."""
    return tool is not None and getattr(tool, 'name', None) in HOST_ONLY_SCANNERS


@dataclass
class RoutingPlan:
    """How one report's findings split: the import writes it, the preflight counts it."""
    origin: list                 # findings that stay in the uploaded Project
    targets: dict                # target project id -> [(finding, rule)]
    excluded: dict               # target project id -> whether the exclusion policy refuses it
    reasons: Counter             # unrouted reason -> count
    #: DAST-01/TOK-01: the Projects the uploading API token may import into; None: no restriction.
    allowed: Optional[frozenset] = None

    def allows(self, project_id) -> bool:
        """Whether the upload may write into `project_id` (its token's projects)."""
        return self.allowed is None or project_id in self.allowed

    def skipped(self, routes, origin_project_id) -> list:
        """(project id, reason) of each rule target this report sends nothing to, in id order."""
        missing = {r.target_project_id for r in routes} - set(self.targets) - {origin_project_id}
        return [(pid, 'token_scope' if not self.allows(pid) else
                 'target_excluded' if self.excluded.get(pid) else 'no_findings_under_prefix')
                for pid in sorted(missing)]


def plan_routing(session, routes: list, findings, origin_project_id, allowed_project_ids=None,
                 host_only: bool = False) -> RoutingPlan:
    """Split parsed findings by rule, marking each one (`_dast_route`: state, rule id, unrouted reason).

    - No rule, or no URL: stays in the uploaded Project, 'unrouted' with the reason.
    - A rule to a Project the uploading API token may not import into (`allowed_project_ids`; None is no
      restriction): stays, 'unrouted', 'token_scope' (DAST-01/TOK-01). Checked first, so the answer says nothing
      about that Project's exclusion.
    - A rule to an excluded Project: stays, 'unrouted', 'target_excluded' (the whole upload is not refused).
    - A rule to the uploaded Project itself: stays, 'routed'.
    - `host_only` (DAST-18, Nessus and OpenVAS): a finding is routed by its host and a host-wide rule alone.
    """
    from services.project_policy_service import ProjectPolicyService
    plan = RoutingPlan(origin=[], targets={}, excluded={}, reasons=Counter(),
                       allowed=None if allowed_project_ids is None else frozenset(allowed_project_ids))
    for finding in findings:
        decision = decide(routes, finding, host_only)
        route = decision.route
        reason = decision.reason
        if route is not None and route.target_project_id != origin_project_id:
            pid = route.target_project_id
            if not plan.allows(pid):
                route, reason = None, 'token_scope'
            else:
                if pid not in plan.excluded:
                    plan.excluded[pid] = ProjectPolicyService.evaluate_project_id(session, pid).is_excluded
                if plan.excluded[pid]:
                    route, reason = None, 'target_excluded'
        if route is None:
            finding._dast_route = ('unrouted', None, reason)
            plan.reasons[reason] += 1
            plan.origin.append(finding)
            continue
        finding._dast_route = ('routed', route.id, None)
        if route.target_project_id == origin_project_id:
            plan.origin.append(finding)
        else:
            plan.targets.setdefault(route.target_project_id, []).append((finding, route))
    return plan


def rules_of(items) -> list:
    """The distinct rules of a target's findings, as {host, path_prefix}, sorted."""
    return [{'host': host, 'path_prefix': prefix}
            for host, prefix in sorted({(route.host, route.path_prefix) for _finding, route in items})]


def unrouted_summary(plan: RoutingPlan) -> dict:
    return {'count': sum(plan.reasons.values()), 'reasons': dict(sorted(plan.reasons.items()))}


def routing_for_token(summary, import_project_ids):
    """A routing summary as the API token that asks may read it (TOK-01 K7): no Project outside its import scope.

    `summary` is the import's stored `routing` (a replay returns the first upload's, whoever asks) or the preflight's.
    For a token scoped to projects or portfolios (`import_project_ids`: the Projects it may import into), an entry of
    `targets` for any other Project is left out, and the distinct Projects left out are counted in
    `outside_token_scope`. That covers a target the token's own upload skipped as `token_scope`, and one an earlier
    upload by a wider token imported (a replay): an entry carries the Project's name and id, and an imported one its
    Environment, import and test ids and its rules. The count names nothing; `unrouted.reasons.token_scope` (a count of
    findings) and `visit_evidence` (counts of URLs) name nothing either and stay.

    None is no restriction (an all-projects token, the shared API_KEY): the summary comes back as it is, without the
    field, so those callers see what they always did. An empty set is "nothing", not "no restriction": every target is
    outside. The stored summary is never changed: the routing page, a replay by a wider token and the DAST-03 tests
    read it whole, so this narrows a copy, at the point the response is built.
    """
    if import_project_ids is None or not summary or not summary.get('applied'):
        return summary
    targets = summary.get('targets') or []
    kept = [target for target in targets if target.get('project_id') in import_project_ids]
    outside = {target.get('project_id') for target in targets if target.get('project_id') not in import_project_ids}
    return {**summary, 'targets': kept, 'outside_token_scope': len(outside)}


# -- DAST-03: visit evidence ---------------------------------------------------------------------------------------

#: The most distinct visited URLs one upload's evidence is read for. Past it the rest is dropped and the evidence is
#: marked truncated: a URL not read is a URL not visited, so truncation only ever closes less (review note 3). A code
#: constant, not a setting: nobody tunes it per deployment.
VISITED_URLS_MAX = 100_000

#: Where the evidence came from: the report itself, or the `visited_urls` file sent beside it.
EVIDENCE_REPORT = 'scanned_resources'
EVIDENCE_UPLOAD = 'visited_urls'


@dataclass(frozen=True)
class VisitEvidence:
    """The URLs an upload shows its scan visited, normalised (`url_parts` keys)."""
    source: str
    keys: frozenset
    skipped: int = 0            # entries that are not an absolute http(s) URL
    truncated: bool = False     # more than VISITED_URLS_MAX distinct URLs were sent


def _evidence(source, urls) -> VisitEvidence:
    keys, skipped, truncated = set(), 0, False
    for url in urls:
        key = url_parts(url)
        if key is None:
            skipped += 1
            continue
        if key not in keys and len(keys) >= VISITED_URLS_MAX:
            truncated = True
            break
        keys.add(key)
    return VisitEvidence(source, frozenset(keys), skipped, truncated)


def read_visited_urls(file_obj) -> list:
    """The lines of a `visited_urls` file (ZAP's Automation Framework `export` job, `type: url`): one URL a line.

    Blank lines and `#` comments are dropped here; anything else is returned as written, and `visit_evidence`
    counts what is not a URL. Undecodable bytes are replaced, never refused: a garbled line is simply not a URL.
    """
    content = file_obj.read()
    if isinstance(content, (bytes, bytearray)):
        content = content.decode('utf-8', errors='replace')
    lines = []
    for line in (content or '').splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            lines.append(line)
    return lines


def visit_evidence(parse_result, uploaded=None) -> Optional[VisitEvidence]:
    """The evidence an upload carries, or None.

    Only a report with the authority to close (`may_close_old`: well-formed and complete) carries evidence; a failed
    run's list proves nothing (review note 5). The report's own list wins over an uploaded one; `uploaded` is the
    lines of a `visited_urls` file.
    """
    if not getattr(parse_result, 'may_close_old', False):
        return None
    if parse_result.visited_urls is not None:
        return _evidence(EVIDENCE_REPORT, parse_result.visited_urls)
    if uploaded is not None:
        return _evidence(EVIDENCE_UPLOAD, uploaded)
    return None


@dataclass
class VisitAssignment:
    """Which target Project each visited URL speaks for: the one its longest matching rule names."""
    evidence: VisitEvidence
    targets: dict               # target project id -> frozenset of keys
    origin: int                 # visited URLs whose rule names the uploaded Project
    unmatched: int              # visited URLs no rule covers (review note 4)

    def keys_for(self, project_id) -> frozenset:
        return self.targets.get(project_id, frozenset())

    def summary(self) -> dict:
        """`routing.visit_evidence`: where it came from, and a count that adds up (urls = targets + origin +
        unmatched)."""
        return {'source': self.evidence.source, 'urls': len(self.evidence.keys),
                'targets': sum(len(keys) for keys in self.targets.values()), 'origin': self.origin,
                'unmatched': self.unmatched, 'skipped': self.evidence.skipped,
                'truncated': self.evidence.truncated}


def assign_visits(routes: list, evidence: VisitEvidence, origin_project_id) -> VisitAssignment:
    targets, origin, unmatched = {}, 0, 0
    for key in evidence.keys:
        route = match_key(routes, key)
        if route is None:
            unmatched += 1
        elif route.target_project_id == origin_project_id:
            origin += 1
        else:
            targets.setdefault(route.target_project_id, set()).add(key)
    return VisitAssignment(evidence, {pid: frozenset(keys) for pid, keys in targets.items()}, origin, unmatched)


def evidence_warnings(sent: bool, routing: dict) -> list:
    """What an API caller should know about the visit evidence of one upload, read from its routing summary.

    API text, so English (like every API value). The import and the preflight both use it, so they warn alike.
    """
    routing = routing or {}
    evidence = routing.get('visit_evidence')
    warnings = []
    if sent and not routing.get('applied'):
        warnings.append('visited_urls was not read: DAST routing does not apply to this upload (the Product has no '
                        'enabled routing rule, or the scanner is not a URL-reporting DAST scanner).')
    elif sent and evidence is None:
        warnings.append('visited_urls was not used: the report does not show a finished run, so nothing it '
                        'lists can close findings.')
    elif sent and evidence.get('source') == EVIDENCE_REPORT:
        warnings.append('visited_urls was not used: the report carries its own list of visited URLs '
                        '(scan.scanned_resources), and that list is used instead.')
    if evidence and evidence.get('truncated'):
        warnings.append(f'The visit evidence was cut at {VISITED_URLS_MAX} distinct URLs; findings at URLs past '
                        f'that point were not treated as visited and stay open.')
    return warnings


def finding_url_key(finding) -> Optional[tuple[str, str]]:
    """A finding's URL as a visited-URL key; None when it has no URL or one that does not parse. Such a finding is
    never counted visited (review note 2)."""
    url = finding_url(finding)
    return url_parts(url) if url else None


def finding_was_visited(finding, visited_keys) -> bool:
    """Whether the scan visited where `finding` was observed: its own URL, or, for a site-wide ZAP finding filed at
    the host root (DAST-19), any of the affected URLs it lists in `dast_evidence.urls`. A site-wide alert is raised on
    every response that lacks the header, so a visited URL without it means the alert is gone there."""
    if finding_url_key(finding) in visited_keys:
        return True
    evidence = getattr(finding, 'dast_evidence', None)
    urls = evidence.get('urls') if isinstance(evidence, dict) else None
    if not isinstance(urls, list):
        return False
    return any(url_parts(url) in visited_keys for url in urls if isinstance(url, str))


# -- DAST-02 part 1: what the Product's routing page reads -----------------------------------------------------------

_SEVERITY_SLOT = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}


def visible_project_ids(user, product_id):
    """The Projects of this Product whose findings `user` may see; None for admin and sec_admin (no restriction).

    The routing page counts findings, so it follows the findings workbench's scope (DAST-02 K2): an empty list is
    "sees none", not "no restriction".
    """
    from models import db
    from models.native import NativeProject
    from services.access_service import get_user_project_access_map
    from utils.roles import reads_everything
    if reads_everything(user):   # KC-03: a manager counts every project, as the findings tab shows them
        return None
    granted = set(get_user_project_access_map(user))
    return [pid for (pid,) in db.session.query(NativeProject.id).filter(NativeProject.prod_type_id == product_id)
            if pid in granted]


def _path_levels(path: str):
    """The first and the first two segments of a normalised path: '/api/payments/7' -> ('/api', '/api/payments')."""
    segments = [segment for segment in path.split('/') if segment]
    first = '/' + segments[0] if segments else '/'
    return first, ('/' + '/'.join(segments[:2]) if len(segments) >= 2 else None)


@dataclass
class UnroutedRow:
    """One open unrouted DAST finding as the routing page and the suggestions (DAST-04) read it: its URL normalised
    by `url_parts` (`parts` None when it has no usable URL), the reason it is unrouted, and where it is now."""
    parts: Optional[tuple[str, str]]
    reason: Optional[str]
    severity: Optional[str]
    project_id: int
    where: str
    scan_date: object
    #: DAST-18: a host-only scanner's finding; `parts` is then (host, HOST_ONLY_PREFIX), not a (host, path).
    host_only: bool = False


def unrouted_rows(session, product_id, project_ids=None, *, include_unmarked=False) -> list:
    """The Product's open unrouted DAST findings, one `UnroutedRow` each, through the one URL normaliser.

    `project_ids` limits it to the Projects a user can see (`visible_project_ids`); None is everything, and an empty
    list is nothing. `unrouted_overview` and `dast_route_suggestion_service.build_suggestions` both read this, so a
    suggestion counts exactly the findings the Unrouted tab shows.

    `include_unmarked` (DAST-04): also the open findings of a routed DAST scanner (`is_routed_scanner`) that carry no
    routing mark at all. An import marks findings only when the Product has an enabled rule, so a Product's first
    DAST uploads, the ones the first rules are suggested from, are unmarked; so are uploads from before its rules.
    Their `reason` is None.
    """
    from sqlalchemy import and_, or_
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    marked = NativeFinding.dast_route_state == 'unrouted'
    if include_unmarked:
        marked = or_(marked, and_(NativeFinding.dast_route_state.is_(None),
                                  or_(NativeScanTool.category == 'dast', NativeScanTool.category.is_(None))))
    query = (session.query(NativeFinding.severity, NativeFinding.file_path, NativeFinding.dast_evidence,
                           NativeFinding.dast_route_state, NativeFinding.dast_unrouted_reason, NativeProject.id,
                           NativeProject.name, NativeEnvironment.name, NativeScanTool.name, NativeScanTool.category,
                           NativeTest.title, NativeTest.scan_date)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .filter(NativeProject.prod_type_id == product_id, marked, FindingsService._robust_active_filter()))
    if project_ids is not None:
        query = query.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    rows = []
    for (severity, file_path, evidence, state, reason, project_id, project, environment, tool, category, title,
         scan_date) in query.all():
        if state is None and not is_routed_scanner(_ToolFields(tool, category)):
            continue   # an unmarked finding of a scanner the router never reads (a host-only scanner, no category)
        host_only = is_host_only_scanner(_ToolFields(tool, category))
        if host_only:
            parts = host_only_key(_UrlFields(evidence, file_path))
        else:
            url = finding_url(_UrlFields(evidence, file_path))
            parts = url_parts(url) if url else None
        rows.append(UnroutedRow(parts=None if reason == 'no_url' else parts, reason=reason, severity=severity,
                                project_id=project_id,
                                where=' › '.join(part for part in (project, environment, title or tool) if part),
                                scan_date=scan_date, host_only=host_only))
    return rows


def unrouted_closed_counts(session, product_id, project_ids=None) -> dict:
    """DAST-12: per (host, path) of the Unrouted tab's rows, how many CLOSED findings sit there, so the move preview
    a new rule leads to holds no surprise.

    Closed is `not FindingsService._robust_active_filter()`: inactive, mitigated, false positive, duplicate,
    out of scope or risk accepted (a finding of any one of those states). It is counted from every closed finding of a
    routed DAST scanner with a usable URL, whatever its routing mark, that no enabled rule matches now: the findings a
    first rule at that path would take with the open ones (an import marks only once a rule exists, so a mark would
    miss them). One query, grouped by the finding's two URL fields and its scanner, then counted per node in Python
    through the one URL normaliser; a path's count includes the paths below it, as the open count does.
    `project_ids` is the user's scope, as for `unrouted_overview`.
    """
    from sqlalchemy import func, not_, or_
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    uri = NativeFinding.dast_evidence['uri'].as_string().label('uri')
    inner = (session.query(NativeFinding.id.label('id'), NativeFinding.file_path.label('file_path'), uri,
                           NativeScanTool.name.label('tool'), NativeScanTool.category.label('category'))
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .filter(NativeProject.prod_type_id == product_id, not_(FindingsService._robust_active_filter()),
                     # Only DAST rows reach the grouping (a closed SAST or SCA finding never routes), as in
                     # `unrouted_rows`; `is_routed_scanner` below still decides for a row with no category.
                     or_(NativeScanTool.category == 'dast', NativeScanTool.category.is_(None))))
    if project_ids is not None:
        inner = inner.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    sub = inner.subquery()
    grouped = (session.query(sub.c.file_path, sub.c.uri, sub.c.tool, sub.c.category, func.count(sub.c.id))
               .group_by(sub.c.file_path, sub.c.uri, sub.c.tool, sub.c.category).all())
    rules = routes_for_product(session, product_id)
    counts: dict = {}
    for file_path, evidence_uri, tool, category, count in grouped:
        if not is_routed_scanner(_ToolFields(tool, category)):
            continue
        fields = _UrlFields({'uri': evidence_uri} if evidence_uri else None, file_path)
        if is_host_only_scanner(_ToolFields(tool, category)):   # DAST-18: the host-wide rules decide, as on import
            parts = host_only_key(fields)
            if parts is None or match_host(rules, parts[0]) is not None:
                continue
            counts[parts] = counts.get(parts, 0) + count
            continue
        url = finding_url(fields)
        parts = url_parts(url) if url else None
        if parts is None or match_key(rules, parts) is not None:
            continue
        host, path = parts
        first, second = _path_levels(path)
        for node in ((host, first),) + (((host, second),) if second else ()):
            counts[node] = counts.get(node, 0) + count
    return counts


def unrouted_overview(session, product_id, project_ids=None, *, with_closed=True) -> dict:
    """The Product's open unrouted DAST findings, grouped by host, then by the first two path segments (K8a).

    A path's count includes the paths below it. Findings without a URL are counted apart: no rule can route them.
    `project_ids` limits it to the Projects a user can see (`visible_project_ids`); None is everything.
    Each row also carries `closed` (DAST-12, `unrouted_closed_counts`); `with_closed=False` skips that query for a
    caller that reads only the reasons.
    """
    from models.native import NativeEnvironment, NativeProject, NativeTest, NativeTestImport

    def scoped(query):
        return query if project_ids is None else query.filter(NativeProject.id.in_(list(project_ids) or [-1]))

    rows = unrouted_rows(session, product_id, project_ids)
    closed = unrouted_closed_counts(session, product_id, project_ids) if rows and with_closed else {}
    reasons = {'no_matching_rule': 0, 'no_url': 0, 'target_excluded': 0, 'token_scope': 0}
    hosts = {}

    def node(children, path):
        return children.setdefault(path, {'path': path, 'count': 0, 'mix': [0, 0, 0, 0], 'where': {}, 'seen': None,
                                          'excluded': 0, 'project_ids': set(), 'children': {}})

    for row in rows:
        severity, reason, project_id, where, scan_date = (row.severity, row.reason, row.project_id, row.where,
                                                          row.scan_date)
        if row.parts is None:
            reasons['no_url'] += 1
            continue
        reasons[reason if reason in reasons else 'no_matching_rule'] += 1
        host, path = row.parts
        entry = hosts.setdefault(host, {'host': host, 'count': 0, 'children': {}})
        entry['count'] += 1
        if row.host_only:   # DAST-18: one row for the host as a whole, no path levels
            targets = [node(entry['children'], HOST_ONLY_PREFIX)]
        else:
            first, second = _path_levels(path)
            targets = [node(entry['children'], first)]
            if second:
                targets.append(node(targets[0]['children'], second))
        for target in targets:
            target['count'] += 1
            slot = _SEVERITY_SLOT.get(str(severity or '').lower())
            if slot is not None:
                target['mix'][slot] += 1
            target['where'][where] = target['where'].get(where, 0) + 1
            target['project_ids'].add(project_id)
            target['excluded'] += reason == 'target_excluded'
            if scan_date and (target['seen'] is None or scan_date > target['seen']):
                target['seen'] = scan_date

    def flatten(children, depth, host):
        out = []
        for item in sorted(children.values(), key=lambda n: (-n['count'], n['path'])):
            where = sorted(item['where'], key=lambda label: -item['where'][label])
            out.append({'path': item['path'], 'host_only': item['path'] == HOST_ONLY_PREFIX, 'depth': depth,
                        'count': item['count'], 'mix': tuple(item['mix']),
                        'where': where[0], 'more_places': len(where) - 1, 'seen': item['seen'],
                        'excluded': item['excluded'], 'closed': closed.get((host, item['path']), 0),
                        'project_id': next(iter(item['project_ids'])) if len(item['project_ids']) == 1 else None})
            out += flatten(item['children'], depth + 1, host)
        return out

    groups = [{'host': h['host'], 'count': h['count'], 'rows': flatten(h['children'], 1, h['host'])}
              for h in sorted(hosts.values(), key=lambda h: (-h['count'], h['host']))]

    # The last routed upload: a DAST-02 move's twin rows carry `routing` too, and the moved run's time; not uploads.
    last = scoped(session.query(NativeTestImport.created, NativeTestImport.routing)
                  .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
                  .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                  .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                  .filter(NativeProject.prod_type_id == product_id, NativeTestImport.routing.isnot(None),
                          NativeTestImport.is_scan())
                  ).order_by(NativeTestImport.created.desc()).first()
    last_routed = None
    if last is not None and (last.routing or {}).get('applied'):
        evidence = (last.routing or {}).get('visit_evidence') or {}
        last_routed = {'at': last.created, 'visited_urls': evidence.get('urls')}
    return {'open': len(rows), 'reasons': reasons, 'hosts': groups, 'last_routed': last_routed}


def unrouted_open_count(session, product_id, project_ids=None) -> int:
    """How many open unrouted DAST findings the Product has, within `project_ids`: the Product page's badge."""
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services.findings_service import FindingsService
    query = (session.query(func.count(NativeFinding.id))
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .filter(NativeProject.prod_type_id == product_id, NativeFinding.dast_route_state == 'unrouted',
                     FindingsService._robust_active_filter()))
    if project_ids is not None:
        query = query.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    return int(query.scalar() or 0)


class _UrlFields:
    """The two fields `finding_url` reads, from a query row."""
    __slots__ = ('dast_evidence', 'file_path')

    def __init__(self, dast_evidence, file_path):
        self.dast_evidence, self.file_path = dast_evidence, file_path


class _ToolFields:
    """The two fields `is_routed_scanner` reads, from a query row; `name` None when the test has no scanner."""
    __slots__ = ('name', 'category')

    def __init__(self, name, category):
        self.name, self.category = name, category


def rule_stats(session, product_id, project_ids=None) -> list:
    """Every rule of the Product, enabled or not, with its target and what it has routed: open findings it routed
    (within `project_ids`, as the page counts) and the last scan that brought one."""
    from sqlalchemy import func
    from models.native import NativeDastRoute, NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from services.findings_service import FindingsService
    routes = (session.query(NativeDastRoute).filter(NativeDastRoute.product_id == product_id)
              .order_by(NativeDastRoute.host, NativeDastRoute.path_prefix).all())
    if not routes:
        return []
    base = (session.query(NativeFinding.dast_route_id)
            .join(NativeTest, NativeFinding.test_id == NativeTest.id)
            .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
            .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
            .filter(NativeFinding.dast_route_id.in_([route.id for route in routes])))
    if project_ids is not None:
        base = base.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    open_counts = dict(base.filter(FindingsService._robust_active_filter())
                       .with_entities(NativeFinding.dast_route_id, func.count(NativeFinding.id))
                       .group_by(NativeFinding.dast_route_id).all())
    last_seen = dict(base.with_entities(NativeFinding.dast_route_id, func.max(NativeTest.scan_date))
                     .group_by(NativeFinding.dast_route_id).all())
    return [{'id': route.id, 'host': route.host, 'path_prefix': route.path_prefix, 'enabled': bool(route.enabled),
             'target': route.target_project.name if route.target_project else None,
             'target_project_id': route.target_project_id, 'routed_open': int(open_counts.get(route.id, 0)),
             'last_matched': last_seen.get(route.id), 'created_by': route.created_by}
            for route in routes]


def parse_url_prefix(value) -> Optional[tuple[str, str]]:
    """`host` or `host/path/prefix`, as a routing page row names it (the `dast_prefix=` filter), normalised like a
    rule: ('app.example.com', '/api/users'). None when it is not one."""
    text = str(value or '').strip()
    if not text or '://' in text or any(ch.isspace() for ch in text):
        return None
    host, _slash, path = text.partition('/')
    try:
        if path == HOST_ONLY_PREFIX:    # DAST-18: `host/*`, the host-only row of the Unrouted tab
            return normalize_host(host), HOST_ONLY_PREFIX
        return normalize_host(host), normalize_prefix(path)
    except DastRouteError:
        return None


def url_prefix_label(parts: tuple[str, str]) -> str:
    """The `dast_prefix=` value for (host, prefix): `app.example.com/api/users`, or the host alone."""
    host, prefix = parts
    return f'{host}/{prefix}' if prefix == HOST_ONLY_PREFIX else f'{host}{prefix}'


def narrow_to_url_prefix(query, parts: tuple[str, str]):
    """`query` (of NativeFinding) limited to findings whose URL is under host + prefix, by the rules' own match.

    The URL is normalised in Python (`url_parts`), so SQL only narrows to rows whose URL text holds the host, and the
    exact test runs on those: the findings list then shows exactly what a routing page row counts.
    """
    from sqlalchemy import String, cast, or_
    from models.native import NativeFinding
    host, prefix = parts
    bare = host.split(':')[0]
    host_only = prefix == HOST_ONLY_PREFIX
    rows = (query.order_by(None)
            .with_entities(NativeFinding.id, NativeFinding.file_path, NativeFinding.dast_evidence)
            .filter(or_(NativeFinding.file_path.icontains(bare, autoescape=True),
                        cast(NativeFinding.dast_evidence, String).icontains(bare, autoescape=True))).all())
    ids = []
    for finding_id, file_path, evidence in rows:
        if host_only:   # DAST-18: the findings with a host and no URL, which the host-only row counts
            fields = _UrlFields(evidence, file_path)
            key = None if finding_url(fields) else host_only_key(fields)
            if key is not None and key[0] == host:
                ids.append(finding_id)
            continue
        url = finding_url(_UrlFields(evidence, file_path))
        key = url_parts(url) if url else None
        if key is not None and key[0] == host and prefix_covers(prefix, key[1]):
            ids.append(finding_id)
    return query.filter(NativeFinding.id.in_(ids or [-1]))


def routes_for_product(session, product_id, *, lock=False) -> list:
    """The Product's enabled rules (the list `match` reads).

    `lock` reads them FOR SHARE, for the import: a rule edited, disabled or deleted from the routing page (DAST-02)
    then waits for an import that already read it, instead of that import writing a `dast_route_id` that no longer
    exists, or marks the page has just cleared. Imports do not block each other.
    """
    from models.native import NativeDastRoute
    if product_id is None:
        return []
    query = (session.query(NativeDastRoute)
             .filter(NativeDastRoute.product_id == product_id, NativeDastRoute.enabled.is_(True))
             .order_by(NativeDastRoute.id))
    return (query.with_for_update(read=True) if lock else query).all()


def clear_marks_without_rules(session, product_id, *, actor=None) -> int:
    """When the Product has no enabled rule left, clear the routing marks of its findings; returns how many.

    'routed' and 'unrouted' describe what the Product's rules did. Once none is enabled they would claim routing that no
    longer happens, so the last rule's delete or disable clears them in the same transaction (DAST-01 carryover, b3).
    With an enabled rule left, nothing changes: a deleted rule's findings stay 'routed' with no rule (ON DELETE SET NULL).
    """
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeTest
    from utils.audit import log_action
    if routes_for_product(session, product_id):
        return 0
    marked = (session.query(NativeFinding.id)
              .join(NativeTest, NativeFinding.test_id == NativeTest.id)
              .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
              .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
              .filter(NativeProject.prod_type_id == product_id, NativeFinding.dast_route_state.isnot(None)))
    cleared = (session.query(NativeFinding).filter(NativeFinding.id.in_(marked.scalar_subquery()))
               .update({NativeFinding.dast_route_state: None, NativeFinding.dast_route_id: None,
                        NativeFinding.dast_unrouted_reason: None}, synchronize_session=False))
    if cleared:
        log_action('dast_route_marks_cleared', target_type='product', target_id=str(product_id),
                   detail=f'{cleared} findings: the Product has no enabled DAST routing rule left',
                   session=session, commit=False, actor=actor)
    return cleared


def get_route(session, product_id, route_id):
    """The Product's rule `route_id`; DastRouteError when it is not one of this Product's."""
    from models.native import NativeDastRoute
    route = session.get(NativeDastRoute, route_id)
    if route is None or route.product_id != product_id:
        raise DastRouteError(gettext('The rule does not exist.'))
    return route


def validate_route(session, *, product_id, host, path_prefix, target_project_id, route_id=None) -> tuple[str, str]:
    """The normalised (host, prefix) of a rule `save_route` would accept; DastRouteError with the reason otherwise.
    Writes nothing: the move preview (DAST-02) checks what the form holds with it."""
    from models.native import NativeDastRoute, NativeProduct, NativeProject
    host, prefix = normalize_host(host), normalize_prefix(path_prefix)
    if session.get(NativeProduct, product_id) is None:
        raise DastRouteError(gettext('The Product does not exist.'))
    project = session.get(NativeProject, target_project_id) if target_project_id is not None else None
    if project is None or project.prod_type_id != product_id:
        raise DastRouteError(gettext('The target Project must belong to the same Product as the rule.'))
    clash = (session.query(NativeDastRoute)
             .filter_by(product_id=product_id, host=host, path_prefix=prefix).first())
    if clash is not None and clash.id != route_id:
        raise DastRouteError(gettext('This Product already has a rule for %(where)s.', where=f'{host}{prefix or "/"}'))
    if route_id is not None:
        route = session.get(NativeDastRoute, route_id)
        if route is None or route.product_id != product_id:
            raise DastRouteError(gettext('The rule does not exist.'))
    return host, prefix


def save_route(session, *, product_id, host, path_prefix, target_project_id, enabled=True, route_id=None,
               actor=None, via=None):
    """Create or update a rule; validates, audits, flushes. The caller commits (DAST-02 draws the form).

    `via` (DAST-04): the suggestion the form was prefilled from (`dast_route_suggestion_service.VIA_KINDS`), noted in
    the audit detail as `via suggestion: <kind>`. A suggestion never calls this; only the form's POST does."""
    from models.native import NativeDastRoute
    from utils.audit import log_action
    host, prefix = validate_route(session, product_id=product_id, host=host, path_prefix=path_prefix,
                                  target_project_id=target_project_id, route_id=route_id)
    route = session.get(NativeDastRoute, route_id) if route_id is not None else None
    before = None if route is None else f'{route.host}{route.path_prefix or "/"} -> {route.target_project_id}'
    if route is None:
        # `created_by` is text for the rules list; the audit row keeps the actor itself (DAST-02: a user object here
        # used to reach the String column, and an email string the audit refuses).
        from utils.audit import principal_label
        route = NativeDastRoute(product_id=product_id,
                                created_by=principal_label(actor)[:255] if actor is not None else None)
        session.add(route)
    route.host, route.path_prefix, route.target_project_id, route.enabled = host, prefix, target_project_id, enabled
    session.flush()
    log_action('dast_route_save', target_type='dast_route', target_id=str(route.id),
               detail=(f'{host}{prefix or "/"} -> project {target_project_id}'
                       + ('' if enabled else ' (disabled)') + (f' (was {before})' if before else '')
                       + (f' (via suggestion: {via})' if via else '')),
               session=session, commit=False, actor=actor)
    if not enabled:
        clear_marks_without_rules(session, product_id, actor=actor)
    return route


def delete_route(session, route_id, *, actor=None) -> bool:
    """Remove a rule; findings it routed keep their Project and lose the reference (ON DELETE SET NULL). The last
    enabled rule of the Product takes the routing marks with it (`clear_marks_without_rules`)."""
    from models.native import NativeDastRoute
    from utils.audit import log_action
    route = session.get(NativeDastRoute, route_id)
    if route is None:
        return False
    product_id = route.product_id
    detail = f'{route.host}{route.path_prefix or "/"} -> project {route.target_project_id}'
    session.delete(route)
    session.flush()
    log_action('dast_route_delete', target_type='dast_route', target_id=str(route_id), detail=detail,
               session=session, commit=False, actor=actor)
    clear_marks_without_rules(session, product_id, actor=actor)
    return True
