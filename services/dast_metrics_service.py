"""DAST-16: what the Product page and the weekly report say about DAST.

Two readers, both grouped (never per host, per import or per finding):

* `product_dast_metrics` - the Product page card: per host the last scan, the open findings by severity (the robust
  active rule, `FindingsService._robust_active_filter()`), how many of them a routing rule took (`routed`) or left
  (`unrouted`), and beside the hosts the visited-URL count of the last uploads (`routing.visit_evidence.urls`).
  Two statements: one grouped findings query, one for the uploads.
* `scanner_class_breakdown` - the weekly report's open findings by scanner class (SAST, SCA, DAST, ...), one grouped
  statement.

A host is what `dast_route_service.url_parts` makes of the finding's URL, the same normaliser the routing page uses, so
a host here is a host there. SQL cuts only the `scheme://authority` off the stored URL (so the groups are few);
Python normalises it.

The visited-URL trend is the whole upload's count, not a host's: the routing summary stores one number per upload
(`visit_evidence.urls`) and the API contract names no per-host key, so a per-host trend would need a change to the
stored summary. Only an upload to a Product that has an enabled routing rule carries it (the import reads visit
evidence only when there are rules), so a Product without rules shows hosts and no trend.
"""
from dataclasses import dataclass
from typing import Optional

#: How many uploads the visited-URL trend reads, and how many hosts the card lists before it says "and N more".
TREND_UPLOADS = 8
HOSTS_SHOWN = 25

SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')

#: The report's scanner classes in the order the table prints them. `other` is a finding whose scanner has no class.
CLASS_ORDER = ('sast', 'sca', 'dast', 'secret', 'iac', 'license', 'other')

_ORIGIN = r'^(https?://[^/?#]*)'


def effective_category(name, category) -> str:
    """A scanner's class: its own, else its built-in default's (a row a v2 upload created has none until the catalog
    writes its defaults, as `dast_route_service.is_routed_scanner` reads it), else ''."""
    if category:
        return str(category).lower()
    if name:
        from services.scanner_catalog_service import DEFAULT_SCANNERS
        return next((default[2] for default in DEFAULT_SCANNERS if default[0] == name), None) or ''
    return ''


def _slot(severity) -> str:
    text = str(severity or '').strip().lower()
    return text if text in SEVERITIES else 'info'


@dataclass
class HostMetrics:
    """One host of a Product's DAST findings. `host` is None for the findings with no usable web address (a host-only
    scanner's, or a report that gave none): they are counted, not dropped, so the rows add up to the Product's DAST
    findings."""
    host: Optional[str]
    open: int = 0
    mix: tuple = (0, 0, 0, 0)       # critical, high, medium, low of the open ones
    info: int = 0                   # open, severity Info or unknown
    routed: int = 0                 # open, a rule took it
    unrouted: int = 0               # open, no rule took it
    last_scan: object = None

    @property
    def unmarked(self) -> int:
        return self.open - self.routed - self.unrouted


def _host_of(uri_origin, path_origin) -> Optional[str]:
    """The finding's host by `finding_url`'s order (structured evidence first, else the file path)."""
    from services.dast_route_service import url_parts
    for origin in (uri_origin, path_origin):
        parts = url_parts(origin) if origin else None
        if parts is not None:
            return parts[0]
    return None


def host_rows(session, product_id, project_ids=None) -> list:
    """The Product's DAST findings grouped by host: one statement. `project_ids` is the reader's scope
    (`dast_route_service.visible_project_ids`; None is everything, an empty list is nothing)."""
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeProject, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    robust = FindingsService._robust_active_filter()
    uri = NativeFinding.dast_evidence['uri'].as_string()
    uri_origin = func.substring(uri, _ORIGIN).label('uri_origin')
    path_origin = func.substring(NativeFinding.file_path, _ORIGIN).label('path_origin')
    query = (session.query(uri_origin, path_origin, NativeScanTool.name, NativeScanTool.category,
                           NativeFinding.severity,
                           func.count(NativeFinding.id).filter(robust),
                           func.count(NativeFinding.id).filter(robust, NativeFinding.dast_route_state == 'routed'),
                           func.count(NativeFinding.id).filter(robust, NativeFinding.dast_route_state == 'unrouted'),
                           func.max(NativeTest.scan_date))
             .select_from(NativeFinding)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .filter(NativeProject.prod_type_id == product_id,
                     (NativeScanTool.category == 'dast') | NativeScanTool.category.is_(None)))
    if project_ids is not None:
        query = query.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    query = query.group_by(uri_origin, path_origin, NativeScanTool.name, NativeScanTool.category,
                           NativeFinding.severity)

    hosts: dict = {}
    for u_origin, p_origin, tool, category, severity, opened, routed, unrouted, scanned in query.all():
        if effective_category(tool, category) != 'dast':
            continue    # an unclassified finding of a scanner that is not a DAST one
        host = _host_of(u_origin, p_origin)
        entry = hosts.setdefault(host, {'open': 0, 'mix': {s: 0 for s in SEVERITIES}, 'routed': 0, 'unrouted': 0,
                                        'last_scan': None})
        entry['open'] += opened
        entry['mix'][_slot(severity)] += opened
        entry['routed'] += routed
        entry['unrouted'] += unrouted
        if scanned is not None and (entry['last_scan'] is None or scanned > entry['last_scan']):
            entry['last_scan'] = scanned
    rows = [HostMetrics(host=host, open=e['open'],
                        mix=(e['mix']['critical'], e['mix']['high'], e['mix']['medium'], e['mix']['low']),
                        info=e['mix']['info'], routed=e['routed'], unrouted=e['unrouted'], last_scan=e['last_scan'])
            for host, e in hosts.items()]
    # Most open first; a host with no address last, whatever its count (it is the remainder, not a host).
    rows.sort(key=lambda r: (r.host is None, -r.open, r.host or ''))
    return rows


def visited_trend(session, product_id, project_ids=None, limit=TREND_UPLOADS) -> list:
    """The visited-URL count of the Product's last uploads that carry visit evidence, oldest first: one statement.

    `[{'at': datetime, 'urls': int, 'truncated': bool}]`. A DAST-02 move's twin rows are not uploads
    (`NativeTestImport.is_scan()`). Only the upload's own row carries `routing`, so a routed part is not counted twice.
    """
    from models.native import NativeEnvironment, NativeProject, NativeTest, NativeTestImport
    query = (session.query(NativeTestImport.created, NativeTestImport.routing)
             .join(NativeTest, NativeTestImport.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
             .filter(NativeProject.prod_type_id == product_id,
                     NativeTestImport.routing['visit_evidence'].isnot(None), NativeTestImport.is_scan()))
    if project_ids is not None:
        query = query.filter(NativeProject.id.in_(list(project_ids) or [-1]))
    points = []
    for created, routing in query.order_by(NativeTestImport.created.desc()).limit(limit).all():
        evidence = (routing or {}).get('visit_evidence') or {}
        urls = evidence.get('urls')
        if isinstance(urls, int) and not isinstance(urls, bool):
            points.append({'at': created, 'urls': urls, 'truncated': bool(evidence.get('truncated'))})
    points.reverse()
    return points


def product_dast_metrics(session, product_id, project_ids=None) -> Optional[dict]:
    """The Product page's DAST card, or None when the Product has nothing to show (no DAST finding in the reader's
    scope and no upload with visit evidence): the page then draws no card.

    Two statements however many hosts and uploads there are.
    """
    rows = host_rows(session, product_id, project_ids)
    trend = visited_trend(session, product_id, project_ids)
    if not rows and not trend:
        return None
    shown = rows[:HOSTS_SHOWN]
    return {
        'hosts': shown,
        'more_hosts': len(rows) - len(shown),
        'open': sum(r.open for r in rows),
        'mix': tuple(sum(r.mix[i] for r in rows) for i in range(4)),
        'info': sum(r.info for r in rows),
        'trend': trend,
        'trend_urls': [p['urls'] for p in trend],
        'trend_truncated': any(p['truncated'] for p in trend),
    }


def scanner_class_breakdown(session, project_ids) -> list:
    """The weekly report's open findings by scanner class over `project_ids`, one statement.

    `[{'key', 'open', 'critical', 'high', 'medium', 'low'}]` in `CLASS_ORDER`, a class with no open finding left out
    (so a portfolio with no DAST finding has no DAST row). `open` is the robust-active rule and counts every severity
    (Info included), so the rows add up to the report's active-findings figure for the same Projects.
    """
    from sqlalchemy import func
    from models.native import NativeEnvironment, NativeFinding, NativeScanTool, NativeTest
    from services.findings_service import FindingsService
    ids = list(project_ids or [])
    if not ids:
        return []
    query = (session.query(NativeScanTool.name, NativeScanTool.category, NativeFinding.severity,
                           func.count(NativeFinding.id))
             .select_from(NativeFinding)
             .join(NativeTest, NativeFinding.test_id == NativeTest.id)
             .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
             .outerjoin(NativeScanTool, NativeTest.scan_tool_id == NativeScanTool.id)
             .filter(NativeEnvironment.product_id.in_(ids), FindingsService._robust_active_filter())
             .group_by(NativeScanTool.name, NativeScanTool.category, NativeFinding.severity))
    classes: dict = {}
    for name, category, severity, count in query.all():
        key = effective_category(name, category)
        key = key if key in CLASS_ORDER else 'other'
        entry = classes.setdefault(key, {'key': key, 'open': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0})
        entry['open'] += count
        slot = _slot(severity)
        if slot in entry:
            entry[slot] += count
    return [classes[key] for key in CLASS_ORDER if key in classes]
