"""DAST-04: routing rule suggestions, with their evidence, and the memory of the ones a person dismissed.

A suggestion is a rule shape (host + path prefix), a target Project when a name says which one, and the evidence
for both. Part 1 reads the findings alone (S1): the Product's open unrouted DAST findings, grouped by host and the
first two path segments exactly as the routing page groups them (`dast_route_service.unrouted_rows`), plus the open
DAST findings that carry no routing mark (`include_unmarked`): an import marks findings only when the Product has an
enabled rule, so the first uploads, the ones the first rules are suggested from, are unmarked. Parts 2 and 3 add the
sources (`services/dast_route_sources`: Kubernetes Ingress and HTTPRoute lists, OpenAPI documents, stored as rows in
`NativeDastRouteSource`): a source row is a suggestion of its own (host, path) with the backend service as the target
candidate; several sources and the findings naming one (host, prefix) make one suggestion whose evidence lists them
all, "sources agree" when they name the same Project, "conflict" (no target) when they do not. A host no scan has
reached is its own section (K7 a), listed when a source names a Project of this Product.

Nothing here writes a rule. Accept is a link into DAST-02's form, prefilled; the rule is written by that form's POST,
through `dast_route_move_service.save_rule`, whose audit detail then says `via suggestion: <kind>`. Suggestions are
not stored: they are computed from the findings, the rules and the dismissals when the tab opens, so no status
column goes stale. A (host, prefix) with a rule, or under an enabled rule, is never suggested; a dismissed one
(`dismiss`, per host and prefix, whatever the target, K6 a) goes to the "Dismissed" list until `restore`.

Target matching (the plan's table; the names are normalised in one place, `name_key`):
- high: the candidate is the Project's full name or its repository's last path part;
- medium: the normalised keys are equal (`billing-svc` ≡ `billing` ≡ `shop-billing`), "name match";
- low: one dash-separated word in common, and one candidate Project; listed, never preselected (K5 a);
- none: no match, or several Projects at the best level.
A candidate carries a cap: a path segment reaches medium at most (the plan's S1 row), and a host's first label low
at most (organizer decision, 2026-10-04).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Optional

from flask_babel import gettext

from services import dast_route_service as routing

#: The `via` values the rule form accepts from a suggestion's Accept link, noted in the `dast_route_save` audit:
#: the findings, or the kind of the source whose evidence gave the target.
VIA_KINDS = frozenset({'findings', 'ingress', 'httproute', 'openapi'})

#: Role suffixes a service name carries; a key is also matched with one of them dropped.
SUFFIXES = ('-svc', '-service', '-api', '-backend', '-web', '-frontend', '-deployment')
#: Words that name a role or a version, not a service: alone, or as a word in common, they match nothing.
GENERIC_WORDS = frozenset({'svc', 'service', 'api', 'backend', 'web', 'frontend', 'deployment', 'app', 'www',
                           'internal', 'external', 'prod', 'production', 'staging', 'dev', 'test'})
_VERSION_WORD = re.compile(r'v\d+')
_NOT_KEY = re.compile(r'[^a-z0-9-]+')
_CONTROL = re.compile(r'[\x00-\x1f\x7f]')
_LEVELS = {'high': 3, 'medium': 2, 'low': 1}
_NAMES = {3: 'high', 2: 'medium', 1: 'low'}
NOTE_MAX = 500


@dataclass(frozen=True)
class Candidate:
    """A name a source offers for the target: a path segment, a host label, a backend service name."""
    value: str
    label: str              # what it is, translated by the caller ('segment', 'host label', 'service')
    cap: str = 'high'       # the confidence it may reach at most


@dataclass
class ProjectKeys:
    """What a Project answers to: its name and repository name (`exact`), those and the portfolio-prefix-dropped name
    with one suffix dropped (`normalized`), and the dash-separated words that are not generic (`tokens`)."""
    project_id: int
    name: str
    exact: set
    normalized: set
    tokens: set


def name_key(value) -> str:
    """One normalisation for every name compared: lower case, `_` and anything but letters, digits and `-` to `-`."""
    text = str(value or '').strip().lower().replace('_', '-')
    return _NOT_KEY.sub('-', text).strip('-')


def name_variants(key: str) -> set:
    """The key and, when it ends with a role suffix and more remains, the key with that one suffix dropped."""
    variants = {key} if key else set()
    for suffix in SUFFIXES:
        if key.endswith(suffix) and len(key) > len(suffix):
            variants.add(key[:-len(suffix)])
            break
    return variants


def _tokens(key: str) -> set:
    return {word for word in key.split('-')
            if len(word) > 1 and word not in GENERIC_WORDS and not word.isdigit() and not _VERSION_WORD.fullmatch(word)}


def _repository_name(uri) -> str:
    """The last path part of a repository address, as a key: `https://git.x/shop/users-service.git` -> `users-service`."""
    text = str(uri or '').strip().rstrip('/')
    if not text:
        return ''
    last = re.split(r'[/:]', text)[-1]
    if last.endswith('.git'):
        last = last[:-4]
    return name_key(last)


def project_keys(product) -> list:
    """`ProjectKeys` for every Project of `product` (anything with `.name` and `.projects`, each with `.id`, `.name`
    and `.environments` carrying `source_code_management_uri`). The portfolio prefix is the Product's name, and the
    `<type>-` first word the Projects share when there are at least two of them."""
    projects = list(getattr(product, 'projects', None) or [])
    names = {project.id: name_key(project.name) for project in projects}
    prefixes = set()
    product_key = name_key(getattr(product, 'name', ''))
    if product_key:
        prefixes.add(product_key + '-')
    firsts = {key.split('-')[0] for key in names.values() if '-' in key}
    if len(firsts) == 1 and sum('-' in key for key in names.values()) >= 2:
        prefixes.add(next(iter(firsts)) + '-')

    # The portfolio's own name never names one Project: `portal-web` with `-web` dropped is `portal`, and the host
    # `portal.internal.example` would then point at every Project of the portfolio.
    portfolio = {prefix[:-1] for prefix in prefixes}
    keys = []
    for project in projects:
        key = names[project.id]
        stripped = next((key[len(prefix):] for prefix in sorted(prefixes, key=len, reverse=True)
                         if key.startswith(prefix) and len(key) > len(prefix)), None)
        repositories = set()
        for environment in getattr(project, 'environments', None) or []:
            repository = _repository_name(getattr(environment, 'source_code_management_uri', None))
            if repository:
                repositories.add(repository)
        exact = {key} | repositories
        normalized = set()
        for base in exact | ({stripped} if stripped else set()):
            normalized |= name_variants(base)
        normalized -= portfolio - {key}
        tokens = _tokens(stripped or key)
        for repository in repositories:
            tokens |= _tokens(repository)
        tokens -= portfolio
        keys.append(ProjectKeys(project_id=project.id, name=project.name, exact=exact, normalized=normalized,
                                tokens=tokens))
    return keys


def match_target(keys: Iterable, candidates: Iterable, product_name=None) -> tuple:
    """(project_id or None, 'high' | 'medium' | 'low' | None, reason): the Project the candidates name, per the
    confidence table in the module docstring. Several Projects at the best level, or none at all, give no target."""
    keys, candidates = list(keys), list(candidates)
    hits = []        # (level, candidate, project keys, word in common)
    for candidate in candidates:
        key = name_key(candidate.value)
        if not key or (key in GENERIC_WORDS and not _tokens(key)):
            continue
        variants = name_variants(key)
        cap = _LEVELS.get(candidate.cap, 3)
        for project in keys:
            level, word = None, None
            if key in project.exact:
                level = 3
            elif variants & project.normalized:
                level = 2
            else:
                common = _tokens(key) & project.tokens
                if common:
                    level, word = 1, sorted(common)[0]
            if level is not None:
                hits.append((min(level, cap), candidate, project, word))
    if not hits:
        values = sorted({name_key(c.value) for c in candidates if name_key(c.value)})
        if not values:
            return None, None, gettext('Nothing to compare with a Project name.')
        if product_name:
            return None, None, gettext('No Project of %(product)s is named like %(values)s.', product=product_name,
                                       values=', '.join(values))
        return None, None, gettext('No Project is named like %(values)s.', values=', '.join(values))
    best = max(level for level, _c, _p, _w in hits)
    at_best = [hit for hit in hits if hit[0] == best]
    projects = {hit[2].project_id: hit[2] for hit in at_best}
    if best == 1:
        projects = {hit[2].project_id: hit[2] for hit in hits}   # low needs one candidate Project in all
    if len(projects) > 1:
        return None, None, gettext('Several Projects could match: %(projects)s.',
                                   projects=', '.join(sorted(p.name for p in projects.values())))
    level, candidate, project, word = at_best[0]
    if level == 3:
        if name_key(candidate.value) == name_key(project.name):
            reason = gettext('%(what)s %(value)s is the Project name', what=candidate.label, value=candidate.value)
        else:
            reason = gettext('%(what)s %(value)s is the repository name of %(project)s', what=candidate.label,
                             value=candidate.value, project=project.name)
    elif level == 2:
        reason = gettext('%(what)s %(value)s ≡ %(project)s', what=candidate.label, value=candidate.value,
                         project=project.name)
    else:
        reason = gettext('%(what)s %(value)s shares "%(word)s" with %(project)s; the only candidate',
                         what=candidate.label, value=candidate.value, word=word or candidate.value,
                         project=project.name)
    return project.project_id, _NAMES[level], reason


# -- the suggestions ----------------------------------------------------------------------------------------------------

_LEAF_SEGMENT = re.compile(r'.*\.[A-Za-z0-9]{1,8}$|\d+|v\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{32,}')

#: What a source's backend name is called in a reason ("Ingress backend service users-service is the repository name
#: of shop-users"), by the entry's kind.
_BACKEND_WHAT = {'ingress': lambda: gettext('Ingress backend service'),
                 'httproute': lambda: gettext('HTTPRoute backend'),
                 'openapi': lambda: gettext('OpenAPI title')}
_SOURCE_WHO = {'ingress': lambda: gettext('Ingress'), 'httproute': lambda: gettext('HTTPRoute'),
               'openapi': lambda: gettext('OpenAPI'), 'findings': lambda: gettext('the findings')}


def is_leaf_segment(segment: str) -> bool:
    """A path segment that names a thing, not a service: a file (`app.js`), a number, a version (`v2`), a hash or
    a UUID. Such a second segment is not a rule boundary: `/static/app.js` suggests `/static`, `/orders/7` suggests
    `/orders`, `/legacy/v1/login` suggests `/legacy`."""
    return bool(_LEAF_SEGMENT.fullmatch(segment))


def suggestion_prefix(path: str) -> str:
    """The rule prefix a finding's path suggests: its first two segments, or the first alone when the second is a
    leaf (`is_leaf_segment`); '' (the whole host) for the root. Built on the routing page's own levels."""
    first, second = routing._path_levels(path)
    if first == '/':
        return ''
    if second and not is_leaf_segment(second.rsplit('/', 1)[-1]):
        return second
    return first


def _host_label(host: str) -> str:
    """The first label of a host name (`admin.internal.example:8443` -> `admin`); '' for an IP address."""
    name = host.split(':')[0] if not host.startswith('[') else ''
    label = name.split('.')[0] if name else ''
    return '' if not label or label.isdigit() else label


def _badge(code, product_name=None) -> dict:
    """A row badge: its code (the template picks the tone) and its text."""
    texts = {'name match': gettext('name match'), 'sources agree': gettext('sources agree'),
             'conflict': gettext('conflict'), 'regex shortened': gettext('regex shortened'),
             'exact in source': gettext('exact in source'),
             'outside': gettext('outside %(product)s', product=product_name or '')}
    return {'code': code, 'text': texts[code]}


@dataclass
class _Vote:
    """What one piece of evidence says about the target: a source entry or the findings."""
    kind: str                       # 'ingress' | 'httproute' | 'openapi' | 'findings'
    who: str                        # "Ingress shop-public", "HTTPRoute api-routes", "OpenAPI Users API", "the findings"
    project_id: Optional[int]
    confidence: Optional[str]
    reason: str
    outside: Optional[tuple] = None  # (project name, product name) when the backend names another Product's Project


def _outside_projects(session, product_id) -> dict:
    """name_key -> (Project name, Product name) for every Project outside the Product, by exact name."""
    from models.native import NativeProduct, NativeProject
    rows = (session.query(NativeProject.name, NativeProduct.name)
            .join(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
            .filter(NativeProject.prod_type_id != product_id).all())
    return {name_key(project): (project, product) for project, product in rows if name_key(project)}


def _decide(votes: list, candidates: list, keys, product_name, names) -> tuple:
    """(project_id, confidence, reason, badges, via) from the votes of a row's evidence.

    Named votes at medium or high that name different Projects are a conflict (no target); otherwise the best vote
    gives the target, and two or more votes naming it say "sources agree". Low votes alone give a low candidate
    (K5 a: listed, not preselected). Nothing named: the combined reason, or the outside note.
    """
    named = [v for v in votes if v.project_id is not None]
    strong = [v for v in named if v.confidence in ('high', 'medium')]
    strong_ids = {v.project_id for v in strong}
    if len(strong_ids) > 1:
        parts = ', '.join(gettext('%(who)s names %(project)s', who=v.who, project=names.get(v.project_id, '?'))
                          for v in strong)
        return None, None, gettext('The sources disagree: %(parts)s.', parts=parts), [_badge('conflict')], None
    if strong:
        best = max(strong, key=lambda v: (_LEVELS[v.confidence], -votes.index(v)))
        badges = [_badge('sources agree')] if sum(1 for v in named if v.project_id == best.project_id) >= 2 else []
        if best.confidence == 'medium':
            badges.append(_badge('name match'))
        return best.project_id, best.confidence, best.reason, badges, best.kind
    if named:
        ids = {v.project_id for v in named}
        if len(ids) == 1:
            best = named[0]
            badges = [_badge('sources agree')] if len(named) >= 2 else []
            return best.project_id, 'low', best.reason, badges, best.kind
        return None, None, gettext('Several Projects could match: %(projects)s.',
                                   projects=', '.join(sorted(names.get(i, '?') for i in ids))), [], None
    outside = next((v for v in votes if v.outside), None)
    if outside is not None:
        project, product = outside.outside
        return None, None, gettext('%(who)s sends it to %(project)s, a Project of the Product %(product)s. Rules '
                                   'stay inside one Product.', who=outside.who, project=project, product=product), \
            [_badge('outside', product_name)], None
    _, _, reason = match_target(keys, candidates, product_name=product_name)
    return None, None, reason, [], None


def _evidence_from(source, entry) -> dict:
    """The evidence line of a source entry: the entry's fields plus where it was loaded from."""
    evidence = dict(entry)
    evidence.update({'label': source.label, 'origin': source.origin, 'loaded': source.created, 'source_id': source.id,
                     'project': source.project.name if source.project is not None else None})
    return evidence


def _empty() -> dict:
    return {'groups': [], 'unseen': [], 'dismissed': [], 'sources': [], 'count': 0, 'seen_count': 0,
            'preselected': 0, 'high': 0, 'medium': 0, 'name_matches': 0, 'source_count': 0,
            'not_listed': {'other_hosts': 0, 'wildcards': 0, 'unresolved_servers': 0, 'unattached_servers': 0}}


def build_suggestions(session, product_id, project_ids=None) -> dict:
    """The Product's suggestions from its findings and its current sources: `groups` (the hosts a scan has reached:
    per host, per prefix, with the target, confidence, reason, badges and evidence), `unseen` (K7 a: the hosts the
    sources name that no scan has reached, listed when a source names a Project of this Product), `dismissed` (the
    dismissed host and prefixes, with what each hides), `sources` (the card's rows), the counts for the tab's strip
    and `not_listed` (what the sources hold that is not a row here). Reads only; nothing here writes a rule.

    A row counts the open unrouted findings under its prefix, as the Unrouted tab and the rule form's preview do, so
    the host row of a host counts everything on it. `project_ids` limits the findings to the Projects a user can see
    (`dast_route_service.visible_project_ids`), as the Unrouted tab does, so a suggestion counts the same findings
    that tab shows.
    """
    from models.native import NativeDastRoute, NativeDastRouteSuggestionDismissal, NativeProduct
    from services import dast_route_sources as sources_module
    product = session.get(NativeProduct, product_id)
    if product is None:
        return _empty()
    keys = project_keys(product)
    names = {key.project_id: key.name for key in keys}
    portfolio = name_key(product.name)
    # No suggestion where a rule exists: the exact (host, prefix) of any rule, enabled or not, and anything an
    # enabled rule already covers (an upload from before the rule stays unmarked under it).
    rules = session.query(NativeDastRoute).filter(NativeDastRoute.product_id == product_id).all()
    ruled = {(rule.host, rule.path_prefix) for rule in rules}

    def is_ruled(key):
        return key in ruled or routing.match_key(rules, key) is not None
    dismissals = (session.query(NativeDastRouteSuggestionDismissal)
                  .filter(NativeDastRouteSuggestionDismissal.product_id == product_id)
                  .order_by(NativeDastRouteSuggestionDismissal.dismissed_at.desc(),
                            NativeDastRouteSuggestionDismissal.id.desc()).all())
    dismissed_keys = {(row.host, row.path_prefix) for row in dismissals}

    # 1. The findings, one tuple each, and the hosts a scan has reached (the rules' hosts count as reached).
    findings = [(row.parts[0], row.parts[1], row.where, row.scan_date)
                for row in routing.unrouted_rows(session, product_id, project_ids, include_unmarked=True)
                if row.parts is not None and not row.host_only]   # DAST-18: a host-only row has no path to suggest from
    seen_hosts = {host for host, _p, _w, _d in findings} | {rule.host for rule in rules}

    # 2. The current sources' rows; a relative OpenAPI server attaches to the hosts whose findings fall under it,
    #    or to the one host the Product knows; otherwise it is counted, not listed.
    current = sources_module.current_sources(session, product_id)
    not_listed = {'other_hosts': 0, 'wildcards': 0, 'unresolved_servers': 0, 'unattached_servers': 0}
    source_entries = []
    for source in current:
        for warning in source.warnings or []:
            if warning.get('code') == 'wildcard_host':
                not_listed['wildcards'] += warning.get('count') or 1
            elif warning.get('code') == 'unresolved_server':
                not_listed['unresolved_servers'] += warning.get('count') or 1
        for entry in source.entries or []:
            if not isinstance(entry, dict) or 'path' not in entry:
                continue
            if entry.get('relative'):
                hosts = {host for host, path, _w, _d in findings if routing.prefix_covers(entry['path'], path)}
                if not hosts and len(seen_hosts) == 1:
                    hosts = set(seen_hosts)
                if not hosts:
                    not_listed['unattached_servers'] += 1
                for host in hosts:
                    source_entries.append((source, dict(entry, host=host, attached=True)))
            elif entry.get('host'):
                source_entries.append((source, entry))

    # 3. The candidate (host, prefix) keys: from the findings (two segments, a leaf collapsed) and from the sources.
    hidden, hidden_sources = Counter(), Counter()
    candidates = {}
    for host, path, _where, _date in findings:
        key = (host, suggestion_prefix(path))
        if is_ruled(key):
            continue
        if key in dismissed_keys:
            hidden[key] += 1
            continue
        candidates.setdefault(key, [])
    for source, entry in source_entries:
        key = (entry['host'], entry['path'])
        if is_ruled(key):
            continue
        if key in dismissed_keys:
            hidden_sources[key] += 1
            continue
        candidates.setdefault(key, []).append((source, entry))

    # 4. One row per key.
    outside = _outside_projects(session, product_id)
    seen_groups, unseen_groups = {}, {}
    totals = Counter()
    for (host, prefix), entries in candidates.items():
        under = [(path, where, date) for f_host, path, where, date in findings
                 if f_host == host and routing.prefix_covers(prefix, path)]
        count = len(under)
        where_counter = Counter(where for _p, where, _d in under)
        seen = max((date for _p, _w, date in under if date), default=None)
        depth = prefix.count('/')
        below_counter = Counter()
        for path, _w, _d in under:
            segments = [segment for segment in path.split('/') if segment]
            if len(segments) > depth:
                below_counter['/' + '/'.join(segments[:depth + 1])] += 1
        below = below_counter.most_common(1)[0] if below_counter else None
        if below is not None and below[1] < 2:
            below = None
        below = {'path': below[0], 'count': below[1]} if below else None

        votes, all_candidates, evidence = [], [], []
        for source, entry in entries:
            kind = entry.get('kind', 'ingress')
            backend = entry.get('backend') or ''
            who = f"{_SOURCE_WHO.get(kind, _SOURCE_WHO['ingress'])()} {entry.get('resource') or source.label}"
            if source.project_id is not None and source.project_id in names:
                votes.append(_Vote(kind, who, source.project_id, 'high',
                                   gettext("the document comes from the Project's own repository")))
            elif backend:
                candidate = Candidate(backend, _BACKEND_WHAT.get(kind, _BACKEND_WHAT['ingress'])(), cap='high')
                all_candidates.append(candidate)
                target_id, confidence, reason = match_target(keys, [candidate], product_name=product.name)
                other = outside.get(name_key(backend)) if target_id is None else None
                votes.append(_Vote(kind, who, target_id, confidence, reason, outside=other))
            evidence.append(_evidence_from(source, entry))
        label = _host_label(host)
        if count:
            finding_candidates = [Candidate(segment, gettext('segment'), cap='medium')
                                  for segment in prefix.split('/') if segment]
            if label and name_key(label) != portfolio:   # the portfolio's own host names no one Project
                finding_candidates.append(Candidate(label, gettext('host label'), cap='low'))
            all_candidates.extend(finding_candidates)
            target_id, confidence, reason = match_target(keys, finding_candidates, product_name=product.name)
            votes.append(_Vote('findings', _SOURCE_WHO['findings'](), target_id, confidence, reason))
            evidence.append({'kind': 'findings', 'count': count, 'below': below, 'seen': seen})
        elif label and name_key(label) != portfolio:
            candidate = Candidate(label, gettext('host label'), cap='low')
            all_candidates.append(candidate)
            target_id, confidence, reason = match_target(keys, [candidate], product_name=product.name)
            if target_id is not None:
                votes.append(_Vote('findings', gettext('the host name'), target_id, confidence, reason))
        target_id, confidence, reason, badges, via = _decide(votes, all_candidates, keys, product.name, names)
        if any(entry.get('cut_from') for _s, entry in entries):
            badges.append(_badge('regex shortened'))
        if any(entry.get('path_type') == 'Exact' for _s, entry in entries):
            badges.append(_badge('exact in source'))
        if via is None:
            via = entries[0][1].get('kind', 'ingress') if entries else 'findings'
        is_preselected = confidence in ('high', 'medium')
        row = {
            'prefix': prefix, 'findings': count,
            'now_in': where_counter.most_common(1)[0][0] if where_counter else None,
            'more_places': max(len(where_counter) - 1, 0), 'seen': seen, 'below': below,
            'target': {'id': target_id, 'name': names[target_id]} if target_id is not None else None,
            'confidence': confidence, 'reason': reason, 'badges': badges, 'preselected': is_preselected,
            'evidence': evidence, 'via': via, 'sources': len(entries),
        }
        if host in seen_hosts:
            seen_groups.setdefault(host, []).append(row)
        elif is_preselected:
            unseen_groups.setdefault(host, []).append(row)
        else:
            unseen_groups.setdefault(host, [])
            continue
        totals['preselected'] += is_preselected
        totals[confidence or 'none'] += 1

    def row_key(row):
        return (-row['findings'], -_LEVELS.get(row['confidence'], 0), row['prefix'])
    host_counts = Counter(host for host, _p, _w, _d in findings)
    groups = []
    for host, rows in seen_groups.items():
        rows.sort(key=row_key)
        groups.append({'host': host, 'count': host_counts[host], 'rows': rows, 'sources': sum(r['sources'] for r in rows)})
    groups.sort(key=lambda g: (-g['count'], g['host']))
    unseen = []
    for host, rows in unseen_groups.items():
        if not rows:
            not_listed['other_hosts'] += 1
            continue
        rows.sort(key=row_key)
        unseen.append({'host': host, 'count': 0, 'rows': rows, 'sources': sum(r['sources'] for r in rows)})
    unseen.sort(key=lambda g: (-max(_LEVELS.get(r['confidence'], 0) for r in g['rows']), g['host']))

    dismissed = [{'id': row.id, 'host': row.host, 'prefix': row.path_prefix, 'by': row.dismissed_by,
                  'at': row.dismissed_at, 'note': row.note, 'hidden': hidden[(row.host, row.path_prefix)],
                  'hidden_sources': hidden_sources[(row.host, row.path_prefix)]}
                 for row in dismissals]
    seen_count = sum(len(g['rows']) for g in groups)
    return {'groups': groups, 'unseen': unseen, 'dismissed': dismissed,
            'sources': sources_module.list_sources(session, product_id),
            'count': seen_count + sum(len(g['rows']) for g in unseen), 'seen_count': seen_count,
            'preselected': totals['preselected'], 'high': totals['high'], 'medium': totals['medium'],
            'name_matches': totals['medium'], 'source_count': len(current), 'not_listed': not_listed}


def find_suggestion(session, product_id, host, path_prefix, project_ids=None) -> Optional[dict]:
    """The suggestion row for (host, prefix), for the rule form's "Prefilled from a suggestion" band; None when the
    values do not normalise or no suggestion carries them (a rule written since, a dismissal, no finding)."""
    try:
        host, prefix = routing.normalize_host(host), routing.normalize_prefix(path_prefix)
    except routing.DastRouteError:
        return None
    result = build_suggestions(session, product_id, project_ids)
    for group in result['groups'] + result['unseen']:
        if group['host'] != host:
            continue
        for row in group['rows']:
            if row['prefix'] == prefix:
                return dict(row, host=host)
    return None


# -- the dismissal memory ---------------------------------------------------------------------------------------------

def _clean_note(note) -> Optional[str]:
    text = _CONTROL.sub(' ', str(note or '')).strip()
    return text[:NOTE_MAX] or None


def dismiss(session, product_id, host, path_prefix, *, actor, note=None):
    """Hide the suggestion for (host, prefix) of the Product until restored; the row, new or already there. A second
    dismiss of the same pair changes nothing and writes no audit. Flushes; the caller commits (`commit=False`)."""
    from models.native import NativeDastRouteSuggestionDismissal
    from utils.audit import log_action, principal_label
    host, prefix = routing.normalize_host(host), routing.normalize_prefix(path_prefix)
    existing = (session.query(NativeDastRouteSuggestionDismissal)
                .filter_by(product_id=product_id, host=host, path_prefix=prefix).first())
    if existing is not None:
        return existing
    note = _clean_note(note)
    row = NativeDastRouteSuggestionDismissal(product_id=product_id, host=host, path_prefix=prefix, note=note,
                                             dismissed_by=principal_label(actor)[:255] if actor is not None else None)
    session.add(row)
    session.flush()
    log_action('dast_route_suggestion_dismiss', target_type='dast_route_suggestion', target_id=str(row.id),
               detail=f'{host}{prefix or "/"}' + (f' - {note}' if note else ''),
               session=session, commit=False, actor=actor)
    return row


def restore(session, product_id, dismissal_id, *, actor) -> tuple:
    """Show the dismissed suggestion again: removes the row, audited; (host, prefix). DastRouteError when the row is
    not this Product's. Flushes; the caller commits."""
    from models.native import NativeDastRouteSuggestionDismissal
    from utils.audit import log_action
    row = session.get(NativeDastRouteSuggestionDismissal, dismissal_id)
    if row is None or row.product_id != product_id:
        raise routing.DastRouteError(gettext('The dismissed suggestion does not exist.'))
    host, prefix = row.host, row.path_prefix
    session.delete(row)
    session.flush()
    log_action('dast_route_suggestion_restore', target_type='dast_route_suggestion', target_id=str(dismissal_id),
               detail=f'{host}{prefix or "/"}', session=session, commit=False, actor=actor)
    return host, prefix
