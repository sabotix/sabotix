"""ADV-15 step (e): where a content check's file lists came from, and why a pair was not compared, in words.

The check keeps one string per list (`n_artifact_content_index.source`, `n_package_versions.source`, and step (c)'s
scan upload) and copies it into each pair's evidence (`finding_source`, `advisory_source`, `versions_source`). Four
forms exist:

- `scan:<import id>`: the file lists the scan's own upload carried (API v3 `content_index`, step c);
- `public`: downloaded from Maven Central, PyPI or npm;
- `feed:<snapshot>`: a content index package, the intel feed's or one loaded by hand;
- anything else: a registry profile's own name. A profile cannot be given a name of the first two forms
  (`reserved_source_name`, checked where a profile is saved), or its lists would be read as the public registry's or
  the feed's.

This module is the one place that turns them into words, for the finding card, the dry run and the Advisory tab. A
source the check learns later is one row of SOURCE_KINDS and its label, plus its Turkish; nothing that draws the
sources changes. Step (c)'s scan upload arrived that way. The same goes for a cause a pair can be left undecided for
(CAUSES): step (c)'s conflict between a scan's list and the index is one row.

Everything here is pure: it reads evidence and stored strings and returns plain values, so the dry run can store
counts and a page can draw them in the reader's language.
"""
from dataclasses import dataclass

from flask_babel import lazy_gettext


@dataclass(frozen=True)
class SourceKind:
    """One kind of source. `label` and `hint` are constant `lazy_gettext` texts; a hint lands in a `title` attribute,
    so it holds no double quote. `reach` is how far the list had to come: 0 the scan itself, 1 the local index, 2 your
    own registry, 3 the internet."""
    key: str
    label: object
    hint: object
    reach: int
    exact: str | None = None   # a stored source equal to this is this kind
    prefix: str | None = None  # a stored source starting with this is this kind; the rest is its name
    fallback: bool = False     # every other stored source is this kind, and the whole of it is the name


#: In the order the check consults them. The last `fallback` row takes what no other row does: a profile's name.
SOURCE_KINDS = (
    # ADV-15 (c): read first, and only for the findings that scan reported. The name is the import's number.
    SourceKind('scan', lazy_gettext('Scan upload'),
               lazy_gettext('Sent with its report by the scan that reported this finding (its content index). The '
                            'number is the import.'),
               reach=0, prefix='scan:'),
    SourceKind('feed', lazy_gettext('Intel feed'),
               lazy_gettext('From a content index package: the one the intel feed carries, or one loaded by hand on '
                            'the Advisory tab.'),
               reach=1, prefix='feed:'),
    SourceKind('registry', lazy_gettext('Registry profile'),
               lazy_gettext('Downloaded from one of your package registry profiles.'),
               reach=2, fallback=True),
    SourceKind('public', lazy_gettext('Public registry'),
               lazy_gettext('Downloaded by this application from Maven Central, PyPI or npm.'),
               reach=3, exact='public'),
)

#: Evidence written before the source was recorded (every row checked before ADV-15 step a) names none.
UNKNOWN_SOURCE = 'unknown'
UNKNOWN_LABEL = lazy_gettext('Not recorded')
UNKNOWN_HINT = lazy_gettext('Checked before the source of the lists was recorded.')


@dataclass(frozen=True)
class ContentSource:
    key: str
    label: object
    hint: object
    reach: int
    name: str | None           # the snapshot, or the profile's name
    raw: str


def describe(raw) -> ContentSource | None:
    """The kind and name of one stored source string, or None when there is none."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    raw = raw.strip()
    fallback = None
    for kind in SOURCE_KINDS:
        if kind.exact is not None and raw == kind.exact:
            return ContentSource(kind.key, kind.label, kind.hint, kind.reach, None, raw)
        if kind.prefix is not None and raw.startswith(kind.prefix):
            return ContentSource(kind.key, kind.label, kind.hint, kind.reach, raw[len(kind.prefix):] or None, raw)
        if kind.fallback:
            fallback = kind
    return ContentSource(fallback.key, fallback.label, fallback.hint, fallback.reach, raw, raw)


def reserved_source_name(name) -> bool:
    """Whether a registry profile with this name would be read back as a source that is not a profile.

    The check stores a profile's name as where a list came from (`advisory_content_service`: `target.name`), next to
    `public` and `feed:<snapshot>`, and `describe` tells the three apart by the string alone: a profile named `public`
    would be drawn, and counted, as the public registry, and one named `feed:x` as the intel feed. The forms come from
    SOURCE_KINDS, so a source learned later reserves its own without a change here. Compared without regard to case
    (a name that only looks like one is refused too) and to the space around it, which `describe` strips.
    """
    text = str(name or '').strip().casefold()
    return any((kind.exact is not None and text == kind.exact.casefold())
               or (kind.prefix is not None and text.startswith(kind.prefix.casefold()))
               for kind in SOURCE_KINDS)


def _known(key) -> str:
    return key if any(kind.key == key for kind in SOURCE_KINDS) else UNKNOWN_SOURCE


def kind_entry(key, count) -> dict:
    """{key, label, hint, count} for a kind key; a key that is no kind is what is not recorded."""
    for kind in SOURCE_KINDS:
        if kind.key == key:
            return {'key': key, 'label': kind.label, 'hint': kind.hint, 'count': count}
    return {'key': UNKNOWN_SOURCE, 'label': UNKNOWN_LABEL, 'hint': UNKNOWN_HINT, 'count': count}


def _entries(totals) -> list:
    """{kind key: count} -> entries in display order: the kinds by reach (the one the check consults first, first),
    what is not recorded last; a zero is left out."""
    def order(key):
        kind = next((k for k in SOURCE_KINDS if k.key == key), None)
        return (0, kind.reach) if kind else (1, 0)
    return [kind_entry(key, totals[key]) for key in sorted(totals, key=order) if totals[key]]


def kind_counts(counts) -> list:
    """A summary's own counts, {kind key: count}, as entries."""
    totals = {}
    for key, count in (counts or {}).items():
        totals[_known(key)] = totals.get(_known(key), 0) + (count or 0)
    return _entries(totals)


def stored_counts(rows) -> list:
    """[(stored source string, count)] as entries: the feed's snapshots and the registry profiles each add up under
    their kind."""
    totals = {}
    for raw, count in rows:
        source = describe(raw)
        key = source.key if source else UNKNOWN_SOURCE
        totals[key] = totals.get(key, 0) + (count or 0)
    return _entries(totals)


# -- one pair's evidence --------------------------------------------------------------------------------------------

#: The lists a pair's answer is read from: (role, the evidence key, what the card calls it).
LIST_ROLES = (
    ('finding', 'finding_source', lazy_gettext('this artifact')),
    ('advisory', 'advisory_source', lazy_gettext('advisory package')),
    ('versions', 'versions_source', lazy_gettext('version list')),
)


def _lists(item) -> list:
    """[(role, label, ContentSource)] for every list a pair actually read.

    The evidence names the route tried for the advisory package's version list even when no list came back, so a
    version list counts only when a version was picked from it.
    """
    if not isinstance(item, dict):
        return []
    found = []
    for role, key, label in LIST_ROLES:
        if role == 'versions' and not item.get('advisory_version'):
            continue
        source = describe(item.get(key))
        if source is not None:
            found.append((role, label, source))
    return found


#: Why a pair could not be compared, most useful to act on first. A finding counts under the first of these that any
#: of its pairs has (`undecided_cause`), so the causes split its `undecided` count without overlap.
CAUSES = (
    ('no_index', lazy_gettext('No local index'),
     lazy_gettext('Nothing local lists this package: no stored index, no registry profile for it, and public '
                  'downloads are off.')),
    # ADV-15 (c): before `unavailable`. A conflicting pair has that outcome too, and a pair counts under the first
    # row it matches (`pair_cause`), so after it a conflict would read "Could not be read".
    ('conflict', lazy_gettext('Scan and index disagree'),
     lazy_gettext("The scan's own list for an artifact differs from the one the local index holds (intel feed, "
                  'registry profile or public registry), so neither was used.')),
    ('unavailable', lazy_gettext('Could not be read'),
     lazy_gettext('A registry was asked and did not give the artifact, or no version of the advisory package could '
                  'be chosen.')),
    ('unsupported', lazy_gettext('Not comparable'),
     lazy_gettext('Not a Maven, PyPI or npm package pair, or no advisory package to compare.')),
)

#: What a finding with no pair at all is counted under: there was nothing to compare.
NOTHING_TO_COMPARE = 'unsupported'

_WHY = {
    ('no_index', 'finding'): lazy_gettext('no local index for this artifact'),
    ('no_index', 'advisory'): lazy_gettext('no local index for this package'),
    ('unavailable', 'finding'): lazy_gettext('this artifact could not be read'),
    ('unavailable', 'advisory'): lazy_gettext('the advisory package could not be read'),
    ('conflict', 'finding'): lazy_gettext("the scan's list for this artifact differs from the local index"),
    ('conflict', 'advisory'): lazy_gettext("the scan's list for this package differs from the local index"),
}


def _items(evidence) -> list:
    """The pairs of a verdict's evidence; anything that is not a list (a corrupt column) has none."""
    return evidence if isinstance(evidence, list) else []


def pair_cause(item) -> str | None:
    """The first CAUSES key a pair matches, or None for a pair that was compared.

    A cause is named by the pair's `reason` (`no_index`), by its `outcome` (`unavailable`, `unsupported`) or by a field
    of its own (step c's `conflict`), so a cause added to CAUSES is found without a change here.
    """
    if not isinstance(item, dict):
        return None
    for key, _label, _hint in CAUSES:
        if item.get('reason') == key or item.get('outcome') == key or item.get(key):
            return key
    return None


def undecided_cause(evidence) -> str:
    """The CAUSES key a finding with result `undecided` is counted under.

    A finding with no pair at all (no advisory package of its ecosystem to compare) has nothing comparable.
    """
    causes = {pair_cause(item) for item in _items(evidence)}
    for key, _label, _hint in CAUSES:
        if key in causes:
            return key
    return NOTHING_TO_COMPARE


def answer_source_key(evidence) -> str:
    """The kind of the farthest source any list an answer read came from, or UNKNOWN_SOURCE when it names none.

    One finding, one kind: a closure that read one list from the internet and two from the feed counts as public.
    """
    farthest = None
    for item in _items(evidence):
        for _role, _label, source in _lists(item):
            if farthest is None or source.reach > farthest.reach:
                farthest = source
    return farthest.key if farthest else UNKNOWN_SOURCE


def _chip(source, roles=None) -> dict:
    """One source as the card draws it: {raw, key, label, hint, name, roles}."""
    return {'raw': source.raw, 'key': source.key, 'label': source.label, 'hint': source.hint, 'name': source.name,
            'roles': list(roles or [])}


def is_npm_tarball_check(item) -> bool:
    """ADV-27: is this pair's outcome one the npm check gave (`compare_npm`)?

    npm looks in the finding's own tarball for `node_modules/<advisory package>/`; it never lists the advisory
    package's files, so such a pair has `finding_entries` and no `advisory_entries`. Maven and PyPI pairs always carry
    both. Read from the stored item's shape so that evidence written before this change is worded right too.
    """
    return (isinstance(item, dict) and item.get('outcome') in ('disjoint', 'bundled')
            and item.get('advisory_entries') is None and item.get('finding_entries') is not None)


def pair_view(item) -> dict:
    """What the finding card says about one pair beyond its outcome.

    {'sources': [chip], 'why': text or None, 'cause': a CAUSES key or None, 'conflict': [chip], 'set_aside': chip or
    None, 'npm_tarball': bool (ADV-27, `is_npm_tarball_check`)}, a chip being {raw, key, label, hint, name, roles}.
    `sources` groups the lists by where they came from; `roles` (which lists) is filled only when there is more than
    one group, since one group covers every list that was read. `why` is for a pair that was not compared.
    Step (c): `conflict` names the two lists that disagreed (the scan's, then the index's), and `set_aside` the scan
    upload whose list held no code for a pair left without an answer, since an empty list alone is not taken as proof.
    """
    groups = []
    for _role, label, source in _lists(item):
        for group in groups:
            if group['raw'] == source.raw:
                group['roles'].append(str(label))
                break
        else:
            groups.append(_chip(source, [str(label)]))
    if len(groups) < 2:
        for group in groups:
            group['roles'] = []
    cause = pair_cause(item)
    missing = item.get('missing') if isinstance(item, dict) else None
    why = _WHY.get((cause, missing)) if cause and isinstance(missing, str) else None
    conflict, set_aside = [], None
    if isinstance(item, dict) and item.get('conflict'):
        conflict = [_chip(s) for s in (describe(item.get('scan_source')), describe(item.get('index_source'))) if s]
    elif isinstance(item, dict) and item.get('outcome') == 'unavailable' and item.get('scan_entries') == 0:
        found = describe(item.get('scan_source'))
        set_aside = _chip(found) if found else None
    return {'sources': groups, 'why': why, 'cause': cause, 'conflict': conflict, 'set_aside': set_aside,
            'npm_tarball': is_npm_tarball_check(item)}


# -- the dry run's breakdowns -----------------------------------------------------------------------------------------

def summary_breakdown(summary) -> dict:
    """The dry run's causes and sources in display order, zeros left out, for the Advisory mismatch panel.

    {'undecided': [entry], 'closed': [entry], 'open': [entry]}, an entry being {key, label, hint, count}. A summary
    stored before these were counted has none of them: the lists are empty and the panel draws nothing.
    """
    summary = summary or {}
    undecided_by = summary.get('undecided_by') or {}
    by_source = summary.get('by_source') or {}
    return {
        'undecided': [{'key': key, 'label': label, 'hint': hint, 'count': undecided_by[key]}
                      for key, label, hint in CAUSES if undecided_by.get(key)],
        'closed': kind_counts(by_source.get('closed')),
        'open': kind_counts(by_source.get('open')),
    }
