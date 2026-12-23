"""CPE-02 part 6: did the package change at the releases that fixed the CVE? Pure functions over stored releases.

Plan: internal plan CPE-02, §3, step 3a (D2 `fix_invariant`) and the positive control.

- **Ranges** (`ranges_of`): the vulnerable NVD entries of the checked product, each with its four bounds.
- **Boundaries** (`boundaries`): only a range's `versionEndExcluding` is a fix version. `versionEndIncluding` (and the
  old schema's `allPreviousVersion`, which the parser reads as one) records the last affected version, not a fix: NVD
  writes it for "X through Y" and for CVEs still unfixed when analysed, and pairing it with the next release would
  find an unfixed CVE "invariant". It gives no boundary (`no_fix_version`), unless another stored source, a CNA
  `lessThan`, names the fix and the package published that version as the next release after the bound (aligned by
  the same rule below, so a CNA `4.3.18` stands for a published `4.3.18.RELEASE`). A
  boundary counts only when the package published that exact version string (an equality of version strings, not a
  name comparison), with one alignment (`align_boundary`, plan §3 "Sürüm hizalaması"): on Maven, when NVD's string
  is not published but exactly one published non-pre-release version equals it once a release qualifier (`.RELEASE`,
  `-RELEASE`, `.Final`, `.GA`; `cpe_version_scheme.release_base`) is removed, that version is the boundary and the
  item records `alignment`. Two or more such versions are `boundary_ambiguous`, never a guess.
- **Predecessor**: the largest published non-pre-release version inside the same range, below the boundary.
- **A pair** (`compare_pair`): `invariant` only when every code entry is the same (path, CRC32 or sha256, size, mode),
  every non-code entry is the same once each side's own version string is replaced, the manifest's attributes are
  the same after that replacement or volatile (`VOLATILE_MANIFEST_KEYS`), and the declared dependencies are explicit
  and the same, written as they are: a co-versioned sibling module's dependency (`x-core:8.19.21` → `x-core:8.19.22`)
  is a change, not normalised. Code that differs is `changed`, which is neutral (modules change between releases for
  unrelated reasons). Anything else is `unobservable`, with its reason. There is no exception list for build files.
- **Independence**: boundaries from different NVD ranges and different `major.minor`.
- **D2** (`d2_outcome`): the finding's version lies in a range with an observable, invariant boundary; every
  observable boundary is invariant; at least MIN_INDEPENDENT_BOUNDARIES of them are independent; and a positive
  control, when there is one, did not stay the same. One independent boundary is `fix_invariant_single`, which only
  corroborates. A changed and an invariant boundary together are a conflict.
- **Positive control** (`control_state`): another artifact of the CVE's product changed at the same boundary. It only
  shows that the boundary is not an empty release; a control that stayed the same makes the boundary suspect. The
  control finds the boundary among its own published versions with the same `align_boundary` rule; an ambiguous
  match is skipped, so alignment can only add boundaries the control looks at.
"""
import re

from services import advisory_content_service as acs
from services.cpe_artifact_service import replace_version_text
from services.cpe_version_scheme import release_base

INVARIANT = 'invariant'
CHANGED = 'changed'
UNOBSERVABLE = 'unobservable'
UNAVAILABLE = 'unavailable'

#: Manifest attributes a build writes on its own (commit, time, JDK, tool). Nothing else is excused.
#: `Gradle-Version` is not in the plan's list: added (part 6, 2026-10-04) because elasticsearch-rest-client's
#: CVE-2026-82294 boundaries differ only by it (9.6.1 -> 9.7.1) next to `Created-By`, the same kind of attribute; a
#: change in what the build packs still shows in the entry table. Organizer to confirm.
VOLATILE_MANIFEST_KEYS = frozenset({'Change', 'Build-Date', 'Build-Date-UTC', 'Build-Jdk', 'Build-Jdk-Spec',
                                    'Created-By', 'Bnd-LastModified', 'Gradle-Version'})
MIN_INDEPENDENT_BOUNDARIES = 2
BOUND_KEYS = ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding')
_UNSET = ('', '*', '-')


def _key(ecosystem, version):
    return acs._strict_key(ecosystem, version)


def ranges_of(entries):
    """The ranges of one product's vulnerable entries, de-duplicated and in a stable order. Each is
    {start, start_inclusive, end, end_kind ('excluding' | 'including' | None), exact, cpe}."""
    found = {}
    for entry in entries or ():
        if not isinstance(entry, dict) or entry.get('vulnerable') is False:
            continue
        start = entry.get('versionStartIncluding') or entry.get('versionStartExcluding')
        item = {
            'start': start or None,
            'start_inclusive': bool(entry.get('versionStartIncluding')) if start else None,
            'end': entry.get('versionEndExcluding') or entry.get('versionEndIncluding') or None,
            'end_kind': ('excluding' if entry.get('versionEndExcluding')
                         else 'including' if entry.get('versionEndIncluding') else None),
            'exact': None,
        }
        if not start and not item['end'] and (entry.get('version') or '*') not in _UNSET:
            item['exact'] = entry['version']
        marker = (item['start'], item['start_inclusive'], item['end'], item['end_kind'], item['exact'])
        found.setdefault(marker, item)
    return [found[m] for m in sorted(found, key=lambda m: tuple('' if v is None else str(v) for v in m))]


def in_range(ecosystem, version, item):
    """True or False when `version` can be compared with the range, None when it cannot."""
    key = _key(ecosystem, version)
    if key is None:
        return None
    if item.get('exact'):
        exact = _key(ecosystem, item['exact'])
        return None if exact is None else key == exact
    if item.get('start'):
        start = _key(ecosystem, item['start'])
        if start is None:
            return None
        if key < start or (key == start and not item['start_inclusive']):
            return False
    if item.get('end'):
        end = _key(ecosystem, item['end'])
        if end is None:
            return None
        if key > end or (key == end and item['end_kind'] == 'excluding'):
            return False
    return True


def major_minor(version):
    numbers = re.findall(r'\d+', version or '')
    return '.'.join(numbers[:2]) if numbers else None


def _next_published(ecosystem, published, after):
    """The smallest published non-pre-release version above `after`, or None."""
    bound = _key(ecosystem, after)
    if bound is None:
        return None
    later = [(k, v) for v in published if not acs._is_prerelease(ecosystem, v)
             for k in [_key(ecosystem, v)] if k is not None and k > bound]
    return min(later)[1] if later else None


def align_boundary(ecosystem, bound, published):
    """The published version that stands for NVD's fix version `bound`: (version, reason, alignment).

    - The package published `bound` itself: (bound, None, None). An exact match is never second-guessed, even when
      `bound.RELEASE` is published too: alignment only adds boundaries. Dropping an exact one could take a `changed`
      boundary away and turn a conflict into D2.
    - Maven only, `bound` no pre-release: the published non-pre-release versions whose `release_base` equals the
      bound's. Exactly one gives (version, None, {nvd, published, rule}); more than one gives
      (None, 'boundary_ambiguous', {nvd, candidates, rule}). A pre-release (`RC1`, `M2`, `alpha`, `beta`,
      `SNAPSHOT`) is never a candidate, and an unknown qualifier (`.v20210516`, `-jre`, `.SP1`) is never removed.
    - Otherwise (None, 'boundary_not_published', None).
    """
    published = [str(v) for v in published or () if v]
    if bound in published:
        return bound, None, None
    if ecosystem != 'maven' or not bound or acs._is_prerelease(ecosystem, bound):
        return None, 'boundary_not_published', None
    base = release_base(bound)[0]
    candidates = sorted({v for v in published if release_base(v)[0] == base
                         and not acs._is_prerelease(ecosystem, v)})
    if len(candidates) == 1:
        return candidates[0], None, {'nvd': bound, 'published': candidates[0], 'rule': 'release_qualifier'}
    if candidates:
        return None, 'boundary_ambiguous', {'nvd': bound, 'candidates': candidates[:5], 'rule': 'release_qualifier'}
    return None, 'boundary_not_published', None


def _cna_fix_alignment(ecosystem, published, following, cna_fixes):
    """Does a CNA fix version stand for `following`, the next published release after a range's last affected
    version? None when no fix names it; (following, alignment-or-None) when one does, exactly or by `align_boundary`;
    (None, alignment) when a fix lines up with `following` only through more than one published candidate."""
    if following is None:
        return None
    ambiguous = None
    for fix in sorted({str(f) for f in cna_fixes or () if f}):
        version, reason, alignment = align_boundary(ecosystem, fix, published)
        if version == following:
            return following, alignment
        if reason == 'boundary_ambiguous' and release_base(following)[0] == release_base(fix)[0] \
                and not acs._is_prerelease(ecosystem, following):
            ambiguous = ambiguous or alignment
    return (None, ambiguous) if ambiguous else None


def boundaries(ecosystem, ranges, published, *, cna_fixes=()):
    """One item per range: {range, boundary, predecessor, basis, reason, alignment}. `boundary` is None when the
    range gives none (`reason` then says why); `predecessor` is None when nothing published precedes it inside the
    range; `alignment` is set when the boundary (or its ambiguity) comes from `align_boundary`'s qualifier rule.

    `cna_fixes`: fix versions another stored source names (a CNA `lessThan`), used only for a range NVD closes with
    `versionEndIncluding`, and only when the package published that version (or, by `align_boundary`, the one
    release that equals it once a release qualifier is removed) as its next release after the bound.
    """
    published = [str(v) for v in published or () if v]
    out = []
    for item in ranges:
        result = {'range': item, 'boundary': None, 'predecessor': None, 'basis': None, 'reason': None,
                  'alignment': None}
        if item['exact']:
            result['reason'] = 'exact_version'
        elif item['end_kind'] == 'excluding':
            version, reason, alignment = align_boundary(ecosystem, item['end'], published)
            result['alignment'] = alignment
            if version is not None:
                result.update(boundary=version, basis='nvd_end_excluding')
            else:
                result['reason'] = reason
        elif item['end_kind'] == 'including':
            following = _next_published(ecosystem, published, item['end'])
            matched = _cna_fix_alignment(ecosystem, published, following, cna_fixes)
            if matched is not None and matched[0] is not None:
                result.update(boundary=following, basis='cna_fix', alignment=matched[1])
            elif matched is not None:
                result.update(reason='boundary_ambiguous', alignment=matched[1])
            else:
                result['reason'] = 'no_fix_version'
        else:
            result['reason'] = 'no_fix_version'
        if result['boundary']:
            result['predecessor'] = predecessor(ecosystem, published, item, result['boundary'])
            if result['predecessor'] is None:
                result['reason'] = 'no_predecessor'
        out.append(result)
    return out


def predecessor(ecosystem, published, item, boundary):
    """The largest published non-pre-release version below `boundary` that the range covers."""
    bound = _key(ecosystem, boundary)
    if bound is None:
        return None
    best = None
    for version in published:
        if acs._is_prerelease(ecosystem, version):
            continue
        key = _key(ecosystem, version)
        if key is None or key >= bound:
            continue
        inside = in_range(ecosystem, version, {**item, 'end': boundary, 'end_kind': 'excluding', 'exact': None})
        if inside and (best is None or key > best[0]):
            best = (key, version)
    return best[1] if best else None


# -- one pair of releases ----------------------------------------------------------------------------------------------

def _normal_path(path, version):
    return replace_version_text(path, version)


def _split(view):
    code, other, manifest_seen = {}, {}, False
    version = view.get('version')
    for entry in view.get('entries') or ():
        path = _normal_path(entry['p'], version)
        if entry['k'] == 'code':
            code[path] = (entry.get('h'), entry.get('s'), entry.get('m'))
        elif entry['k'] == 'manifest':
            manifest_seen = True
        elif entry['k'] == 'other':
            other[path] = (entry.get('v'), entry.get('m'))
    return code, other, manifest_seen


def _declared(view):
    """The declared dependencies, as written. A Gradle `.module`'s list is left out: the reader already refused one
    that disagrees with the POM (`deps_module_conflict`), so the POM says the same, and a release published with a
    `.module` next to one without stays comparable."""
    return {k: v for k, v in (view.get('deps') or {}).items() if k != 'module'}


#: Manifest attributes whose value is never the artifact's own version: compared as written. `Manifest-Version` is
#: the manifest format (`1.0`); replacing it in a release that is itself 1.0 would make the pair differ.
_UNVERSIONED_MANIFEST_KEYS = frozenset({'Manifest-Version'})


def _manifest_attributes(view):
    return {k: (v if k in _UNVERSIONED_MANIFEST_KEYS else replace_version_text(v, view.get('version')))
            for k, v in (view.get('manifest') or {}).items() if k.split('/')[-1] not in VOLATILE_MANIFEST_KEYS}


def _manifest_differs(before, after):
    a, b = _manifest_attributes(before), _manifest_attributes(after)
    return sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))


def compare_pair(before, after):
    """The state of one boundary from the predecessor's and the boundary's stored releases (`view_of` dicts)."""
    out = {'state': UNOBSERVABLE, 'reason': None, 'code_identical': None, 'resources_identical': None,
           'deps_identical': None, 'code_changed': None}
    for view in (before, after):
        if view is None:
            out['reason'] = 'artifact_unread'
            return out
        if view.get('status') != 'ok':
            out['reason'] = f"artifact_{view.get('status')}"
            return out
    code_a, other_a, _ = _split(before)
    code_b, other_b, _ = _split(after)
    changed = sorted(p for p in set(code_a) | set(code_b) if code_a.get(p) != code_b.get(p))
    out['code_identical'] = not changed
    out['code_changed'] = len(changed)
    unreadable = any(v[0] is None for v in list(other_a.values()) + list(other_b.values()))
    resources = sorted(p for p in set(other_a) | set(other_b) if other_a.get(p) != other_b.get(p))
    manifest = _manifest_differs(before, after)
    out['resources_identical'] = None if unreadable else (not resources and not manifest)
    if before.get('deps_observable') and after.get('deps_observable'):
        out['deps_identical'] = _declared(before) == _declared(after)
    if changed:
        out['state'] = CHANGED
        return out
    if not code_a and not code_b:
        out['reason'] = 'no_code'
    elif not before.get('deps_observable') or not after.get('deps_observable'):
        # `deps_parent`, `deps_property`, `deps_module_conflict`, …: the dependencies are not all explicit.
        out['reason'] = 'deps_' + (before.get('deps_reason') or after.get('deps_reason') or 'not_explicit')
    elif not out['deps_identical']:
        out['reason'] = 'deps_changed'
    elif unreadable:
        out['reason'] = 'resource_unread'
    elif resources:
        out['reason'] = 'resources_changed'
        out['resources_changed'] = resources[:5]
    elif manifest:
        out['reason'] = 'manifest_changed'
        out['manifest_changed'] = manifest[:5]
    else:
        out['state'] = INVARIANT
    return out


def control_state(before, after):
    """The positive control at one boundary: `changed` (something besides the version moved), `invariant` (nothing
    observable moved: the boundary is suspect) or `unavailable` (a release could not be read)."""
    result = compare_pair(before, after)
    if result['code_identical'] is None:
        return UNAVAILABLE, result
    if result['state'] == CHANGED or result['resources_identical'] is False or result['deps_identical'] is False:
        return CHANGED, result
    if result['resources_identical'] is None:
        return UNAVAILABLE, result
    return INVARIANT, result


def independent_boundaries(items):
    """How many observable boundaries are independent: one per distinct `major.minor` of the boundary version."""
    return len({major_minor(item['boundary']) for item in items if item.get('boundary')})


def d2_outcome(ecosystem, items, finding_version, *, control=None):
    """D2 from the boundary items, each with its `state` (`compare_pair`) set.

    Returns {holds, single, conflict, touches, observable, independent, finding_range_observable, control}.
    `holds` is D2 itself; `single` is `fix_invariant_single` (one independent observable boundary, all invariant);
    `conflict` a changed and an invariant boundary; `touches` every observable boundary changed (neutral).
    """
    observable = [i for i in items if i.get('boundary') and i.get('state') in (INVARIANT, CHANGED)]
    invariant = [i for i in observable if i['state'] == INVARIANT]
    changed = [i for i in observable if i['state'] == CHANGED]
    finding_ok = any(in_range(ecosystem, finding_version, i['range']) for i in invariant)
    out = {'holds': False, 'single': False, 'conflict': bool(invariant and changed), 'touches': bool(changed)
           and not invariant, 'observable': len(observable), 'independent': independent_boundaries(invariant),
           'finding_range_observable': finding_ok, 'control': control}
    if out['conflict'] or not invariant or not finding_ok or control == INVARIANT:
        return out
    if out['independent'] >= MIN_INDEPENDENT_BOUNDARIES:
        out['holds'] = True
    else:
        out['single'] = True
    return out
