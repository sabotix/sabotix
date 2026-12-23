"""
services/no_fix_outcome.py — what a registry check actually establishes.

The No-Fix-Available lifecycle read a package registry's *latest version* as
the *CVE's fix status*:

    if result.latest_version is None:   -> "no newer version" -> auto-accept
    else:                               -> "fix available"

A registry knows nothing about the CVE. A newer release existing does not mean
it fixes this vulnerability, and no newer release existing does not mean the
vulnerability is unfixable — the patch may be on a maintained older branch, or
the advisory may name a fixed version the "latest" query never surfaced. One
question was being answered with the answer to a different one, and the answer
was used to close findings automatically.

So the check reports which of five things it established, and only one of them
is authority to accept risk without a human.

What "confirmed" has to mean here (review round 1, R1/R2/R4):

- An advisory *entry* for this exact ecosystem AND this exact package whose
  *vulnerable version range actually contains the installed version*. A summary
  `package_match` flag is not that proof: it says some entry somewhere named a
  package with this name. A patched version listed against the npm package of
  the same name says nothing about the PyPI one.
- A range we could actually parse. An unreadable or absent range is missing
  evidence, not permission.
- For "the fix is available": proof that the named patched version is really
  published in the registry the artifact is installed from. An advisory naming
  9.0 while the registry has never published it is a target nobody can install.
- Evidence with a real fetched-at. A fresh *write* timestamp on a cached
  six-hour-old lookup does not make the lookup fresh.

Every one of those, absent, resolves to UNKNOWN — never to a confirmed outcome.
"""
import logging
import re
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# An authoritative advisory covers this exact package at this exact version,
# names a patched version, and that version is published. There IS a fix.
CONFIRMED_FIX_AVAILABLE = 'confirmed_fix_available'

# Something changed or was named, but nothing establishes a fix or its absence.
# Not a fix, not a no-fix — a person has to look.
NEWER_RELEASE_NEEDS_REVIEW = 'newer_release_needs_review'

# An authoritative, fresh advisory covers this exact package at this exact
# version and names NO patched version. The only outcome that may auto-accept.
CONFIRMED_NO_FIX = 'confirmed_no_fix'

# Advisory coverage is missing, unreadable, stale, or does not apply here.
UNKNOWN = 'unknown'

# The registry itself could not be reached or refused the request, or the local advisory table could not be read.
CHECK_FAILED = 'check_failed'

AUTO_ACCEPTABLE_OUTCOMES = (CONFIRMED_NO_FIX,)

#: `advisory_evidence_service.LOOKUP_READ_FAILED`: the advisory read raised (NOFIX-BOUNDS-01). Repeated here so this
#: module stays free of database imports.
ADVISORY_READ_FAILED = 'read_failed'

#: How old advisory evidence may be and still support an automatic acceptance.
#: Deliberately not the lookup cache's TTL: this is about how stale a *decision
#: input* may be, and it is checked against a real fetched-at, not against when
#: we happened to write the row.
MAX_ADVISORY_AGE_SECONDS = 7 * 24 * 3600
#: How far ahead of the clock a feed version list's read time may be before it counts as unknown (F2, review 087b).
FUTURE_STAMP_TOLERANCE_SECONDS = 24 * 3600

# ---------------------------------------------------------------------------
# Ecosystem-aware version handling
# ---------------------------------------------------------------------------

_MAVEN_QUALIFIER_ORDER = {
    'snapshot': -6, 'dev': -6,
    'alpha': -5, 'a': -5,
    'beta': -4, 'b': -4,
    'milestone': -3, 'm': -3,
    'rc': -2, 'cr': -2,
    'ea': -2,
    '': 0, 'ga': 0, 'final': 0, 'release': 0,
    'sp': 1,
}

_SEMVER_RE = re.compile(
    r'^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?'
    r'(?:-([0-9A-Za-z.\-]+))?'
    r'(?:\+([0-9A-Za-z.\-]+))?$'
)


def _canonical_ecosystem(ecosystem):
    return (ecosystem or '').strip().lower()


def _pep440(version):
    from packaging.version import Version, InvalidVersion
    try:
        return Version(str(version).strip())
    except (InvalidVersion, TypeError, AttributeError):
        return None


def _semver_parts(version):
    """(numeric core, prerelease identifiers or None) — build metadata dropped.

    Build metadata is explicitly NOT part of precedence in SemVer, and NuGet
    ignores it too. Treating `1.0.0+build` as a prerelease of `1.0.0` was wrong
    in both directions: it is the same release.
    """
    match = _SEMVER_RE.match((version or '').strip())
    if not match:
        return None, None
    core = tuple(int(g) for g in match.groups()[:4] if g is not None)
    pre = match.group(5)
    identifiers = pre.split('.') if pre else None
    return core, identifiers


def _compare_prerelease(left, right):
    """SemVer 2.0 precedence for prerelease identifier lists.

    None means "this is a release", which outranks any prerelease.
    """
    if left is None and right is None:
        return 0
    if left is None:
        return 1
    if right is None:
        return -1
    for a, b in zip(left, right):
        a_num, b_num = a.isdigit(), b.isdigit()
        if a_num and b_num:
            if int(a) != int(b):
                return -1 if int(a) < int(b) else 1
        elif a_num != b_num:
            # Numeric identifiers always have lower precedence than alphanumeric.
            return -1 if a_num else 1
        elif a != b:
            return -1 if a < b else 1
    if len(left) == len(right):
        return 0
    return -1 if len(left) < len(right) else 1


def _compare_semver(left, right):
    left_core, left_pre = _semver_parts(left)
    right_core, right_pre = _semver_parts(right)
    if left_core is None or right_core is None:
        return None
    width = max(len(left_core), len(right_core))
    left_core = left_core + (0,) * (width - len(left_core))
    right_core = right_core + (0,) * (width - len(right_core))
    if left_core != right_core:
        return -1 if left_core < right_core else 1
    return _compare_prerelease(left_pre, right_pre)


def _maven_tokens(version):
    raw = (version or '').strip().lower()
    if not raw:
        return None
    tokens = []
    for chunk in re.split(r'[.\-_]+', raw):
        if not chunk:
            continue
        for piece in re.findall(r'\d+|[a-z]+', chunk):
            tokens.append(int(piece) if piece.isdigit() else piece)
    return tokens or None


def _compare_maven(left, right):
    left_tokens, right_tokens = _maven_tokens(left), _maven_tokens(right)
    if left_tokens is None or right_tokens is None:
        return None
    for i in range(max(len(left_tokens), len(right_tokens))):
        a = left_tokens[i] if i < len(left_tokens) else None
        b = right_tokens[i] if i < len(right_tokens) else None
        result = _compare_maven_token(a, b)
        if result is None:
            return None
        if result != 0:
            return result
    return 0


def _compare_maven_token(a, b):
    """One Maven token pair. A missing token is the implicit release qualifier."""
    if a is None and b is None:
        return 0
    # A missing numeric position is zero; a missing qualifier is "release".
    if a is None:
        return -1 if isinstance(b, int) and b > 0 else (
            0 if isinstance(b, int) else _compare_maven_token(0, _MAVEN_QUALIFIER_ORDER.get(b)))
    if b is None:
        inverse = _compare_maven_token(b, a)
        return None if inverse is None else -inverse
    if isinstance(a, int) and isinstance(b, int):
        return 0 if a == b else (-1 if a < b else 1)
    if isinstance(a, int) or isinstance(b, int):
        # A number outranks any qualifier at the same position: 1.0.1 > 1.0.rc.
        return 1 if isinstance(a, int) else -1
    rank_a = _MAVEN_QUALIFIER_ORDER.get(a)
    rank_b = _MAVEN_QUALIFIER_ORDER.get(b)
    if rank_a is None or rank_b is None:
        # An unknown qualifier is unknown ordering, not an alphabetical guess.
        return 0 if a == b else None
    return 0 if rank_a == rank_b else (-1 if rank_a < rank_b else 1)


def compare_versions(left, right, ecosystem=None):
    """-1, 0 or 1 — or None when the two cannot be meaningfully compared.

    None is a real answer, not a failure to try: two versions from different
    numbering schemes, or a syntax this ecosystem's rules do not cover, cannot
    be ordered without inventing a fact. Callers treat None as "cannot
    establish", never as "equal".
    """
    if left is None or right is None:
        return None
    canonical = _canonical_ecosystem(ecosystem)
    if canonical in ('pypi', 'pip', 'python'):
        left_v, right_v = _pep440(left), _pep440(right)
        if left_v is None or right_v is None:
            return None
        return 0 if left_v == right_v else (-1 if left_v < right_v else 1)
    if canonical == 'maven':
        return _compare_maven(left, right)
    from services.os_version_order import compare_for_ecosystem, is_ordered_ecosystem
    if is_ordered_ecosystem(canonical):
        # An OS distribution (rpm EVR, dpkg version; apk is exact-only, so None), `jdk` (JEP 223), `os` (INV-06 K3).
        return compare_for_ecosystem(left, right, canonical)
    # npm, nuget, and anything unrecognised: SemVer precedence, which NuGet
    # follows for the parts that matter here. Unparseable syntax returns None
    # rather than falling through to a loose segment comparison.
    return _compare_semver(left, right)


def major_version(version, ecosystem=None):
    """The major number of `version` by the same reading `compare_versions` uses for the ecosystem, or None when the
    version cannot be read: PEP 440's first release segment (PyPI), the first numeric Maven token, else SemVer's
    first number (a leading v allowed). None is "cannot say", never 0."""
    if version is None:
        return None
    canonical = _canonical_ecosystem(ecosystem)
    if canonical in ('pypi', 'pip', 'python'):
        parsed = _pep440(version)
        return parsed.release[0] if parsed is not None and parsed.release else None
    if canonical == 'maven':
        tokens = _maven_tokens(version)
        return tokens[0] if tokens and isinstance(tokens[0], int) else None
    core, _pre = _semver_parts(version)
    return core[0] if core else None


def is_prerelease(version, ecosystem=None):
    """Is this an unreleased build?

    Accepting a prerelease as "the fix shipped" would tell someone to install
    something the maintainer has not released. Build metadata (`+sha`) is NOT a
    prerelease marker in SemVer or NuGet — that mistake made every metadata-
    tagged release look unreleased.
    """
    raw = (version or '').strip()
    if not raw:
        return False
    canonical = _canonical_ecosystem(ecosystem)
    if canonical in ('pypi', 'pip', 'python'):
        parsed = _pep440(raw)
        if parsed is not None:
            return bool(parsed.is_prerelease or parsed.is_devrelease)
        # Unparseable under this ecosystem's rules: fall through to the shared
        # marker scan rather than answering "released" about a string we could
        # not read.
    elif canonical == 'maven':
        tokens = _maven_tokens(raw) or []
        if any(isinstance(t, str) and _MAVEN_QUALIFIER_ORDER.get(t, 0) < 0 for t in tokens):
            return True
        if any(isinstance(t, str) and t in _MAVEN_QUALIFIER_ORDER for t in tokens):
            return False
    else:
        core, pre = _semver_parts(raw)
        if pre is not None:
            return True
        if core is not None:
            return False
    # Not SemVer-shaped and no ecosystem told us how to read it. Scan for the
    # markers every scheme shares. Fail-closed on purpose: mistaking a
    # prerelease for a shipped release tells someone to install something the
    # maintainer never published.
    lowered = raw.lower()
    if 'snapshot' in lowered:
        return True
    return bool(re.search(r'(?:\d|^)(?:a|b|rc|alpha|beta|dev|pre|preview|m|cr|ea)\d*$', lowered))


# ---------------------------------------------------------------------------
# Advisory range membership
# ---------------------------------------------------------------------------

_RANGE_TOKEN_RE = re.compile(r'^\s*(>=|<=|==|=|>|<)?\s*(\S+)\s*$')


def version_in_range(version, range_spec, ecosystem=None):
    """True / False / None — is `version` inside this advisory range?

    GitHub advisory ranges look like ``>= 2.0, < 3.0`` or ``< 1.0`` or ``= 1.2``.
    None means the range (or the comparison) could not be evaluated; a caller
    must treat that as missing evidence, never as a match and never as a miss.
    """
    if version is None:
        return None
    spec = (range_spec or '').strip()
    if not spec:
        return None
    for clause in spec.split(','):
        match = _RANGE_TOKEN_RE.match(clause)
        if not match:
            return None
        operator = match.group(1) or '='
        bound = match.group(2)
        comparison = compare_versions(version, bound, ecosystem)
        if comparison is None:
            return None
        if operator == '>=' and not comparison >= 0:
            return False
        if operator == '>' and not comparison > 0:
            return False
        if operator == '<=' and not comparison <= 0:
            return False
        if operator == '<' and not comparison < 0:
            return False
        if operator in ('=', '==') and comparison != 0:
            return False
    return True


def _normalise(ecosystem, name):
    raw = (name or '').strip()
    if not raw:
        return ''
    from services.advisory_ecosystems import canonical_ecosystem
    canonical = canonical_ecosystem(ecosystem)
    if canonical in ('npm', 'pypi', 'nuget'):
        raw = raw.lower()
        if canonical == 'pypi':
            raw = re.sub(r'[-_.]+', '-', raw)
    return raw


def _entry_matches_identity(entry, ecosystem, package_name):
    """Does this advisory entry describe THIS package in THIS ecosystem?

    An entry with no ecosystem recorded does not match: an unlabelled record is
    not proof of which registry it came from, and this decision may accept risk.
    """
    # Both sides go through the one canonical spelling (ADV-01): stored rows say `pypi` (OSV), a live GitHub lookup or a
    # legacy row says `pip`. A table of GitHub's names compared with the stored OSV name never matched a PyPI row.
    from services.advisory_ecosystems import canonical_ecosystem
    expected = canonical_ecosystem(ecosystem)
    entry_ecosystem = canonical_ecosystem(entry.get('ecosystem'))
    if not expected or not entry_ecosystem or entry_ecosystem != expected:
        return False
    return _normalise(ecosystem, entry.get('name')) == _normalise(ecosystem, package_name)


def applicable_advisory_entries(advisory, ecosystem, package_name, installed_version):
    """Advisory entries that provably describe this package at this version.

    Returns (covering, unreadable, identity_matched):

    - `covering` — entries whose vulnerable range contains `installed_version`.
      Only these say anything about the version actually deployed.
    - `unreadable` — entries for this package whose range could not be parsed or
      compared. Their existence means the picture is incomplete.
    - `identity_matched` — every entry for this exact ecosystem+package, for
      evidence.
    """
    covering, unreadable, identity_matched = [], [], []
    for entry in (advisory or {}).get('affected_packages') or []:
        if not _entry_matches_identity(entry, ecosystem, package_name):
            continue
        identity_matched.append(entry)
        membership = version_in_range(installed_version,
                                      entry.get('vulnerable_version_range'), ecosystem)
        if membership is None:
            unreadable.append(entry)
        elif membership:
            covering.append(entry)
    return covering, unreadable, identity_matched


def advisory_patched_versions(advisory, ecosystem, package_name, installed_version=None):
    """Patched versions named for THIS package, by entries that cover this version.

    A patched version listed against a different package — or against a range
    the installed version is not in — says nothing about what is deployed.
    When `installed_version` is None the range filter is skipped and only the
    identity filter applies.
    """
    if installed_version is None:
        entries = [e for e in (advisory or {}).get('affected_packages') or []
                   if _entry_matches_identity(e, ecosystem, package_name)]
    else:
        entries, _, _ = applicable_advisory_entries(
            advisory, ecosystem, package_name, installed_version)
    versions = []
    for entry in entries:
        patched = (entry.get('first_patched_version') or '').strip()
        if patched and patched not in versions:
            versions.append(patched)
    return versions


# ---------------------------------------------------------------------------
# Evidence freshness
# ---------------------------------------------------------------------------

def advisory_age_seconds(advisory, now=None):
    """How old the advisory lookup really is, or None if it never said.

    The decision input's age, not the age of the row we are about to write. A
    fresh write timestamp on a six-hour-old cached lookup is not fresh evidence.
    """
    raw = (advisory or {}).get('fetched_at')
    if not raw:
        return None
    try:
        stamp = raw if isinstance(raw, datetime) else datetime.fromisoformat(str(raw))
    except (TypeError, ValueError):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    now = now or datetime.now(timezone.utc)
    return max(0.0, (now - stamp).total_seconds())


def registry_age_seconds(registry_result, now=None):
    """How old the version list behind a registry answer is, or None. Only the intel feed's stored lists carry a read
    time (`RegistryCheckResult.fetched_at`, INT-09 part 3); an answer read from a registry just now has none, and is
    not judged by this."""
    stamp = getattr(registry_result, 'fetched_at', None)
    if not isinstance(stamp, datetime):
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    age = ((now or datetime.now(timezone.utc)) - stamp).total_seconds()
    # A stamp ahead of the clock (INT-09 review 087b F2) is not "fresh": clamping it to 0 would keep the seven day
    # gate open until the clock caught up. A little skew is tolerated; more reads as unknown.
    return max(0.0, age) if age >= -FUTURE_STAMP_TOLERANCE_SECONDS else None


def _freshness(advisory, now=None):
    """(age_seconds, is_fresh_enough_to_auto_accept)."""
    age = advisory_age_seconds(advisory, now=now)
    if age is None:
        return None, False
    return age, age <= MAX_ADVISORY_AGE_SECONDS


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def classify(*, registry_result, advisory, ecosystem, package_name, installed_version,
             publication_check=None, now=None, branch_policy='advisory_scoped', trust_local_ranges=True):
    """(outcome, reason, evidence) — what this check actually established.

    `registry_result` is a RegistryCheckResult; `advisory` is
    advisory_evidence_service.collect_advisory_evidence()'s dict.
    `publication_check(version) -> True | False | None` proves whether a named
    patched version is really published in the registry this artifact is
    installed from. Absent, or None, means unproven — and an unproven patch is
    not a confirmed fix.
    """
    age, fresh_enough = _freshness(advisory, now=now)
    evidence = {
        'ecosystem': ecosystem,
        'package_name': package_name,
        'installed_version': installed_version,
        'registry_latest_version': getattr(registry_result, 'latest_version', None),
        'registry_name': getattr(registry_result, 'registry_name', None),
        'registry_profile_id': getattr(registry_result, 'registry_profile_id', None),
        # INT-09 part 3: set when the answer came from the intel feed's stored version list; when that list was read.
        'registry_source': getattr(registry_result, 'source', None),
        'registry_fetched_at': (getattr(registry_result, 'fetched_at').isoformat()
                                if isinstance(getattr(registry_result, 'fetched_at', None), datetime) else None),
        'advisory_source': (advisory or {}).get('source'),
        'advisory_status': (advisory or {}).get('lookup_status'),
        'advisory_ids': list((advisory or {}).get('advisory_ids') or []),
        'advisory_urls': list((advisory or {}).get('advisory_urls') or []),
        'advisory_fetched_at': (advisory or {}).get('fetched_at'),
        'advisory_age_seconds': age,
        'advisory_fresh': fresh_enough,
        'advisory_max_age_seconds': MAX_ADVISORY_AGE_SECONDS,
        'patched_versions': [],
        'matched_ranges': [],
        'package_match': (advisory or {}).get('package_match'),
        'comparator': _canonical_ecosystem(ecosystem) or 'semver',
        'branch_policy': branch_policy,
        'vendor_branch_support': 'unknown',
        'upgrade_compatibility': 'requires_manual_review',
    }

    # A CVE fix is not a promise of vendor support or upgrade compatibility.
    # advisory_scoped permits a proved security fix on any covered release line;
    # same_release_line restricts candidates to major.minor backports; manual
    # refuses automated fix decisions when support/compatibility is unknown.
    if branch_policy not in ('advisory_scoped', 'same_release_line', 'manual'):
        return UNKNOWN, 'unrecognized target branch policy; manual review required', evidence

    if registry_result is None or not getattr(registry_result, 'ok', False):
        evidence['registry_error'] = getattr(registry_result, 'error', None)
        evidence['registry_error_code'] = getattr(registry_result, 'error_code', None)
        return CHECK_FAILED, (getattr(registry_result, 'error', None) or
                              'the package registry could not be checked'), evidence

    if not ecosystem or not package_name or not installed_version:
        return UNKNOWN, 'package identity is incomplete (ecosystem, name or version missing)', evidence

    if getattr(registry_result, 'source', None):
        # The intel feed's stored version list (INT-09 part 3). A list older than a week, or with no read time, is no
        # evidence for a decision either way: when the feed stops (the licence lapses), automatic acceptance stops
        # with it, as it does for an expired advisory.
        registry_age = registry_age_seconds(registry_result, now=now)
        evidence['registry_age_seconds'] = registry_age
        if registry_age is None:
            return UNKNOWN, ('the intel feed version list has no read time, so it is not evidence for an '
                             'automatic decision'), evidence
        if registry_age > MAX_ADVISORY_AGE_SECONDS:
            return UNKNOWN, (f'the intel feed version list is {int(registry_age // 3600)}h old, past the '
                             f'{MAX_ADVISORY_AGE_SECONDS // 3600}h limit for an automatic decision'), evidence

    status = (advisory or {}).get('lookup_status')
    if status == ADVISORY_READ_FAILED:
        # NOFIX-BOUNDS-01: the advisory table could not be read. That is a failed check, like a registry that did not
        # answer, not an `unknown` answer about this package: the sweep retries it the next night instead of backing
        # the row off for a week or more.
        return CHECK_FAILED, 'the local advisory table could not be read', evidence
    if status != 'found':
        # No advisory, or none we could read. The registry alone cannot say
        # whether a fix exists — that was the entire bug.
        return UNKNOWN, (f'no authoritative advisory evidence for this package '
                         f'(advisory lookup: {status or "unavailable"})'), evidence

    covering, unreadable, identity_matched = applicable_advisory_entries(
        advisory, ecosystem, package_name, installed_version)
    evidence['identity_matched_entries'] = len(identity_matched)
    evidence['covering_entries'] = len(covering)
    evidence['unreadable_ranges'] = [e.get('vulnerable_version_range') for e in unreadable]
    evidence['matched_ranges'] = [e.get('vulnerable_version_range') for e in covering]

    if not identity_matched:
        # `package_match` says an entry somewhere named a package with this
        # name. It does not say the entry was for this ecosystem, and it is not
        # authority on its own.
        return UNKNOWN, ('the advisory names no entry for this package in this ecosystem, '
                         'so it establishes nothing about it'), evidence

    if unreadable:
        return UNKNOWN, ('the advisory names version ranges for this package that could not '
                         'be read or compared, so its coverage is unknown'), evidence

    if not covering:
        return UNKNOWN, (f'no advisory range for this package covers the installed '
                         f'{installed_version}; the finding may be misattributed, but that is '
                         f'not something to decide automatically'), evidence

    patched = advisory_patched_versions(advisory, ecosystem, package_name, installed_version)
    evidence['patched_versions'] = patched

    if patched:
        # A fix is named. Whether it is newer than what is installed, and
        # whether it was ever actually published, both have to hold.
        usable = [v for v in patched if not is_prerelease(v, ecosystem)]
        evidence['released_patched_versions'] = usable
        if not usable:
            return (NEWER_RELEASE_NEEDS_REVIEW,
                    'the only patched versions the advisory names are prereleases',
                    evidence)
        comparisons = {v: compare_versions(installed_version, v, ecosystem) for v in usable}
        evidence['comparisons'] = comparisons
        newer = [v for v, c in comparisons.items() if c is not None and c < 0]
        if all(c is None for c in comparisons.values()):
            return (UNKNOWN,
                    'the installed version cannot be compared with the patched version',
                    evidence)
        if not newer:
            return (NEWER_RELEASE_NEEDS_REVIEW,
                    f'the installed {installed_version} is at or above every patched version '
                    f'the advisory names; the finding may already be fixed or misattributed',
                    evidence)

        published, unproven = _published_patches(newer, publication_check, ecosystem, evidence)
        if not published:
            return (NEWER_RELEASE_NEEDS_REVIEW,
                    f'the advisory names {", ".join(unproven)} as patched, but that version '
                    f'could not be confirmed as published in this registry — nobody can '
                    f'install a release that is not there', evidence)
        if not fresh_enough:
            # Reopening a risk acceptance is destructive: it un-accepts a
            # decision a person made and puts the finding back in front of a
            # team. Doing that on an advisory lookup of unknown or expired age
            # is the same failure as accepting on one, pointed the other way.
            return (NEWER_RELEASE_NEEDS_REVIEW,
                    ('the advisory names a published fix, but the evidence has no usable '
                     'fetched-at timestamp' if age is None else
                     f'the advisory names a published fix, but the evidence is '
                     f'{int(age // 3600)}h old, past the '
                     f'{MAX_ADVISORY_AGE_SECONDS // 3600}h limit for an automatic decision'),
                    evidence)
        # The NEAREST published fix, not the first one the advisory happened to
        # list. A CVE patched on several maintained branches names several
        # versions; telling somebody on 2.1 to jump to 9.0 when 2.1.4 carries
        # the backport is a worse answer than the one the advisory supports.
        target = _nearest_target(published, installed_version, ecosystem)
        if branch_policy == 'manual':
            return NEWER_RELEASE_NEEDS_REVIEW, 'branch support requires manual review', evidence
        if branch_policy == 'same_release_line':
            def release_line(version):
                match = re.match(r'^[vV]?(\d+)\.(\d+)(?:\.|$)', str(version))
                return tuple(map(int, match.groups())) if match else None
            installed_line = release_line(installed_version)
            backports = [v for v in published if installed_line is not None
                         and release_line(v) == installed_line]
            if not backports:
                return (NEWER_RELEASE_NEEDS_REVIEW,
                        'no proved patch on the installed major.minor release line', evidence)
            target = _nearest_target(backports, installed_version, ecosystem)
        evidence['verified_patched_version'] = target
        evidence['published_patched_versions'] = published
        return (CONFIRMED_FIX_AVAILABLE,
                f'the advisory names a published patched version ({target}) newer '
                f'than the installed {installed_version}'
                + (f'; other published fixes: {", ".join(v for v in published if v != target)}'
                   if len(published) > 1 else ''), evidence)

    # Every covering entry names no patched version at all.
    if not fresh_enough:
        return (UNKNOWN,
                ('the advisory says no fix exists, but the evidence has no usable fetched-at '
                 'timestamp' if age is None else
                 f'the advisory evidence is {int(age // 3600)}h old, past the '
                 f'{MAX_ADVISORY_AGE_SECONDS // 3600}h limit for an automatic decision'),
                evidence)

    latest = getattr(registry_result, 'latest_version', None)
    if latest and not is_prerelease(latest, ecosystem):
        comparison = compare_versions(installed_version, latest, ecosystem)
        evidence['latest_comparison'] = comparison
        if comparison is not None and comparison < 0:
            # This is the case the old code called "fix available" purely
            # because a newer release existed. Nothing says it fixes the CVE.
            return (NEWER_RELEASE_NEEDS_REVIEW,
                    f'a newer release ({latest}) exists but no advisory says it fixes '
                    f'this vulnerability', evidence)

    # ADV-10: until 2026-09-28 the local feed stored no ranges, so this point
    # was never reached from local evidence. The ranges are now real, but how
    # many findings they would accept automatically has not been measured, so
    # local evidence may not accept risk until the setting says so. A published
    # fix (above) still reopens: that direction takes no new risk.
    if (advisory or {}).get('source') == 'local_advisory_database' and not trust_local_ranges:
        evidence['local_ranges_trusted'] = False
        return (UNKNOWN,
                'the local advisory feed says no fix exists for this version, but automatic '
                'acceptance from local feed ranges is off (NO_FIX_TRUST_LOCAL_ADVISORY_RANGES)',
                evidence)

    return (CONFIRMED_NO_FIX,
            'a fresh advisory covering this exact package at this exact version names no '
            'patched version, and the registry has nothing newer that is claimed to fix it',
            evidence)


def _nearest_target(published, installed_version, ecosystem):
    """The lowest published fix above the installed version.

    A CVE fixed on more than one maintained branch names more than one patched
    version. The nearest one is the upgrade a team can actually take; the
    highest is a major-version jump nobody asked for. Ordering that cannot be
    established falls back to the advisory's own order rather than guessing.
    """
    def key(version):
        comparison = compare_versions(version, installed_version, ecosystem)
        return (0 if comparison is not None else 1, published.index(version))

    ordered = sorted(published, key=key)
    best = ordered[0]
    for candidate in ordered:
        if compare_versions(candidate, best, ecosystem) == -1:
            best = candidate
    return best


def _published_patches(candidates, publication_check, ecosystem, evidence):
    """Split candidate patch versions into (proved published, unproven).

    Exactly ONE proof counts: the registry the artifact is installed from
    answering that this version exists.

    An earlier version of this also accepted "the candidate is at or below the
    registry's current latest" as proof. It is not one. A registry's latest
    version says which release is newest, not which releases are still there —
    a yanked, deleted or never-published-to-this-route version can sit below it.
    That is the same shape of mistake this whole module exists to remove:
    answering one question with the answer to a different one.

    No probe, or a probe that cannot answer, means unproven — and unproven is
    not a confirmed fix.
    """
    published, unproven, provenance = [], [], {}
    for candidate in candidates:
        if publication_check is None:
            provenance[candidate] = 'no_publication_check'
            unproven.append(candidate)
            continue
        try:
            exists = publication_check(candidate)
        except Exception as exc:  # pragma: no cover - a probe must not decide
            logger.warning("No-Fix: publication check for %s failed: %s", candidate, exc)
            exists = None
        if exists is True:
            provenance[candidate] = 'registry_version_exists'
            published.append(candidate)
        elif exists is False:
            provenance[candidate] = 'registry_says_absent'
            unproven.append(candidate)
        else:
            provenance[candidate] = 'unproven'
            unproven.append(candidate)
    evidence['publication_proof'] = provenance
    return published, unproven


def may_auto_accept(outcome):
    """Only a confirmed no-fix is authority to accept risk without a human."""
    return outcome in AUTO_ACCEPTABLE_OUTCOMES
