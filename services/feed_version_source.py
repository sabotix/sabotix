"""INT-09 part 3: the version source of the No-Fix check while the intel feed is on.

The No-Fix check asks whether a package has a newer release, and whether a version a patch names was ever published.
While the feed is on (`intel_feed_client.feed_enabled`, the one definition of feed mode) the installation contacts no
public registry: the answer comes from `n_package_versions`, which the feed's `package-versions` section fills
(`services/intel_feed_service._apply_package_versions`) with the released versions of every package an advisory of the
feed names. The order for a package is the customer's registry profile (unchanged), then this table, never the public
registry (`no_fix_auto_ra_service._run_registry_check_values`).

Fail closed:

- a package the table lacks is `not_in_feed`: the check fails (`RegistryCheckResult.ok` False), so nothing is accepted
  automatically, and the No-Fix page says why;
- every answer carries the time the feed read the registry (`as_of`), and `no_fix_outcome.classify` takes a list older
  than seven days (or with no time) as `unknown`: when the licence lapses, automatic acceptance stops by itself;
- the probes (`version_exists`, `maven_group`) answer from the list too: a version the list lacks is `False`, a package
  the table lacks is `False` as well (it is not one an advisory names), and `None` only while no list of that ecosystem
  has been applied at all.

These functions read the database through `db.session`: call them in the thread that holds the app context. The daily
sweep runs its worker pool without one, so in feed mode it runs these checks inline (`no_fix_auto_ra_service._executor`).

`canonical_name` is the rule the producer writes names by (the feed producer's `canonical_name`, not part of this
repository); a test of the maintainers' tree fails when the two disagree.
"""
import logging
import re
from datetime import timezone

from models import db

logger = logging.getLogger(__name__)

#: What the No-Fix page shows as the registry of a check answered by the feed.
REGISTRY_NAME = 'Intel feed'
NOT_IN_FEED = 'not_in_feed'
NOT_IN_FEED_MESSAGE = ('The intel feed carries no version list for this package, so the release check cannot be '
                       'answered and nothing is accepted automatically.')
SECTION = 'package-versions'
ECOSYSTEMS = ('npm', 'pypi', 'maven', 'nuget')

_MAVEN_PART = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.\-]*$')
_PLAIN_NAME = re.compile(r'^[^\s\x00-\x1f]+$')
_MAX_NAME_LENGTH = 300


def feed_mode(settings=None) -> bool:
    """Whether the intel feed answers the registry questions: the one definition (`feed_enabled`), read strictly.

    The answer decides whether the No-Fix check may ask a public registry, so it fails closed (INT-09 review F2): a
    settings backend that cannot be read, or a switch value that is none of the on/off words, reads as feed mode. The
    check then asks only the local table (and a customer profile), which answers `not_in_feed` for what it lacks, so
    nothing is accepted on a read that failed."""
    from services.intel_feed_client import feed_enabled
    from services.settings_service import SettingUnreadable
    try:
        return feed_enabled(settings, strict=True)
    except SettingUnreadable:
        logger.warning('No-Fix check: the intel feed setting could not be read; no public registry is asked')
        return True


def canonical_name(ecosystem, name):
    """The name a package is stored and looked up under, or None for one that is not a valid package name.

    PyPI: PEP 503 (the registry client's own normalisation, extras dropped). npm and NuGet: lower case. Maven:
    `group:artifact` as written."""
    if not isinstance(name, str):
        return None
    name = name.strip()
    if not name or len(name) > _MAX_NAME_LENGTH or not _PLAIN_NAME.match(name):
        return None
    if ecosystem == 'pypi':
        from services.registry_clients import _pep503_normalize
        return _pep503_normalize(name) or None
    if ecosystem in ('npm', 'nuget'):
        return name.lower()
    if ecosystem == 'maven':
        group, colon, artifact = name.partition(':')
        return name if colon and _MAVEN_PART.match(group) and _MAVEN_PART.match(artifact) else None
    return None


class FeedVersions:
    """One package's stored list, as the No-Fix check reads it."""

    def __init__(self, ecosystem, package, versions, source, as_of):
        self.ecosystem, self.package = ecosystem, package
        self.versions = [version for version in (versions or []) if isinstance(version, str)]
        self.source = source
        # The table keeps naive UTC (docs: "Local DB stores naive datetimes"); the classifier compares aware ones.
        self.fetched_at = as_of.replace(tzinfo=timezone.utc) if as_of is not None and as_of.tzinfo is None else as_of


def lookup(ecosystem, package_name, session=None):
    """The stored list of a package, or None. The canonical name is tried first, then the name as written (a list a
    producer of an older shape stored under its own spelling)."""
    from models.native import NativePackageVersions
    session = session or db.session
    canonical = canonical_name(ecosystem, package_name)
    if canonical is None:
        return None
    names = [canonical]
    written = package_name.strip()
    if written != canonical:
        names.append(written)
    rows = {row.package: row for row in session.query(NativePackageVersions)
            .filter(NativePackageVersions.ecosystem == ecosystem, NativePackageVersions.package.in_(names))}
    row = next((rows[name] for name in names if name in rows), None)
    if row is None:
        return None
    return FeedVersions(ecosystem, row.package, row.versions, row.source, row.as_of)


def _ecosystem_loaded(ecosystem, session) -> bool:
    from models.native import NativePackageVersions
    return session.query(session.query(NativePackageVersions)
                         .filter(NativePackageVersions.ecosystem == ecosystem).exists()).scalar()


def newest_release(ecosystem, versions):
    """The newest version of a list, pre-releases left out unless there is nothing else. Ordering is the registry
    clients' own (`registry_clients._latest_version`), not another copy."""
    from services.no_fix_outcome import is_prerelease
    from services.registry_clients import _latest_version
    released = [version for version in versions if not is_prerelease(version, ecosystem)]
    return _latest_version(released or list(versions))


def same_version(ecosystem, left, right) -> bool:
    """Whether two spellings name one release: equal text; PyPI by PEP 440, NuGet ignoring case."""
    if left == right:
        return True
    if ecosystem == 'nuget':
        return left.lower() == right.lower()
    if ecosystem == 'pypi':
        from packaging.version import InvalidVersion, Version
        try:
            return Version(left) == Version(right)
        except InvalidVersion:
            return False
    return False


def check(ecosystem, package_name, installed_version, session=None):
    """The registry check of one package, answered from the table: `RegistryCheckResult` with `latest_version` set
    when the list holds a newer release than the installed one (as the registry clients do), the list's source and
    read time on it, or a failed result with `error_code='not_in_feed'`."""
    from services.registry_clients import RegistryCheckResult, _compare_dotted
    row = lookup(ecosystem, package_name, session)
    if row is None or not row.versions:
        return RegistryCheckResult(ok=False, latest_version=None, error=NOT_IN_FEED_MESSAGE,
                                   error_code=NOT_IN_FEED, registry_name=REGISTRY_NAME)
    latest = newest_release(ecosystem, row.versions)
    newer = latest if latest and _compare_dotted(latest, installed_version or '') > 0 else None
    return RegistryCheckResult(ok=True, latest_version=newer, registry_name=REGISTRY_NAME, source=row.source,
                               fetched_at=row.fetched_at)


def version_exists(ecosystem, package_name, version, session=None):
    """True when the stored list holds `version`, False when it does not, and False for a package the table lacks
    (an advisory names no such package); None only while no list of this ecosystem has been applied."""
    session = session or db.session
    version = (version or '').strip()
    if not version:
        return None
    row = lookup(ecosystem, package_name, session)
    if row is None:
        return False if _ecosystem_loaded(ecosystem, session) else None
    return any(same_version(ecosystem, candidate, version) for candidate in row.versions)


def maven_group(artifact_id, version, session=None):
    """The one group that holds `artifact_id` at `version` in the stored lists, or None (none, or several): the
    table's answer to `registry_clients.find_maven_group`."""
    from models.native import NativePackageVersions
    session = session or db.session
    artifact_id = (artifact_id or '').strip()
    version = (version or '').strip()
    if not artifact_id or not version or not _MAVEN_PART.match(artifact_id):
        return None
    escaped = artifact_id.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
    rows = (session.query(NativePackageVersions.package, NativePackageVersions.versions)
            .filter(NativePackageVersions.ecosystem == 'maven',
                    NativePackageVersions.package.like(f'%:{escaped}', escape='\\')))
    groups = {package.rsplit(':', 1)[0] for package, versions in rows
              if package.rsplit(':', 1)[-1] == artifact_id
              and any(isinstance(candidate, str) and same_version('maven', candidate, version)
                      for candidate in (versions or []))}
    return next(iter(groups)) if len(groups) == 1 else None
