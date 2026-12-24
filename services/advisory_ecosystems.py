"""The one definition of an advisory ecosystem name (ADV-01).

`n_advisory_intel` is filled from two sources that name ecosystems differently:
the OSV dumps (`PyPI`, `Packagist`, `crates.io`, ...) and live GitHub Advisory
lookups (`pip`, `composer`, `rust`, ...). The evidence filter compared a caller's
`pypi` against `pip` on both arms of an `or`, while every PyPI row in the table
said `pypi` -- so PyPI package identity was never decided at all (6,372 of 6,962
active PyPI findings "undecided", 0 matches, 0 mismatches; measured 2026-09-24).

OSV's name, lowercased, is canonical: it is what the bulk sync writes, so almost
every row already carries it. GitHub's names map onto it.

Sources (checked 2026-09-24):
- GitHub REST "global security advisories", `ecosystem` enum: rubygems, npm, pip,
  maven, nuget, composer, go, rust, erlang, actions, pub, other, swift.
- OSV schema, "Defined ecosystems": npm, PyPI, Maven, NuGet, Go, crates.io,
  RubyGems, Packagist, Pub, Hex, SwiftURL, GitHub Actions.
"""
import re

#: The OSV ecosystems the advisory sync downloads by default, spelled the way OSV names its bucket folders
#: (`<base>/<Ecosystem>/all.zip`). The one list: `VULN_INTEL_ADVISORY_ECOSYSTEMS`' default and its choices
#: (`services/setting_registry.py`), the sync's name spelling (`osv_ecosystem_name`) and migration 196 read it, and
#: the feed producer (not part of this repository) keeps a copy that a test of the
#: maintainers' tree holds equal (the producer imports nothing from the application).
#:
#: Every canonical ecosystem the package identity (ADV-08) can decide that OSV publishes a dump for. Not in it:
#: Pub, Hex, SwiftURL and GitHub Actions, which no scanner parser here maps a finding to.
OSV_ECOSYSTEMS = ('npm', 'PyPI', 'Maven', 'NuGet', 'Go', 'crates.io', 'RubyGems', 'Packagist')

#: What the setting defaulted to before ADV-20 (and what migration 100 seeded, lowercased): the five ecosystems.
#: Migration 196 widens a stored value only when it is this set.
PREVIOUS_DEFAULT_ECOSYSTEMS = frozenset({'npm', 'pypi', 'maven', 'nuget', 'go'})

# GitHub Advisory name -> OSV name (lowercased). Names spelled the same in both
# (npm, maven, nuget, go, rubygems, pub) need no entry. GitHub's `other` has no
# OSV counterpart and is left as it is.
_GITHUB_TO_OSV = {
    'pip': 'pypi',
    'composer': 'packagist',
    'rust': 'crates.io',
    'erlang': 'hex',
    'actions': 'github actions',
    'swift': 'swifturl',
}


def github_aliases():
    """(alias, canonical) pairs, for the migration that rewrites stored rows."""
    return tuple(_GITHUB_TO_OSV.items())


def canonical_ecosystem(value):
    """The canonical (OSV, lowercase) name for any spelling, or None when empty."""
    name = (value or '').strip().lower()
    if not name:
        return None
    return _GITHUB_TO_OSV.get(name, name)


def osv_ecosystem_name(value):
    """The spelling OSV uses for a folder of its bucket (`pypi` -> `PyPI`, `rust` -> `crates.io`).

    A name OSV does not publish a dump of here is returned as it was typed, stripped, so the sync still tries it.
    """
    canonical = canonical_ecosystem(value)
    if canonical is None:
        return value
    for name in OSV_ECOSYSTEMS:
        if name.lower() == canonical:
            return name
    return str(value).strip()


def canonical_set(value):
    """The set of canonical names in a stored comma separated setting value (empty entries and case ignored)."""
    if not isinstance(value, str):
        return frozenset()
    return frozenset(name for name in (canonical_ecosystem(part) for part in value.split(',')) if name)


def without_extras(name):
    """`name` without a PEP 508 extras suffix: `googleapis-common-protos[grpc]` -> `googleapis-common-protos`.

    A requirement's extras (`name[extra,extra]`) select optional dependencies of the project; they are not part of
    the project's name on PyPI, in an advisory or in a registry URL. Dependency-Check keeps them in the purl of a
    `requirements.txt` line, so they reach `component_name` (production 2026-10-04: `googleapis-common-protos[grpc]`,
    `examplepkg[smb,s3,…]`, `pyjwt[crypto]`). Every package identity comparison and registry lookup reads the name
    through this; the stored name, title and uid stay as the scanner wrote them (PARSE-10). No other ecosystem allows
    `[` in a package name, so applying it everywhere changes nothing else.
    """
    value = (name or '').strip()
    if '[' in value:
        value = value.split('[', 1)[0].strip()
    return value


def extras_of(name):
    """The extras names of a PEP 508 requirement name, in written order: `examplepkg[smb,s3]` -> `['smb', 's3']`; `[]` when
    there is no extras suffix. The counterpart of `without_extras` (CPE-EXTRAS-01 reads it to tell a CPE that
    Dependency-Check made up from an extras name)."""
    value = (name or '').strip()
    if '[' not in value:
        return []
    inner = value.split('[', 1)[1].split(']', 1)[0]
    return [part.strip() for part in inner.split(',') if part.strip()]


# -- ADV-23: operating-system packages ---------------------------------------------------------------------------

#: Trivy's OS family -> the ecosystem name OSV gives that distribution, lowercased like every canonical name here
#: (OSV `ecosystems.txt`, 2026-10-04). OSV's distribution ecosystems carry the release (`Debian:12`, `Alpine:v3.19`,
#: `Ubuntu:22.04:LTS`, `Red Hat:enterprise_linux:8`); `os_ecosystem` adds it. A family OSV does not publish (Amazon,
#: Oracle, Photon, CentOS, SLES, ...) keeps Trivy's family name, so the key still says which distribution it is.
_OS_FAMILY_TO_OSV = {
    'debian': 'debian',
    'ubuntu': 'ubuntu',
    'alpine': 'alpine',
    'redhat': 'red hat',
    'rocky': 'rocky linux',
    'alma': 'almalinux',
    'azurelinux': 'azure linux',
    'opensuse-leap': 'opensuse',
    'opensuse-tumbleweed': 'opensuse',
    'wolfi': 'wolfi',
    'chainguard': 'chainguard',
    'echo': 'echo',
    'minimos': 'minimos',
}

#: The first part (before `:`) of every ecosystem key `os_ecosystem` can return. No language ecosystem has one of
#: these names, and none of them has a `:` (`OSV_ECOSYSTEMS`, `_GITHUB_TO_OSV`), so the two sets cannot meet.
OS_ECOSYSTEM_FAMILIES = frozenset(set(_OS_FAMILY_TO_OSV.values()) | {
    'amazon', 'bottlerocket', 'cbl-mariner', 'centos', 'centos-stream', 'coreos', 'fedora', 'oracle', 'photon',
    'sles', 'slem', 'opensuse-leap', 'opensuse-tumbleweed',
})

_RELEASE_NUMBERS_RE = re.compile(r'^v?(\d+)(?:\.(\d+))?')


def os_ecosystem(family, release):
    """The ecosystem key of an OS package: OSV's name for the distribution and release, lowercased.

    `debian 12.4` -> `debian:12`, `alpine 3.19.1` -> `alpine:v3.19`, `ubuntu 22.04` -> `ubuntu:22.04:lts`,
    `redhat 8.9` -> `red hat:enterprise_linux:8`, `rocky 9.3` -> `rocky linux:9`, `alma 9.3` -> `almalinux:9`,
    `opensuse-leap 15.4` -> `opensuse:leap 15.4`. Without a usable release the key is the distribution alone
    (`debian`), and a family OSV does not publish keeps its own name (`amazon:2023`). None without a family.

    Only the advisory judge reads it, to say there is no advisory source for it (ADV-23 A); nothing downloads a
    distribution's advisories (B is not approved). Not a key No-Fix, the content check or the suppression export
    accepts: each keeps its own allow-list of language ecosystems.
    """
    from services.os_identity import normalize_family, normalize_release
    family = normalize_family(family)
    if not family:
        return None
    release = normalize_release(release) or ''
    numbers = _RELEASE_NUMBERS_RE.match(release)
    major = numbers.group(1) if numbers else None
    minor = numbers.group(2) if numbers else None
    name = _OS_FAMILY_TO_OSV.get(family)
    if name is None:
        return f'{family}:{major}' if major else family
    if family == 'alpine':
        return f'alpine:v{major}.{minor}' if major and minor else 'alpine'
    if family == 'ubuntu':
        if not (major and minor):
            return 'ubuntu'
        lts = int(major) % 2 == 0 and minor == '04'
        return f'ubuntu:{major}.{minor}' + (':lts' if lts else '')
    if family == 'redhat':
        return f'red hat:enterprise_linux:{major}' if major else 'red hat'
    if family == 'opensuse-leap':
        return f'opensuse:leap {major}.{minor}' if major and minor else 'opensuse:leap'
    if family == 'opensuse-tumbleweed':
        return 'opensuse:tumbleweed'
    if family in ('wolfi', 'chainguard', 'echo', 'minimos'):
        return name                   # OSV names these without a release
    return f'{name}:{major}' if major else name


def is_os_ecosystem(value):
    """Whether an ecosystem key names an operating-system distribution (`os_ecosystem`), not a language registry."""
    name = canonical_ecosystem(value)
    if not name:
        return False
    return name.split(':', 1)[0] in OS_ECOSYSTEM_FAMILIES


#: OSV's distribution name -> the family Trivy writes (`os_identity.normalize_family`), for the names that differ.
_OSV_TO_FAMILY = {'red hat': 'redhat', 'rocky linux': 'rocky', 'almalinux': 'alma', 'azure linux': 'azurelinux'}


def os_of_ecosystem(value):
    """(family, release) an OS ecosystem key names, the way a finding's `os_family` / `os_release` hold them, such that
    `os_ecosystem(family, release)` gives the key back: `amazon:2023` -> (`amazon`, `2023`), `alpine:v3.20` ->
    (`alpine`, `3.20`), `ubuntu:22.04:lts` -> (`ubuntu`, `22.04`), `red hat:enterprise_linux:8` -> (`redhat`, `8`),
    `opensuse:leap 15.4` -> (`opensuse-leap`, `15.4`), `debian` -> (`debian`, None). (None, None) for any other key.
    INV-06: an Inventory Watch finding on an OS package row carries them, like Trivy's own OS findings."""
    if not is_os_ecosystem(value):
        return None, None
    parts = canonical_ecosystem(value).split(':')
    head, rest = parts[0], parts[1:]
    if head == 'opensuse':
        flavour, _, release = (rest[0] if rest else '').partition(' ')
        family = 'opensuse-tumbleweed' if flavour == 'tumbleweed' else 'opensuse-leap'
        return family, release.strip() or None
    family = _OSV_TO_FAMILY.get(head, head)
    if head == 'red hat':
        rest = rest[1:]                                   # `enterprise_linux`
    release = rest[0].strip() if rest else ''
    if head == 'alpine':
        release = release[1:] if release.startswith('v') else release
    return family, release or None


# -- INV-06: operating-system packages and runtimes in the component inventory -------------------------------------

#: The ecosystem of a JDK installation row (key = the vendor, version = JEP 223) and of the distribution row of an
#: image (key = the family, version = the release). Neither is an OSV name, and neither can equal the first part of an
#: `os_ecosystem` key (`OS_ECOSYSTEM_FAMILIES`), so `is_os_ecosystem('os')` and `is_os_ecosystem('jdk')` stay False.
JDK = 'jdk'
OS = 'os'

#: The language registries an inventory row can name (the parsers map a Package URL to one of these). Held equal to
#: `inventory_match_common.MATCH_ECOSYSTEMS` by `tests/test_inv_06_runtime_rows.py`.
LANGUAGE_ECOSYSTEMS = frozenset({'npm', 'pypi', 'maven', 'nuget', 'go', 'crates.io', 'rubygems', 'packagist'})

#: The first part of an OS ecosystem key (`os_ecosystem`: `amazon:2023`, `red hat:enterprise_linux:8`) -> the package
#: manager whose version order and Package URL type its packages use: `rpm`, `dpkg` or `apk`. A family not listed has
#: none known. The one table: `os_version_order` reads it for the version order, the SBOM export for the purl type.
PACKAGE_MANAGER_OF = {
    **dict.fromkeys(('amazon', 'red hat', 'rocky linux', 'almalinux', 'oracle', 'fedora', 'centos', 'centos-stream',
                     'sles', 'slem', 'opensuse', 'opensuse-leap', 'opensuse-tumbleweed', 'photon', 'azure linux',
                     'cbl-mariner'), 'rpm'),
    **dict.fromkeys(('debian', 'ubuntu'), 'dpkg'),
    **dict.fromkeys(('alpine', 'wolfi', 'chainguard', 'echo', 'minimos'), 'apk'),
}

#: A package manager -> the type of its Package URLs (`pkg:deb/...` for dpkg).
PURL_TYPE_OF_MANAGER = {'rpm': 'rpm', 'dpkg': 'deb', 'apk': 'apk'}


def package_manager_of(ecosystem):
    """`rpm`, `dpkg` or `apk` for an OS ecosystem key (`PACKAGE_MANAGER_OF`), None for any other name."""
    name = canonical_ecosystem(ecosystem)
    return PACKAGE_MANAGER_OF.get(name.split(':', 1)[0]) if name else None


def purl_type_of_os_ecosystem(ecosystem):
    """The Package URL type (`rpm`, `deb`, `apk`) of an OS ecosystem key's packages, or None."""
    return PURL_TYPE_OF_MANAGER.get(package_manager_of(ecosystem))


def inventory_ecosystem_ok(value):
    """Whether a component inventory row may carry this ecosystem: a language registry, an OS distribution key
    (`is_os_ecosystem`), or `jdk` / `os`."""
    name = canonical_ecosystem(value)
    if not name:
        return False
    return name in LANGUAGE_ECOSYSTEMS or name in (JDK, OS) or is_os_ecosystem(name)
