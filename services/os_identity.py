"""ADV-23: the operating system an OS-package finding came from, and the distribution's own fix status.

Two facts a scanner states about an OS package and that used to be dropped at import:

* the distribution and its release (Trivy `Metadata.OS` {Family, Name}, else the target text
  `image:tag (debian 12.4)`; Grype `distro`; GitLab Container Scanning `operating_system`; a PURL's `distro=`
  qualifier). Stored on the finding as `os_family` / `os_release`;
* the distribution's own verdict on the vulnerability (Trivy's per-vulnerability `Status`; Grype's `fix.state`
  mapped onto the same words). Stored as `vendor_fix_status`.

Nothing here decides anything: the advisory judge reads the OS to say "no advisory source for this ecosystem"
(`advisory_ecosystems.os_ecosystem`), and the finding page shows the three values. The status does not change the
score (ADV-23 K6). Pure functions, no database and no network, so the parsers, migration 197 and the resolver share
them.
"""
import re

#: Trivy's vulnerability `Status` words (trivy-db `types.Status`, written lowercase in the JSON report; checked against
#: DefectDojo's `all_statuses.json`, `tests/fixtures/parsers/Trivy Scan/real-defectdojo-all-statuses.json`). A word
#: outside this list is not stored.
VENDOR_FIX_STATUSES = (
    'unknown', 'not_affected', 'affected', 'fixed', 'under_investigation', 'will_not_fix', 'fix_deferred',
    'end_of_life',
)

#: ADV-23b: the findings-list filter `vendor_status=`, the stored words grouped as people ask for them. One group is
#: one filter value (the reader, `routes.dashboard.read_finding_filters`, and `FindingsService` both read this).
#: `affected` and `under_investigation` are one answer ("no fix yet"). `not_stated` is every finding the
#: distribution said nothing about: no value at all (a library, a report without a status) and the word `unknown`.
#: Every word of `VENDOR_FIX_STATUSES` is in exactly one group; a test holds that.
VENDOR_STATUS_GROUPS = {
    'will_not_fix': ('will_not_fix',),
    'fix_deferred': ('fix_deferred',),
    'end_of_life': ('end_of_life',),
    'not_affected': ('not_affected',),
    'affected': ('affected', 'under_investigation'),
    'fixed': ('fixed',),
    'not_stated': ('unknown',),
}
#: The group that also matches a NULL (or empty) column.
VENDOR_STATUS_UNSTATED_GROUP = 'not_stated'

#: Grype `vulnerability.fix.state` -> the same words. Grype's four states; `not-fixed` is "affected, no fix yet".
GRYPE_FIX_STATES = {
    'fixed': 'fixed',
    'not-fixed': 'affected',
    'wont-fix': 'will_not_fix',
    'unknown': 'unknown',
}

#: Other spellings of a family -> the name Trivy writes in `Metadata.OS.Family` (pkg/fanal/types/const.go). Trivy's
#: own old names (its `OSTypeAliases`), the `/etc/os-release` IDs Grype and Syft write, and PURL namespaces.
_FAMILY_ALIASES = {
    'debian gnu/linux': 'debian',
    'amazon linux': 'amazon', 'amzn': 'amazon', 'amazonlinux': 'amazon',
    'opensuse.leap': 'opensuse-leap', 'opensuse.tumbleweed': 'opensuse-tumbleweed',
    'suse linux enterprise server': 'sles', 'suse linux enterprise micro': 'slem',
    'rhel': 'redhat', 'red hat': 'redhat',
    'ol': 'oracle', 'oraclelinux': 'oracle',
    'almalinux': 'alma',
    'rocky linux': 'rocky',
    'mariner': 'cbl-mariner',
}

#: The `Type` of a Trivy OS result is the family of the operating system Trivy found: Trivy's `OSTypes`
#: (pkg/fanal/types/const.go, read 2026-10-01) without `activestate`, whose packages are all language packages
#: (`OSType.HasOSPackages()` is false for it), and with the old family names its `OSTypeAliases` maps to the current
#: ones: `opensuse.leap`, `opensuse.tumbleweed`, `suse linux enterprise micro` and `server`, `amazon linux` and
#: `debian gnu/linux`. No language type is in it (`LangType`s are disjoint from these names). The Trivy parser reads a
#: result's `Type` against it, and `is_os_package_finding` reads a stored finding's target against it (ADV-23-F2).
TRIVY_OS_FAMILIES = frozenset({
    'alma', 'alpine', 'amazon', 'azurelinux', 'bottlerocket', 'cbl-mariner', 'centos', 'centos-stream', 'chainguard',
    'coreos', 'debian', 'echo', 'fedora', 'minimos', 'opensuse', 'opensuse-leap', 'opensuse-tumbleweed', 'oracle',
    'photon', 'redhat', 'rocky', 'slem', 'sles', 'ubuntu', 'wolfi',
    'opensuse.leap', 'opensuse.tumbleweed', 'suse linux enterprise micro', 'suse linux enterprise server',
    'amazon linux', 'debian gnu/linux',
})

_FAMILY_RE = re.compile(r'^[a-z][a-z0-9.+_ -]{0,39}$')
_MAX_RELEASE = 60

#: A Trivy OS result's target: `<image or path> (<family> <release>)`, the release possibly with its own parenthesis
#: (`app (amazon 2 (Karoo))`). The shape `findings_service._OS_TARGET_RE` reads, with the two parts captured. Built
#: from parts that cannot overlap, so a target a report makes up cannot make it slow.
_TARGET_OS_RE = re.compile(r'\(([a-z][\w.+-]*) ([^()]*(?:\([^()]*\))?)\)\s*$', re.IGNORECASE)

#: The line a `trivy k8s` finding's description carries for its result's target (PARSE-12,
#: `trivy._K8sResource.dress`): `Scanned target (type: debian): image (debian 10.4).`
_SCANNED_TARGET_RE = re.compile(r'^Scanned target(?: \(type: [^)\n]*\))?: (.+?)\.?\s*$', re.MULTILINE)

#: GitLab Container Scanning's context line (`parsers/gitlab.py`): `Operating system: debian 12.1` (or `debian:12`).
_OPERATING_SYSTEM_RE = re.compile(r'^Operating system: ([a-z][\w.+-]*)[ :]+(\S[^\n]*?)\s*$',
                                  re.MULTILINE | re.IGNORECASE)

_PURL_DISTRO_RE = re.compile(r'[?&]distro=([^&#]+)')


def normalize_family(value):
    """The family name Trivy uses (`debian`, `alpine`, `redhat`, ...), lowercase; None when empty or not a name."""
    if not isinstance(value, str):
        return None
    name = value.strip().lower()
    name = _FAMILY_ALIASES.get(name, name)
    if not name or not _FAMILY_RE.match(name):
        return None
    return name


def normalize_release(value):
    """The release as the scanner wrote it, trimmed (`12.4`, `3.19.1`, `2 (Karoo)`); None when empty."""
    if value is None or isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    text = str(value).strip()
    return text[:_MAX_RELEASE] or None


def normalize_vendor_status(value):
    """A Trivy `Status` word, lowercase, or None when absent or not one of `VENDOR_FIX_STATUSES`."""
    if not isinstance(value, str):
        return None
    word = value.strip().lower()
    return word if word in VENDOR_FIX_STATUSES else None


def grype_vendor_status(fix_state):
    """Grype's `fix.state`, in `VENDOR_FIX_STATUSES` words, or None."""
    if not isinstance(fix_state, str):
        return None
    return GRYPE_FIX_STATES.get(fix_state.strip().lower())


def os_from_target(target):
    """(family, release) from a Trivy OS target `image:tag (debian 12.4)`, or (None, None)."""
    if not isinstance(target, str):
        return None, None
    match = _TARGET_OS_RE.search(target.strip())
    if not match:
        return None, None
    family = normalize_family(match.group(1))
    return (family, normalize_release(match.group(2))) if family else (None, None)


def os_from_description(description):
    """(family, release) from the context lines a parser wrote into a finding's description, or (None, None).

    The `trivy k8s` line `Scanned target (type: debian): image (debian 10.4).` and GitLab Container Scanning's
    `Operating system: debian 12.1`.
    """
    if not isinstance(description, str) or not description:
        return None, None
    for match in _SCANNED_TARGET_RE.finditer(description):
        family, release = os_from_target(match.group(1))
        if family:
            return family, release
    match = _OPERATING_SYSTEM_RE.search(description)
    if match:
        family = normalize_family(match.group(1))
        if family:
            return family, normalize_release(match.group(2))
    return None, None


def os_from_purl(purl):
    """(family, release) from a PURL's `distro=` qualifier (`pkg:deb/debian/apt@2.6.1?distro=debian-12.7`).

    The qualifier is `<family>-<release>`; the family may hold a hyphen itself (`opensuse-leap-15.4`), so it splits
    at the last hyphen followed by a digit. Without a qualifier the PURL's namespace names the family (`pkg:deb/ubuntu/
    ...`), with no release. (None, None) when neither is there.
    """
    if not isinstance(purl, str) or not purl.startswith('pkg:'):
        return None, None
    match = _PURL_DISTRO_RE.search(purl)
    if match:
        from urllib.parse import unquote
        value = unquote(match.group(1)).strip()
        split = re.match(r'^(.+?)-(\d[^\s]*)$', value)
        if split:
            family = normalize_family(split.group(1))
            if family:
                return family, normalize_release(split.group(2))
        family = normalize_family(value)
        if family:
            return family, None
    body = purl[4:].lstrip('/').split('?', 1)[0].split('#', 1)[0]
    parts = body.split('/')
    if len(parts) >= 3:
        family = normalize_family(parts[1])
        if family:
            return family, None
    return None, None


def finding_os(finding):
    """(family, release) of an OS-package finding: its stored columns, else what its own text says.

    The columns are filled at import (and by migration 197 for older rows). The text is read for a finding a pod of
    the previous release wrote during the rolling update: the Trivy target in `file_path`, then the description's
    context lines. A release without a family is not used.
    """
    family = normalize_family(getattr(finding, 'os_family', None))
    if family:
        return family, normalize_release(getattr(finding, 'os_release', None))
    family, release = os_from_target(getattr(finding, 'file_path', None))
    if family:
        return family, release
    return os_from_description(getattr(finding, 'description', None))


def is_os_package_finding(finding):
    """Whether this finding is a package an OS package manager installed.

    A parser says so with the `os-package` tag. ADV-23-F2: a Trivy finding stored before the parser learned that tag
    (committed 2026-09-02) carries `sca` alone and is a library to the tag, though its target is an OS result's
    (`image:tag (amazon 2023.12.20260727 (Amazon Linux))`). A reimport of its report adds the tag; one that is never
    imported again keeps `sca` for good, and the judge called it `insufficient_identity`. So a finding tagged `trivy`
    and `sca` whose `file_path` ends in `(<family> <release>)` of a family Trivy scans as an OS
    (`TRIVY_OS_FAMILIES`) is read as one too. This is the stored-finding counterpart of the classifier's
    `findings_service._OS_TARGET_RE` rule, and it is narrower: Trivy only, `sca` (a licence, secret or
    misconfiguration finding on the same target does not carry it), and a known OS family, never any word.
    """
    tags = getattr(finding, 'tags', None) or []
    if 'os-package' in tags:
        return True
    if 'trivy' in tags and 'sca' in tags:
        family, _release = os_from_target(getattr(finding, 'file_path', None))
        return family in TRIVY_OS_FAMILIES
    return False
