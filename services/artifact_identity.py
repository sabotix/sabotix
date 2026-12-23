"""ADV-28 part 1: the artifact a Maven finding's `file_path` names, beside the name its scanner gave it.

Dependency-Check gives every jar of one group and version the name of the first artifact it matched there
(production, 2026-10-14: `spring-webmvc-7.0.7.jar` reported as `spring-core`, `netty-codec-dns-4.1.132.Final.jar` as
`netty-transport`). The scanner's name is then not the artifact that was scanned. This module reads the file name the
finding carries and says which coordinate the scanned file is:

- only Maven, and only a `.jar`, `.war`, `.ear` or `.aar` whose name `split_archive_name` splits without doubt (the
  parsers' shared rule; an ambiguous name gives no identity);
- the groupId is not in a jar's name. It is the scanner's own groupId: Dependency-Check collapses jars of one group
  and version, so the file is taken to be in the group the finding names. No group, no identity;
- the artifact ids are compared whole (case-insensitive), never by prefix: `netty-codec` is not `netty-codec-dns`.
  A different version counts as a difference too, except a classifier after the scanner's version
  (`netty-transport-native-epoll-4.1.100.Final-linux-x86_64.jar` is `4.1.100.Final`).

Nothing here reads the database or the network. Binding decision (ADV-28, 2026-10-14): the artifact in `file_path` beats
the scanner's name; the scanner's name is used only when the file name gives no identity.
"""
from services.parsers.base import same_release, scanned_file_name

#: The evidence's `source` for an identity read from the file name.
SOURCE_FILE_PATH = 'file_path'
ARCHIVE_SUFFIXES = ('.jar', '.war', '.ear', '.aar')

# `scanned_file_name` and `same_release` are the parsers' shared rule (ADV-28-F1): the Dependency-Check parser renames
# a collapsed jar with them, so a stored row and a new import read the same file the same way.


def artifact_identity(finding):
    """The scanned file's Maven identity, or None when there is none to read (not Maven, not an archive, an ambiguous
    file name, no groupId, a shaded component).

    Returns {'ecosystem': 'maven', 'package': 'group:artifact', 'version', 'scanner_package', 'scanner_version',
    'file', 'differs', 'source': 'file_path'}. `differs` is whether the file is another artifact (or version) than the
    one the scanner named.
    """
    from services.advisory_ecosystems import canonical_ecosystem
    from services.no_fix_auto_ra_service import resolve_ecosystem_and_package
    from services.parsers.base import split_archive_name
    file_name = scanned_file_name(getattr(finding, 'file_path', None))
    if not file_name.lower().endswith(ARCHIVE_SUFFIXES):
        return None
    if '(shaded' in (getattr(finding, 'component_name', None) or '').lower():
        # A shaded component lives inside the file by design: the file is not the component.
        return None
    ecosystem, package, override = resolve_ecosystem_and_package(finding)
    if canonical_ecosystem(ecosystem) != 'maven' or not package:
        return None
    parts = package.split(':')
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        return None
    group, scanner_artifact = parts[0].strip(), parts[1].strip()
    artifact, version = split_archive_name(file_name)
    if not version:
        return None
    scanner_version = (override or getattr(finding, 'component_version', None) or '').strip()
    same_version = same_release(version, scanner_version)
    if same_version:
        # A classifier after the scanner's version is the same release: compare ranges with the version itself.
        version = scanner_version
    differs = artifact.lower() != scanner_artifact.lower() or not same_version
    return {'ecosystem': 'maven', 'package': f'{group}:{artifact}', 'version': version,
            'scanner_package': package, 'scanner_version': scanner_version, 'file': file_name,
            'differs': differs, 'source': SOURCE_FILE_PATH}


def differing_identity(finding):
    """`artifact_identity` when the scanned file is another artifact than the scanner's name, else None."""
    identity = artifact_identity(finding)
    return identity if identity and identity['differs'] else None
