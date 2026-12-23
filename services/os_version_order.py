"""Version order of operating-system packages and JDK installs (INV-06 K3). Pure functions, no I/O.

`no_fix_outcome.compare_versions` reads the OS and `jdk` ecosystems through `compare_for_ecosystem`. Every comparator
answers -1, 0 or 1, or None when the text is not a version of its scheme: None is "cannot say", never "equal". The
upgrade plan never reaches this module: `fix_version_source.order(os_package=True)` says equal-or-unknown only
(owner rule: an OS package's remedy is the distribution's rebuild, not a version pick).

Sources:
- rpm: `rpmvercmp` in rpm `rpmio/rpmvercmp.c` (segments, `~` lowest, `^` after the end of a string), and
  `rpmdsCompareIndex` for a range side that has no epoch (0) or no release (the release is not compared).
- dpkg: Debian Policy 5.6.12, `deb-version(7)` and `verrevcmp`/`order` in dpkg `lib/dpkg/version.c`.
- JDK: JEP 223 (`$VNUM(-$PRE)?(+$BUILD)?`, trailing zeros insignificant, a pre-release before its release) and
  `java.lang.Runtime.Version.compareTo`; the legacy `8u504` and `1.8.0_504` read as `8.0.504`.
- apk: apk-tools ordering is a separate follow-up (K3); apk is exact-match only, so it is never comparable here.
"""
import re

RPM, DPKG, APK, JDK, RELEASE = 'rpm', 'dpkg', 'apk', 'jdk', 'release'

#: The OS family -> package manager table is `advisory_ecosystems.PACKAGE_MANAGER_OF` (one copy, INV-06).
from services.advisory_ecosystems import PACKAGE_MANAGER_OF  # noqa: E402

_DIGITS = re.compile(r'[0-9]+')
_RPM_TEXT = re.compile(r'[A-Za-z0-9._+~^:-]+')
_DPKG_UPSTREAM = re.compile(r'[A-Za-z0-9.+~-]+')
_DPKG_REVISION = re.compile(r'[A-Za-z0-9.+~]*')
_RELEASE_TEXT = re.compile(r'v?\d+(?:\.\d+)*')


def _sign(value):
    return (value > 0) - (value < 0)


def _digit(c):
    return '0' <= c <= '9'


def _alpha(c):
    return c.isascii() and c.isalpha()


def _alnum(c):
    return c.isascii() and c.isalnum()


def _split_epoch(text):
    """(epoch int, rest), or None when a `:` follows something that is not a number."""
    if ':' not in text:
        return 0, text
    epoch, rest = text.split(':', 1)
    return (int(epoch), rest) if _DIGITS.fullmatch(epoch) else None


def rpmvercmp(a, b):
    """rpm's `rpmvercmp` for one version or release string: -1, 0 or 1."""
    if a == b:
        return 0
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while i < la and not _alnum(a[i]) and a[i] not in '~^':
            i += 1
        while j < lb and not _alnum(b[j]) and b[j] not in '~^':
            j += 1
        ca = a[i] if i < la else ''
        cb = b[j] if j < lb else ''
        if ca == '~' or cb == '~':
            if ca != '~':
                return 1
            if cb != '~':
                return -1
            i, j = i + 1, j + 1
            continue
        if ca == '^' or cb == '^':
            if not ca:
                return -1
            if not cb:
                return 1
            if ca != '^':
                return 1
            if cb != '^':
                return -1
            i, j = i + 1, j + 1
            continue
        if not (ca and cb):
            break
        si, sj = i, j
        numeric = _digit(ca)
        kind = _digit if numeric else _alpha
        while i < la and kind(a[i]):
            i += 1
        while j < lb and kind(b[j]):
            j += 1
        if j == sj:
            return 1 if numeric else -1
        left, right = a[si:i], b[sj:j]
        if numeric:
            left, right = left.lstrip('0'), right.lstrip('0')
            if len(left) != len(right):
                return 1 if len(left) > len(right) else -1
        if left != right:
            return -1 if left < right else 1
    if i >= la and j >= lb:
        return 0
    return 1 if i < la else -1


def _rpm_evr(text):
    """(epoch, version, release) of `[epoch:]version[-release]`, or None. A missing release is ''."""
    text = (text or '').strip()
    if not text or not _RPM_TEXT.fullmatch(text):
        return None
    parts = _split_epoch(text)
    if parts is None:
        return None
    epoch, rest = parts
    version, _, release = rest.rpartition('-') if '-' in rest else (rest, '', '')
    return (epoch, version, release) if version else None


def rpm_compare(left, right):
    """rpm EVR order: epoch (a missing one is 0), then version, then release; the release is not compared when either
    side has none (a range bound written `< 2.34`). None when either text is not an EVR."""
    a, b = _rpm_evr(left), _rpm_evr(right)
    if a is None or b is None:
        return None
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    result = rpmvercmp(a[1], b[1])
    if result == 0 and a[2] and b[2]:
        result = rpmvercmp(a[2], b[2])
    return result


def _dpkg_order(c):
    if c == '~':
        return -1
    if c == '' or _digit(c):
        return 0
    return ord(c) if _alpha(c) else ord(c) + 256


def _verrevcmp(a, b):
    """dpkg's `verrevcmp`: non-digit runs by `_dpkg_order`, digit runs by value."""
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        while (i < la and not _digit(a[i])) or (j < lb and not _digit(b[j])):
            ac = _dpkg_order(a[i] if i < la else '')
            bc = _dpkg_order(b[j] if j < lb else '')
            if ac != bc:
                return -1 if ac < bc else 1
            i, j = i + 1, j + 1
        while i < la and a[i] == '0':
            i += 1
        while j < lb and b[j] == '0':
            j += 1
        first = 0
        while i < la and j < lb and _digit(a[i]) and _digit(b[j]):
            first = first or ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if i < la and _digit(a[i]):
            return 1
        if j < lb and _digit(b[j]):
            return -1
        if first:
            return _sign(first)
    return 0


def _dpkg_parts(text):
    """(epoch, upstream, revision) of `[epoch:]upstream[-revision]`, or None. A missing revision is ''."""
    text = (text or '').strip()
    parts = _split_epoch(text) if text else None
    if parts is None:
        return None
    epoch, rest = parts
    upstream, _, revision = rest.rpartition('-') if '-' in rest else (rest, '', '')
    if not _DPKG_UPSTREAM.fullmatch(upstream) or not _DPKG_REVISION.fullmatch(revision):
        return None
    return epoch, upstream, revision


def dpkg_compare(left, right):
    """dpkg version order: epoch, upstream, then Debian revision; `~` sorts before everything, even the end of the
    string, and letters before other characters. None when either text is not a Debian version."""
    a, b = _dpkg_parts(left), _dpkg_parts(right)
    if a is None or b is None:
        return None
    if a[0] != b[0]:
        return -1 if a[0] < b[0] else 1
    return _verrevcmp(a[1], b[1]) or _verrevcmp(a[2], b[2])


_JEP = re.compile(r'(\d+(?:\.\d+)*)(?:-([0-9A-Za-z]+))?(?:\+(\d+))?(?:-[-0-9A-Za-z.]+)?')
_LEGACY_U = re.compile(r'(\d+)u(\d+)(?:-?b(\d+))?')
_LEGACY_1X = re.compile(r'1\.([1-8])\.(\d+)(?:_(\d+))?(?:[-.]b(\d+))?')


def _jdk_key(text):
    """The sort key of a JDK version, or None: VNUM without trailing zeros, the pre-release (a release outranks its
    pre-release; a number before a word), the build number (an absent one is lowest)."""
    text = (text or '').strip()
    pre = None
    if match := _LEGACY_U.fullmatch(text):
        vnum, build = (int(match[1]), 0, int(match[2])), match[3]
    elif match := _LEGACY_1X.fullmatch(text):
        vnum, build = (int(match[1]), int(match[2]), int(match[3] or 0)), match[4]
    elif match := _JEP.fullmatch(text):
        vnum, pre, build = tuple(int(n) for n in match[1].split('.')), match[2], match[3]
    else:
        return None
    while len(vnum) > 1 and vnum[-1] == 0:
        vnum = vnum[:-1]
    if pre is None:
        pre_key = (1,)
    else:
        pre_key = (0, 0, int(pre), '') if pre.isdigit() else (0, 1, 0, pre)
    return vnum, pre_key, int(build) if build is not None else -1


def jdk_compare(left, right):
    """JEP 223 order (`21.0.12.1` < `21.0.12.1+13` < `21.0.13`; `21.0.4` == `21.0.4.0`); the legacy `8u504` and
    `1.8.0_504` are `8.0.504`. None when either text is not a JDK version."""
    a, b = _jdk_key(left), _jdk_key(right)
    if a is None or b is None:
        return None
    return 0 if a == b else (-1 if a < b else 1)


def release_compare(left, right):
    """A distribution release (`22.04`, `9.3`, `2023`) as dotted numbers; None when either is not one."""
    numbers = []
    for text in (left, right):
        text = (text or '').strip()
        if not _RELEASE_TEXT.fullmatch(text):
            return None
        parts = [int(n) for n in text.lstrip('v').split('.')]
        while len(parts) > 1 and parts[-1] == 0:
            parts.pop()
        numbers.append(parts)
    return 0 if numbers[0] == numbers[1] else (-1 if numbers[0] < numbers[1] else 1)


_COMPARATORS = {RPM: rpm_compare, DPKG: dpkg_compare, JDK: jdk_compare, RELEASE: release_compare}


def compare(left, right, scheme, right_scheme=None):
    """-1, 0, 1 for two versions of one scheme (`rpm`, `dpkg`, `jdk`, `release`). None for apk (exact only), an
    unknown scheme, two different schemes (`right_scheme` given and unlike `scheme`) and unreadable text."""
    if right_scheme is not None and right_scheme != scheme:
        return None
    comparator = _COMPARATORS.get(scheme)
    return comparator(left, right) if comparator else None


def scheme_of_ecosystem(ecosystem):
    """The version scheme of an ecosystem key: `jdk`, `release` (the `os` row, a distribution's own release), a package
    manager by the distribution's family (`amazon:2023` -> `rpm`, `debian:12` -> `dpkg`, `alpine:v3.19` -> `apk`),
    else None."""
    name = (ecosystem or '').strip().lower()
    if name == JDK:
        return JDK
    if name == 'os':
        return RELEASE
    return PACKAGE_MANAGER_OF.get(name.split(':', 1)[0])


def is_ordered_ecosystem(ecosystem):
    """Whether `compare_versions` hands this ecosystem to `compare_for_ecosystem` (every OS family, `jdk`, `os`)."""
    name = (ecosystem or '').strip().lower()
    return name in (JDK, 'os') or name.split(':', 1)[0] in PACKAGE_MANAGER_OF


def compare_for_ecosystem(left, right, ecosystem):
    """`compare` by the scheme of `ecosystem`; None when that is apk or has no known order."""
    return compare(left, right, scheme_of_ecosystem(ecosystem))
