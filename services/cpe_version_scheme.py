"""CPE-02 part 6: the version scheme classifier behind signal S4 (`scheme_incomparable`).

Plan: internal plan CPE-02, §3 ("Sürüm şeması sınıflayıcısı"). A CVE whose NVD product
versions by date (`2021.02.22.00`, `RELEASE.2021-03-17T02-33-02Z`) while the package versions by small numbers
(`0.9.3`, `7.2.20`), or the other way round, is about something else: Dependency-Check's "0.9.3 < 2021.02.22.00" is
a comparison across two numbering schemes. Pure functions; nothing here reads a name.

Classes:
- `small_major`: the leading number is below 1000 (`0.9.3`, `5.3.9.RELEASE`, `r09` after its prefix);
- `year_major`: after at most one alphabetic prefix (`release.`, `v`), the leading four digits are a year 1990-2100
  (`2021.02.22.00`, `2022.9.24`, `2021-03-17t02-33-02z`);
- `compact_date`: 8, 12 or 14 leading digits that read as YYYYMMDD[hhmm[ss]] (`20231013`);
- `go_pseudo`: a Go pseudo-version (`v0.0.0-20210317020000-0123456789ab`), dated by its timestamp;
- `unknown`: anything else. An unknown on either side drops S4.

Release qualifiers (`release_base`, plan §3 "Sürüm hizalaması"): NVD writes a fix version as `4.3.18` where Maven
publishes `4.3.18.RELEASE` (Spring), `5.4.24.Final` (Hibernate, Netty, Undertow) or `5.1.0.GA` (JBoss). Maven's own
order reads `ga`, `final` and `release` as the plain release (`RELEASE_QUALIFIERS`, the same three as
`advisory_content_service._MAVEN_QUALIFIERS`); nothing else is stripped. A pre-release (`RC1`, `M2`, `alpha`, `beta`,
`SNAPSHOT`), a service pack (`SP1`, a later release) and a build stamp (Jetty's `.v20210516`) keep their text.
"""
import re
from datetime import datetime

SMALL_MAJOR = 'small_major'
YEAR_MAJOR = 'year_major'
COMPACT_DATE = 'compact_date'
GO_PSEUDO = 'go_pseudo'
UNKNOWN = 'unknown'
#: The classes that number by date.
DATED = frozenset({YEAR_MAJOR, COMPACT_DATE, GO_PSEUDO})

_GO_PSEUDO = re.compile(r'^v\d+\.\d+\.\d+-(?:[0-9A-Za-z.]*\.)?(\d{14})-[0-9a-f]{12}$')
_PREFIX = re.compile(r'^([A-Za-z]+)[._-]?(?=\d)')
_LEADING_DIGITS = re.compile(r'^(\d+)')
_YEARS = (1990, 2100)
#: The qualifiers Maven's ComparableVersion orders equal to the plain release ("" = "ga" = "final" = "release").
RELEASE_QUALIFIERS = ('release', 'final', 'ga')
_RELEASE_SUFFIX = re.compile(r'^(?P<base>.*\d)[.-](?P<qualifier>' + '|'.join(RELEASE_QUALIFIERS) + r')$',
                             re.IGNORECASE)


def _is_date(digits):
    formats = {8: '%Y%m%d', 12: '%Y%m%d%H%M', 14: '%Y%m%d%H%M%S'}
    try:
        moment = datetime.strptime(digits, formats[len(digits)])
    except (KeyError, ValueError):
        return False
    return _YEARS[0] <= moment.year <= _YEARS[1]


def classify(version):
    """The scheme of one version string (see the module docstring)."""
    text = (version or '').strip()
    if not text:
        return UNKNOWN
    match = _GO_PSEUDO.match(text)
    if match and _is_date(match.group(1)):
        return GO_PSEUDO
    prefix = _PREFIX.match(text)
    if prefix:
        text = text[prefix.end():]
    match = _LEADING_DIGITS.match(text)
    if not match:
        return UNKNOWN
    digits = match.group(1)
    if len(digits) in (8, 12, 14) and _is_date(digits):
        return COMPACT_DATE
    if len(digits) == 4 and _YEARS[0] <= int(digits) <= _YEARS[1]:
        return YEAR_MAJOR
    if int(digits) < 1000:
        return SMALL_MAJOR
    return UNKNOWN


def scheme_incomparable(boundary_versions, package_versions):
    """S4: True when every one of the product's bounds numbers by date and none of the package's published versions
    does, or the other way round; False when they share a kind; None when either side is empty or any version is
    `unknown` (no answer, never a signal)."""
    bounds = [classify(v) for v in boundary_versions or ()]
    package = [classify(v) for v in package_versions or ()]
    if not bounds or not package or UNKNOWN in bounds or UNKNOWN in package:
        return None
    bounds_dated = [c in DATED for c in bounds]
    package_dated = [c in DATED for c in package]
    if all(bounds_dated) and not any(package_dated):
        return True
    if not any(bounds_dated) and all(package_dated):
        return True
    return False


def release_base(version):
    """(base, qualifier): the version without one trailing release qualifier (`.RELEASE`, `-RELEASE`, `.Final`,
    `.GA`, …, any case), the base lower-cased so that NVD's lower-case CPE text compares; qualifier as written, or
    None when there is none. `4.3.18.RELEASE` -> ('4.3.18', 'RELEASE'); `4.3.18` -> ('4.3.18', None);
    `9.4.41.v20210516` -> ('9.4.41.v20210516', None). Only the end is stripped, once: `1.0.RELEASE-SNAPSHOT` keeps
    its text."""
    text = (version or '').strip()
    match = _RELEASE_SUFFIX.match(text)
    if match:
        return match.group('base').lower(), match.group('qualifier')
    return text.lower(), None
