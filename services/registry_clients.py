"""
Registry version-check clients for public and standards-compatible private
PyPI, npm, Maven, and NuGet repositories.

Pure HTTP clients — no database, no Flask dependency.  Each function answers
the question "is there a version newer than `current_version` in the upstream
registry?" and returns a RegistryCheckResult.  Errors are caught and returned
as ok=False; no exception ever propagates to the caller.

A failure's text is ours, never the exception's (SEC-07 e): `requests` puts the
full URL in its messages, and a private registry URL may carry credentials. Each
failure is mapped to a fixed message that still says what went wrong (timeout,
DNS, connection refused, TLS, HTTP status, unreadable response); the exception
itself is logged with a correlation ID that the result carries.
"""

import logging
import re
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from pathlib import PurePosixPath

import defusedxml.ElementTree as ET
import requests
import requests as _requests
from packaging.utils import parse_sdist_filename, parse_wheel_filename
from packaging.version import InvalidVersion, Version
from urllib.parse import quote, unquote, urljoin, urlparse

logger = logging.getLogger(__name__)


@dataclass
class RegistryCheckResult:
    ok: bool
    latest_version: str | None
    error: str | None = None
    error_code: str | None = None
    registry_profile_id: int | None = None
    registry_name: str | None = None
    #: Set when the check failed on an exception: the log line with the full
    #: exception carries the same ID (SEC-07 e).
    correlation_id: str | None = None
    #: INT-09 part 3: set only by the intel feed's version table (`services/feed_version_source.py`): where the list
    #: came from (`feed:<sequence>`) and when the feed read the registry (naive UTC, as the table stores it).
    #: The classifier judges that age; a result read from a registry carries neither.
    source: str | None = None
    fetched_at: datetime | None = None


# ---------------------------------------------------------------------------
# Failures (SEC-07 e): fixed messages, the exception only in the log
# ---------------------------------------------------------------------------

def _exception_chain(exc):
    """`exc` and everything it wraps: causes, contexts, urllib3's `reason`, exception args."""
    seen, pending = set(), [exc]
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen or not isinstance(current, BaseException):
            continue
        seen.add(id(current))
        yield current
        pending.extend([getattr(current, 'reason', None), current.__cause__, current.__context__])
        pending.extend(arg for arg in getattr(current, 'args', ()) if isinstance(arg, BaseException))


def _name_resolution_failed(exc) -> bool:
    return any(isinstance(item, socket.gaierror) or type(item).__name__ == 'NameResolutionError'
               for item in _exception_chain(exc))


def _http_failure(status_code: int, registry_label: str) -> tuple[str, str]:
    if status_code == 429:
        # NOFIX-BOUNDS-01: "slow down" is not a fault of the package or of the registry's data. Its own code, so the
        # nightly sweep reads it as a transient failure (retried tomorrow, counted by the failure breaker).
        return 'rate_limited', f"{registry_label} asked us to slow down (HTTP 429)."
    if status_code in (401, 403):
        return 'auth', f"{registry_label} rejected the credentials (HTTP {status_code})."
    if status_code == 404:
        return 'not_found', f"Package or path not found in {registry_label} (HTTP 404)."
    if status_code >= 500:
        return 'http_error', f"{registry_label} had a server error (HTTP {status_code})."
    return 'http_error', f"{registry_label} returned HTTP {status_code}."


def _describe_failure(exc, registry_label: str) -> tuple[str, str]:
    """(error_code, message) for an exception raised while checking a registry. Never the exception's text."""
    if isinstance(exc, RateLimited):
        return 'rate_limited', f"{registry_label} asked us to slow down (HTTP 429); not asked again yet."
    if isinstance(exc, requests.exceptions.Timeout):
        return 'timeout', f"{registry_label} did not answer in time (timeout)."
    if isinstance(exc, requests.exceptions.SSLError):
        return 'tls', f"TLS certificate verification failed for {registry_label}."
    if isinstance(exc, requests.exceptions.ConnectionError):
        if _name_resolution_failed(exc):
            return 'dns', f"The {registry_label} host name could not be resolved (DNS)."
        return 'connection', f"Could not connect to {registry_label}: connection refused or host unreachable."
    response = getattr(exc, 'response', None)
    if isinstance(exc, requests.exceptions.HTTPError) and response is not None:
        return _http_failure(response.status_code, registry_label)
    # Before RequestException: `response.json()` raises requests' JSONDecodeError, which is both.
    if isinstance(exc, requests.exceptions.InvalidJSONError):
        return 'invalid_metadata', f"{registry_label} returned a response that could not be read."
    if isinstance(exc, requests.RequestException):
        return 'network', f"The request to {registry_label} failed."
    if isinstance(exc, (ValueError, KeyError, TypeError, AttributeError, ET.ParseError)):
        return 'invalid_metadata', f"{registry_label} returned a response that could not be read."
    return 'unexpected', f"Unexpected error while checking {registry_label}."


def _failure(exc, registry_label: str, subject: str) -> RegistryCheckResult:
    """A failed result for `exc`: a fixed message for the caller, the full exception in the log under an ID."""
    code, message = _describe_failure(exc, registry_label)
    correlation_id = uuid.uuid4().hex[:12]
    logger.warning('%s check failed for %s [ref %s, %s]: %r', registry_label, subject, correlation_id, code, exc)
    return RegistryCheckResult(ok=False, latest_version=None, error=message, error_code=code,
                               correlation_id=correlation_id)


def failed_check(exc, registry_label: str, subject: str) -> RegistryCheckResult:
    """`_failure` for a caller that catches a registry call's exception itself (the no-fix check does)."""
    return _failure(exc, registry_label, subject)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _pep503_normalize(name: str) -> str:
    """PEP 503 — normalize a Python package name for PyPI JSON API lookups.

    PEP 508 extras are dropped first: `googleapis-common-protos[grpc]` is the project `googleapis-common-protos`
    (`advisory_ecosystems.without_extras`); a URL with the extras would be a 404 read as "not published".
    """
    from services.advisory_ecosystems import without_extras
    return re.sub(r'[-_.]+', '-', without_extras(name)).lower()


_SEG_RE = re.compile(r'[.\-+_]+')


def _compare_dotted(a: str, b: str) -> int:
    """Compare two version strings segment-by-segment.

    Returns:
        -1 if a < b, 0 if a == b, 1 if a > b

    First attempts comparison via ``packaging.version.Version``. If either
    version string cannot be parsed as PEP 440 (e.g. Maven qualifiers like
    .Final, .RELEASE), falls back to a segment-by-segment comparator.
    """
    try:
        va, vb = Version(a), Version(b)
        if va > vb:
            return 1
        elif va < vb:
            return -1
        return 0
    except InvalidVersion:
        pass

    def _parse_segs(s: str):
        parts = _SEG_RE.split(s)
        res = []
        for p in parts:
            if not p:
                continue
            if p.isdigit():
                res.append((0, int(p)))
            else:
                res.append((1, p.lower()))
        return res

    sa = _parse_segs(a)
    sb = _parse_segs(b)

    for (ta, va), (tb, vb) in zip(sa, sb):
        if ta != tb:
            # Numeric component sorts higher than non-numeric qualifier
            return 1 if ta < tb else -1
        if va != vb:
            return 1 if va > vb else -1

    if len(sa) != len(sb):
        if len(sa) > len(sb):
            for t, v in sa[len(sb):]:
                if t == 0 and v == 0:
                    continue
                return 1 if t == 0 else -1
            return 0
        else:
            for t, v in sb[len(sa):]:
                if t == 0 and v == 0:
                    continue
                return -1 if t == 0 else 1
            return 0

    return 0


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

_TIMEOUT = 10

# ---------------------------------------------------------------------------
# HTTP 429 (NOFIX-BOUNDS-01): a host that answers "too many requests" is left alone for the time it names
# (`Retry-After` in seconds), at least `_RATE_LIMIT_DEFAULT_SECONDS` and at most `_RATE_LIMIT_MAX_SECONDS`. Until then
# a request to it is not sent: `_get` raises `RateLimited`, which every caller already handles as a failed request
# (a check answers `rate_limited`, a version-exists probe answers None, "unproven"). The nightly sweep's eight threads
# used to keep asking a registry that had said stop. Per process and in memory: a restart forgets it, which costs
# one more 429.
# ---------------------------------------------------------------------------
_RATE_LIMIT_DEFAULT_SECONDS = 60
_RATE_LIMIT_MAX_SECONDS = 15 * 60
_rate_limited_until = {}
_rate_limit_lock = threading.Lock()


class RateLimited(requests.exceptions.RequestException):
    """A request not sent because its host answered HTTP 429 a moment ago."""


def _retry_after_seconds(response) -> int:
    raw = None
    try:
        headers = getattr(response, 'headers', None)
        raw = headers.get('Retry-After') if isinstance(headers, dict) or hasattr(headers, 'get') else None
    except Exception:
        raw = None
    try:
        seconds = int(str(raw).strip()) if isinstance(raw, (str, int)) else _RATE_LIMIT_DEFAULT_SECONDS
    except ValueError:
        seconds = _RATE_LIMIT_DEFAULT_SECONDS  # an HTTP date, or nonsense: the default wait
    return max(_RATE_LIMIT_DEFAULT_SECONDS, min(seconds, _RATE_LIMIT_MAX_SECONDS))


def rate_limited_host(url) -> str | None:
    """The host of `url` when it is still in its 429 wait, else None."""
    host = (urlparse(url).hostname or '').lower()
    with _rate_limit_lock:
        until = _rate_limited_until.get(host)
        if until is None:
            return None
        if time.monotonic() >= until:
            _rate_limited_until.pop(host, None)
            return None
    return host


def reset_rate_limits():
    """Forget every 429 wait (the nightly sweep starts with a clean slate; tests use it too)."""
    with _rate_limit_lock:
        _rate_limited_until.clear()


def _get(url, **kwargs):
    """`requests.get`, except to a host that is in its 429 wait (raises `RateLimited`, nothing is sent); a 429
    answer starts that wait. The response is returned as it came, so each caller reads the status as before."""
    host = rate_limited_host(url)
    if host:
        raise RateLimited(f'{host} is in its HTTP 429 wait')
    response = _requests.get(url, **kwargs)
    if getattr(response, 'status_code', None) == 429:
        wait = _retry_after_seconds(response)
        host = (urlparse(url).hostname or '').lower()
        with _rate_limit_lock:
            _rate_limited_until[host] = time.monotonic() + wait
        logger.warning('%s answered HTTP 429; no request is sent to it for %s s.', host or 'a registry', wait)
    return response


class _RegistryRequests:
    """`requests` as this module uses it: `get` goes through `_get` (the 429 wait), everything else (`exceptions`,
    `RequestException`) is the library's own. Bound to the name `requests` below, so every call site still reads
    `requests.get(...)`: the outbound inventory (services/outbound_registry.py, tests/test_air_01_outbound_drift.py)
    finds each caller by that call, and a test that patches `requests.get` still reaches the library."""

    def get(self, url, **kwargs):
        return _get(url, **kwargs)

    def __getattr__(self, name):
        return getattr(_requests, name)


requests = _RegistryRequests()  # noqa: F811 - deliberately shadows the module import above (see the class)


def check_pypi(package_name: str, current_version: str) -> RegistryCheckResult:
    """Check if a newer version of *package_name* exists on PyPI.

    Uses ``packaging.version.Version`` for comparison, falling back to
    ``_compare_dotted`` if either version string is unparseable.
    """
    normalized = _pep503_normalize(package_name)
    url = f"https://pypi.org/pypi/{normalized}/json"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        latest = data.get("info", {}).get("version")
        if not latest:
            return RegistryCheckResult(ok=False, latest_version=None, error="No version in PyPI response")

        try:
            has_newer = Version(latest) > Version(current_version)
        except InvalidVersion:
            has_newer = _compare_dotted(latest, current_version) > 0

        return RegistryCheckResult(ok=True, latest_version=latest if has_newer else None)

    except Exception as e:
        return _failure(e, 'PyPI', package_name)


def check_npm(package_name: str, current_version: str) -> RegistryCheckResult:
    """Check if a newer version of *package_name* exists on npm.

    Scoped packages (``@scope/name``) require the ``/`` to be percent-encoded
    in the URL path — ``urllib.parse.quote(name, safe='@')`` handles this.
    npm package names are strictly lowercase.
    """
    if not package_name:
        return RegistryCheckResult(ok=False, latest_version=None, error="No package name provided")
    package_name = package_name.lower()
    encoded = quote(package_name, safe='@')
    url = f"https://registry.npmjs.org/{encoded}"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        latest = (data.get("dist-tags") or {}).get("latest")
        if not latest:
            return RegistryCheckResult(ok=False, latest_version=None, error="No dist-tags.latest in npm response")

        has_newer = _compare_dotted(latest, current_version) > 0
        return RegistryCheckResult(ok=True, latest_version=latest if has_newer else None)

    except Exception as e:
        return _failure(e, 'npm', package_name)


def check_maven(group_id: str, artifact_id: str, current_version: str) -> RegistryCheckResult:
    """Check if a newer version of *group_id*:*artifact_id* exists on Maven Central.

    Fetches ``maven-metadata.xml`` from the canonical Maven Central layout
    (no search API rate-limit, provides ``<release>``/``<latest>`` tags directly).
    """
    group_path = group_id.replace('.', '/')
    url = f"https://repo1.maven.org/maven2/{group_path}/{artifact_id}/maven-metadata.xml"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        resp.raise_for_status()
        root = ET.fromstring(resp.content)

        # Prefer <release>, fall back to <latest>
        versioning = root.find("versioning")
        latest = None
        if versioning is not None:
            release_el = versioning.find("release")
            if release_el is not None and release_el.text:
                latest = release_el.text.strip()
            else:
                latest_el = versioning.find("latest")
                if latest_el is not None and latest_el.text:
                    latest = latest_el.text.strip()
            if not latest:
                latest = _latest_version([
                    element.text.strip()
                    for element in versioning.findall('./versions/version')
                    if element.text and element.text.strip()
                ])

        if not latest:
            return RegistryCheckResult(ok=False, latest_version=None, error="No versions in maven-metadata.xml")

        has_newer = _compare_dotted(latest, current_version) > 0
        return RegistryCheckResult(ok=True, latest_version=latest if has_newer else None)

    except Exception as e:
        return _failure(e, 'Maven Central', f"{group_id}:{artifact_id}")


def pypi_version_exists(package_name: str, version: str) -> bool | None:
    """True/False for a definitive answer; None when the registry is unavailable."""
    if not package_name or not version:
        return False
    normalized = _pep503_normalize(package_name)
    url = f"https://pypi.org/pypi/{normalized}/{version}/json"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        if resp.status_code == 200:
            # A yanked release is still served but is not an upgrade target:
            # PyPI serves it so existing pins keep resolving, while telling
            # everyone not to install it. Reporting it as "published" would
            # point a remediation at a release its own maintainer withdrew.
            try:
                if (resp.json().get('info') or {}).get('yanked'):
                    logger.info("PyPI: %s %s exists but is yanked; not an installable target.",
                                package_name, version)
                    return False
            except (ValueError, AttributeError):
                # Present but unreadable metadata: existence is confirmed, the
                # yank status is not. Say so by answering "unknown".
                return None
            return True
        if resp.status_code == 404:
            return False
        return None
    except requests.RequestException as e:
        logger.debug(f"PyPI version exists check failed for {package_name} {version}: {e}")
        return None
    except Exception as e:
        logger.debug(f"PyPI version exists unexpected error for {package_name} {version}: {e}")
        return None


def npm_version_exists(package_name: str, version: str) -> bool | None:
    """True/False for a definitive answer; None when the registry is unavailable."""
    if not package_name or not version:
        return False
    package_name = package_name.lower()
    encoded = quote(package_name, safe='@')
    url = f"https://registry.npmjs.org/{encoded}/{version}"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        if resp.status_code == 200:
            # npm has no yank; what it has is DEPRECATED, which is the same
            # statement in the ecosystem's own vocabulary: the release is still
            # served so existing installs resolve, and the maintainer is telling
            # everyone not to use it. Pointing a remediation at it would send
            # somebody to a version its own author withdrew. (An unpublished
            # version answers 404 above, which is already False.)
            try:
                deprecated = resp.json().get('deprecated')
            except (ValueError, AttributeError):
                # Present but unreadable: existence confirmed, availability not.
                return None
            if deprecated:
                logger.info("npm: %s %s exists but is deprecated (%s); not an "
                            "installable target.", package_name, version, deprecated)
                return False
            return True
        if resp.status_code == 404:
            return False
        return None
    except requests.RequestException as e:
        logger.debug(f"npm version exists check failed for {package_name} {version}: {e}")
        return None
    except Exception as e:
        logger.debug(f"npm version exists unexpected error for {package_name} {version}: {e}")
        return None


def check_nuget(package_name: str, current_version: str) -> RegistryCheckResult:
    """Check if a newer version of *package_name* exists on NuGet."""
    if not package_name:
        return RegistryCheckResult(ok=False, latest_version=None, error="No package name provided")
    url = f"https://api.nuget.org/v3-flatcontainer/{package_name.lower()}/index.json"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        versions = data.get("versions") or []
        if not versions:
            return RegistryCheckResult(ok=False, latest_version=None, error="No versions in NuGet response")

        latest = versions[0]
        for v in versions[1:]:
            if _compare_dotted(v, latest) > 0:
                latest = v

        has_newer = _compare_dotted(latest, current_version) > 0
        return RegistryCheckResult(ok=True, latest_version=latest if has_newer else None)

    except Exception as e:
        return _failure(e, 'NuGet', package_name)


def nuget_version_exists(package_name: str, version: str) -> bool | None:
    """True/False for a definitive answer; None when the registry is unavailable."""
    if not package_name or not version:
        return False
    url = f"https://api.nuget.org/v3-flatcontainer/{package_name.lower()}/index.json"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        if resp.status_code == 404:
            return False
        if resp.status_code != 200:
            return None
        data = resp.json()
        versions = data.get("versions") or []
        if not (version in versions or version.lower() in [v.lower() for v in versions]):
            return False
        # The flat container lists UNLISTED versions too — it is the package
        # content index, not a statement about availability. A version can be
        # present there and hidden from search and from restore-by-range, which
        # is NuGet's equivalent of a yank. `listed` is where that is recorded,
        # and it lives on the registration entry, so ask for it.
        return _nuget_version_is_listed(package_name, version)
    except requests.RequestException as e:
        logger.debug(f"NuGet version exists check failed for {package_name} {version}: {e}")
        return None
    except Exception as e:
        logger.debug(f"NuGet version exists unexpected error for {package_name} {version}: {e}")
        return None


def _nuget_version_is_listed(package_name: str, version: str) -> bool | None:
    """Is this NuGet version listed (installable), unlisted, or unknown?

    Returns None when the registration cannot be read. The caller must treat
    that as unknown — an unreadable listing state is not proof of availability.
    """
    url = (f"https://api.nuget.org/v3/registration5-semver1/"
           f"{package_name.lower()}/{version.lower()}.json")
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        if resp.status_code == 404:
            # Present in the content index but absent from the registration:
            # not something we can call available.
            return False
        if resp.status_code != 200:
            return None
        entry = resp.json() or {}
        catalog = entry.get('catalogEntry')
        if isinstance(catalog, dict) and 'listed' in catalog:
            listed = bool(catalog.get('listed'))
        elif 'listed' in entry:
            listed = bool(entry.get('listed'))
        else:
            # NuGet omits `listed` for older entries that are listed, but we do
            # not get to assume that on a security decision.
            return None
        if not listed:
            logger.info("NuGet: %s %s exists but is unlisted; not an installable target.",
                        package_name, version)
        return listed
    except requests.RequestException as e:
        logger.debug(f"NuGet listing check failed for {package_name} {version}: {e}")
        return None
    except Exception as e:
        logger.debug(f"NuGet listing check unexpected error for {package_name} {version}: {e}")
        return None


def _verify_maven_group_version(group_id: str, artifact_id: str, version: str) -> bool | None:
    """Check if group_id:artifact_id:version actually exists on repo1.maven.org.
    
    Queries canonical Maven Central layout directory path for the given version.
    Returns True for HTTP 200, False for 404, and None when the registry
    cannot provide a definitive answer.
    """
    if not group_id or not artifact_id or not version:
        return False
    group_path = group_id.replace('.', '/')
    # The POM, not the directory. Maven Central has no unlist or yank — a
    # released coordinate is immutable — so availability reduces to "is the
    # artifact actually resolvable". A directory can answer 200 while holding
    # nothing a build could resolve; the POM is what a resolver needs, so its
    # presence is the closest thing this ecosystem offers to a listing check.
    url = (f"https://repo1.maven.org/maven2/{group_path}/{artifact_id}/{version}/"
           f"{artifact_id}-{version}.pom")
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        if resp.status_code == 200:
            return True
        if resp.status_code == 404:
            return False
        return None
    except requests.RequestException as e:
        logger.debug(f"Maven repository verification failed for {group_id}:{artifact_id}:{version}: {e}")
        return None
    except Exception as e:
        logger.debug(f"Maven repository verification unexpected error for {group_id}:{artifact_id}:{version}: {e}")
        return None


def find_maven_group(artifact_id: str, version: str) -> str | None:
    """Search Maven Central by bare artifact-id, then verify each
    candidate group against the authoritative repo1.maven.org
    metadata (not the search index, which is known to lag/miss
    versions). Returns the group ONLY if exactly one candidate's
    exact version is confirmed against the real repository."""
    if not artifact_id or not version:
        return None
    url = f"https://search.maven.org/solrsearch/select?q=a:{artifact_id}&core=gav&rows=20&wt=json"
    try:
        resp = requests.get(url, timeout=_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        docs = data.get("response", {}).get("docs", [])
        if not docs:
            return None

        candidate_groups = {doc.get("g") for doc in docs if doc.get("g")}
        if not candidate_groups:
            return None

        verification = {
            g: _verify_maven_group_version(g, artifact_id, version)
            for g in candidate_groups
        }
        if any(result is None for result in verification.values()):
            return None
        verified_groups = [g for g, found in verification.items() if found]

        if len(verified_groups) == 1:
            return verified_groups[0]
        return None
    except requests.RequestException as e:
        logger.warning(f"Maven group search failed for {artifact_id}:{version}: {e}")
        return None
    except Exception as e:
        logger.warning(f"Maven group search unexpected error for {artifact_id}:{version}: {e}")
        return None


# ---------------------------------------------------------------------------
# Vendor-neutral registry protocol clients
# ---------------------------------------------------------------------------

def _request_kwargs(headers=None, auth=None, verify_tls=True, timeout=_TIMEOUT):
    """`requests` keyword arguments. `verify_tls` is a bool, or since REG-CA-01 the path of a profile's CA bundle file
    (`RegistryTarget.verify`), which `requests` takes as `verify` as it is."""
    return {
        'headers': headers or {},
        'auth': auth,
        'verify': verify_tls if isinstance(verify_tls, str) and verify_tls else bool(verify_tls),
        'timeout': max(1, min(int(timeout or _TIMEOUT), 60)),
    }


def _status_error(response, registry_label: str) -> RegistryCheckResult | None:
    if response.status_code >= 400:
        code, message = _http_failure(response.status_code, registry_label)
        return RegistryCheckResult(ok=False, latest_version=None, error=message, error_code=code)
    return None


def _latest_version(versions: list[str]) -> str | None:
    cleaned = [str(version).strip() for version in versions if str(version).strip()]
    if not cleaned:
        return None
    latest = cleaned[0]
    for candidate in cleaned[1:]:
        if _compare_dotted(candidate, latest) > 0:
            latest = candidate
    return latest


class _SimpleIndexParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.files = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != 'a':
            return
        attributes = dict(attrs)
        if 'data-yanked' in attributes:
            return
        href = attributes.get('href')
        if href:
            self.files.append(href)


def _pypi_versions_from_simple_html(content: str) -> list[str]:
    parser = _SimpleIndexParser()
    parser.feed(content or '')
    versions = []
    for href in parser.files:
        path = urlparse(href.split('#', 1)[0]).path
        filename = unquote(PurePosixPath(path).name)
        if not filename:
            continue
        try:
            if filename.endswith('.whl'):
                _, version, _, _ = parse_wheel_filename(filename)
            else:
                _, version = parse_sdist_filename(filename)
            versions.append(str(version))
        except (InvalidVersion, ValueError):
            continue
    return versions


def check_pypi_simple(
    base_url: str,
    package_name: str,
    current_version: str,
    *,
    headers=None,
    auth=None,
    verify_tls=True,
    timeout=_TIMEOUT,
) -> RegistryCheckResult:
    """Check any PEP 503-compatible index (Nexus, Artifactory, GitLab, etc.)."""
    normalized = _pep503_normalize(package_name)
    url = urljoin(base_url.rstrip('/') + '/', quote(normalized, safe='-') + '/')
    request_headers = {'Accept': 'text/html'}
    request_headers.update(headers or {})
    try:
        response = requests.get(
            url,
            **_request_kwargs(request_headers, auth, verify_tls, timeout),
        )
        error = _status_error(response, 'PyPI registry')
        if error:
            return error
        versions = _pypi_versions_from_simple_html(response.text)
        latest = _latest_version(versions)
        if latest is None:
            return RegistryCheckResult(False, None, 'No package versions in PyPI Simple response', 'invalid_metadata')
        return RegistryCheckResult(True, latest if _compare_dotted(latest, current_version) > 0 else None)
    except Exception as exc:
        return _failure(exc, 'PyPI registry', package_name)


def pypi_simple_version_exists(base_url: str, package_name: str, version: str, **kwargs) -> bool | None:
    normalized = _pep503_normalize(package_name)
    url = urljoin(base_url.rstrip('/') + '/', quote(normalized, safe='-') + '/')
    request_headers = {'Accept': 'text/html'}
    request_headers.update(kwargs.pop('headers', {}) or {})
    try:
        response = requests.get(url, **_request_kwargs(headers=request_headers, **kwargs))
        if response.status_code == 404:
            return False
        if response.status_code >= 400:
            return None
        return any(_compare_dotted(candidate, version) == 0 for candidate in _pypi_versions_from_simple_html(response.text))
    except Exception:
        return None


def check_npm_registry(
    base_url: str,
    package_name: str,
    current_version: str,
    *,
    headers=None,
    auth=None,
    verify_tls=True,
    timeout=_TIMEOUT,
) -> RegistryCheckResult:
    encoded = quote((package_name or '').lower(), safe='@')
    url = urljoin(base_url.rstrip('/') + '/', encoded)
    try:
        response = requests.get(url, **_request_kwargs(headers, auth, verify_tls, timeout))
        error = _status_error(response, 'npm registry')
        if error:
            return error
        data = response.json()
        versions = list((data.get('versions') or {}).keys())
        tagged_latest = (data.get('dist-tags') or {}).get('latest')
        latest = tagged_latest or _latest_version(versions)
        if not latest:
            return RegistryCheckResult(False, None, 'No versions in npm registry response', 'invalid_metadata')
        return RegistryCheckResult(True, latest if _compare_dotted(latest, current_version) > 0 else None)
    except Exception as exc:
        return _failure(exc, 'npm registry', package_name)


def npm_registry_version_exists(base_url: str, package_name: str, version: str, **kwargs) -> bool | None:
    encoded = quote((package_name or '').lower(), safe='@')
    url = urljoin(base_url.rstrip('/') + '/', encoded)
    try:
        response = requests.get(url, **_request_kwargs(**kwargs))
        if response.status_code == 404:
            return False
        if response.status_code >= 400:
            return None
        return version in (response.json().get('versions') or {})
    except Exception:
        return None


def _maven_metadata_versions(content: bytes) -> tuple[str | None, list[str]]:
    root = ET.fromstring(content)
    versioning = root.find('versioning')
    if versioning is None:
        return None, []
    versions = [
        element.text.strip()
        for element in versioning.findall('./versions/version')
        if element.text and element.text.strip()
    ]
    preferred = None
    for tag in ('release', 'latest'):
        element = versioning.find(tag)
        if element is not None and element.text and element.text.strip():
            preferred = element.text.strip()
            break
    return preferred or _latest_version(versions), versions


def check_maven_repository(
    base_url: str,
    group_id: str,
    artifact_id: str,
    current_version: str,
    *,
    headers=None,
    auth=None,
    verify_tls=True,
    timeout=_TIMEOUT,
) -> RegistryCheckResult:
    group_path = '/'.join(quote(part, safe='') for part in group_id.split('.'))
    path = f"{group_path}/{quote(artifact_id, safe='')}/maven-metadata.xml"
    url = urljoin(base_url.rstrip('/') + '/', path)
    try:
        response = requests.get(url, **_request_kwargs(headers, auth, verify_tls, timeout))
        error = _status_error(response, 'Maven registry')
        if error:
            return error
        latest, versions = _maven_metadata_versions(response.content)
        if not latest:
            return RegistryCheckResult(False, None, 'No versions in maven-metadata.xml', 'invalid_metadata')
        return RegistryCheckResult(True, latest if _compare_dotted(latest, current_version) > 0 else None)
    except Exception as exc:
        return _failure(exc, 'Maven registry', f"{group_id}:{artifact_id}")


def maven_repository_version_exists(base_url: str, group_id: str, artifact_id: str, version: str, **kwargs) -> bool | None:
    group_path = '/'.join(quote(part, safe='') for part in group_id.split('.'))
    metadata_url = urljoin(
        base_url.rstrip('/') + '/',
        f"{group_path}/{quote(artifact_id, safe='')}/maven-metadata.xml",
    )
    try:
        response = requests.get(metadata_url, **_request_kwargs(**kwargs))
        if response.status_code == 404:
            return False
        if response.status_code >= 400:
            return None
        latest, versions = _maven_metadata_versions(response.content)
        if any(_compare_dotted(candidate, version) == 0 for candidate in versions):
            return True
        # Timestamped snapshots do not always appear verbatim in top-level
        # metadata, so verify the canonical version directory as a fallback.
        version_url = urljoin(
            base_url.rstrip('/') + '/',
            f"{group_path}/{quote(artifact_id, safe='')}/{quote(version, safe='')}/",
        )
        version_response = requests.get(version_url, **_request_kwargs(**kwargs))
        if version_response.status_code == 200:
            return True
        if version_response.status_code == 404:
            return False
        return None
    except Exception:
        return None


def _nuget_package_base(service_index_url: str, request_options: dict) -> tuple[str | None, RegistryCheckResult | None]:
    try:
        response = requests.get(service_index_url, **request_options)
        error = _status_error(response, 'NuGet registry')
        if error:
            return None, error
        for resource in response.json().get('resources', []):
            resource_type = str(resource.get('@type') or '')
            if resource_type.startswith('PackageBaseAddress/') and resource.get('@id'):
                package_base = str(resource['@id']).rstrip('/') + '/'
                index_url = urlparse(service_index_url)
                base_url = urlparse(package_base)
                if (
                    base_url.scheme not in ('http', 'https')
                    or base_url.hostname != index_url.hostname
                ):
                    return None, RegistryCheckResult(
                        False,
                        None,
                        'NuGet PackageBaseAddress must use the registry service-index host.',
                        'configuration',
                    )
                return package_base, None
        return None, RegistryCheckResult(False, None, 'NuGet service index has no PackageBaseAddress', 'invalid_metadata')
    except Exception as exc:
        return None, _failure(exc, 'NuGet registry', 'service index')


def check_nuget_v3(service_index_url: str, package_name: str, current_version: str, **kwargs) -> RegistryCheckResult:
    options = _request_kwargs(**kwargs)
    package_base, error = _nuget_package_base(service_index_url, options)
    if error:
        return error
    url = urljoin(package_base, f"{quote(package_name.lower(), safe='')}/index.json")
    try:
        response = requests.get(url, **options)
        error = _status_error(response, 'NuGet registry')
        if error:
            return error
        latest = _latest_version(response.json().get('versions') or [])
        if not latest:
            return RegistryCheckResult(False, None, 'No versions in NuGet response', 'invalid_metadata')
        return RegistryCheckResult(True, latest if _compare_dotted(latest, current_version) > 0 else None)
    except Exception as exc:
        return _failure(exc, 'NuGet registry', package_name)


def nuget_v3_version_exists(service_index_url: str, package_name: str, version: str, **kwargs) -> bool | None:
    options = _request_kwargs(**kwargs)
    package_base, error = _nuget_package_base(service_index_url, options)
    if error:
        return False if error.error_code == 'not_found' else None
    url = urljoin(package_base, f"{quote(package_name.lower(), safe='')}/index.json")
    try:
        response = requests.get(url, **options)
        if response.status_code == 404:
            return False
        if response.status_code >= 400:
            return None
        return any(_compare_dotted(candidate, version) == 0 for candidate in response.json().get('versions') or [])
    except Exception:
        return None
