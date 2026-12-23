"""Vendor-neutral package registry profile resolution and protocol dispatch."""

from __future__ import annotations

import ipaddress
import logging
import socket
import hashlib
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from urllib.parse import urlparse

from flask_babel import force_locale, gettext

from models.native import NativePackageRegistry, NativePackageRegistryRoute
from services.registry_clients import (
    RegistryCheckResult,
    check_maven_repository,
    check_npm_registry,
    check_nuget_v3,
    check_pypi_simple,
    maven_repository_version_exists,
    npm_registry_version_exists,
    nuget_v3_version_exists,
    pypi_simple_version_exists,
)
from services.settings_service import SettingsService

logger = logging.getLogger(__name__)

SUPPORTED_PROTOCOLS = {
    'pypi': ('pypi_simple',),
    'npm': ('npm_registry',),
    'maven': ('maven_layout',),
    'nuget': ('nuget_v3',),
    # MS-07C: not a package source. The login Trivy Image uses for a private container image registry; no route, no
    # No-Fix check and no connection test ever uses it (`RegistryCatalog` resolves by route, and routes are refused here).
    'oci': ('oci_registry',),
}
#: The ecosystem of an image registry profile (MS-07C); the one that is not a package source.
IMAGE_REGISTRY_ECOSYSTEM = 'oci'
IMAGE_REGISTRY_AUTH_TYPES = ('basic', 'bearer')
SUPPORTED_AUTH_TYPES = ('none', 'bearer', 'basic', 'header')
SUPPORTED_MATCH_TYPES = ('exact', 'prefix', 'default')
SUPPORTED_FALLBACK_POLICIES = ('authoritative', 'next')


@dataclass(frozen=True)
class RegistryTarget:
    profile_id: int
    name: str
    ecosystem: str
    protocol: str
    base_url: str
    headers: dict
    auth: tuple[str, str] | None
    verify_tls: bool
    timeout: int
    allow_not_found_fallback: bool = False
    config_error: str | None = None
    # REG-CA-01: the profile's own corporate CA (PEM). Never in a repr, a log line or an error text.
    ca_bundle_pem: str | None = field(default=None, repr=False)

    @property
    def verify(self):
        """What `requests` takes as `verify`: the path of the profile's CA bundle (a per-process file,
        `integrations.http.ca_bundle_file`), else whether to verify against the system store. A stored CA that cannot be
        read verifies against the system store, which a private server fails: never an unverified connection."""
        if self.ca_bundle_pem:
            from services.integrations.http import ca_bundle_file
            try:
                return ca_bundle_file(self.ca_bundle_pem)
            except ValueError:
                return True
        return bool(self.verify_tls)

    @property
    def cache_identity(self):
        return (
            self.profile_id,
            self.protocol,
            self.base_url,
            self.verify_tls,
            self.timeout,
            hashlib.sha256(self.ca_bundle_pem.encode('utf-8')).hexdigest() if self.ca_bundle_pem else None,
        )


@dataclass(frozen=True)
class _ProfileSpec:
    id: int
    name: str
    ecosystem: str
    protocol: str
    base_url: str
    auth_type: str
    auth_header: str | None
    username: str | None
    secret_setting_key: str | None
    verify_tls: bool
    timeout_seconds: int
    enabled: bool
    ca_bundle_pem: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _RouteSpec:
    id: int
    registry_id: int
    project_id: int | None
    ecosystem: str
    match_type: str
    pattern: str
    priority: int
    fallback_policy: str


def _normalized_package(ecosystem: str, package_name: str) -> str:
    value = (package_name or '').strip()
    if ecosystem in ('pypi', 'npm', 'nuget'):
        value = value.lower()
    if ecosystem == 'pypi':
        import re
        value = re.sub(r'[-_.]+', '-', value)
    return value


def registry_route_matches(route, package_name: str) -> bool:
    package = _normalized_package(route.ecosystem, package_name)
    pattern = _normalized_package(route.ecosystem, route.pattern)
    if route.match_type == 'default':
        return True
    if route.match_type == 'exact':
        return package == pattern
    if route.match_type == 'prefix':
        return package.startswith(pattern)
    return False


def registry_route_candidate(route, package_name: str) -> str | None:
    """Return the canonical package name implied by an admin route.

    An exact Maven route whose pattern is ``com.contoso.northwind:shared-logging``
    can resolve a bare ``shared-logging`` to its full coordinate.  A *prefix*
    route (e.g. ``com.contoso.northwind:``) only matches packages that already
    carry a ``groupId:artifactId`` coordinate — it must NOT invent a groupId
    by blindly prepending the pattern to every bare artifact name, because that
    would claim third-party packages (spring-core, pdfbox, …) as internal,
    blocking the real Maven Central lookup from ever running.
    """
    raw = (package_name or '').strip()
    if not raw:
        return None
    if route.ecosystem == 'maven' and ':' not in raw:
        # The raw name has no groupId — only an exact route that already
        # carries the full coordinate can safely resolve it.
        pattern = (route.pattern or '').strip()
        if route.match_type == 'exact' and ':' in pattern and pattern.rsplit(':', 1)[1] == raw:
            return pattern
        # Neither a prefix nor a default Maven rule can invent a groupId
        # safely — the package must already carry its full coordinate.
        return None
    return _normalized_package(route.ecosystem, raw) if registry_route_matches(route, raw) else None


def validate_registry_url(value: str) -> tuple[bool, str]:
    """Allow intentional intranet registries, while blocking credential/metadata SSRF."""
    try:
        parsed = urlparse((value or '').strip())
        if parsed.scheme not in ('http', 'https') or not parsed.hostname:
            return False, gettext('Registry URL must be an absolute http/https URL.')
        if parsed.username or parsed.password:
            return False, gettext('Credentials must not be embedded in the registry URL.')

        hostname = parsed.hostname.lower().strip('[]')
        if hostname in ('localhost', 'metadata.google.internal'):
            return False, gettext('Loopback and cloud metadata endpoints are not allowed.')
        try:
            address = ipaddress.ip_address(hostname)
            if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
                return False, gettext('Loopback, link-local, and metadata endpoints are not allowed.')
        except ValueError:
            pass
        return True, ''
    except Exception:
        return False, gettext('Invalid registry URL.')


def _resolved_addresses_are_safe(hostname: str) -> bool:
    """Reject DNS names resolving to loopback/link-local; RFC1918 is intentional."""
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(hostname, None)}
    except socket.gaierror:
        # Connection testing will return the useful DNS error. A hostname that
        # cannot resolve now is not automatically an SSRF bypass.
        return True
    for value in addresses:
        address = ipaddress.ip_address(value)
        if address.is_loopback or address.is_link_local or address.is_unspecified or address.is_multicast:
            return False
    return True


def validate_registry_profile(profile: NativePackageRegistry, resolve_dns=False) -> tuple[bool, str]:
    if profile.ecosystem not in SUPPORTED_PROTOCOLS:
        return False, gettext('Unsupported ecosystem: %(ecosystem)s', ecosystem=profile.ecosystem)
    if profile.protocol not in SUPPORTED_PROTOCOLS[profile.ecosystem]:
        return False, gettext('Protocol %(protocol)s is not valid for %(ecosystem)s.', protocol=profile.protocol,
                              ecosystem=profile.ecosystem)
    if profile.auth_type not in SUPPORTED_AUTH_TYPES:
        return False, gettext('Unsupported authentication type: %(auth_type)s', auth_type=profile.auth_type)
    if profile.auth_type == 'header' and not (profile.auth_header or '').strip():
        return False, gettext('Custom-header authentication requires a header name.')
    if profile.auth_type == 'basic' and not (profile.username or '').strip():
        return False, gettext('Basic authentication requires a username.')
    try:
        timeout = int(profile.timeout_seconds)
        if timeout < 1 or timeout > 60:
            return False, gettext('Timeout must be between 1 and 60 seconds.')
    except (TypeError, ValueError):
        return False, gettext('Timeout must be a number between 1 and 60.')
    valid, error = validate_registry_url(profile.base_url)
    if not valid:
        return valid, error
    if profile.ecosystem == IMAGE_REGISTRY_ECOSYSTEM:
        valid, error = _validate_image_registry_profile(profile)
        if not valid:
            return valid, error
    ca_problem = registry_ca_problem(getattr(profile, 'ca_bundle_pem', None))
    if ca_problem:
        return False, ca_problem
    if resolve_dns and not _resolved_addresses_are_safe(urlparse(profile.base_url).hostname):
        return False, gettext('Registry hostname resolves to a blocked loopback/link-local address.')
    return True, ''


#: A CA that expires within this many days is flagged on the Package registries page.
CA_EXPIRY_WARNING_DAYS = 30
_PRIVATE_KEY_MARKER = re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----')


def _certificate_name(name) -> str:
    """The common name of an X.509 name, else its RFC 4514 text, cut to 80 characters."""
    from cryptography.x509.oid import NameOID
    common = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    text = str(common[0].value) if common else name.rfc4514_string()
    return text if len(text) <= 80 else text[:79] + '…'


def _ca_certificates(pem):
    from cryptography import x509
    return x509.load_pem_x509_certificates(pem.encode('utf-8'))


def registry_ca_problem(pem) -> str | None:
    """REG-CA-01: the sentence for a registry profile CA that cannot be used, or None (also for no CA at all). Fixed
    texts: never a part of the PEM, never the library's message (SEC-07).

    The text must be PEM certificates (`integrations.http.ca_bundle_file`: at most 64 KiB, at least one) and no private
    key. Each certificate must be valid now and be a CA (`BasicConstraints.ca`), except a self-signed one
    (issuer == subject), which is accepted as its own trust anchor: that is how a self-signed server certificate is
    used, now that the profile has no switch to turn verification off."""
    if not isinstance(pem, str) or not pem.strip():
        return None
    from services.integrations.http import PEM_MAX_LEN, ca_bundle_file
    from cryptography import x509
    if _PRIVATE_KEY_MARKER.search(pem):
        return gettext('Paste a certificate here, not a private key.')
    if len(pem.encode('utf-8')) > PEM_MAX_LEN:
        return gettext('The CA is longer than %(max)s KiB.', max=PEM_MAX_LEN // 1024)
    try:
        ca_bundle_file(pem)
        certificates = _ca_certificates(pem)
    except ValueError:
        return gettext('The CA is not a list of PEM certificates.')
    now = datetime.now(timezone.utc)
    for certificate in certificates:
        name = _certificate_name(certificate.subject)
        if certificate.not_valid_after_utc <= now:
            return gettext('The CA certificate "%(name)s" has expired.', name=name)
        if certificate.not_valid_before_utc > now:
            return gettext('The CA certificate "%(name)s" is not valid yet.', name=name)
        if certificate.issuer == certificate.subject:
            continue
        try:
            is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca:
            return gettext('The certificate "%(name)s" is not a CA certificate: paste the issuing CA, or the server '
                           'certificate itself when it is self-signed.', name=name)
    return None


def registry_ca_summary(pem) -> list[dict]:
    """REG-CA-01: one entry per certificate of a stored CA for the Package registries page: `subject`, `issuer`,
    `not_after` (a date), `fingerprint` (the first 16 hex digits of the SHA-256), `days_left`, `expired` and
    `expiring` (fewer than `CA_EXPIRY_WARNING_DAYS` days left). Computed on render, never stored; empty for no CA or a
    text that cannot be read."""
    if not isinstance(pem, str) or not pem.strip():
        return []
    from cryptography.hazmat.primitives import hashes
    try:
        certificates = _ca_certificates(pem)
    except ValueError:
        return []
    now = datetime.now(timezone.utc)
    summary = []
    for certificate in certificates:
        days_left = (certificate.not_valid_after_utc - now).days
        summary.append({
            'subject': _certificate_name(certificate.subject),
            'issuer': _certificate_name(certificate.issuer),
            'not_after': certificate.not_valid_after_utc.date(),
            'fingerprint': certificate.fingerprint(hashes.SHA256()).hex()[:16],
            'days_left': days_left,
            'expired': certificate.not_valid_after_utc <= now,
            'expiring': days_left < CA_EXPIRY_WARNING_DAYS,
        })
    return summary


def _validate_image_registry_profile(profile) -> tuple[bool, str]:
    """MS-07C: what a container image registry profile (ecosystem `oci`) may be. A credential is only ever sent to the
    host an image names, over verified TLS: the address is `https://<host>[:<port>]` and nothing else (no login, path,
    query or fragment), the authentication is basic or bearer (a Docker `config.json` has no custom header), and TLS
    verification stays on."""
    from services import manual_scan_service as ms
    if profile.auth_type not in IMAGE_REGISTRY_AUTH_TYPES:
        return False, gettext('An image registry profile needs basic or bearer authentication.')
    if not ms.profile_registry_host(profile.base_url):
        return False, gettext('An image registry address must be https://<host> or https://<host>:<port>, with no '
                              'login, path or query.')
    if not profile.verify_tls:
        return False, gettext('An image registry profile must verify TLS: its credential is only sent over a '
                              'verified connection.')
    return True, ''


#: MS-07C-SEL: the most Products or Projects one image registry login is bound to (a form of checkboxes, not a list to
#: page through); more is refused with a sentence.
REGISTRY_BINDINGS_MAX = 200


def read_registry_bindings(form):
    """MS-07C-SEL: (bound_only, Product ids, Project ids) a posted profile form asks for. `bound_only` is the "Only these
    Products and Projects" choice; the ids are the ticked boxes, whole numbers only (anything else is dropped here and
    an id that names nothing is refused by `stage_registry_bindings`)."""
    def ids(field):
        found = []
        for raw in form.getlist(field):
            text = str(raw or '').strip()
            if text.isdigit() and len(text) <= 10 and int(text) not in found:
                found.append(int(text))
        return found
    return form.get('bound_only') == '1', ids('binding_product'), ids('binding_project')


def stage_registry_bindings(session, profile, *, bound_only, product_ids, project_ids, user=None) -> str:
    """MS-07C-SEL: make `profile`'s `bound_only` and binding rows what the form asked for, in the open transaction
    (nothing is committed). Only a container image registry (`oci`) profile is bound; any other ecosystem is open and
    keeps no rows. Returns the audit detail of the change ('' when nothing changed): the scope and each Product or
    Project added or removed, by id and name. `AdminInputError` for too many, or for an id that names no Product or
    Project (deleted since the form was opened)."""
    from models.native import NativePackageRegistryBinding, NativeProduct, NativeProject
    from utils.errors import AdminInputError, N_
    if profile.ecosystem != IMAGE_REGISTRY_ECOSYSTEM:
        bound_only = False
    if not bound_only:
        # "Every Project" keeps no rows: a row would mean nothing while the login is open, and come back unseen later.
        product_ids, project_ids = [], []
    if len(product_ids) + len(project_ids) > REGISTRY_BINDINGS_MAX:
        raise AdminInputError(N_('A registry login can be bound to at most %(max)s Products and Projects.'),
                              max=REGISTRY_BINDINGS_MAX)
    products = dict(session.query(NativeProduct.id, NativeProduct.name)
                    .filter(NativeProduct.id.in_(product_ids)).all()) if product_ids else {}
    projects = dict(session.query(NativeProject.id, NativeProject.name)
                    .filter(NativeProject.id.in_(project_ids)).all()) if project_ids else {}
    if len(products) != len(product_ids) or len(projects) != len(project_ids):
        raise AdminInputError(N_('A Product or Project chosen for this registry login no longer exists; open the form '
                                 'again.'))
    if bound_only and user is not None:
        from services.scope_options_service import options_for, require_offered
        scope_options = options_for(user, 'token', kind='project')
        for pid in product_ids:
            require_offered(scope_options, 'product', pid)
        for pid in project_ids:
            require_offered(scope_options, 'project', pid)
    existing = (session.query(NativePackageRegistryBinding)
                .filter(NativePackageRegistryBinding.registry_id == profile.id).all()) if profile.id else []
    held = {('product', row.product_id) if row.product_id is not None else ('project', row.project_id): row
            for row in existing}
    wanted = {('product', item) for item in product_ids} | {('project', item) for item in project_ids}
    changes = []
    was_bound = bool(profile.bound_only)
    if was_bound != bool(bound_only):
        changes.append('scope: ' + ('bound' if bound_only else 'every project'))
    profile.bound_only = bool(bound_only)
    names = {'product': products, 'project': projects}
    for key in sorted(set(held) - wanted, key=lambda item: (item[0], item[1])):
        session.delete(held[key])
        changes.append(f'-{key[0]} {key[1]}')
    for key in sorted(wanted - set(held), key=lambda item: (item[0], item[1])):
        session.add(NativePackageRegistryBinding(
            registry_id=profile.id, product_id=key[1] if key[0] == 'product' else None,
            project_id=key[1] if key[0] == 'project' else None))
        changes.append(f'+{key[0]} {key[1]} ({names[key[0]].get(key[1], "")})')
    return '; '.join(changes)


def registry_binding_view(session, registries):
    """MS-07C-SEL: profile id -> {'products': [(id, name)], 'projects': [(id, name)]} of the `oci` profiles' binding
    rows, for the profile page (one statement for all of them)."""
    from models.native import NativePackageRegistryBinding as Binding, NativeProduct, NativeProject
    ids = [registry.id for registry in registries if registry.ecosystem == IMAGE_REGISTRY_ECOSYSTEM]
    view = {registry_id: {'products': [], 'projects': [], 'product_ids': [], 'project_ids': []} for registry_id in ids}
    if not ids:
        return view
    rows = (session.query(Binding.registry_id, NativeProduct.id, NativeProduct.name, NativeProject.id,
                          NativeProject.name)
            .outerjoin(NativeProduct, NativeProduct.id == Binding.product_id)
            .outerjoin(NativeProject, NativeProject.id == Binding.project_id)
            .filter(Binding.registry_id.in_(ids)).all())
    for registry_id, product_id, product_name, project_id, project_name in rows:
        if product_id is not None:
            view[registry_id]['products'].append((product_id, product_name))
        if project_id is not None:
            view[registry_id]['projects'].append((project_id, project_name))
    for entry in view.values():
        entry['products'].sort(key=lambda item: (str(item[1]).lower(), item[0]))
        entry['projects'].sort(key=lambda item: (str(item[1]).lower(), item[0]))
        entry['product_ids'] = [item[0] for item in entry['products']]
        entry['project_ids'] = [item[0] for item in entry['projects']]
    return view


def nuget_feed_conflict(session, profile) -> str | None:
    """MS-07N (K3 a): the name of another enabled `nuget` profile for the same feed as `profile` (the same host and path,
    `manual_scan_service.nuget_feed_key`), or None. One feed, one profile: the build sandbox maps a repository's source
    to the profile that covers it, so two would be a guess. Feeds on one host with different paths (Azure Artifacts
    feeds of different organisations on pkgs.dev.azure.com) are separate."""
    from services import manual_scan_service as ms
    if profile.ecosystem != 'nuget' or not profile.enabled:
        return None
    key = ms.nuget_feed_key(profile.base_url)
    if key is None:
        return None
    others = (session.query(NativePackageRegistry.name, NativePackageRegistry.base_url)
              .filter(NativePackageRegistry.ecosystem == 'nuget',
                      NativePackageRegistry.enabled.is_(True),
                      NativePackageRegistry.id != (profile.id or 0))
              .order_by(NativePackageRegistry.id).all())
    return next((name for name, base_url in others if ms.nuget_feed_key(base_url) == key), None)


#: Bumped whenever a registry profile or route changes. A catalog snapshot
#: records the revision it was built at, so a check can tell that the routing
#: it resolved against has since been replaced.
ROUTING_REVISION_SETTING = 'PACKAGE_REGISTRY_ROUTING_REVISION'


def current_routing_revision(session) -> int:
    """Which generation of registry routing is currently in force.

    Zero when nothing has ever changed, and zero when the value cannot be read.
    Reading it as zero is safe in the direction that matters: a snapshot built
    at a real revision will not match zero, so an unreadable setting makes
    checks re-resolve rather than trust a stale snapshot.
    """
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, ROUTING_REVISION_SETTING)
        return int((row.value or '0')) if row else 0
    except Exception:
        return 0


def bump_routing_revision(session, commit=False) -> int:
    """Record that the authoritative source for some package has changed.

    Called by every mutation of a registry profile or route. A no-fix decision
    rests on WHICH registry answered as much as on the package name, so a
    profile whose endpoint, credentials or enabled flag moved invalidates the
    answers gathered through it — including the ones a sweep is in the middle
    of gathering from a catalog snapshot taken before the change.
    """
    try:
        from models import SystemSetting
        row = session.get(SystemSetting, ROUTING_REVISION_SETTING)
        if row is None:
            row = SystemSetting(
                key=ROUTING_REVISION_SETTING, value='1',
                description='Generation counter for package registry profiles and routes')
            session.add(row)
            value = 1
        else:
            try:
                value = int(row.value or '0') + 1
            except (TypeError, ValueError):
                value = 1
            row.value = str(value)
        session.flush()
        if commit:
            session.commit()
        return value
    except Exception:  # pragma: no cover - defensive
        logger.warning('Could not bump the registry routing revision', exc_info=True)
        return 0


class RegistryCatalog:
    """Immutable-in-practice view of profiles/routes for one sweep or request.

    "In practice" was doing real work in that sentence. The snapshot is taken
    once per sweep and copies every profile and route; an admin changing a
    registry endpoint mid-sweep leaves the snapshot describing a source that is
    no longer authoritative, and a check starting AFTER that change still read
    its endpoint from the old copy. `routing_revision` records which generation
    of the routing this snapshot describes, so callers can tell.
    """

    def __init__(self, session, settings_service=None):
        self.session = session
        self.settings = settings_service or SettingsService()
        self.routing_revision = current_routing_revision(session)
        profiles = session.query(NativePackageRegistry).all()
        self.profiles = {
            profile.id: _ProfileSpec(
                id=profile.id,
                name=profile.name,
                ecosystem=profile.ecosystem,
                protocol=profile.protocol,
                base_url=profile.base_url,
                auth_type=profile.auth_type,
                auth_header=profile.auth_header,
                username=profile.username,
                secret_setting_key=profile.secret_setting_key,
                verify_tls=bool(profile.verify_tls),
                timeout_seconds=int(profile.timeout_seconds or 10),
                enabled=bool(profile.enabled),
                ca_bundle_pem=profile.ca_bundle_pem or None,
            )
            for profile in profiles
        }
        routes = (
            session.query(NativePackageRegistryRoute)
            .filter(NativePackageRegistryRoute.enabled == True)
            .all()
        )
        self.routes = [
            _RouteSpec(
                id=route.id,
                registry_id=route.registry_id,
                project_id=route.project_id,
                ecosystem=route.ecosystem,
                match_type=route.match_type,
                pattern=route.pattern,
                priority=int(route.priority or 0),
                fallback_policy=route.fallback_policy,
            )
            for route in routes
        ]
        self._target_cache = {}

    def is_stale(self, session=None) -> bool:
        """Whether the routing has moved since this snapshot was taken."""
        return current_routing_revision(session or self.session) != self.routing_revision

    def _target(self, profile, allow_fallback=False) -> RegistryTarget:
        cache_key = (profile.id, bool(allow_fallback))
        if cache_key in self._target_cache:
            return self._target_cache[cache_key]
        # The target's error travels to No-Fix evidence, audit rows and logs, which stay English; the save form
        # calls the validator directly and shows it in the admin's language.
        with force_locale('en'):
            valid, error = validate_registry_profile(profile)
        headers = {}
        auth = None
        secret = None
        if profile.auth_type != 'none':
            secret = self.settings.get(profile.secret_setting_key) if profile.secret_setting_key else None
            if not secret:
                error = 'Registry credential is not configured.'
        if not error and profile.auth_type == 'bearer':
            headers['Authorization'] = f'Bearer {secret}'
        elif not error and profile.auth_type == 'header':
            headers[profile.auth_header.strip()] = secret
        elif not error and profile.auth_type == 'basic':
            auth = (profile.username or '', secret)

        target = RegistryTarget(
            profile_id=profile.id,
            name=profile.name,
            ecosystem=profile.ecosystem,
            protocol=profile.protocol,
            base_url=profile.base_url,
            headers=headers,
            auth=auth,
            verify_tls=bool(profile.verify_tls),
            timeout=int(profile.timeout_seconds or 10),
            allow_not_found_fallback=allow_fallback,
            config_error=error or None,
            ca_bundle_pem=getattr(profile, 'ca_bundle_pem', None) or None,
        )
        self._target_cache[cache_key] = target
        return target

    def target_for_profile(self, profile_id: int) -> RegistryTarget | None:
        """Build a target for an explicit admin connection test, even if disabled."""
        profile = self.profiles.get(profile_id)
        return self._target(profile) if profile else None

    def resolve(
        self,
        ecosystem: str,
        package_name: str,
        project_id: int | None = None,
        pinned_profile_id: int | None = None,
    ) -> list[RegistryTarget]:
        if pinned_profile_id is not None:
            profile = self.profiles.get(pinned_profile_id)
            if not profile:
                return []
            if not profile.enabled:
                target = self._target(profile)
                return [replace(target, config_error='Pinned registry profile is disabled.')]
            if profile.ecosystem != ecosystem:
                target = self._target(profile)
                return [replace(target, config_error='Pinned registry ecosystem no longer matches the finding.')]
            return [self._target(profile)]

        matches = []
        for route in self.routes:
            profile = self.profiles.get(route.registry_id)
            if (
                not profile
                or not profile.enabled
                or route.ecosystem != ecosystem
                or profile.ecosystem != ecosystem
            ):
                continue
            if route.project_id is not None and route.project_id != project_id:
                continue
            if registry_route_matches(route, package_name):
                specificity = {'exact': 3, 'prefix': 2, 'default': 1}.get(route.match_type, 0)
                matches.append((
                    1 if route.project_id is not None else 0,
                    int(route.priority or 0),
                    specificity,
                    len(route.pattern or ''),
                    -route.id,
                    route,
                    profile,
                ))

        matches.sort(reverse=True, key=lambda item: item[:5])
        targets = []
        seen = set()
        for *_, route, profile in matches:
            if profile.id in seen:
                if route.fallback_policy != 'next':
                    break
                continue
            seen.add(profile.id)
            allow_fallback = route.fallback_policy == 'next'
            targets.append(self._target(profile, allow_fallback=allow_fallback))
            if not allow_fallback:
                break
        return targets

    def resolve_unknown(self, package_name: str, project_id: int | None = None) -> tuple[str | None, str | None]:
        """Resolve an unknown scanner package through explicit registry rules.

        Returns a value only when all matching enabled rules agree on one
        ecosystem/canonical package pair; ambiguous admin mappings stay unknown.
        """
        candidates = set()
        for route in self.routes:
            profile = self.profiles.get(route.registry_id)
            if not profile or not profile.enabled or profile.ecosystem != route.ecosystem:
                continue
            if route.project_id is not None and route.project_id != project_id:
                continue
            candidate = registry_route_candidate(route, package_name)
            if candidate:
                candidates.add((route.ecosystem, candidate))
        if len(candidates) == 1:
            return next(iter(candidates))
        return None, None


def _request_options(target: RegistryTarget):
    return {
        'headers': target.headers,
        'auth': target.auth,
        'verify_tls': target.verify,
        'timeout': target.timeout,
    }


def check_registry_target(target: RegistryTarget, package_name: str, current_version: str) -> RegistryCheckResult:
    if target.config_error:
        return RegistryCheckResult(False, None, target.config_error, 'configuration')
    options = _request_options(target)
    if target.protocol == 'pypi_simple':
        return check_pypi_simple(target.base_url, package_name, current_version, **options)
    if target.protocol == 'npm_registry':
        return check_npm_registry(target.base_url, package_name, current_version, **options)
    if target.protocol == 'maven_layout':
        if ':' not in package_name:
            return RegistryCheckResult(False, None, 'Maven package must be group:artifact', 'invalid_package')
        group_id, artifact_id = [part.strip() for part in package_name.split(':', 1)]
        return check_maven_repository(target.base_url, group_id, artifact_id, current_version, **options)
    if target.protocol == 'nuget_v3':
        return check_nuget_v3(target.base_url, package_name, current_version, **options)
    return RegistryCheckResult(False, None, f'Unsupported registry protocol: {target.protocol}', 'configuration')


def check_registry_targets(targets: list[RegistryTarget], package_name: str, current_version: str) -> RegistryCheckResult:
    last_result = None
    for target in targets:
        result = check_registry_target(target, package_name, current_version)
        result.registry_profile_id = target.profile_id
        result.registry_name = target.name
        last_result = result
        if result.error_code == 'not_found' and target.allow_not_found_fallback:
            continue
        return result
    return last_result or RegistryCheckResult(False, None, 'No registry route matched this package.', 'configuration')


def registry_version_exists(target: RegistryTarget, package_name: str, version: str) -> bool | None:
    if target.config_error:
        return None
    options = _request_options(target)
    if target.protocol == 'pypi_simple':
        return pypi_simple_version_exists(target.base_url, package_name, version, **options)
    if target.protocol == 'npm_registry':
        return npm_registry_version_exists(target.base_url, package_name, version, **options)
    if target.protocol == 'maven_layout':
        if ':' not in package_name:
            return False
        group_id, artifact_id = [part.strip() for part in package_name.split(':', 1)]
        return maven_repository_version_exists(target.base_url, group_id, artifact_id, version, **options)
    if target.protocol == 'nuget_v3':
        return nuget_v3_version_exists(target.base_url, package_name, version, **options)
    return None
