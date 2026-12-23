"""AIR-01: every way the application (or its scan runner) reaches another host, in one list.

Offline-first (user decision, 2026-09-23): nothing leaves the installation until an operator turns it on, and each
path keeps its own switch. This module holds no state of its own: `evaluate()` reads the same settings the code that
makes the call reads, and says for each path whether it is on, where it goes and which setting controls it. The
Integrations › Connected features page shows the result; docs/deployment-network.md describes the two installation
scenarios from the same list.

`callers` names the functions in which the call is made ("path/to/file.py:Function" or "Class.method"). A test finds
every outbound client call in the code and fails when its function is in no entry, so a new path cannot be added
without appearing here (the drift that left ADV-13's content check out of INT-01's inventory).

States: ON (the path is used now), OFF (its switch, or a switch it depends on, is off), NOT_CONFIGURED (a service
address or credential is empty), ON_DEMAND (only when an administrator presses a test button), UNKNOWN (the settings
could not be read).

Feed coverage (INT-09 part 2, user decision 2026-10-09): an installation with the intel feed on gets every third-party
data set from the feed and contacts no other data source. `OutboundPath.feed` says, for each path, how the feed relates
to it: COVERED (a section of the feed brings the data; the path is OFF while the feed is on), PLANNED (a section is
still to come, named with the task that brings it; the path is unchanged), OUTSIDE (not the feed's to carry, with the
reason) or ITSELF (the feed's own path). `None` is no question: the services you configure, the AI providers and the
connection tests are the installation's own. `feed_mode_state` is the one place a covered path's state follows
`intel_feed_client.feed_enabled`.
"""
import logging
import re
from dataclasses import dataclass
from typing import Callable

from flask_babel import gettext, lazy_gettext

from services.locale_service import ShownText

logger = logging.getLogger(__name__)

ON, OFF, NOT_CONFIGURED, ON_DEMAND, UNKNOWN = 'on', 'off', 'not_configured', 'on_demand', 'unknown'

#: Group key -> heading, in page order.
GROUPS = (
    ('threat_intel', lazy_gettext('Threat intelligence')),
    ('packages', lazy_gettext('Package registries')),
    ('scanner_data', lazy_gettext('Scan runner')),
    ('ai', lazy_gettext('AI review providers')),
    ('configured', lazy_gettext('Services you configure')),
    ('on_demand', lazy_gettext('Connection tests')),
)

#: How a path relates to the intel feed (`FeedCoverage.kind`).
COVERED, PLANNED, OUTSIDE, ITSELF = 'covered', 'planned', 'outside', 'itself'

#: The groups whose every path (and `registry_profiles`) must say how the feed relates to it
#: (tests/test_int_09_feed_coverage.py). The AI providers, the services you configure and the connection tests are the
#: installation's own and carry no coverage.
FEED_QUESTION_GROUPS = ('threat_intel', 'packages', 'scanner_data')

PUBLIC_REGISTRIES = 'pypi.org, registry.npmjs.org, repo1.maven.org, search.maven.org, api.nuget.org'


@dataclass(frozen=True)
class FeedCoverage:
    """INT-09 part 2: how the intel feed relates to one path. Built with `covered`, `planned`, `outside` or
    `the_feed`, which check at import time that what the page prints is there."""
    kind: str
    sections: tuple = ()                # the feed sections (`intel_feed_service.SECTION_ORDER`) that bring the data
    reason: object = None               # constant lazy_gettext: why the feed does not carry it
    follow_up: tuple = ()               # the tasks that bring the sections of a PLANNED path
    # A PLANNED path whose direct request is already closed in feed mode (INT-09 part 4: the public package download
    # fails closed while the feed is on, before the feed brings its sections). Its own state function says OFF.
    closed_in_feed_mode: bool = False

    def __post_init__(self):
        if self.kind not in (COVERED, PLANNED, OUTSIDE, ITSELF):
            raise ValueError(f'unknown feed coverage {self.kind!r}')
        if self.kind in (COVERED, PLANNED) and not self.sections:
            raise ValueError('a covered or planned path names its feed sections')
        if self.kind == PLANNED and not self.follow_up:
            raise ValueError('a planned path names the task that brings its sections')
        if self.kind in (OUTSIDE, ITSELF) and not self.reason:
            raise ValueError('a path outside the feed says why')


def covered(*sections) -> FeedCoverage:
    return FeedCoverage(COVERED, sections=tuple(sections))


def planned(sections, *follow_up, closed=False, reason=None) -> FeedCoverage:
    """`reason`: for a closed path whose closing is not the package checks' (the default note says those read local
    data only), the sentence the page and the switch's note say instead (CVP-11)."""
    return FeedCoverage(PLANNED, sections=tuple(sections), follow_up=tuple(follow_up), closed_in_feed_mode=closed,
                        reason=reason)


def outside(reason) -> FeedCoverage:
    return FeedCoverage(OUTSIDE, reason=reason)


def the_feed(reason) -> FeedCoverage:
    return FeedCoverage(ITSELF, reason=reason)


@dataclass(frozen=True)
class OutboundPath:
    key: str
    group: str
    label: object                       # constant lazy_gettext: no values inside (docs/i18n.md)
    purpose: object
    switches: tuple                     # the setting keys that decide it, shown on the page
    settings_link: tuple                # (endpoint, url_for kwargs) of the page where the switch is changed
    destination: Callable               # settings -> str (credentials masked by evaluate)
    state: Callable                     # settings -> ON | OFF | NOT_CONFIGURED | ON_DEMAND
    callers: tuple                      # "file.py:function" where the call is made; () for runner paths and for
                                        # registry_profiles, whose calls are No-Fix's and the content check's own
    offline: object = None              # what an air-gapped installation uses instead
    runner: bool = False                # the scan runner makes the call, not the application
    # Part 6: the switches among `switches` that turn this path on. Their settings field says where the path goes and
    # what to use offline (network_notes). Not listed: an address or credential the administrator types (the note
    # would repeat it) and a local volume that replaces the download (setting it keeps the path offline).
    enables: tuple = ()
    # INT-09 part 2: how the intel feed relates to this path; None = no question (the installation's own services).
    feed: FeedCoverage = None
    # Settings -> a purpose text for this installation's configuration, or None to show `purpose` (the Semgrep row,
    # whose rules may come from the installation's own host).
    purpose_for: Callable = None


# -- reading settings the way the gates do --------------------------------------------------------------------------

def _get(settings, key, default=''):
    value = settings.get(key)
    return default if value is None else value


def _on(settings, key, default=False):
    from services.settings_service import parse_bool
    return parse_bool(settings.get(key), default, key=key)


def _has(settings, key):
    return bool(str(_get(settings, key) or '').strip())


def _on_off(flag):
    return ON if flag else OFF


def _configured(settings, key, *, switch=None, switch_default=False):
    """NOT_CONFIGURED when `key` (an address) is empty; else ON, or OFF when `switch` is given and off."""
    if not _has(settings, key):
        return NOT_CONFIGURED
    if switch is not None and not _on(settings, switch, switch_default):
        return OFF
    return ON


def _scans(settings):
    from services.manual_scan_service import ManualScanSettings
    return ManualScanSettings(settings)


def _scan_path(settings, scanner=None, *, offline_volume=None, extra=None):
    """A runner path is on while scans are enabled, the scanner (when named) is among the enabled ones, the extra
    switch (when named) is on, and the local volume that would replace the download (when named) is empty."""
    scans = _scans(settings)
    if not scans.enabled:
        return OFF
    if scanner is not None and scanner not in scans.scanners:
        return OFF
    if extra is not None and not getattr(scans, extra):
        return OFF
    if offline_volume is not None and getattr(scans, offline_volume):
        return OFF
    return ON


def _semgrep_rules_state(settings):
    """The runner's Semgrep rule fetch. The default is the bundled open rules, which fetch nothing (PROD-02-F2-4; with
    the intel feed on already INT-09 K3 = 1), so the path is on only when a Registry pack is among the rule sets a scan
    would use: an administrator turned the Registry switch on and wrote or kept one."""
    state = _scan_path(settings, 'Semgrep', offline_volume='semgrep_rules_volume')
    if state != ON:
        return state
    from services.manual_scan_service import is_registry_config
    return _on_off(any(is_registry_config(config) for config in _scans(settings).semgrep_rulesets))


_SEMGREP_REGISTRY_HOST = 'semgrep.dev (Semgrep Registry)'


def _semgrep_rule_hosts(settings):
    """(hosted, own) for the rule sets a scan would use, as `_semgrep_rules_state` reads them: whether one is
    Semgrep-hosted (`is_semgrep_hosted_config`), and the sorted host names (lower case, once) of the own rules URLs
    (`is_own_rules_url`). Only the host name: never a path, query, port or a login in the URL."""
    from urllib.parse import urlsplit
    from services.manual_scan_service import is_own_rules_url, is_registry_config, is_semgrep_hosted_config
    configs = [config for config in _scans(settings).semgrep_rulesets if is_registry_config(config)]
    hosted = any(is_semgrep_hosted_config(config) for config in configs)
    own = sorted({urlsplit(config).hostname.lower().rstrip('.') for config in configs if is_own_rules_url(config)})
    return hosted, own


def _semgrep_rules_destination(settings):
    """PROD-02-F2-4: where the rule fetch goes, from the same rule sets as `_semgrep_rules_state`. semgrep.dev is named
    only when one of them is Semgrep-hosted; the host of each own rules URL follows. With nothing fetched from the
    network (the bundled rules) the row keeps naming the Registry: it says what the switch would reach."""
    hosted, own = _semgrep_rule_hosts(settings)
    if not hosted and not own:
        return _SEMGREP_REGISTRY_HOST
    return ', '.join(([_SEMGREP_REGISTRY_HOST] if hosted else []) + own)


def _semgrep_rules_purpose(settings):
    """When every network rule set is an own rules URL, the row says the host named beside it is the installation's
    own rules host and that the Semgrep Registry is not contacted. Any other case keeps the general text (None)."""
    hosted, own = _semgrep_rule_hosts(settings)
    if own and not hosted:
        return ShownText(lambda: gettext(
            "Each Semgrep scan fetches its rules from the rules host named here, which this installation wrote in "
            "the Semgrep rule set setting. It is the installation's own rules host; the Semgrep Registry is not "
            "contacted."))
    return None


def _osv_scanner_db_state(settings):
    """The runner's OSV-Scanner database download. Off while the intel feed is on (INT-09 part 6): the scan reads the
    volume the feed fills, and is refused without one, so nothing is downloaded. With the feed off, unchanged."""
    state = _scan_path(settings, 'OSV-Scanner', offline_volume='scanner_db_volume')
    return OFF if state == ON and _scans(settings).feed_mode else state


def _grype_db_state(settings):
    """MS-GRYPE-01: the runner's Grype database download. On while Grype is an enabled scanner and the installation scans
    online. Off with a scanner database volume set or while the intel feed is on: a scan that selects Grype is then refused
    (`manual_scan_service.assert_grype_database_available`; the shared volume comes in part 3), so nothing is downloaded."""
    state = _scan_path(settings, 'Grype')
    scans = _scans(settings)
    return OFF if state == ON and (scans.feed_mode or scans.scanner_db_volume) else state


def _runner_cache_state(settings):
    """RUNNER-01 part 2.4: the data refresh of a scan runner in `cache` mode (a Docker Compose installation). It reaches the
    addresses the scanner rows above name, from the runner and while the runner is idle instead of at scan time. On while
    scans are enabled and handed to runners, the intel feed is off and no scanner database volume is set; off otherwise
    (the dashboard tells a runner about feed mode and it then downloads nothing). The dashboard cannot see a runner's mode,
    so an installation whose runners are in `none` mode shows this row on and the scanner rows on too: both are what could
    be reached."""
    state = _scan_path(settings)
    if state != ON:
        return state
    from services.manual_scan_service import DISPATCH_MODE_RUNNER
    scans = _scans(settings)
    return OFF if scans.dispatch_mode != DISPATCH_MODE_RUNNER or scans.feed_mode or scans.scanner_db_volume else ON


def _nvd_scan_state(settings):
    """Dependency-Check's downloads (NVD and the others it updates at scan time). Off while the intel feed is on (the
    scan reads the database the updater builds on the volume and is refused without it). With the feed off,
    unchanged: the scanner database volume is Trivy's and OSV-Scanner's and does not turn Dependency-Check offline
    (INT-09 review F1)."""
    state = _scan_path(settings, extra='build_sca_enabled')
    return OFF if state == ON and _scans(settings).feed_mode else state


def _openrouter_key_set(settings):
    """Whether OpenRouter has a key, by the reader the calls use (`ai_review_service.openrouter_api_key`: the newer
    `OPENAI_API_KEY`, the older `OPENROUTER_API_KEY` only while the newer one is not set), so this row and the caller
    cannot disagree (SEC-24: a stored key that cannot be opened is "not set", never the environment's other key). Only
    whether a key is there is returned, never the key. The reader tells an unreadable row from an unset one only on the
    application's own settings service, so the recorder `evaluate` wraps it in is looked through here; a failed read is
    still noted on the recorder."""
    from services.ai_review_service import openrouter_api_key
    recorder = settings if isinstance(settings, _ReadRecorder) else None
    try:
        return bool(str(openrouter_api_key(recorder.service if recorder is not None else settings) or '').strip())
    except Exception:
        if recorder is not None:
            recorder.failed = True
        raise


def _ai(settings, *requirements):
    if not _on(settings, 'AI_REVIEW_ENABLED', False):
        return OFF
    return ON if all(requirements) else OFF


def _production(settings):
    from services.app_mode import is_production
    return is_production(settings)


def _webhook_count():
    from models import db
    from models.native import NativeNotificationConfig
    from sqlalchemy import or_
    return db.session.query(NativeNotificationConfig).filter(or_(
        NativeNotificationConfig.slack_webhook_url.isnot(None) & (NativeNotificationConfig.slack_webhook_url != ''),
        NativeNotificationConfig.teams_webhook_url.isnot(None) & (NativeNotificationConfig.teams_webhook_url != ''),
    )).count()


def _vuln_intel_url(key):
    from services.setting_registry import default_of
    return lambda s: str(_get(s, key) or default_of(key))


def _osv_advisories(settings):
    from services.setting_registry import default_of
    base = str(_get(settings, 'VULN_INTEL_OSV_BASE_URL') or default_of('VULN_INTEL_OSV_BASE_URL')).rstrip('/')
    ecosystems = str(_get(settings, 'VULN_INTEL_ADVISORY_ECOSYSTEMS') or default_of('VULN_INTEL_ADVISORY_ECOSYSTEMS'))
    return f'{base}/{{{ecosystems}}}/all.zip'


def _tsa_destination(url):
    """The time stamp server's scheme, host and port: never a path's query or a credential."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(url or '').strip())
        host = parts.hostname
    except ValueError:
        return ''
    if not host:
        return ''
    return f"{parts.scheme}://{host}" + (f':{parts.port}' if parts.port else '')


def _settings_page(category):
    return ('config.settings', {'category': category})


def _legacy_settings_page():
    """The Legacy settings card on Integrations > Connections: where the legacy credentials are cleared since the SCM
    Integration tab no longer holds them (INTG-SCM-TAB-RETIRE-01 part B)."""
    return ('integration_connections.list_connections', {'_anchor': 'legacy-settings'})


def _connections_page():
    return ('integration_connections.list_connections', {})


def _page_anchor(endpoint, anchor):
    """A settings link to a section of a page (`url_for` takes `_anchor`), e.g. a switch on Connected features."""
    return (endpoint, {'_anchor': anchor})


def _at_chain(render):
    """A description that says when the nightly threat intel chain runs, with the time from the timetable (OPS-02 R15:
    services/schedule.py), translated when shown."""
    from services.schedule import clock
    return ShownText(lambda: render(clock('intel_chain_job')))


def _host_port(address):
    """host[:port] of an address, without a login; '' when it has no usable host."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit(str(address or '').strip())
        host, port = parts.hostname, parts.port
    except ValueError:
        return ''
    if not host:
        return ''
    host = f'[{host}]' if ':' in host else host
    return f'{host}:{port}' if port else host


def _connection_addresses(settings, provider, capability=None):
    """INTG-03: the addresses of `provider`'s (every provider's, for None) enabled connections (with `capability` on,
    when given), saved and virtual (the legacy setting's while no saved connection has its host), sorted; evaluate()
    masks a login in one. A disabled saved connection is not a destination."""
    from models import db
    from services.integrations import connections
    try:
        found = connections.enabled(capability, provider=provider, settings=settings)
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    return sorted({connection.web_url for connection in found})


def _repository_read_addresses(settings):
    """DAST-04 part 4: where a repository read for routing suggestions can go: the enabled SCM connections of the
    providers that read files here (`dast_route_sources.FILE_READING_PROVIDERS`: GitLab's addresses, GitHub's API
    addresses, Azure DevOps' addresses and, for an Entra connection, Microsoft Entra's token endpoint, and since part 5
    Bitbucket's API addresses)."""
    return sorted(set(_dependency_update_addresses(settings)) | set(_scm_api_addresses(settings, 'bitbucket')))


def _dependency_update_addresses(settings):
    """INTG-04 part D, INTG-07 part D, INTG-08 part D: where the dependency update refresh goes: the GitLab SCM
    connections' addresses, the GitHub SCM connections' API addresses, the Azure DevOps SCM connections' addresses (an
    Entra connection's token endpoint too: the walk asks for its token) and the Bitbucket SCM connections' API
    addresses (`api.bitbucket.org/2.0`, a Data Center's `<address>/rest/api/latest`)."""
    return sorted(set(_connection_addresses(settings, 'gitlab', capability='scm'))
                  | set(_scm_api_addresses(settings, 'github'))
                  | set(_azure_devops_scm_addresses(settings))
                  | set(_scm_api_addresses(settings, 'bitbucket')))


def _scm_api_addresses(settings, provider):
    """INTG-04: the API addresses of `provider`'s enabled SCM connections, sorted (GitHub: `api.github.com`,
    `api.<subdomain>.ghe.com`, `<host>/api/v3`; INTG-08 Bitbucket: `api.bitbucket.org/2.0`, `<address>/rest/api/latest`).
    The legacy `GITHUB_API_TOKEN` is not one: it serves issues only."""
    from models import db
    from services.integrations import connections
    try:
        found = connections.enabled(capability='scm', provider=provider, settings=settings)
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    return sorted({connection.effective_api_url for connection in found})


def _azure_devops_scm_addresses(settings):
    """INTG-07 part A: where the Azure DevOps SCM connections' calls go: each enabled connection's organization or
    collection address, and Microsoft Entra's token endpoint (`azure_devops_auth.ENTRA_AUTHORITY`) while one of them
    is an Entra connection (AIR-01: an air-gapped Server with a PAT never reaches it). Sorted."""
    from models import db
    from services.integrations import azure_devops_auth, connections
    try:
        found = connections.enabled(capability='scm', provider='azure_devops', settings=settings)
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    addresses = {connection.web_url for connection in found}
    if any(azure_devops_auth.is_entra(connection) for connection in found):
        addresses.add(azure_devops_auth.ENTRA_AUTHORITY)
    return sorted(addresses)


def _github_issue_addresses(settings):
    """INTG-05 part B: where GitHub issue calls go: the API address of every enabled GitHub connection with Issues on,
    and `api.github.com` while the legacy `GITHUB_API_TOKEN` is set (the links opened before part B keep using it,
    even when a saved connection took the `github.com` host). Without a scheme, sorted."""
    from models import db
    from services.integrations import connections
    try:
        found = connections.enabled('issues', provider='github', settings=settings)
        legacy = connections.legacy_github_connection(settings)
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    if legacy is not None:
        found = list(found) + [legacy]
    addresses = set()
    for connection in found:
        url = str(connection.effective_api_url or '').rstrip('/')
        addresses.add(url.split('://', 1)[-1])
    return sorted(address for address in addresses if address)


def _jira_issue_addresses(settings):
    """INTG-05 part C: where Jira issue calls go: the API address of every enabled Jira connection with Issues on,
    and the legacy `JIRA_URL` connection's while that setting is set (the links opened before part C keep using it).
    A connection with a scoped token or a service account (INTG-06 part C) also names its site, whose cloud id lookup is
    made when the connection is saved. Without a scheme, sorted."""
    from models import db
    from services.integrations import connections, providers
    try:
        found = connections.enabled('issues', provider='jira', settings=settings)
        legacy = connections.legacy_jira_connection(settings)
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    if legacy is not None:
        found = list(found) + [legacy]
    addresses = set()
    for connection in found:
        url = str(connection.effective_api_url or '').rstrip('/')
        addresses.add(url.split('://', 1)[-1])
        if not connection.legacy and providers.jira_gateway_cloud_id(url):
            # INTG-06 part C: a scoped token's calls go to Atlassian's API gateway; the site itself is asked once, for
            # its cloud id (`/_edge/tenant_info`), when the connection is saved.
            addresses.add(_host_port(connection.web_url))
    return sorted(address for address in addresses if address)


def _azure_boards_addresses(settings):
    """INTG-05 part D: where Azure Boards calls go: the organization or collection address of every enabled Azure
    DevOps connection with Issues on (without a scheme), Microsoft Entra's token endpoint while one of them is an Entra
    connection, and `dev.azure.com` while the legacy `AZURE_DEVOPS_TOKEN` is set (the work items opened before part D
    keep using it, under the organization each one names). Sorted."""
    from models import db
    from services.integrations import azure_devops_auth, connections
    try:
        found = [connection for connection in connections.enabled('issues', provider='azure_devops', settings=settings)
                 if not connection.legacy]
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    addresses = {str(connection.web_url or '').rstrip('/').split('://', 1)[-1] for connection in found}
    if any(azure_devops_auth.is_entra(connection) for connection in found):
        addresses.add(azure_devops_auth.ENTRA_AUTHORITY.split('://', 1)[-1])
    if _configured(settings, 'AZURE_DEVOPS_TOKEN') == ON:
        addresses.add(connections.AZURE_DEVOPS_HOST)
    return sorted(address for address in addresses if address)


def _intel_feed_host(settings):
    """The feed service's host[:port], without a login; '' while no usable address is set."""
    return _host_port(_get(settings, 'INTEL_FEED_URL'))


def _routed_profile_hosts():
    """ADV-15 (e): host[:port] of every enabled registry profile an enabled route points at, sorted. These are the
    profiles `RegistryCatalog.resolve` can return; a profile with no route, or a disabled one, is never asked."""
    from models import db
    from models.native import NativePackageRegistry, NativePackageRegistryRoute
    try:
        rows = (db.session.query(NativePackageRegistry.base_url)
                .join(NativePackageRegistryRoute, NativePackageRegistryRoute.registry_id == NativePackageRegistry.id)
                .filter(NativePackageRegistry.enabled.is_(True), NativePackageRegistryRoute.enabled.is_(True),
                        NativePackageRegistryRoute.ecosystem == NativePackageRegistry.ecosystem)
                .distinct().all())
    except Exception:
        db.session.rollback()       # the row turns UNKNOWN (evaluate); the page's session stays usable
        raise
    return sorted({host for (url,) in rows if (host := _host_port(url))})


def _registry_profiles_state(settings):
    """Not configured until an enabled profile has an enabled route; then on while something asks it (the No-Fix
    release check or the package content check), off while neither is on. Both switches are read first, so a setting
    that cannot be read is UNKNOWN whatever the profiles are."""
    no_fix = _on(settings, 'NO_FIX_AUTO_RA_ENABLED')
    content = _on(settings, 'ADV_CONTENT_CHECK_ENABLED')
    if not _routed_profile_hosts():
        return NOT_CONFIGURED
    return _on_off(no_fix or content)


def _intel_feed_state(settings):
    """INT-03 (plan, section 10): NOT_CONFIGURED while the address or the licence key is empty; then the switch,
    INTEL_FEED_ENABLED, decides. Only whether the key is set is read here, never its value into the row."""
    from services.setting_registry import default_of
    if not (_has(settings, 'INTEL_FEED_URL') and _has(settings, 'INTEL_FEED_LICENCE_KEY')):
        return NOT_CONFIGURED
    return _on_off(_on(settings, 'INTEL_FEED_ENABLED', default_of('INTEL_FEED_ENABLED')))


def feed_mode_state(settings, own_state):
    """INT-09 part 2: a covered path's state in feed mode. Its own state is ON only while its switch is on; while the
    intel feed is on (`intel_feed_client.feed_enabled`, the one definition of feed mode), the feed brings its data and
    the path is OFF. Any other state (off, not configured, unreadable) is unchanged. `evaluate` applies it to every
    path whose coverage is COVERED, so a path that joins the feed needs no state code of its own."""
    if own_state != ON:
        return own_state
    from services.intel_feed_client import feed_enabled
    return OFF if feed_enabled(settings) else own_state


def _ai_gateway_state(settings):
    """INT-06 part G: NOT_CONFIGURED while the feed address or the licence key is empty; then the gateway's own switch
    and the data notice's acceptance decide, as the AI review switch does for every AI path. Only whether the key is
    set is read, never its value."""
    from services import ai_gateway_service
    if not (_has(settings, 'INTEL_FEED_URL') and _has(settings, 'INTEL_FEED_LICENCE_KEY')):
        return NOT_CONFIGURED
    return _ai(settings, ai_gateway_service.switched_on(settings) and ai_gateway_service.acknowledged(settings))


def _direct_download(settings, switch):
    """A direct threat intel download's state (EPSS and KEV, the OSV archives): its own switch, unless the intel feed
    takes its place (INT-03 K9 = 1, K22: while the feed is on, the download is skipped, so the row is OFF)."""
    return feed_mode_state(settings, _on_off(_on(settings, switch, False)))


def _package_content_state(settings):
    """The package content path's state (INT-09 part 4): one of the two checks is on and the public download is
    allowed. The download asks ``public_download_enabled``, the very function the request is gated by, which says no
    while the intel feed is on (the feed's content index, version lists and release digests, or your own registry
    profiles, replace it), so the row and the request cannot disagree."""
    from services.advisory_content_service import public_download_enabled
    checks = _on(settings, 'ADV_CONTENT_CHECK_ENABLED', False) or _on(settings, 'CPE_CHECK_ENABLED', False)
    return _on_off(checks and public_download_enabled(settings))


def _no_fix_state(settings):
    """The No-Fix release check's state (INT-09 review F4): its switch, or a risk acceptance it made that the daily sweep
    still rechecks. The sweep asks the same two questions (`intel_chain_service.run_no_fix_auto_ra`), so the row cannot
    read OFF while the registries are being asked. Without an application context there is no installation to ask."""
    from flask import has_app_context
    from models import db
    from services.intel_chain_service import has_active_no_fix_acceptance, no_fix_enabled
    if no_fix_enabled(settings):
        return ON
    if not has_app_context():
        return OFF
    try:
        return _on_off(has_active_no_fix_acceptance(db.session))
    except Exception:   # noqa: BLE001 — an unreadable table is UNKNOWN on the page, never OFF
        db.session.rollback()
        logger.warning('[OUTBOUND] could not read the tracked No-Fix acceptances', exc_info=True)
        return UNKNOWN


def _nvd_cve_api_state(settings):
    """CPE-02 part 4: its switch, CPE_NVD_FETCH_ENABLED, unless the intel feed carries NVD's records (part 13)."""
    if not _on(settings, 'CPE_NVD_FETCH_ENABLED', False):
        return OFF
    from services.nvd_cve_service import feed_carries_nvd_cve
    return OFF if feed_carries_nvd_cve(settings) else ON


def _nvd_cve_content_state(settings):
    """CVP-11: its switch, NVD_CVE_CONTENT_SYNC_ENABLED, unless the intel feed carries NVD's records (the sync and the
    Fetch from NVD button both step aside then)."""
    if not _on(settings, 'NVD_CVE_CONTENT_SYNC_ENABLED', False):
        return OFF
    from services.nvd_cve_service import feed_carries_nvd_cve
    return OFF if feed_carries_nvd_cve(settings) else ON


# -- the list ---------------------------------------------------------------------------------------------------------

_VULN_INTEL_PAGE = ('config.config_vuln_intel', {})
_REGISTRY_CLIENTS = tuple(f'services/registry_clients.py:{name}' for name in (
    'check_pypi', 'pypi_version_exists', 'check_pypi_simple', 'pypi_simple_version_exists',
    'check_npm', 'npm_version_exists', 'check_npm_registry', 'npm_registry_version_exists',
    'check_maven', 'find_maven_group', '_verify_maven_group_version', 'check_maven_repository',
    'maven_repository_version_exists', 'check_nuget', 'nuget_version_exists', '_nuget_package_base',
    '_nuget_version_is_listed', 'check_nuget_v3', 'nuget_v3_version_exists'))

PATHS = (
    # --- threat intelligence --------------------------------------------------------------------------------------
    # The three direct downloads are off while the intel feed is on (INT-03 K9), which carries the same data.
    OutboundPath(
        'epss', 'threat_intel', lazy_gettext('EPSS scores'),
        _at_chain(lambda time: gettext('Daily download of the exploit prediction scores (%(time)s), the first '
                                       'download when an administrator turns the downloads on, and the Fetch now '
                                       'button. Off while the intel feed is on: it takes this download\'s place.',
                                       time=time)),
        ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_EPSS_URL'), _VULN_INTEL_PAGE,
        _vuln_intel_url('VULN_INTEL_EPSS_URL'),
        lambda s: _direct_download(s, 'VULN_INTEL_AUTO_FETCH_ENABLED'),
        ('services/vuln_intel_service.py:fetch_and_ingest_epss',),
        offline=lazy_gettext('Upload the EPSS file under Vuln intelligence.'), enables=('VULN_INTEL_AUTO_FETCH_ENABLED',),
        feed=covered('epss')),
    OutboundPath(
        'kev', 'threat_intel', lazy_gettext('CISA KEV catalog'),
        lazy_gettext('Daily download of the known exploited vulnerabilities catalog, with EPSS, and the first '
                     'download when an administrator turns the downloads on. Off while the intel feed is on: it takes '
                     'this download\'s place.'),
        ('VULN_INTEL_AUTO_FETCH_ENABLED', 'VULN_INTEL_KEV_URL'), _VULN_INTEL_PAGE,
        _vuln_intel_url('VULN_INTEL_KEV_URL'),
        lambda s: _direct_download(s, 'VULN_INTEL_AUTO_FETCH_ENABLED'),
        ('services/vuln_intel_service.py:fetch_and_ingest_kev',),
        offline=lazy_gettext('Upload the KEV file under Vuln intelligence.'), enables=('VULN_INTEL_AUTO_FETCH_ENABLED',),
        feed=covered('kev')),
    OutboundPath(
        'osv_advisories', 'threat_intel', lazy_gettext('OSV advisory archives'),
        _at_chain(lambda time: gettext('Daily download of one advisory archive per ecosystem, after the %(time)s '
                                       'EPSS and KEV download, and the first download when an administrator turns the '
                                       'downloads on. Off while the intel feed is on: it takes this download\'s '
                                       'place.', time=time)),
        ('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED', 'VULN_INTEL_OSV_BASE_URL', 'VULN_INTEL_ADVISORY_ECOSYSTEMS'),
        _settings_page('advisory'), _osv_advisories,
        lambda s: _direct_download(s, 'VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED'),
        ('services/vuln_intel_service.py:fetch_and_ingest_advisories',),
        offline=lazy_gettext('Upload the advisory archive under Vuln intelligence.'),
        enables=('VULN_INTEL_ADVISORY_AUTO_FETCH_ENABLED',), feed=covered('osv', 'ghsa')),   # GHSA records arrive inside the OSV archives
    # INT-03 (plan, section 10): one address instead of the three above, turned on by its switch on the Intel feed
    # card. The download is the first step of the nightly threat intel chain (part 5), so its time is the chain's.
    OutboundPath(
        'intel_feed', 'threat_intel', lazy_gettext('Intel feed'),
        _at_chain(lambda time: gettext('Daily download (%(time)s) of the signed threat intelligence package: KEV, '
                                       'EPSS, OSV and GitHub advisories, the package content index, NVD CVE '
                                       'records and Maven release digests; and the licence renewal. Also the '
                                       'Check now button. Sends the licence key, the customer id and the '
                                       'application version; no finding data.', time=time)),
        ('INTEL_FEED_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY'), _VULN_INTEL_PAGE,
        _intel_feed_host, _intel_feed_state,
        ('services/intel_feed_client.py:FeedHttpClient._new_session',),
        offline=lazy_gettext('Upload the feed package under Vuln intelligence.'),
        enables=('INTEL_FEED_ENABLED',),
        feed=the_feed(lazy_gettext('The one address an installation on the feed contacts.'))),
    # CPE-02 part 4 (K5 = a): per-CVE NVD API 2.0, only for the CVEs the CPE check looks at; off by default. It steps
    # aside while the intel feed carries an nvd-cve section (part 13), as the direct downloads above do.
    OutboundPath(
        'nvd_cve_api', 'threat_intel', lazy_gettext('NVD CVE records'),
        _at_chain(lambda time: gettext('Daily, in the threat intel chain (%(time)s): NVD\'s record of each CVE the '
                                       'CPE check looks at, at most 100 CVEs per request, and the CVEs NVD changed '
                                       'since the last run. Sends CVE ids and, when one is set, the NVD API key; no '
                                       'finding data.', time=time)),
        ('CPE_NVD_FETCH_ENABLED', 'NVD_API_KEY'), _settings_page('advisory'),
        lambda s: 'services.nvd.nist.gov',
        _nvd_cve_api_state,
        ('services/nvd_cve_service.py:NvdClient.__init__',),
        offline=lazy_gettext('Upload NVD JSON 2.0 files (nvdcve-2.0-*.json.gz) on the Advisory tab.'),
        enables=('CPE_NVD_FETCH_ENABLED',),
        # COVERED by the feed's nvd-cve section (CPE-02-F3, INT-09 part 5); `nvd_cve_service.feed_carries_nvd_cve`
        # steps the path aside on a package that carries it.
        feed=covered('nvd-cve')),
    # CVP-11 C and D: NVD's description, CVSS, CWE, dates and references for the CVE pages; off by default. The same
    # host and key as the row above, its own switch. Closed while the intel feed carries an nvd-cve section, although
    # the section does not carry this content yet (CVP-11 option A): an installation on the feed contacts no other
    # data source (INT-09).
    OutboundPath(
        'nvd_cve_content', 'threat_intel', lazy_gettext('NVD CVE content'),
        _at_chain(lambda time: gettext('Daily, in the threat intel chain (%(time)s): NVD\'s description, CVSS, CWE, '
                                       'dates and references of the CVEs published in the last 12 months (the first '
                                       'fill takes a few nights) and of the KEV and finding-linked CVEs (at most 100 '
                                       'per request), then NVD\'s changes to them. Also the Fetch from NVD button on a '
                                       'CVE page. Sends CVE ids and dates and, when one is set, the NVD API key; no '
                                       'finding data.', time=time)),
        ('NVD_CVE_CONTENT_SYNC_ENABLED', 'NVD_API_KEY'), _settings_page('advisory'),
        lambda s: 'services.nvd.nist.gov',
        _nvd_cve_content_state,
        ('services/nvd_cve_service.py:NvdClient.__init__',),
        offline=lazy_gettext('None: without it, a CVE no scanner, advisory or KEV entry describes shows no '
                             'description or CVSS.'),
        enables=('NVD_CVE_CONTENT_SYNC_ENABLED',),
        feed=planned(('nvd-cve',), 'CVP-11 A', closed=True,
                     reason=lazy_gettext('While the intel feed is on, this download does not run, and a CVE page '
                                         'shows NVD\'s description and CVSS only once the feed carries them.'))),
    # --- package registries --------------------------------------------------------------------------------------
    OutboundPath(
        'no_fix_registries', 'packages', lazy_gettext('Awaiting-fix release check'),
        # The second sentence is its own text (INT-09 review F4): the first one is unchanged, so its translation is.
        _at_chain(lambda time: gettext('Whether a fixed version of a package exists: after each import, and daily '
                                       'after the %(time)s threat intel downloads.', time=time) + ' ' + gettext(
            'With the switch off it still rechecks the risk acceptances it made, until each is closed.') + ' '
                  + gettext('Off while the intel feed is on: its package-versions section carries the version lists '
                            'of the packages the advisories name.')),
        ('NO_FIX_AUTO_RA_ENABLED',), _VULN_INTEL_PAGE,
        lambda s: PUBLIC_REGISTRIES,
        lambda s: _no_fix_state(s),
        _REGISTRY_CLIENTS,
        offline=lazy_gettext('Package registry profiles pointing at your own mirror.'), enables=('NO_FIX_AUTO_RA_ENABLED',),
        # COVERED by INT-09 part 3 (K1 = a): the package-versions section and the No-Fix reader. `evaluate` applies
        # `feed_mode_state`, so the row is OFF while the feed is on, with the very definition the check is gated by.
        feed=covered('package-versions')),
    OutboundPath(
        'package_content', 'packages', lazy_gettext('Package content check'),
        lazy_gettext('When nothing local has a package, downloads the flagged package and the advisory package to '
                     'compare their files. The CPE check also downloads the releases on each side of the fix '
                     'versions NVD names, with their POM or package metadata, once each. Off while the intel feed '
                     'is on: the checks then read the local content index, the feed data and your own registry '
                     'profiles only.'),
        ('ADV_CONTENT_CHECK_ENABLED', 'CPE_CHECK_ENABLED', 'ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED'),
        _settings_page('advisory'),
        lambda s: 'repo1.maven.org, pypi.org, registry.npmjs.org',
        # CPE-02 part 5 (K6 = a): the CPE check reads releases through the same `http_get` and the same public
        # switch, so the path is on when either check is on together with the public download. INT-09 part 4: and
        # never while the intel feed is on (`_package_content_state`).
        lambda s: _package_content_state(s),
        # ADV-16: `http_exists` asks the same registries whether a version is still published (a HEAD request).
        ('services/advisory_content_service.py:http_get', 'services/advisory_content_service.py:http_exists'),
        # ADV-15: the check itself reads local indexes; only the public download leaves the network, so the note is
        # on its switch alone. What replaces the download is the index first (step b), then your own registries.
        offline=lazy_gettext('Load a content index package on the Advisory tab, or use package registry profiles '
                             'pointing at your own mirror.'),
        enables=('ADV_CONTENT_PUBLIC_DOWNLOAD_ENABLED',),
        # Stays PLANNED: the content-index producer (ADV-15-F1) exists, but the path lists it builds are not published in the
        # feed (ADV-15-F1-K6 = no, 2026-10-16); reopen only if INT-07-F3 says yes. `release-digest` (CPE-02-F3) already ships.
        feed=planned(('content-index', 'release-digest'), 'ADV-15-F1', 'CPE-02-F3', closed=True)),
    # --- scan runner ----------------------------------------------------------------------------------------------
    OutboundPath(
        'semgrep_rules', 'scanner_data', lazy_gettext('Semgrep rules'),
        # INT-09 part 6: the old sentence stays a msgid of its own, and the feed's is one more, joined when shown.
        ShownText(lambda: ' '.join((
            gettext('Each Semgrep scan fetches its rule sets.'),
            gettext('While the intel feed is on, the bundled open rules run and nothing is fetched, unless an '
                    'administrator wrote a Registry pack in the Semgrep rule set setting: the Semgrep Rules License '
                    'does not let the feed carry them.'),
            gettext('The default rules are the bundled open rules and nothing is fetched, until an administrator turns '
                    'on the Semgrep Registry rules setting.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS', 'MANUAL_SCAN_SEMGREP_RULES_VOLUME',
         'MANUAL_SCAN_SEMGREP_RULESET', 'MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED'),
        _settings_page('scans'), _semgrep_rules_destination,
        _semgrep_rules_state,
        (), offline=lazy_gettext('Local Semgrep rules (a volume in the runner namespace).'), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',), purpose_for=_semgrep_rules_purpose,
        feed=outside(lazy_gettext('The Semgrep Rules License does not allow redistributing the rules, so the feed '
                                  'cannot carry them.'))),
    OutboundPath(
        'trivy_db', 'scanner_data', lazy_gettext('Trivy vulnerability database'),
        ShownText(lambda: ' '.join((
            gettext('Each Trivy scan downloads its database.'),
            gettext('This stays so while the intel feed is on: the database is outside the feed until the terms for '
                    'redistributing it are settled; a mirror or an offline volume replaces the download.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS', 'MANUAL_SCAN_SCANNER_DB_VOLUME',
         'MANUAL_SCAN_TRIVY_DB_REPOSITORY'),
        _settings_page('scans'),
        lambda s: _scans(s).trivy_db_repository or 'ghcr.io/aquasecurity/trivy-db, trivy-java-db',
        lambda s: _scan_path(s, 'Trivy', offline_volume='scanner_db_volume'),
        (), offline=lazy_gettext('Offline scanner databases (a volume in the runner namespace).'), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',),
        # OUTSIDE (INT-09 part 6, organizer decision): the Trivy database's redistribution terms are the INT-07-F2
        # question. The feed's trivy-db section still records a reference that readiness compares with the database
        # in use; the data itself is not the feed's to carry.
        feed=outside(lazy_gettext('The terms for redistributing the Trivy database are not settled (INT-07-F2), so the '
                                  'feed does not carry it; a mirror or an offline volume replaces the download.'))),
    OutboundPath(
        'osv_scanner_db', 'scanner_data', lazy_gettext('OSV-Scanner database'),
        ShownText(lambda: ' '.join((
            gettext('Each OSV-Scanner scan downloads its database.'),
            gettext('Off while the intel feed is on: the scan reads the offline volume the feed fills, and is '
                    'refused without one.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS', 'MANUAL_SCAN_SCANNER_DB_VOLUME'),
        _settings_page('scans'), lambda s: 'osv-vulnerabilities.storage.googleapis.com',
        _osv_scanner_db_state,
        (), offline=lazy_gettext('Offline scanner databases (a volume in the runner namespace).'), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',),
        # COVERED (INT-09 part 6): the feed's osv-scanner section fills a volume (`export_scanner_db.py`, scan-runner/vendor/scripts/intel_feed/)
        # and, while the feed is on, that volume is the only source (`_osv_scanner_db_state`; dispatch is refused
        # without it).
        feed=covered('osv-scanner')),
    OutboundPath(
        'grype_db', 'scanner_data', lazy_gettext('Grype vulnerability database'),
        ShownText(lambda: ' '.join((
            gettext('Each Grype scan downloads its database (about 4 GiB unpacked).'),
            gettext('Off while the intel feed is on or a scanner database volume is set: a scan that selects Grype is '
                    'then refused, because the database has no offline source yet.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS', 'MANUAL_SCAN_SCANNER_DB_VOLUME'),
        _settings_page('scans'), lambda s: 'grype.anchore.io',
        _grype_db_state,
        (), offline=lazy_gettext('None yet: Grype scans are refused while the installation scans offline.'), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',),
        # OUTSIDE (MS-GRYPE-01 part 2): the feed does not carry Grype's database yet; reading it from the scanner
        # database volume is part 3, and the terms for redistributing it are not settled.
        feed=outside(lazy_gettext('The feed does not carry the Grype database yet, so Grype scans are refused while the '
                                  'feed is on.'))),
    OutboundPath(
        'runner_data_cache', 'scanner_data', lazy_gettext('Scan runner data refresh'),
        ShownText(lambda: ' '.join((
            gettext('A scan runner that keeps its own scanner data (the Docker Compose runner) refreshes it while it is '
                    'idle, when it is more than a day old: the Trivy databases, the OSV-Scanner dumps and the Grype '
                    'database.'),
            gettext('Off while the intel feed is on or a scanner database volume is set: the runner is told and '
                    'downloads nothing.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS', 'MANUAL_SCAN_DISPATCH_MODE', 'MANUAL_SCAN_SCANNER_DB_VOLUME'),
        _settings_page('scans'),
        lambda s: 'ghcr.io (Trivy databases), osv-vulnerabilities.storage.googleapis.com (OSV-Scanner), grype.anchore.io (Grype)',
        _runner_cache_state,
        (), offline=lazy_gettext('The scanner data updater fills the runner\'s data volume from the intel feed '
                                 '(Compose profile "feed").'), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',),
        # OUTSIDE: the same addresses as the three scanner rows above, reached at another time (the runner's idle time,
        # not the scan's). The feed carries OSV-Scanner's data, and a runner in feed mode reads that volume; the rest is
        # outside the feed for the reasons those rows give. The refresher itself sends nothing while the feed is on.
        feed=outside(lazy_gettext('The runner refreshes nothing while the feed is on: its data comes from the scanner '
                                  'data updater, which reads the feed.'))),
    OutboundPath(
        'nvd', 'scanner_data', lazy_gettext('NVD data for Dependency-Check'),
        ShownText(lambda: ' '.join((
            gettext('Build-based dependency scans download NVD data.'),
            gettext('Off while the intel feed is on: Dependency-Check reads the database its updater builds on the '
                    'scanner database volume from the feed\'s NVD, Retire.js and suppression files, and is refused '
                    'without that volume.')))),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_BUILD_SCA_ENABLED', 'MANUAL_SCAN_SCANNER_DB_VOLUME'),
        _settings_page('scans'),
        # Every host Dependency-Check 12.2.2 reaches with the feed off and no volume (plan INT-09-P9, section 1): NVD's
        # API, CISA's KEV catalog, Retire.js's repository, the hosted suppressions, Maven Central, Sonatype OSS Index and
        # the npm audit endpoint. Egress rules for the runner namespace are written from this line.
        lambda s: ('services.nvd.nist.gov (NVD), www.cisa.gov (KEV), raw.githubusercontent.com (Retire.js), '
                   'dependency-check.github.io (hosted suppressions), search.maven.org (Maven Central), '
                   'api.guide.sonatype.com (OSS Index), registry.npmjs.org (npm audit)'),
        _nvd_scan_state, (), offline=lazy_gettext('Offline scanner databases (a volume in the runner namespace).'),
        runner=True,
        enables=('MANUAL_SCAN_BUILD_SCA_ENABLED',),
        # COVERED (INT-09 part 9, K1 = a2): the feed's nvd-datafeed, retirejs and dc-suppressions sections fill the
        # volume's depcheck/feed/ (export_scanner_db.py --depcheck), the updater builds the database from them, and
        # while the feed is on that database is the only source (`assert_scanner_data_allowed` refuses without it).
        feed=covered('nvd-datafeed', 'retirejs', 'dc-suppressions')),
    OutboundPath(
        'container_images', 'scanner_data', lazy_gettext('Container images'),
        lazy_gettext('Image scans pull the image they scan.'),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_IMAGE_SCAN_ENABLED'), _settings_page('scans'),
        lambda s: str(lazy_gettext('the registries named in the image references')),
        lambda s: _scan_path(s, extra='image_scan_enabled'), (), runner=True,
        enables=('MANUAL_SCAN_IMAGE_SCAN_ENABLED',),
        feed=outside(lazy_gettext('These are the images you scan, in your own registries.'))),
    # DAST-20-B: a platform-run ZAP scan reaches the saved targets (hosts the DAST host lists allow, never a name the
    # application resolves) and, as DAST-13's CI job does, zap-baseline.py updates ZAP's add-ons from ZAP's own
    # marketplace before it scans. Only while ZAP is an enabled scanner (its image pinned by the deployment).
    OutboundPath(
        'zap_addons', 'scanner_data', lazy_gettext('ZAP add-ons and DAST targets'),
        lazy_gettext('A ZAP scan updates ZAP\'s add-ons from the ZAP marketplace before it starts, and then scans the '
                     'web address of its DAST scan definition, which must be on a DAST host list.'),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_SCANNERS'), _settings_page('scans'),
        lambda s: 'raw.githubusercontent.com, github.com (ZAP add-ons); the hosts on the DAST host lists',
        lambda s: _scan_path(s, 'ZAP'), (), runner=True,
        enables=('MANUAL_SCAN_SCANNERS',),
        feed=outside(lazy_gettext('ZAP\'s add-ons come from the ZAP project, and the targets are your own sites.'))),
    # INTG-03 part D: a scan clones only from a host with an enabled connection that reads repositories (saved, or
    # the legacy GITLAB_URL one), so those connections' addresses are where the runner goes; none, nothing is cloned.
    # sec-082b L3/L8: GitLab and GitHub clone the environment's address on the connection's own host and port;
    # Bitbucket and Azure DevOps the connection's own clone address (`scan_runner_service.CLONE_URL_PROVIDERS`), so an
    # Azure DevOps address written on `<org>.visualstudio.com` is cloned from `dev.azure.com`.
    OutboundPath(
        'source_clone', 'scanner_data', lazy_gettext('Source code clone'),
        lazy_gettext('Each scan clones its environment\'s repository from the address of that repository\'s '
                     'connection.'),
        ('MANUAL_SCAN_ENABLED',), _settings_page('scans'),
        lambda s: ', '.join(_connection_addresses(s, None, capability='scm')),
        lambda s: (NOT_CONFIGURED if not _connection_addresses(s, None, capability='scm') else _scan_path(s)),
        (), runner=True, enables=('MANUAL_SCAN_ENABLED',),
        feed=outside(lazy_gettext('These are your own repositories.'))),
    # --- AI review providers --------------------------------------------------------------------------------------
    OutboundPath(
        'openrouter', 'ai', lazy_gettext('OpenRouter'),
        lazy_gettext('AI review requests: finding details and the code excerpt read from GitLab. The parser builder\'s AI '
                     'proposal (administrators only): the redacted structure of a sample report.'),
        ('AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED', 'OPENROUTER_API_KEY'), _settings_page('ai-review'),
        lambda s: 'openrouter.ai',
        lambda s: _ai(s, _on(s, 'OPENROUTER_ENABLED', True),
                      _openrouter_key_set(s)),
        ('services/ai_review_service.py:_request_openrouter',), enables=('AI_REVIEW_ENABLED', 'OPENROUTER_ENABLED')),
    OutboundPath(
        'google_ai_studio', 'ai', lazy_gettext('Google AI Studio'),
        lazy_gettext('AI review requests, and the parser builder\'s AI proposal, when OpenRouter is off or fails.'),
        ('AI_REVIEW_ENABLED', 'GOOGLE_AI_STUDIO_API_KEY'), _settings_page('ai-review'),
        lambda s: 'generativelanguage.googleapis.com',
        lambda s: _ai(s, _has(s, 'GOOGLE_AI_STUDIO_API_KEY')),
        ('services/ai_review_service.py:_request_google_ai_studio',), enables=('AI_REVIEW_ENABLED',)),
    OutboundPath(
        'custom_llm', 'ai', lazy_gettext('OpenAI-compatible provider'),
        lazy_gettext('AI review requests, and the parser builder\'s AI proposal, to the endpoint you set.'),
        ('AI_REVIEW_ENABLED', 'CUSTOM_OPENAI_ENABLED', 'CUSTOM_OPENAI_ENDPOINT'), _settings_page('ai-review'),
        lambda s: str(_get(s, 'CUSTOM_OPENAI_ENDPOINT')),
        lambda s: (NOT_CONFIGURED if not _has(s, 'CUSTOM_OPENAI_ENDPOINT')
                   else _ai(s, _on(s, 'CUSTOM_OPENAI_ENABLED'))),
        ('services/ai_review_service.py:_request_custom_openai_compatible',),
        enables=('AI_REVIEW_ENABLED', 'CUSTOM_OPENAI_ENABLED')),
    # INT-06 part G: the subscription's AI gateway, on the intel feed's host and with its licence key (K2 a). Off until an
    # administrator accepts the data notice; its own switch is written only by `ai_gateway_service.enable`, so the
    # note under AI_REVIEW_ENABLED is the one the settings page can print.
    OutboundPath(
        'ai_gateway', 'ai', lazy_gettext('Included AI service'),
        lazy_gettext('AI review requests through the subscription\'s gateway: finding details and the code excerpt, sent '
                     'to the feed address with your licence key. The parser builder\'s AI proposal goes the same way.'),
        ('AI_REVIEW_ENABLED', 'AI_GATEWAY_ENABLED', 'INTEL_FEED_URL', 'INTEL_FEED_LICENCE_KEY'),
        _settings_page('ai-review'), _intel_feed_host, lambda s: _ai_gateway_state(s),
        ('services/ai_gateway_client.py:AiGatewayClient._new_session',), enables=('AI_REVIEW_ENABLED',)),
    # --- services you configure ------------------------------------------------------------------------------------
    # INTG-03 part B: where GitLab calls may go is every enabled GitLab connection's address, saved (Integrations >
    # Connections) or virtual (the legacy GITLAB_URL, while no saved connection has its host).
    OutboundPath(
        'gitlab', 'configured', lazy_gettext('GitLab'),
        lazy_gettext('Project discovery, file content for AI review, scan refs, and issues.'),
        ('GITLAB_URL', 'GITLAB_API_TOKEN'), ('integration_connections.list_connections', {}),
        lambda s: ', '.join(_connection_addresses(s, 'gitlab')),
        lambda s: ON if _connection_addresses(s, 'gitlab') else NOT_CONFIGURED,
        # INTG-03 part C2: every GitLab call (issues, file reads, refs, trees, discovery, Renovate, the connection
        # tests) goes through the integrations' HTTP layer, whose session is made here; `GitLabService` makes no
        # request of its own any more. The drift test reads the `requests` call, so this is the function named.
        ('services/integrations/http.py:IntegrationHttp._new_session',)),
    OutboundPath(
        'renovate', 'configured', lazy_gettext('Dependency updates'),
        lazy_gettext('Refreshes the open Renovate and Dependabot pull and merge requests from the GitLab, GitHub, '
                     'Azure DevOps and Bitbucket connections every 10 minutes.'),
        ('RENOVATE_REFRESH_ENABLED', 'GITLAB_URL'), _page_anchor('config.connected_features', 'dependency-updates'),
        lambda s: ', '.join(_dependency_update_addresses(s)),
        lambda s: (NOT_CONFIGURED if not _dependency_update_addresses(s)
                   else _on_off(_on(s, 'RENOVATE_REFRESH_ENABLED', False))),
        # Through the connections' HTTP layer (INTG-03 part C2 for GitLab, INTG-04 part D for GitHub's API address,
        # INTG-07 part D for Azure DevOps' address, INTG-08 part D for Bitbucket's API address).
        ('services/integrations/http.py:IntegrationHttp._new_session',), enables=('RENOVATE_REFRESH_ENABLED',)),
    # DAST-04 part 4 (S5): a person presses Read on a Product's DAST routing page, Suggestions tab, and the
    # OpenAPI documents and routing manifests of one Project's repository are read at one commit through that
    # repository's own connection (`services/dast_route_sources.py:fetch_from_repository`). No schedule, no switch of
    # its own: the connections are the switch, and the calls are the HTTP layer's, as the GitLab row's.
    OutboundPath(
        'dast_route_sources', 'configured', lazy_gettext('DAST routing sources from repositories'),
        lazy_gettext("Reads OpenAPI documents and Kubernetes Ingress or HTTPRoute manifests from a Project's "
                     'repository, through its SCM connection, when a person presses Read on the DAST routing page. '
                     'Nothing runs on a schedule.'),
        (), ('integration_connections.list_connections', {}),
        lambda s: ', '.join(_repository_read_addresses(s)),
        lambda s: ON_DEMAND if _repository_read_addresses(s) else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',)),
    # MS-PUBLIC-01: a public repository on github.com or gitlab.com whose host has no connection is scanned without a
    # credential. The dashboard asks the host's public API for the branch's commit and the file list (through the
    # integrations' HTTP layer, with no credential, after the address check) and the runner clones it anonymously.
    # The hosts are a constant (`connections.PUBLIC_SCAN_HOSTS`); a person writes only a path under them.
    OutboundPath(
        'public_repositories', 'configured', lazy_gettext('Public repositories without a token'),
        lazy_gettext('When a person adds or scans a public repository on github.com or gitlab.com and that host has '
                     'no connection, the dashboard reads the repository\'s name, branch and file list from the host\'s '
                     'public API without a credential, and the scan runner clones the repository without one.'),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_PUBLIC_CLONE_ENABLED'), _settings_page('scans'),
        lambda s: 'api.github.com, github.com, gitlab.com',
        lambda s: _scan_path(s, extra='public_clone_enabled'),
        ('services/integrations/http.py:IntegrationHttp._new_session',),
        offline=lazy_gettext('A connection for the repository\'s host in Integrations › Connections, or a repository '
                             'on a host the installation reaches.'),
        enables=('MANUAL_SCAN_PUBLIC_CLONE_ENABLED',)),
    OutboundPath(
        'keycloak', 'configured', lazy_gettext('Keycloak'),
        lazy_gettext('Sign-in, the sign-in check and the user and group sync every 15 minutes, and creating users '
                     'and resetting their passwords in User Management.'),
        ('KEYCLOAK_URL', 'KEYCLOAK_REALM'), _settings_page('authentication'),
        lambda s: str(_get(s, 'KEYCLOAK_URL')), lambda s: _configured(s, 'KEYCLOAK_URL'),
        ('routes/auth.py:setup_oauth',) + tuple(f'services/keycloak_service.py:KeycloakService.{name}' for name in (
            '_get_admin_token', 'get_all_users', 'find_keycloak_id_by_email', 'get_user_groups',
            '_search_groups',  # KC-NEST: the group search behind _get_group_id (exact, then case-insensitive)
            'add_user_to_group', 'remove_user_from_group',
            # KC-01: user creation and password reset from User Management.
            'create_user', 'reset_user_password', '_lookup_user_id_by_email', '_delete_user')) +
        # LOGIN-05: the unauthenticated sign-in probe (discovery, the hinted auth request, the broker hop).
        ('services/login_probe.py:_new_http',)),
    OutboundPath(
        'smtp', 'configured', lazy_gettext('Mail server'),
        lazy_gettext('Notification and report e-mail; sent only when the application runs in production mode.'),
        ('MAIL_SERVER', 'MAIL_PORT'), _settings_page('mail'),
        lambda s: f"{_get(s, 'MAIL_SERVER')}:{_get(s, 'MAIL_PORT') or 587}" if _has(s, 'MAIL_SERVER') else '',
        lambda s: NOT_CONFIGURED if not _has(s, 'MAIL_SERVER') else _on_off(_production(s)),
        ('app.py:create_app', 'services/email_service.py:get_mail_client',
         'services/report_service.py:ReportService.send_weekly_report',
         'services/report_service.py:ReportService.send_all_developer_reports')),
    # RPT-03 part 2 (K3 a): the electronic seal's time stamp server. Used only while a signing key is installed too;
    # without one the row still reads "on" for a set address, and the purpose says when it is used.
    OutboundPath(
        'scan_report_tsa', 'configured', lazy_gettext('Time stamp server for sealed reports'),
        lazy_gettext('One RFC 3161 time stamp request per sealed PDF scan report, only while a signing key is '
                     'installed (Integrations › Mail, Electronic seal). No redirect is followed.'),
        ('SCAN_REPORT_TSA_URL',), _settings_page('mail'),
        lambda s: _tsa_destination(_get(s, 'SCAN_REPORT_TSA_URL')),
        lambda s: _configured(s, 'SCAN_REPORT_TSA_URL'),
        ('services/scan_report_signing.py:_tsa_class._TimeStamper._new_session',),
        offline=lazy_gettext('Seals without a time stamp (PAdES B-B): leave the address empty.')),
    OutboundPath(
        'chat_webhooks', 'configured', lazy_gettext('Slack and Teams webhooks'),
        lazy_gettext('Stale scan and SLA digests, to the webhooks set on each project; production mode only.'),
        (), ('config.config_products', {}),
        lambda s: str(lazy_gettext('the webhook address set on each project')),
        lambda s: (NOT_CONFIGURED if not _webhook_count() else _on_off(_production(s))),
        ('services/chat_notification_service.py:_post_webhook',)),
    OutboundPath(
        'siem', 'configured', lazy_gettext('SIEM forwarding'),
        lazy_gettext('Audit and finding events over syslog.'),
        ('SIEM_ENABLED', 'SIEM_HOST', 'SIEM_PORT', 'SIEM_PROTOCOL'), _settings_page('siem'),
        lambda s: (f"{_get(s, 'SIEM_HOST') or _get(s, 'SIEM_SYSLOG_HOST')}:"
                   f"{_get(s, 'SIEM_PORT') or _get(s, 'SIEM_SYSLOG_PORT') or 514} "
                   f"({(_get(s, 'SIEM_PROTOCOL') or _get(s, 'SIEM_SYSLOG_MODE') or 'udp').lower()})"),
        lambda s: (NOT_CONFIGURED if not (_has(s, 'SIEM_HOST') or _has(s, 'SIEM_SYSLOG_HOST'))
                   else _on_off(_on(s, 'SIEM_ENABLED'))),
        ('services/siem_service.py:SiemService._transmit', 'services/siem_service.py:SiemService._new_tcp'),
        enables=('SIEM_ENABLED',)),
    # INTG-04 part A: GitHub connections (Integrations > Connections), SCM only. Their calls are the integrations' HTTP
    # layer's, made where it makes its session (the GitLab row names the same function). Part A's one caller is the
    # connection test; discovery, refs, files, scans and dependency pull requests follow in parts B-D.
    OutboundPath(
        'scm_github', 'configured', lazy_gettext('GitHub (SCM)'),
        lazy_gettext('Repository discovery, scan refs and trees, file content for AI review and dependency pull '
                     'requests, through GitHub connections (a GitHub App or a personal access token).'),
        (), ('integration_connections.list_connections', {}),
        lambda s: ', '.join(_scm_api_addresses(s, 'github')),
        lambda s: ON if _scm_api_addresses(s, 'github') else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',)),
    # INTG-07 part A: Azure DevOps connections (Integrations > Connections), Services and Server. Their calls are the
    # integrations' HTTP layer's, the Entra token request included; part A's one caller is the connection test, and
    # discovery, refs, files, scans and dependency pull requests follow in parts B-D. Boards has its own row below
    # (`azure_devops`, INTG-05 part D).
    OutboundPath(
        'scm_azure_devops', 'configured', lazy_gettext('Azure DevOps (SCM)'),
        lazy_gettext('Repository discovery, scan refs and trees, file content for AI review and dependency pull '
                     'requests, through Azure DevOps connections (a Microsoft Entra service principal or a personal '
                     'access token); a service principal also reaches Microsoft Entra for its token.'),
        (), ('integration_connections.list_connections', {}),
        lambda s: ', '.join(_azure_devops_scm_addresses(s)),
        lambda s: ON if _azure_devops_scm_addresses(s) else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',)),
    # INTG-08 part A: Bitbucket connections (Integrations > Connections), Cloud and Data Center, SCM only. Their calls are
    # the integrations' HTTP layer's; Cloud's go to `api.bitbucket.org`, Data Center's to the installation (an
    # air-gapped installation never leaves its network). Its callers are the connection test (part A), discovery (B),
    # refs, trees, files and the scan runner's clone (C) and the dependency pull requests (D, also under `renovate`).
    OutboundPath(
        'scm_bitbucket', 'configured', lazy_gettext('Bitbucket (SCM)'),
        lazy_gettext('Repository discovery, scan refs and trees, file content for AI review and dependency pull '
                     'requests, through Bitbucket connections (Cloud at api.bitbucket.org with an API token or an '
                     'access token; Data Center at your own address with an HTTP access token).'),
        (), ('integration_connections.list_connections', {}),
        lambda s: ', '.join(_scm_api_addresses(s, 'bitbucket')),
        lambda s: ON if _scm_api_addresses(s, 'bitbucket') else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',)),
    # INTG-05 part B: GitHub Issues go through the GitHub connections with Issues on (Integrations > Connections), whose
    # calls are the integrations' HTTP layer's, and through the legacy GITHUB_API_TOKEN for the issues opened before
    # (its own urllib request, unchanged). Not configured, the row names api.github.com, where the legacy token would
    # send them.
    OutboundPath(
        'github_issues', 'configured', lazy_gettext('GitHub Issues'),
        lazy_gettext('Opens and syncs issues for findings.'),
        ('GITHUB_API_TOKEN',), _legacy_settings_page(),
        lambda s: ', '.join(_github_issue_addresses(s)) or 'api.github.com',
        lambda s: ON if _github_issue_addresses(s) else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',
         'services/issue_tracker/github.py:GitHubTrackerService._legacy_send')),
    # INTG-05 part C: Jira Cloud issues go through the Jira connections with Issues on (Integrations > Connections), whose
    # calls are the integrations' HTTP layer's, and through the legacy JIRA_URL settings for the issues opened before
    # (their own urllib request, unchanged).
    # INTG-06 part C: a Jira Cloud connection with a scoped API token or a service account reaches Atlassian's API gateway
    # (`api.atlassian.com/ex/jira/<cloudId>/rest/api/3`), and its site once, at save, for the cloud id.
    OutboundPath(
        'jira', 'configured', lazy_gettext('Jira'),
        lazy_gettext('Opens and syncs issues for findings. A Jira Cloud connection with a scoped API token or a service '
                     'account reaches api.atlassian.com; saving it asks the Jira site once for its cloud id '
                     '(/_edge/tenant_info).'),
        ('JIRA_URL', 'JIRA_EMAIL', 'JIRA_API_TOKEN'), _legacy_settings_page(),
        lambda s: ', '.join(_jira_issue_addresses(s)),
        lambda s: ON if _jira_issue_addresses(s) else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',
         'services/issue_tracker/jira.py:JiraTrackerService._legacy_send')),
    # INTG-05 part D: Azure Boards work items go through the Azure DevOps connections with Issues on (Integrations >
    # Connections), whose calls are the integrations' HTTP layer's (the Entra token request included), and through
    # the legacy AZURE_DEVOPS_TOKEN for the work items opened before (its own urllib request, unchanged; INTG-01 H14:
    # the organisation is part of each of those links' `org/project` target, so no organisation setting exists).
    OutboundPath(
        'azure_devops', 'configured', lazy_gettext('Azure DevOps'),
        lazy_gettext('Opens and syncs issues for findings.'),
        ('AZURE_DEVOPS_TOKEN',), _legacy_settings_page(),
        lambda s: ', '.join(_azure_boards_addresses(s)),
        lambda s: ON if _azure_boards_addresses(s) else NOT_CONFIGURED,
        ('services/integrations/http.py:IntegrationHttp._new_session',
         'services/issue_tracker/azure_devops.py:AzureDevOpsTrackerService._send')),
    # ADV-15 (e): the registries and mirrors the operator defines. The calls to them are the ones the No-Fix release
    # check and the package content check already list above (their own `callers`), so this row names none; it says
    # where those calls go once a route points at a profile.
    OutboundPath(
        'registry_profiles', 'configured', lazy_gettext('Package registry profiles'),
        lazy_gettext('Your own Maven, PyPI, npm and NuGet registries and mirrors, set on the Package registries page. '
                     'The awaiting-fix release check and the package content check ask the profile whose route matches a '
                     'package.'),
        ('NO_FIX_AUTO_RA_ENABLED', 'ADV_CONTENT_CHECK_ENABLED'), ('config.package_registries', {}),
        lambda s: ', '.join(_routed_profile_hosts()),
        _registry_profiles_state,
        (),
        offline=lazy_gettext('Works without internet when the profile points at a host inside your network.'),
        feed=outside(lazy_gettext('Your own registries are not a data source of ours: they are asked next to the feed, '
                                  'not instead of it.'))),
    OutboundPath(
        'kubernetes', 'configured', lazy_gettext('Kubernetes API'),
        lazy_gettext('Creates, watches and cleans up scan jobs, every minute while scans are enabled.'),
        ('MANUAL_SCAN_ENABLED', 'MANUAL_SCAN_K8S_API_URL'), _settings_page('scans'),
        lambda s: str(_get(s, 'MANUAL_SCAN_K8S_API_URL') or lazy_gettext('the in-cluster Kubernetes API')),
        lambda s: _scan_path(s),
        ('services/k8s_scan_job_service.py:K8sApiClient._http_request',), enables=('MANUAL_SCAN_ENABLED',)),
    # --- connection tests ------------------------------------------------------------------------------------------
    # The GitLab test (Integrations > Connections) sends through the integrations' HTTP layer since INTG-03
    # part B: its call is the GitLab row's `IntegrationHttp._new_session`. The legacy `test_gitlab` went with the SCM
    # Integration tab's Test button (INTG-SCM-TAB-RETIRE-01 part B).
    OutboundPath(
        'connection_tests', 'on_demand', lazy_gettext('Test buttons'),
        lazy_gettext('The Test connection buttons on the settings pages and on Integrations › Connections reach the '
                     'service being tested.'),
        (), _connections_page(),
        lambda s: str(lazy_gettext('the service being tested')),
        lambda s: ON_DEMAND,
        ('routes/config.py:test_keycloak', 'routes/config.py:test_ai_review', 'routes/config.py:test_smtp')),
)

BY_KEY = {path.key: path for path in PATHS}

_CREDENTIALS_IN_URL = re.compile(r'(?i)(\b[a-z][a-z0-9+.-]*://)[^/@\s]+@')


def mask_credentials(text) -> str:
    """`scheme://user:secret@host` -> `scheme://***@host`; an address from a setting may carry a login."""
    return _CREDENTIALS_IN_URL.sub(r'\1***@', str(text or ''))


class _ReadRecorder:
    """The settings service, noting whether any read failed. Some readers (ManualScanSettings, is_production) catch a
    failed read and fall back to "off"; for this page that would be a guess, so the row says UNKNOWN instead."""

    def __init__(self, settings):
        self._settings = settings
        self.failed = False

    @property
    def service(self):
        """The settings object this recorder wraps (for a reader that must see the service itself, not a wrapper)."""
        return self._settings

    def __getattr__(self, name):
        attr = getattr(self._settings, name)
        if not callable(attr):
            return attr

        def recorded(*args, **kwargs):
            try:
                return attr(*args, **kwargs)
            except Exception:
                self.failed = True
                raise
        return recorded


def evaluate(settings=None, keys=None) -> list:
    """One row per path, in PATHS order: key, group, label, purpose, destination (credentials masked), state,
    switches, settings_link, offline, runner. A path whose settings cannot be read is UNKNOWN, never ON or OFF.

    `keys` (INT-07): only these paths, still in PATHS order, so a page that shows a few rows does not run the others'
    reads (the webhook count, the registry profiles)."""
    if settings is None:
        from services.settings_service import SettingsService
        settings = SettingsService()
    rows = []
    for path in PATHS:
        if keys is not None and path.key not in keys:
            continue
        recorder = _ReadRecorder(settings)
        purpose = path.purpose
        try:
            state = path.state(recorder)
            if path.feed is not None and path.feed.kind == COVERED:
                state = feed_mode_state(recorder, state)
            destination = mask_credentials(path.destination(recorder))
            if path.purpose_for is not None:
                purpose = path.purpose_for(recorder) or purpose
        except Exception:
            logger.warning('[OUTBOUND] could not evaluate %s', path.key, exc_info=True)
            recorder.failed = True
        if recorder.failed:
            state, destination = UNKNOWN, ''
        rows.append({'key': path.key, 'group': path.group, 'label': path.label, 'purpose': purpose,
                     'destination': destination, 'state': state, 'switches': path.switches,
                     'settings_link': path.settings_link, 'offline': path.offline, 'runner': path.runner,
                     'feed': _feed_row(path.feed)})
    return rows


def _feed_row(feed):
    """A path's coverage as the page reads it; None when the path has none."""
    if feed is None:
        return None
    return {'kind': feed.kind, 'sections': feed.sections, 'reason': feed.reason, 'follow_up': feed.follow_up,
            'closed': feed.closed_in_feed_mode}


def in_feed_mode(settings=None) -> bool:
    """Whether the installation is in feed mode (`intel_feed_client.feed_enabled`), for the pages that say so. A setting
    that cannot be read is not feed mode here: the rows already say UNKNOWN, and a page must not claim a mode it could
    not confirm."""
    from services.intel_feed_client import feed_enabled
    try:
        return feed_enabled(settings)
    except Exception:
        logger.warning('[OUTBOUND] could not read the feed mode', exc_info=True)
        return False


def feed_summary(rows) -> dict:
    """INT-09 part 2: the counts for the line Connected features shows while the intel feed is on, from `evaluate()`
    rows: paths whose data comes from the feed, paths still waiting for a feed section whose direct request still runs
    (`planned`), planned paths whose direct request is already closed in feed mode and read local data only (`closed`,
    INT-09 review F10), and paths outside the feed (the ones marked so, and the installation's own services, AI
    providers and test buttons). The feed's own path is none of them."""
    kinds = [row['feed']['kind'] if row.get('feed') else None for row in rows]
    closed = sum(1 for row in rows if row.get('feed') and row['feed']['kind'] == PLANNED and row['feed'].get('closed'))
    return {'covered': kinds.count(COVERED), 'planned': kinds.count(PLANNED) - closed, 'closed': closed,
            'outside': kinds.count(OUTSIDE) + kinds.count(None)}


def network_notes(settings=None) -> dict:
    """AIR-01 part 6: {switch key: [note, …]}, one note per path the key turns on, in PATHS order. A note is plain
    text (no lazy strings: the page escapes it): the path's key and label, where it goes now (credentials masked;
    empty when unknown or not configured) and what an offline installation uses instead."""
    notes = {}
    for row in evaluate(settings):
        path = BY_KEY[row['key']]
        note = {'path': path.key, 'label': str(path.label), 'hosts': row['destination'],
                'offline': str(path.offline) if path.offline else '', 'feed': _feed_note(path.feed)}
        for key in path.enables:
            notes.setdefault(key, []).append(note)
    return notes


def _feed_note(feed) -> str:
    """One plain sentence under the switch about the intel feed; '' when the feed has nothing to say about the path."""
    if feed is None:
        return ''
    if feed.kind == COVERED:
        return gettext('While the intel feed is on, it brings this in and the download is skipped.')
    if feed.kind == PLANNED and feed.closed_in_feed_mode:
        if feed.reason:
            return str(feed.reason)
        return gettext('While the intel feed is on, this download does not run: the checks read local data only.')
    if feed.kind == PLANNED:
        return gettext('The intel feed does not carry this yet.')
    return ''
