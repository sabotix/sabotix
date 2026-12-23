"""Preflight checks shared by the Scans UI and API."""

import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from flask_babel import gettext, ngettext
from sqlalchemy.exc import SQLAlchemyError

from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services.settings_service import SettingUnreadable, secret_unreadable_message

logger = logging.getLogger(__name__)


def _check(key, label, status, detail, remediation=None):
    row = {'key': key, 'label': label, 'status': status, 'detail': detail}
    if remediation:
        row['remediation'] = remediation
    return row


def _sentences(*parts):
    return ' '.join(str(part) for part in parts if part)


def _rules_volume_offered(settings, runners=None):
    """Whether a Semgrep rules volume (a ConfigMap or claim, `MANUAL_SCAN_SEMGREP_RULES_VOLUME`) can be used at all.
    In `direct` mode this application builds the Kubernetes Job, so it can. In `runner` mode the volume reaches a scan only
    through a runner that announces it in `features.volumes` (`scan_job_plan.provided_volumes`; the Kubernetes executor
    does when it is configured with one, the in-process executor of a Docker Compose installation never does), so the
    sentence offers it only when a runner that is not paused announces it. `runners` are the rows `check_readiness` read."""
    if getattr(settings, 'dispatch_mode', ms.DISPATCH_MODE_DIRECT) != ms.DISPATCH_MODE_RUNNER:
        return True
    for runner in runners or ():
        features = (runner.info or {}).get('features') if isinstance(runner.info, dict) else None
        volumes = features.get('volumes') if isinstance(features, dict) else None
        if not runner.paused and isinstance(volumes, list) and k8s.SEMGREP_RULES_VOLUME_NAME in volumes:
            return True
    return False


def _semgrep_rules_check(settings, session=None, runners=None):
    """Where Semgrep's rules come from (AIR-04), and whether they are only the bundled open rules (AIR-08). Whether
    the ConfigMap or claim exists is not read: that needs RBAC the dispatcher does not have, so a missing volume shows
    up as a failed scan, not here. Nor is the runner image read: in `direct` mode the bundled rules need an image built
    from release 0.8.0 or later, and the check says so (`ms.bundled_rules_may_be_missing`). With a session, what the
    scans on the configured image's digest already showed (`scan_diagnostics_service.bundled_rules_evidence`) drops
    that sentence once a scan ran the rules, and makes it a warning, never a block, once one failed without them."""
    label = gettext('Semgrep rules')
    volume = getattr(settings, 'semgrep_rules_volume', '')
    volume_offered = _rules_volume_offered(settings, runners)
    try:
        ref = ms.parse_semgrep_rules_volume(volume)
    except ms.ManualScanConflict:
        return _check('semgrep_rules', label, 'blocked',
                      gettext('MANUAL_SCAN_SEMGREP_RULES_VOLUME is not configmap/<name> or pvc/<name>: %(value)s.',
                              value=repr(volume)),
                      gettext('Set it to the ConfigMap or claim holding the rules, or clear it to use the bundled open '
                              'rules.') if volume_offered else
                      gettext('Clear it to use the bundled open rules: no scan runner supplies a Semgrep rules volume.'))
    configs = tuple(settings.semgrep_rulesets)
    info = ms.bundled_semgrep_rules()
    bundled = ms.SEMGREP_BUNDLED_RULES_PATH in configs and info is not None
    evidence = {'state': 'unknown'}
    if bundled and session is not None:
        from services.scan_diagnostics_service import bundled_rules_evidence
        try:
            evidence = bundled_rules_evidence(session, settings)
        except SQLAlchemyError:
            logger.warning('Scan readiness: the bundled rules evidence could not be read.', exc_info=True)
    image_note = (gettext('Needs a runner image from release %(release)s or later.',
                          release=ms.SEMGREP_BUNDLED_RULES_MIN_RELEASE)
                  if ms.bundled_rules_may_be_missing(settings) and evidence['state'] != 'verified' else None)
    also = ([gettext('Also the bundled open rules (%(count)s rules, version %(version)s).',
                     count=info['rules'], version=info['version']), image_note] if bundled else [])
    # PROD-02-F2-4 (owner decision, rush review): only Semgrep-hosted configs are Registry rules; a URL to the
    # organisation's own rules host runs with the switch off and the feed on, and needs only a route to that host.
    packs = [config for config in configs if ms.is_semgrep_hosted_config(config)]
    own_urls = [config for config in configs if ms.is_own_rules_url(config)]
    # Shown masked, as the scan page shows them (`_shown_config`): a URL may carry a login.
    from services.scan_diagnostics_service import _shown_config
    own_note = (gettext('Semgrep reads rules from %(urls)s at scan time and needs network access to that host.',
                        urls=', '.join(_shown_config(url) for url in own_urls)) if own_urls else None)
    ignored = tuple(getattr(settings, 'semgrep_registry_ignored', ()) or ())
    ignored_note = (gettext('MANUAL_SCAN_SEMGREP_RULESET names %(packs)s, which is not used while Semgrep Registry '
                            'rules are off (the default).', packs=', '.join(map(_shown_config, ignored)))
                    if ignored else None)
    if ref is not None:
        row = _check('semgrep_rules', label, 'ready',
                     _sentences(gettext('Semgrep reads local rules from %(volume)s, mounted read-only at %(path)s; '
                                        'the Semgrep Registry is not used.',
                                        volume=volume, path=ms.SEMGREP_LOCAL_RULES_PATH), *also))
    elif packs:
        if getattr(settings, 'feed_mode', False):
            # INT-09 K3 = 1: an administrator wrote a Registry pack, so the scan leaves the intel feed on purpose.
            row = _check('semgrep_rules', label, 'warning',
                         _sentences(gettext('The intel feed is on, but Semgrep downloads %(packs)s from the Semgrep '
                                            'Registry at scan time: outside the feed, which the Semgrep Rules License '
                                            'does not let carry them (needs access to semgrep.dev).',
                                            packs=', '.join(map(_shown_config, packs))), own_note, *also),
                         gettext('To stay inside the feed, turn off Semgrep Registry rules '
                                 '(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED) to use the bundled open rules, or mount '
                                 'your own rules: see docs/semgrep-rules.md.'))
        else:
            row = _check('semgrep_rules', label, 'ready',
                         _sentences(gettext('Semgrep downloads %(packs)s from the Semgrep Registry at scan time (needs '
                                            'access to semgrep.dev). An administrator turned Semgrep Registry rules on, '
                                            'which are under the Semgrep Rules License v1.0: internal business '
                                            'purposes only.', packs=', '.join(map(_shown_config, packs))), own_note,
                                    *also),
                         gettext('Without access to semgrep.dev, choose the bundled open rules or mount your own '
                                 'rules: see docs/semgrep-rules.md.'))
    elif own_urls:
        row = _check('semgrep_rules', label, 'ready', _sentences(own_note, ignored_note, *also))
    elif ms.semgrep_bundled_only(configs) and info is not None:
        # PROD-02-F2-4: an installation that ran p/default before still has its packs in the setting; say they are idle.
        feed_note = (gettext('The intel feed is on, so the Semgrep Registry is not contacted: the Semgrep Rules License '
                             'does not let the feed carry its rules.') if getattr(settings, 'feed_mode', False) else None)
        row = _check('semgrep_rules', label, 'warning',
                     _sentences(gettext('Semgrep runs only the bundled open rules: %(count)s rules for %(languages)s. '
                                        'That is far narrower than the Semgrep Registry\'s p/default, so a scan '
                                        'without findings is not a clean bill.',
                                        count=info['rules'], languages=', '.join(info['languages'])),
                                ignored_note, feed_note, image_note),
                     gettext('Add rules you are licensed to use from a ConfigMap or claim '
                             '(MANUAL_SCAN_SEMGREP_RULES_VOLUME), or, if your organization may use the Semgrep Rules '
                             'License v1.0 rules, turn on Semgrep Registry rules '
                             '(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED): see docs/semgrep-rules.md.') if volume_offered else
                     # A runner mode with no runner that supplies a rules volume (a Docker Compose installation): the
                     # volume is no way to add rules there, a rules host of the organisation's own and the Registry are.
                     gettext('Add rules you are licensed to use from your own rules host (a URL in '
                             'MANUAL_SCAN_SEMGREP_RULESET), or, if your organization may use the Semgrep Rules '
                             'License v1.0 rules, turn on Semgrep Registry rules '
                             '(MANUAL_SCAN_SEMGREP_REGISTRY_ENABLED): see docs/semgrep-rules.md.'))
        # The setup checklist says this row in its own, shorter words (`setup_checklist._read_run_scan`).
        row['summary'] = gettext('Semgrep runs only the bundled rules, which cover %(languages)s. A scan without '
                                 'findings does not mean the code is clean. You can add more rules under '
                                 'Settings › Scans.', languages=', '.join(info['languages']))
    else:
        row = _check('semgrep_rules', label, 'ready',
                     _sentences(gettext('Semgrep uses the configured rules: %(configs)s.',
                                        configs=', '.join(map(_shown_config, configs))),
                                *also))
    if evidence['state'] == 'missing':
        return _check('semgrep_rules', label, 'warning',
                      _sentences(row['detail'],
                                 gettext('Scan #%(id)s on the configured runner image failed with Semgrep exit '
                                         'code 7: that image does not carry the bundled open rules.',
                                         id=evidence['job_id'])),
                      gettext('Configure a runner image built from release %(release)s or later, or mount your own '
                              'rules (Local Semgrep rules) or turn on Semgrep Registry rules under Scans, '
                              'Runner.', release=ms.SEMGREP_BUNDLED_RULES_MIN_RELEASE))
    return row


def _grype_db_check(settings):
    """MS-GRYPE-01, part 2: Grype downloads its database (about 4 GiB unpacked) from grype.anchore.io for every scan and has
    no offline source yet, so with the intel feed on or a scanner database volume set (the installation scans offline) a scan
    that selects it is refused (`ms.assert_grype_database_available`); this row says so before anyone starts one.
    A warning, never `blocked`: a blocked row stops every scan of the environment (`action_capability_service` hides the
    Run scan control), while only the Grype option is refused (the form disables it, the queue refuses it)."""
    label = gettext('Grype database')
    if ms.grype_needs_online_database(settings):
        return _check('grype_db', label, 'warning', ms.ManualScanConflict(ms.GRYPE_OFFLINE_REFUSAL).user_message(),
                      gettext('Take Grype out of MANUAL_SCAN_SCANNERS while the intel feed is on or '
                              'MANUAL_SCAN_SCANNER_DB_VOLUME is set.'))
    if getattr(settings, 'dispatch_mode', ms.DISPATCH_MODE_DIRECT) == ms.DISPATCH_MODE_RUNNER:
        # What a runner does with it (a scan pod downloads it per scan, a runner that keeps its own scanner data
        # downloads it itself) is the runner's: its executor and data mode are not this row's to guess.
        return _check('grype_db', label, 'ready',
                      gettext("The scan runner gets Grype's vulnerability database (about 4 GiB unpacked) from "
                              "grype.anchore.io; it needs egress to that address on port 443."))
    return _check('grype_db', label, 'ready',
                  gettext('Each Grype scan downloads its vulnerability database from grype.anchore.io (about 4 GiB '
                          'unpacked, into a volume of its own in the scan pod); the runner needs egress to that '
                          'address on port 443.'))


def _scanner_db_check(settings):
    """Where Trivy's and OSV-Scanner's databases come from (AIR-06). The claim's contents are not read here: the runner
    refuses an offline OSV scan with no local database (`osv_offline_prepare`, exit 78) and Trivy refuses a missing DB
    itself, so neither reports a clean scan.

    INT-09 part 6: with the intel feed on, OSV-Scanner needs the offline volume (`blocked` without it: the scan would
    query osv.dev), and Trivy, which still reads ghcr.io until the Trivy front exists (K2 = 1), says so."""
    volume = getattr(settings, 'scanner_db_volume', '')
    mirror = str(getattr(settings, 'trivy_db_repository', '') or '').strip()
    label = gettext('Scanner databases')
    feed = bool(getattr(settings, 'feed_mode', False))
    scanners = tuple(getattr(settings, 'scanners', ()) or ())
    try:
        parsed = ms.parse_scanner_db_volume(volume)
        if feed and 'OSV-Scanner' in scanners and not parsed:
            return _check('scanner_db', label, 'blocked',
                          gettext('The intel feed is on, so OSV-Scanner reads its database from the volume the feed '
                                  'fills, and that volume is not set. Scans with OSV-Scanner are refused: without it '
                                  'the scan would query osv.dev.'),
                          gettext("Set MANUAL_SCAN_SCANNER_DB_VOLUME to pvc/<name> and fill it with the runner's "
                                  'scanner-data-update command or its export tool '
                                  'scan-runner/vendor/scripts/intel_feed/export_scanner_db.py (see '
                                  'scan-runner/README.md), or take OSV-Scanner out of MANUAL_SCAN_SCANNERS.'))
        if parsed:
            return _check('scanner_db', label, 'ready',
                          gettext("Trivy and OSV-Scanner scan offline from %(volume)s (trivy/db, trivy/java-db, osv/); "
                                  "keeping those databases current is the installation's job.", volume=volume))
        if mirror:
            return _check('scanner_db', label, 'ready',
                          _sentences(gettext('Trivy downloads its databases from the mirror %(mirror)s and %(java_mirror)s; '
                                             'OSV-Scanner queries osv.dev.',
                                             mirror=mirror, java_mirror=k8s.java_db_repository(mirror)),
                                     _feed_credential_note(settings) if feed else None))
    except ms.ManualScanConflict as exc:
        return _check('scanner_db', label, 'blocked', exc.user_message(),
                      gettext('Set MANUAL_SCAN_SCANNER_DB_VOLUME to pvc/<name> and MANUAL_SCAN_TRIVY_DB_REPOSITORY '
                              'to <registry>/<path>/trivy-db, or clear them.'))
    if feed:
        return _check('scanner_db', label, 'ready',
                      _sentences(gettext('The intel feed is on, but Trivy still downloads its databases from ghcr.io / '
                                         'mirror.gcr.io: they are outside the feed until the terms for redistributing '
                                         'them are settled.'),
                                 _feed_credential_note(settings)))
    return _check('scanner_db', label, 'ready',
                  gettext('Trivy downloads its databases from ghcr.io / mirror.gcr.io and OSV-Scanner queries osv.dev '
                          'at scan time.'))


def _feed_credential_note(settings):
    """A sentence about MANUAL_SCAN_FEED_CREDENTIAL_SECRET (INT-09 part 6, INT-08 part 4) while the feed is on; None
    when unset. The Secret is only ever the installation's: its contents are not read, only whether Trivy gets it."""
    secret = str(getattr(settings, 'feed_credential_secret', '') or '').strip()
    if not secret:
        return None
    if getattr(settings, 'trivy_feed_secret', '') and not getattr(settings, 'scanner_db_volume', ''):
        return gettext('Trivy logs in to the intel feed\'s registry with the Secret %(secret)s in the runner '
                       'namespace, mounted as a file into the Trivy container only; it must be a '
                       'kubernetes.io/dockerconfigjson Secret for that registry.', secret=secret)
    return gettext('The Secret %(secret)s is not given to Trivy: its database does not come from the intel feed\'s '
                   'registry, and the feed credential goes to no other registry.', secret=secret)


#: The scanners that pull Trivy's databases.
_TRIVY_SCANNERS = ('Trivy', 'Trivy Image')


def _registry_front_check(settings):
    """INT-08 part 4: the `registry_front` row, shown only while the runner image or Trivy's database mirror is on
    the intel feed's registry front (the feed address' host); None otherwise. The front's answer to the application's
    own feed key (`registry_front_service.token_probe`, cached) decides the sentence. Every answer but a token is a
    warning, never `blocked`: a node that already has the image keeps scanning, and dispatch does not refuse a scan
    because of the licence (plan section 6). Whether the Secret in the runner namespace holds the same key, and
    whether the runner ServiceAccount names it as an image pull secret (K11 a: that needs RBAC on ServiceAccounts the
    dispatcher does not have), is not read; the row says so."""
    from services import registry_front_service as front
    service = getattr(settings, '_svc', None)
    host = front.front_host(service)
    if not host:
        return None
    try:
        image = k8s.agent_image(settings)
    except ms.ManualScanError:
        image = str(settings._get('MANUAL_SCAN_AGENT_IMAGE', '') or '')
    image_on = front.on_front(image, host)
    trivy_on = (any(scanner in _TRIVY_SCANNERS for scanner in getattr(settings, 'scanners', ()) or ())
                and bool(getattr(settings, 'trivy_db_on_front', False))
                and not getattr(settings, 'scanner_db_volume', ''))
    if not image_on and not trivy_on:
        return None
    label = gettext('Intel feed registry')
    if image_on and trivy_on:
        notes = [gettext('The runner image and Trivy\'s databases come from the intel feed\'s registry at %(host)s.',
                         host=host)]
    elif image_on:
        notes = [gettext('The runner image comes from the intel feed\'s registry at %(host)s.', host=host)]
    else:
        notes = [gettext('Trivy\'s databases come from the intel feed\'s registry at %(host)s.', host=host)]
    remedies = []
    repository = front.reference_repository(image if image_on else settings.trivy_db_repository).lower()
    try:
        probe = front.token_probe(repository, service)
    except Exception:       # advisory: the readiness page opens whatever the probe ran into
        reference = uuid.uuid4().hex[:12]
        logger.warning('Scan readiness: the intel feed registry could not be asked for a token (reference %s).',
                       reference, exc_info=True)
        probe = {'outcome': 'network', 'status': None, 'since': None, 'reference': reference}
    outcome = probe.get('outcome')
    status = 'ready' if outcome == front.OK else 'warning'
    if outcome == front.OK:
        notes.append(gettext('The registry accepted the application\'s feed licence key. Whether the Secret in the '
                             'runner namespace holds the same key, and whether the runner service account names it, '
                             'is not checked.'))
    elif outcome == front.FEED_OFF:
        notes.append(gettext('The intel feed is off, so the application does not check the registry login.'))
        remedies.append(gettext('Switch the intel feed on (Vulnerability Intelligence, Intel feed) to have the login '
                                'checked.'))
    elif outcome == 'licence':
        notes.append(gettext('The registry says the feed licence is not active since %(since)s: images already on the '
                             'nodes and an offline volume keep working, but new image pulls and Trivy database '
                             'downloads fail.', since=probe['since']) if probe.get('since') else
                     gettext('The registry says the feed licence is not active: images already on the nodes and an '
                             'offline volume keep working, but new image pulls and Trivy database downloads fail.'))
        remedies.append(gettext('Renew the licence. Do not rotate the licence key in the runner namespace\'s Secret '
                                'until it is active again: a node checks a new credential with the registry before it '
                                'uses an image it already has.'))
    elif outcome == 'key':
        notes.append(gettext('The registry did not accept the application\'s feed licence key (HTTP 401).'))
        remedies.append(gettext('Check the licence key under Vulnerability Intelligence, Intel feed, and the Secret in '
                                'the runner namespace: see docs/feed-registry-setup.md.'))
    elif outcome == 'network':
        notes.append(gettext('The intel feed\'s registry could not be reached (reference %(reference)s).',
                             reference=probe.get('reference') or '-'))
    else:
        notes.append(gettext('The intel feed\'s registry did not give a pull token (HTTP %(status)s).',
                             status=probe.get('status') or '-'))
    if trivy_on and not str(getattr(settings, 'trivy_feed_secret', '') or '').strip():
        status = 'warning'
        notes.append(gettext('Trivy has no login for it: MANUAL_SCAN_FEED_CREDENTIAL_SECRET is empty, or the intel '
                             'feed is off.'))
        remedies.append(gettext('Set MANUAL_SCAN_FEED_CREDENTIAL_SECRET to the registry login Secret: see '
                                'docs/feed-registry-setup.md.'))
    if trivy_on and not getattr(settings, 'trivy_timeout', ''):
        status = 'warning'
        notes.append(gettext('Trivy downloads its databases from it on every scan, within its timeout of 5 minutes '
                             'by default; the Java database alone is about 1 GB.'))
        remedies.append(gettext('Set MANUAL_SCAN_TRIVY_TIMEOUT to %(timeout)s.',
                                timeout=front.RECOMMENDED_TRIVY_TIMEOUT))
    return _check('registry_front', label, status, _sentences(*notes), _sentences(*remedies) or None)


#: AIR-07: a scanner database older than this at the last scan is a warning. Trivy with --skip-db-update uses a
#: database of any age without a word (AIR-06 §2); a week is what an installation that refreshes weekly still meets.
#: A constant: nobody tunes it.
MAX_SCANNER_DB_AGE = timedelta(days=7)
#: Scanner families and how their task.db_version (scan-runner/runner.py, AIR-06) names the database date.
_DB_FAMILIES = (
    ('Trivy', ('Trivy', 'Trivy Image'), re.compile(r'trivy-db \S+ (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')),
    ('OSV-Scanner', ('OSV-Scanner',), re.compile(r'osv offline (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')),
)


def _database_ages(session):
    """(family, database date, finished_at) of the latest succeeded task; `osv online` has no database date."""
    from models.manual_scan import ManualScanTask
    ages = []
    for family, scanners, pattern in _DB_FAMILIES:
        latest = (session.query(ManualScanTask.db_version, ManualScanTask.finished_at)
                  .filter(ManualScanTask.scanner.in_(scanners),
                          ManualScanTask.status == ManualScanTask.STATUS_SUCCEEDED,
                          ManualScanTask.db_version.isnot(None))
                  .order_by(ManualScanTask.finished_at.desc().nullslast(), ManualScanTask.id.desc())
                  .first())
        match = pattern.search(latest[0]) if latest else None
        if match:
            try:
                updated = datetime.strptime(match.group(1), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
            except ValueError:
                # A runner that read OSV's own dump members wrote `1980-00-00T00:00:00` (their zip time is month 0):
                # that is no date, and it must not take the readiness page down.
                logger.debug('Scan readiness: the %s database date %r is not a date; ignored.', family, match.group(1))
                continue
            finished = latest.finished_at
            if finished is not None:
                finished = (finished.replace(tzinfo=timezone.utc) if finished.tzinfo is None
                            else finished.astimezone(timezone.utc))
            ages.append((family, updated, finished))
    return ages


def scanner_database_dates(session):
    """{family: database date} of the last succeeded scan per family ('Trivy', 'OSV-Scanner'), as readiness reads
    them; the Data sources page (INT-07) shows the same dates."""
    return {family: updated for family, updated, _finished in _database_ages(session)}


def _database_note(family, finished, days):
    """One whole sentence per family (I18N-09): the scanner name is part of the msgid, so a translation can inflect
    it, and the sentences are never spliced together."""
    if family == 'Trivy':
        return ngettext('The last Trivy scan ran on %(date)s with a database %(num)d day old.',
                        'The last Trivy scan ran on %(date)s with a database %(num)d days old.',
                        days, date=f'{finished:%Y-%m-%d}')
    return ngettext('The last OSV-Scanner scan ran on %(date)s with a database %(num)d day old.',
                    'The last OSV-Scanner scan ran on %(date)s with a database %(num)d days old.',
                    days, date=f'{finished:%Y-%m-%d}')


def _stale_remediation(stale):
    """What to refresh, as one sentence for each set of stale families."""
    days = MAX_SCANNER_DB_AGE.days
    if len(stale) > 1:
        return ngettext('Refresh the Trivy and OSV-Scanner databases (the volume or the mirror): older than %(num)d '
                        'day, they miss newer vulnerabilities while the report reads clean.',
                        'Refresh the Trivy and OSV-Scanner databases (the volume or the mirror): older than %(num)d '
                        'days, they miss newer vulnerabilities while the report reads clean.', days)
    if stale[0] == 'Trivy':
        return ngettext('Refresh the Trivy database (the volume or the mirror): older than %(num)d day, it misses '
                        'newer vulnerabilities while the report reads clean.',
                        'Refresh the Trivy database (the volume or the mirror): older than %(num)d days, it misses '
                        'newer vulnerabilities while the report reads clean.', days)
    return ngettext('Refresh the OSV-Scanner database (the volume or the mirror): older than %(num)d day, it misses '
                    'newer vulnerabilities while the report reads clean.',
                    'Refresh the OSV-Scanner database (the volume or the mirror): older than %(num)d days, it misses '
                    'newer vulnerabilities while the report reads clean.', days)


def _feed_newer_note(session, updated):
    """INT-02 part 7: a sentence when the intel feed's newest applied package carries newer OSV data than the
    database the last OSV-Scanner scan used (`updated`); None when it does not, or when nothing is known. Advisory
    only: it never changes the row's status. The comparison is to the second, which is what the runner records. The
    feed's date is the package's `osv-scanner.as_of`: for a delta, the date of a volume with that delta merged in
    (`export_scanner_db.py --delta`, INT-02 open item 12), so a volume that holds only the snapshot gets the note.
    With per-dump dates (INT-02-F6) it is the OLDEST dump's date, the way the runner reports the volume."""
    from services import intel_feed_service
    try:
        with session.begin_nested():
            reference = intel_feed_service.osv_scanner_reference(session)
    except SQLAlchemyError:
        logger.warning('Scan readiness: the intel feed state could not be read.', exc_info=True)
        return None
    if reference is None:
        return None
    # INT-02-F6: the runner reports the OLDEST dump of the volume, so the feed's side is its oldest dump as well; a
    # record without per-dump dates (an older package) keeps comparing the package's newest date.
    dumps = reference.get('dumps') or {}
    feed_as_of = (min(dumps.values()) if dumps else reference['as_of']).replace(microsecond=0)
    if feed_as_of <= updated:
        return None
    return gettext('The intel feed has newer OSV data than that database (as of %(date)s, package %(sequence)s). '
                   "Refill the volume with the runner's scanner-data-update command or its export tool "
                   'scan-runner/vendor/scripts/intel_feed/export_scanner_db.py (see scan-runner/README.md).',
                   date=f'{feed_as_of:%Y-%m-%d}', sequence=reference['sequence'])


#: INT-09 part 6: the feed's Trivy database image is created a little after the database it holds is built, and the
#: runner records the database's own date; a difference within this is the same database. A constant: nobody tunes it.
#: Differs from OSV's tolerance (none, to the second) on purpose: the image is built after the database, and zero would
#: raise the "newer" note on every new runner image, which is advice only.
TRIVY_FEED_TOLERANCE = timedelta(hours=1)


def _trivy_feed_newer_note(session, updated):
    """A sentence when the intel feed's newest applied package names a Trivy database newer than the one the last
    Trivy scan used (`updated`); None when it does not, or when nothing is known. Advisory only, like the OSV one."""
    from services import intel_feed_service
    try:
        with session.begin_nested():
            reference = intel_feed_service.trivy_db_reference(session)
    except SQLAlchemyError:
        logger.warning('Scan readiness: the intel feed state could not be read.', exc_info=True)
        return None
    if reference is None or reference['created'].replace(microsecond=0) <= updated + TRIVY_FEED_TOLERANCE:
        return None
    return gettext('The intel feed names a newer Trivy database than the one the last scan used (as of %(date)s, '
                   'package %(sequence)s).', date=f"{reference['created']:%Y-%m-%d}", sequence=reference['sequence'])


def _with_database_age(row, session, *, check_feed=False, check_trivy_feed=False):
    """The scanner_db row, told how old the database was at the last scan; `warning` past MAX_SCANNER_DB_AGE. With
    `check_feed` (OSV-Scanner reads a volume), it also says when the intel feed has newer OSV data than that database,
    and, while the feed is not being downloaded (INT-03 part 7), that newer data would not show; those sentences never
    change the status."""
    if row['status'] != 'ready' or session is None:
        return row
    ages = _database_ages(session)
    if not ages:
        return {**row, 'detail': f"{row['detail']} {gettext('No scan has recorded a database date yet.')}"}
    notes, stale = [], []
    for family, updated, finished in ages:
        # Without a completion time we cannot infer age at the scan. Keep the database date available to
        # Data sources and the feed comparison, but do not substitute today's age for missing evidence.
        if finished is not None:
            age = max(finished - updated, timedelta(0))
            notes.append(_database_note(family, finished, age.days))
            if age > MAX_SCANNER_DB_AGE:
                stale.append(family)
        if family == 'Trivy' and check_trivy_feed:
            trivy_note = _trivy_feed_newer_note(session, updated)
            if trivy_note:
                notes.append(trivy_note)
        if family == 'OSV-Scanner' and check_feed:
            feed_note = _feed_newer_note(session, updated)
            if feed_note:
                notes.append(feed_note)
            # INT-03 part 7: while the feed is not downloaded, its newer data would not show above either.
            from services import intel_feed_card_service
            stalled_note = intel_feed_card_service.stalled_note(session)
            if stalled_note:
                notes.append(stalled_note)
    detail = ' '.join([row['detail'], *notes])
    if not stale:
        return {**row, 'detail': detail}
    return _check('scanner_db', row['label'], 'warning', detail, _stale_remediation(stale))


#: INT-09 part 9, K4 (user decision 2026-10-10): a Dependency-Check database older than this at the last scan is a
#: warning, and the scan still runs. A constant: nobody tunes it.
MAX_DEPCHECK_DB_AGE = timedelta(days=30)
#: The scanners the `scanner_db` row speaks for (Trivy's and OSV-Scanner's databases); Dependency-Check has its own row.
_SCANNER_DB_ROW_SCANNERS = ('Trivy', 'Trivy Image', 'OSV-Scanner')
#: What the runner records as a Dependency-Check task's `db_version` (INT-09 part 9, the contract P9-3 writes):
#: `depcheck <NVD data date, UTC> (...)` when it read the volume's database, `depcheck db_version_mismatch: ...` or
#: `depcheck no_database` when it did not start. Anything else (an older runner) says nothing.
_DEPCHECK_DATE = re.compile(r'^depcheck (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})')
_DEPCHECK_REFUSED = re.compile(r'^depcheck (db_version_mismatch|no_database)\b')


def _latest_depcheck_version(session):
    """The `db_version` of the newest finished Dependency-Check task that recorded one in the runner's format, whatever
    its status (a refused start is a failed task); None when there is none."""
    from models.manual_scan import ManualScanTask
    latest = (session.query(ManualScanTask.db_version)
              .filter(ManualScanTask.scanner == 'Dependency-Check',
                      ManualScanTask.db_version.like('depcheck %'))
              .order_by(ManualScanTask.finished_at.desc().nullslast(), ManualScanTask.id.desc())
              .first())
    return latest[0] if latest else None


def depcheck_database_date(session):
    """The NVD data date (aware, UTC) the last Dependency-Check scan read from the volume, or None. The Data sources
    page (INT-07) shows it as the NVD row's last update."""
    return _depcheck_date_of(_latest_depcheck_version(session))


def _depcheck_date_of(db_version):
    match = _DEPCHECK_DATE.match(db_version or '')
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), '%Y-%m-%dT%H:%M:%S').replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _depcheck_feed_newer_note(session, updated):
    """A sentence when the intel feed's newest applied package carries newer NVD data (`nvd-datafeed`) than the
    database the last Dependency-Check scan used; None otherwise. Advisory only, like the OSV one."""
    from services import intel_feed_service
    try:
        with session.begin_nested():
            reference = intel_feed_service.depcheck_reference(session)
    except SQLAlchemyError:
        logger.warning('Scan readiness: the intel feed state could not be read.', exc_info=True)
        return None
    if reference is None or reference['as_of'].replace(microsecond=0) <= updated:
        return None
    return gettext('The intel feed has newer NVD data than that database (as of %(date)s, package %(sequence)s). '
                   "Refill the volume with the runner's scanner-data-update command (UPDATE_DEPCHECK=1) or its "
                   'export tool scan-runner/vendor/scripts/intel_feed/export_scanner_db.py --depcheck (see '
                   'scan-runner/README.md); the Dependency-Check updater builds it on its next run.',
                   date=f"{reference['as_of']:%Y-%m-%d}", sequence=reference['sequence'])


def _depcheck_db_check(settings, session):
    """INT-09 part 9: where Dependency-Check's data comes from, shown while build-required SCA is on and the intel feed
    is on; None with the feed off (review F1: Dependency-Check then runs as it always did, whatever the scanner
    database volume says, and the `scanner_db` row speaks for that volume).

    With the volume, Dependency-Check reads only the database the updater builds there and asks no other host. The
    volume's contents are not read here: what the last scan recorded says how old its NVD data was (K4: a warning past
    MAX_DEPCHECK_DB_AGE, the scan still runs), or why it did not start (a warning too: only Dependency-Check stops, and
    a blocked row would hide the scan that shows the updater has run). With the feed on, no volume or no Maven
    registry profile of the installation's own (K7) is `blocked`, as the gate refuses those scans."""
    feed = bool(getattr(settings, 'feed_mode', False))
    if not feed:
        return None
    label = gettext('Dependency-Check database')
    volume = getattr(settings, 'scanner_db_volume', '')
    try:
        parsed = ms.parse_scanner_db_volume(volume)
    except ms.ManualScanConflict as exc:
        return _check('depcheck_db', label, 'blocked', exc.user_message(),
                      gettext('Set MANUAL_SCAN_SCANNER_DB_VOLUME to pvc/<name>, or clear it.'))
    if not parsed:
        return _check('depcheck_db', label, 'blocked',
                      gettext('The intel feed is on, so Dependency-Check reads only the database the updater builds '
                              'on the scanner database volume, and that volume is not set. Scans with '
                              'Dependency-Check are refused: without it the scan would download its NVD data from '
                              'the internet.'),
                      gettext('Set MANUAL_SCAN_SCANNER_DB_VOLUME to pvc/<name>, fill it with '
                              'scan-runner/vendor/scripts/intel_feed/export_scanner_db.py --depcheck and run the '
                              "Dependency-Check updater (the runner's scanner-data-update command with "
                              'UPDATE_DEPCHECK=1 does both; see scan-runner/README.md), or switch build-required SCA '
                              'off.'))
    if not str(getattr(settings, 'build_registry_profile', '') or '').strip():
        return _check('depcheck_db', label, 'blocked',
                      gettext('The intel feed is on and no Maven registry profile of your own is enabled: a build '
                              'would resolve its dependencies from public Maven Central, so build-required SCA is '
                              'refused.'),
                      gettext('Add your Maven repository under Package Registries, or switch build-required SCA off.'))
    detail = gettext('Dependency-Check scans offline from %(volume)s (depcheck/): it reads the database the '
                     'Dependency-Check updater builds there and asks no other host. Central, OSS Index and the npm, '
                     'Yarn and pnpm audits are off.', volume=volume)
    if session is None:
        return _check('depcheck_db', label, 'ready', detail)
    try:
        with session.begin_nested():
            latest = _latest_depcheck_version(session)
    except SQLAlchemyError:
        logger.warning('Scan readiness: the last Dependency-Check database could not be read.', exc_info=True)
        return _check('depcheck_db', label, 'ready', detail)
    if latest is None:
        return _check('depcheck_db', label, 'ready',
                      _sentences(detail, gettext('No Dependency-Check scan has recorded a database date yet.')))
    refused = _DEPCHECK_REFUSED.match(latest)
    if refused:
        reason = (gettext('The last Dependency-Check scan did not start: the database on the volume was built by '
                          'another Dependency-Check version than the one in the runner image.')
                  if refused.group(1) == 'db_version_mismatch' else
                  gettext('The last Dependency-Check scan did not start: the volume holds no Dependency-Check '
                          'database yet.'))
        return _check('depcheck_db', label, 'warning', _sentences(detail, reason),
                      gettext('Run the Dependency-Check updater with the runner image the scans use.'))
    updated = _depcheck_date_of(latest)
    if updated is None:
        return _check('depcheck_db', label, 'ready', detail)
    days = (datetime.now(timezone.utc) - updated).days
    notes = [ngettext('The last Dependency-Check scan used NVD data from %(date)s (%(num)d day old).',
                      'The last Dependency-Check scan used NVD data from %(date)s (%(num)d days old).',
                      days, date=f'{updated:%Y-%m-%d}'),
             _depcheck_feed_newer_note(session, updated)]
    if datetime.now(timezone.utc) - updated <= MAX_DEPCHECK_DB_AGE:
        return _check('depcheck_db', label, 'ready', _sentences(detail, *notes))
    return _check('depcheck_db', label, 'warning', _sentences(detail, *notes),
                  ngettext('Refill the volume and run the Dependency-Check updater: NVD data older than %(num)d day '
                           'misses newer vulnerabilities while the report reads clean.',
                           'Refill the volume and run the Dependency-Check updater: NVD data older than %(num)d days '
                           'misses newer vulnerabilities while the report reads clean.', MAX_DEPCHECK_DB_AGE.days))


def _nuget_note(settings):
    """MS-07N: one sentence on how the build sandbox restores .NET projects for Trivy, added to the row's detail; it never
    changes the row's status (a .NET scan is refused or not at queue time, with its own sentence)."""
    profiles = list(getattr(settings, 'nuget_registries', None) or [])
    if getattr(settings, 'feed_mode', False):
        if not profiles:
            return gettext('.NET projects (Trivy) are not restored while the intel feed is on and no NuGet registry '
                           'profile of your own is enabled.')
        return gettext('.NET projects (Trivy) restore only through the NuGet registry profile %(name)s.',
                       name=str(profiles[0].get('name') or ''))
    usable = [p for p in profiles if ms.nuget_registry_refusal(p) is None]
    note = ngettext('.NET projects (Trivy) restore from nuget.org and %(num)d NuGet registry profile; a feed without a '
                    'profile is refused.',
                    '.NET projects (Trivy) restore from nuget.org and %(num)d NuGet registry profiles; a feed without a '
                    'profile is refused.', len(usable))
    if len(usable) < len(profiles):
        note = _sentences(note, gettext('A NuGet registry profile that is not https with TLS verification, or that uses '
                                        'bearer or header authentication, is not used by the build sandbox.'))
    return note


def _build_sandbox_check(settings):
    """Manual scan 07-2: the build sandbox, shown while build-required SCA is on. Blocked without its pinned image, with
    a registry profile it may not use (S4 = 1) or whose credential is not set, and in feed mode without a profile of the
    installation's own (K7, the `depcheck_db` row says it too). With the feed off and no profile the build resolves
    from public Maven Central (S3 = 1): a warning that advises a mirror. The NetworkPolicy that keeps the build pod to
    the registry cannot be read from here, so every row reminds of it. The credential's value is never read: only
    whether it is set."""
    label = gettext('Build sandbox')
    network = gettext('The application cannot see the cluster\'s NetworkPolicies: check that the build pod '
                      '(label secops.io/build-sandbox) reaches only this registry (docs/deployment-network.md, '
                      '"Build sandbox").')
    image = str(getattr(settings, 'build_image', '') or '')
    if not ms.build_image_pinned(image):
        return _check('build_sandbox', label, 'blocked',
                      gettext('Build-required SCA is on, but the build sandbox image is not set or not pinned by '
                              'digest, so scans with Dependency-Check are refused.'),
                      gettext('Set MANUAL_SCAN_BUILD_IMAGE to the scan-build-sandbox image, as '
                              '<image>@sha256:..., or switch build-required SCA off.'))
    registry = getattr(settings, 'build_registry', None)
    refusal = ms.build_registry_refusal(registry)
    if refusal is not None:
        return _check('build_sandbox', label, 'blocked', refusal.user_message(),
                      gettext('Use https with TLS verification on for the Maven registry profile, or disable it.'))
    if not registry:
        if getattr(settings, 'feed_mode', False):
            return _check('build_sandbox', label, 'blocked',
                          gettext('The intel feed is on and no Maven registry profile of your own is enabled: the '
                                  'build sandbox has no registry to resolve dependencies from.'),
                          gettext('Add your Maven repository under Package Registries, or switch build-required SCA '
                                  'off.'))
        return _check('build_sandbox', label, 'warning',
                      _sentences(gettext('No Maven registry profile of your own is enabled, so the build sandbox '
                                         'resolves dependencies from public Maven Central (needs access to '
                                         'repo.maven.apache.org).'), _nuget_note(settings), network),
                      gettext('Add your Maven repository (a mirror of Maven Central) under Package Registries.'))
    name = str(registry.get('name') or '')
    if str(registry.get('auth_type') or 'none') != 'none':
        key = str(registry.get('secret_setting_key') or '')
        try:
            credential = str(settings._get(key, '') or '')
        except SettingUnreadable:
            credential = None           # SEC-24: stored, and it does not open with this installation's key
        if credential is None:
            return _check('build_sandbox', label, 'blocked',
                          gettext('The credential of the Maven registry profile %(name)s is stored but cannot be read; '
                                  'Dependency-Check scans would fail at dispatch.', name=name),
                          secret_unreadable_message())
        if not credential.strip():
            return _check('build_sandbox', label, 'blocked',
                          gettext('The Maven registry profile %(name)s needs a credential and none is set; Dependency-'
                                  'Check scans would fail at dispatch.', name=name),
                          gettext('Set the profile\'s credential under Package Registries.'))
    host = urlparse(str(registry.get('base_url') or '')).hostname or ''
    return _check('build_sandbox', label, 'ready',
                  _sentences(gettext('The build sandbox image is pinned by digest, and dependencies resolve only through '
                                     'the Maven registry profile %(name)s (%(host)s).', name=name, host=host),
                             _nuget_note(settings), network))


def _runner_image_offer(row, session, settings):
    """INT-09 part 7: the Runner image row, told when the intel feed offers another image than the one in use. A ready
    row becomes `warning` (it never blocks: the image in use is pinned and works); a blocked one stays blocked and
    names the offer as a way out. The offer is only read here: it changes no setting."""
    from services import runner_image_offer_service
    if session is None:
        return row
    note = runner_image_offer_service.readiness_note(session, manual_settings=settings)
    if not note:
        return row
    detail = _sentences(row['detail'], note)
    remediation = gettext('An administrator can approve the offered image on Vulnerability Intelligence, Intel feed.')
    if row['status'] == 'ready':
        return _check(row['key'], row['label'], 'warning', detail, remediation)
    return _check(row['key'], row['label'], row['status'], detail, _sentences(row.get('remediation'), remediation))


def _updater_check(settings, client):
    """K8S-1 A5: the `scanner_updater` row, from the updater CronJob's `status.lastSuccessfulTime`
    (`scanner_updater_status`); the age rule on the database the last scan used (`_with_database_age`) stays.

    A row appears only when the CronJob was read and says something: `ready` (succeeded within 36 hours), `warning`
    (older, or never succeeded). It is never `blocked` or `unknown`, so it cannot change `ready`/`status`. When the
    scans read no volume, the CronJob is absent or suspended, the dispatcher may not read CronJobs (403), or the
    Kubernetes API does not answer, there is no row: readiness is exactly what it was, and the Job Health card says
    which of those it is. The probe reuses the client the Kubernetes API row built and never raises."""
    if client is None:
        return None
    from services import scanner_updater_status as updater
    try:
        if not client.available():
            return None
    except Exception:
        return None
    status = updater.read_status(settings, client=client)
    if status['state'] not in (updater.FRESH, updater.STALE, updater.NEVER):
        return None
    label = gettext('Scanner data updater')
    _, _, detail = updater.describe(status)
    if status['state'] == updater.FRESH:
        return _check('scanner_updater', label, 'ready', detail)
    return _check('scanner_updater', label, 'warning', detail,
                  gettext('Check the scanner data updater CronJob and its last Job in the runner namespace: the '
                          'scanner databases on the volume are not being refreshed.'))


def readiness_project_id(environment):
    """The project whose clone token this Environment's scan may use: the same answer the runner gets from
    `manual_scan_service.environment_project_id` (`product_id`, populated for every environment since the merge).

    This used to read `environment.project_id`, the legacy engagement id (a known trap):
    an environment created after the merge has none, so its project token was never looked up (a false "blocked"),
    and an old environment's value is an engagement id, so a token keyed by that number passed (a false "ready").
    INTG-01, H7.
    """
    return ms.environment_project_id(environment)


def _zap_image_check(settings, *, dast):
    """DAST-20-B (plan 6): whether ZAP can run here: the pinned ZAP image (MANUAL_SCAN_IMAGE__ZAP with its digest, Settings,
    Runner) and ZAP among the enabled scanners. Blocked only for a DAST scan (`dast`); beside a repository scan
    it is a warning, because it stops nothing there.

    RUNNER-01 part 3.2: in `runner` mode the row is the gate's (`dast_scan_service.not_running_reason`): a runner must
    take DAST scans, and the image setting is asked for only when a runner that does is not an `in-process` one (an
    `in-process` runner keeps the image in its own configuration, so the row says so instead of asking for it)."""
    from services import dast_scan_service
    label = gettext('ZAP image')
    reason = dast_scan_service.not_running_reason(settings)
    if reason is None:
        if not dast_scan_service.zap_image_required(settings):
            return _check('zap_image', label, 'ready',
                          gettext('ZAP is enabled, and the scan runner keeps the ZAP image in its own configuration.'))
        return _check('zap_image', label, 'ready', gettext('The ZAP image is pinned by digest and ZAP is enabled.'))
    if getattr(reason, 'kind', None) == dast_scan_service.GATE_NO_DAST_RUNNER:
        remediation = gettext('An administrator changes the tags of a scan runner, or creates one that fits.')
    else:
        remediation = gettext('Set the ZAP image (MANUAL_SCAN_IMAGE__ZAP) under Settings, Runner, and add ZAP '
                              'to the enabled scanners.')
    return _check('zap_image', label, 'blocked' if dast else 'warning',
                  _sentences(reason.user_message(),
                             gettext('Until then DAST scan definitions are saved but not run.')),
                  remediation)


def _dast_hosts_check(session, environment, definition):
    """DAST-20-B (plan 6): whether the DAST host list allows the definition's saved target (scheme, port and, for active
    mode, the row's permission). A warning, never blocked: the run itself is refused with the host list's sentence."""
    from services import dast_api_spec
    from services import dast_scan_host_service as hosts
    label = gettext('DAST hosts')
    options = getattr(definition, 'options', None) or {}
    project_id = ms.environment_project_id(environment) if environment is not None else None
    from models.native import NativeProject
    project = session.get(NativeProject, project_id) if project_id else None
    decision = hosts.target_allowed(session, getattr(project, 'prod_type_id', None), options.get('target_url') or '',
                                    mode=dast_api_spec.host_mode(options))
    if decision.allowed:
        return _check('dast_hosts', label, 'ready',
                      gettext('The host %(host)s is on the DAST host list.', host=decision.target.host))
    if decision.reason == 'no_host':
        return _check('dast_hosts', label, 'warning',
                      gettext('No host is allowed yet for this definition: add %(host)s on the Hosts tab of the '
                              "product's DAST routing page.", host=decision.target.host))
    try:
        hosts.assert_target_allowed(session, getattr(project, 'prod_type_id', None), options.get('target_url') or '',
                                    mode=dast_api_spec.host_mode(options))
    except hosts.DastHostError as exc:
        return _check('dast_hosts', label, 'warning', exc.user_message())
    return _check('dast_hosts', label, 'warning', gettext('The DAST host list does not allow this target.'))


def _runner_updater_check(runners):
    """RUNNER-01 part 4.3: the `scanner_updater` row in `runner` mode, from the times the online runners announce
    (`scanner_updater_status.read_runner_status`; the oldest one counts) instead of the CronJob. The same A5 rule as
    `_updater_check`: `ready` within 36 hours, `warning` older, never `blocked` or `unknown`, so it cannot change
    `ready`/`status`; when no online runner announces a usable time there is no row. The sentence names no runner (the
    API answers with it too). `runners` are the rows the `runner` row read, so no second statement."""
    from services import scanner_updater_status as updater
    status = updater.read_runner_status(runners=runners)
    if status['state'] not in (updater.FRESH, updater.STALE):
        return None
    label = gettext('Scanner data updater')
    _, _, detail = updater.describe(status)
    if status['state'] == updater.FRESH:
        return _check('scanner_updater', label, 'ready', detail)
    return _check('scanner_updater', label, 'warning', detail, updater.runner_stale_advice())


def _runner_check(session, settings, *, dast, runners=None):
    """RUNNER-01 part 1.5 (plan 5.3): the `runner` row, drawn in `runner` mode only. One statement reads the runners
    that are not deleted; the row is decided from them with the routing rule of `runner_lease_service` (plan 5.2).

    `ready`: a runner that is not paused is online and could take this kind of scan (a DAST scan: the `dast` tag and ZAP;
    a repository scan: untagged scans and one of the enabled scanners; both: volume access to the scanner data when the
    installation keeps it on a volume or in feed mode). `warning`: runners exist and are not paused, but none is online,
    so a scan waits. `blocked`: no runner exists, every one is paused, or no online runner fits, and the sentence says
    which part. The row names no runner and no tag of a runner (the API answers with it too); the link to the Runners
    page is the template's, drawn for an administrator only."""
    from services import dast_runner_gate
    from services import runner_lease_service as lease
    from services import scan_job_plan
    from services import scan_runner_registry as registry
    label = gettext('Scan runner')
    # Part 3.2: the runners are read once per request (the DAST gate asks for the same rows), as plain values.
    if runners is None:
        runners = dast_runner_gate.runners(session)
    if not runners:
        return _check('runner', label, 'blocked', gettext('No scan runner exists.'),
                      gettext('An administrator creates a scan runner.'))
    active = [runner for runner in runners if not runner.paused]
    if not active:
        return _check('runner', label, 'blocked', gettext('Every scan runner is paused.'),
                      gettext('An administrator resumes a scan runner.'))
    online = [runner for runner in active if registry.runner_status(runner) == registry.STATUS_ONLINE]
    if not online:
        return _check('runner', label, 'warning',
                      gettext('No scan runner is online. A scan waits in the queue until one connects.'),
                      gettext('Check that a scan runner is running and can reach this application.'))

    def features(runner):
        found = (runner.info or {}).get('features') if isinstance(runner.info, dict) else None
        return found if isinstance(found, dict) else {}

    if dast:
        wanted = set(k8s.DAST_SCANNERS)
        tagged = [runner for runner in online
                  if scan_job_plan.TAG_DAST in lease.effective_tags(runner, runner.info)]
    else:
        wanted = set(settings.scanners) - set(k8s.DAST_SCANNERS) or set(settings.scanners)
        tagged = [runner for runner in online if runner.run_untagged]
    if not tagged:
        return _check('runner', label, 'blocked',
                      gettext('No online scan runner carries the dast tag.') if dast else
                      gettext('No online scan runner takes untagged scans.'),
                      gettext('An administrator changes the tags of a scan runner, or creates one that fits.'))
    equipped = [runner for runner in tagged if wanted & set((features(runner).get('scanners') or {}))]
    if not equipped:
        return _check('runner', label, 'blocked',
                      gettext('No online scan runner has ZAP.') if dast else
                      gettext('No online scan runner has an enabled scanner.'),
                      gettext('Use a scan runner that carries the scanner.'))
    try:
        needs_volume = settings.feed_mode or ms.parse_scanner_db_volume(settings.scanner_db_volume) is not None
    except ms.ManualScanError:
        needs_volume = True            # a volume setting nobody can read is the strict side: a runner needs the volume
    if needs_volume and not [runner for runner in equipped if features(runner).get('scanner_data') == 'volume']:
        return _check('runner', label, 'blocked',
                      gettext('The scanner data is kept on a volume or in the intel feed here, and no online scan '
                              'runner reports access to it.'),
                      gettext('Use a scan runner that can read the scanner data volume.'))
    return _check('runner', label, 'ready', gettext('A scan runner is online and can take this scan.'))


def _runner_scanners_check(settings, runners):
    """RUNNER-01 F9 (and the COMPOSE-01 follow-up "an enabled scanner no runner announces"): the `runner_scanners` row,
    in `runner` mode, for a repository scan, drawn only beside a `runner` row that is ready and only when an enabled
    scanner has no online runner that would take a scan of it. For each enabled repository scanner a scan of it alone,
    queued now (the settings it would freeze), is put to the online, not paused runners with the lease's own rules:
    tags (`job_tags`, `run_untagged`), the volume mode, the scanner (`features.scanners`) and the data components
    (`scan_job_plan.missing_data_components`). A scanner a runner carries but whose data no runner holds, or one a
    `cache` runner leaves out for want of its data, is named in the data sentence; one no runner carries, in the other.

    Always `warning`, never `blocked`: the other scanners still run, and a scan of these waits in the queue until its
    deadline (nothing refuses it at queue time). A scanner the queue refuses anyway (Dependency-Check with Build SCA
    off, Trivy Image with image scans off, the refusals of `assert_scanner_data_allowed` and the Grype rule) is not
    named: its own row says why. The sentences name no runner; the link to the Runners page is
    the template's, for an administrator only. `runners` are the rows the `runner` row read: no statement of its own."""
    from types import SimpleNamespace
    from services import dast_runner_gate
    from services import runner_lease_service as lease
    from services import runner_protocol as protocol
    from services import scan_job_plan
    from services import scan_runner_registry as registry
    online = [runner for runner in runners
              if not runner.paused and registry.runner_status(runner) == registry.STATUS_ONLINE]
    snapshot = {'feed_mode': bool(getattr(settings, 'feed_mode', False)),
                'scanner_db_volume': str(getattr(settings, 'scanner_db_volume', '') or '')}
    no_data, no_runner = [], []
    for scanner in settings.scanners:
        if scanner in k8s.DAST_SCANNERS:
            continue
        if scanner == 'Dependency-Check' and not getattr(settings, 'build_sca_enabled', False):
            continue
        if scanner == 'Trivy Image' and not getattr(settings, 'image_scan_enabled', False):
            continue
        try:
            ms.assert_scanner_data_allowed(settings, [scanner])
            ms.assert_grype_database_available(settings, [scanner])
        except ms.ManualScanError:
            continue                   # refused at queue time, and said so by its own row
        job = SimpleNamespace(kind='repository', config_snapshot=dict(snapshot),
                              tasks=[SimpleNamespace(scanner=scanner)])
        tags = scan_job_plan.job_tags(job)
        try:
            needs_volume = scan_job_plan.needs_scanner_data_volume(job, settings)
        except ms.ManualScanError:
            needs_volume = True        # the strict side, as the `runner` row reads it
        fitting = [runner for runner in online
                   if (tags <= lease.effective_tags(runner, runner.info) if tags else runner.run_untagged)
                   and (not needs_volume
                        or scan_job_plan.runner_scanner_data(runner.info) == protocol.SCANNER_DATA_VOLUME)]
        carrying = [runner for runner in fitting if scanner in dast_runner_gate.reported_scanners(runner)]
        if any(not scan_job_plan.missing_data_components(job, runner.info, settings) for runner in carrying):
            continue
        if carrying or any(scan_job_plan.runner_lacks_data_for(scanner, runner.info) for runner in fitting):
            no_data.append(scanner)
        else:
            no_runner.append(scanner)
    if not no_data and not no_runner:
        return None
    details, remedies = [], []
    if no_data:
        details.append(gettext('No online scan runner holds the scanner data of %(scanners)s, so a scan with it waits '
                               'in the queue.', scanners=', '.join(no_data)))
        remedies.append(gettext('Let a scan runner keep that data (SCAN_RUNNER_DATA_SCANNERS on a runner that keeps '
                                'its own data, the scanner data updater for a volume), or turn the scanner off in '
                                'Settings › Scans.'))
    if no_runner:
        details.append(gettext('No online scan runner has %(scanners)s, so a scan with it waits in the queue.',
                               scanners=', '.join(no_runner)))
        remedies.append(gettext('Use a scan runner that carries the scanner, or turn the scanner off in Settings › '
                                'Scans.'))
    return _check('runner_scanners', gettext('Scanners on runners'), 'warning', _sentences(*details),
                  _sentences(*remedies))


def check_readiness(session, *, environment=None, settings=None, client=None, dast_definition=None):
    """Return non-secret readiness results without mutating state. Labels, details and remediations are in the
    viewer's language (I18N-06); the API asks in English (locale_service.select_locale). Nothing here is stored.

    DAST-20-B: with `dast_definition` (a ZAP definition of `environment`) the answer is the DAST scan's: the rows
    `zap_image` and `dast_hosts` instead of the repository and clone credential rows (a DAST scan clones nothing)."""
    settings = settings or ms.get_settings()
    dast = dast_definition is not None
    checks = []
    checks.append(_check(
        'enabled', gettext('Scan intake'), 'ready' if settings.enabled else 'blocked',
        gettext('Scans are enabled.') if settings.enabled else
        gettext('MANUAL_SCAN_ENABLED is false.'), gettext('Enable Scans in Settings.') if not settings.enabled else None))

    # RUNNER-01 part 1.5 (plan 5.3): in `runner` mode the pull runners take the scans. The rows of the direct path
    # (the namespace, the callback address, the runner image and the Kubernetes API) say nothing about them and could
    # block an installation that has no cluster, so they are not drawn and no cluster client is built; the row `runner`
    # stands in their place. `direct` (the default) is exactly what it was, with no runner row.
    runner_mode = settings.dispatch_mode == ms.DISPATCH_MODE_RUNNER
    namespace_ok = bool(settings.namespace) if not runner_mode else False
    runners = None
    if runner_mode:
        from services import dast_runner_gate
        # One read of the runners for the `runner` row and the scanner data row (part 4.3).
        runners = dast_runner_gate.runners(session)
        runners_row = _runner_check(session, settings, dast=dast, runners=runners)
        checks.append(runners_row)
        # F9: beside a ready `runner` row, the enabled scanners whose scans no online runner would take.
        scanners_row = (_runner_scanners_check(settings, runners)
                        if not dast and runners_row['status'] == 'ready' else None)
        if scanners_row is not None:
            checks.append(scanners_row)
    else:
        # OSS-01 P4h: the runner namespace has no default. Until it is set nothing is dispatched (a fixed sentence,
        # whoever reads it), and the Kubernetes probe below is skipped rather than asked about a namespace nobody chose.
        checks.append(_check(
            'namespace', gettext('Runner namespace'), 'ready' if namespace_ok else 'blocked',
            gettext('The runner namespace is %(namespace)s.', namespace=settings.namespace) if namespace_ok else
            gettext('MANUAL_SCAN_NAMESPACE is not set; scans have no default namespace.'),
            gettext('Set the Kubernetes namespace of the runner in Settings, under Scans.') if not namespace_ok else None))

        callback = str(settings._get('MANUAL_SCAN_CALLBACK_BASE_URL', '') or '').strip()
        parsed = urlparse(callback)
        callback_ok = parsed.scheme in ('http', 'https') and bool(parsed.netloc)
        checks.append(_check(
            'callback', gettext('Runner callback'), 'ready' if callback_ok else 'blocked',
            gettext('Callback URL is configured.') if callback_ok else
            gettext('MANUAL_SCAN_CALLBACK_BASE_URL is missing or invalid.'),
            gettext('Set a URL reachable from the runner namespace.') if not callback_ok else None))

        try:
            image = k8s.agent_image(settings)
            image_ok = bool(image)
            detail = gettext('Runner image is pinned by a registry digest.')
        except ms.ManualScanError as exc:
            image_ok = False
            detail = exc.user_message()
        runner_row = _check('runner_image', gettext('Runner image'), 'ready' if image_ok else 'blocked', detail,
                            gettext('Configure MANUAL_SCAN_AGENT_IMAGE and its sha256 digest.') if not image_ok else None)
        checks.append(_runner_image_offer(runner_row, session, settings))
    front_row = _registry_front_check(settings)
    if front_row is not None:
        checks.append(front_row)
    if dast or 'ZAP' in settings.scanners:
        checks.append(_zap_image_check(settings, dast=dast))

    if 'Semgrep' in settings.scanners:
        checks.append(_semgrep_rules_check(settings, session, runners))
    if any(scanner in _SCANNER_DB_ROW_SCANNERS for scanner in settings.scanners):
        # The feed's OSV dumps only matter to a volume the installation fills (MANUAL_SCAN_SCANNER_DB_VOLUME).
        check_feed = bool(getattr(settings, 'scanner_db_volume', '')) and 'OSV-Scanner' in settings.scanners
        # INT-09 part 6: Trivy's database is the feed's to name only when the installation fills it (volume or mirror).
        check_trivy_feed = (bool(getattr(settings, 'feed_mode', False))
                            and bool(getattr(settings, 'scanner_db_volume', '')
                                     or str(getattr(settings, 'trivy_db_repository', '') or '').strip()))
        checks.append(_with_database_age(_scanner_db_check(settings), session, check_feed=check_feed,
                                         check_trivy_feed=check_trivy_feed))
    if 'Grype' in settings.scanners:
        checks.append(_grype_db_check(settings))
    if 'Dependency-Check' in settings.scanners and getattr(settings, 'build_sca_enabled', False):
        depcheck_row = _depcheck_db_check(settings, session)
        if depcheck_row is not None:
            checks.append(depcheck_row)
        checks.append(_build_sandbox_check(settings))

    if not runner_mode:
        if client is None:
            try:
                client = k8s.default_client(settings)
            except (ms.ManualScanConflict, OSError):
                # MANUAL-SCAN-09: the message names the credential file and the OS error. It stays in the log (SEC-10);
                # the check says what is wrong in its own words, and the page still opens.
                logger.warning('Scan readiness: the Kubernetes API client could not be configured.', exc_info=True)
        if client is None:
            checks.append(_check('kubernetes', gettext('Kubernetes API'), 'blocked',
                                 gettext('The Kubernetes API credential is not usable: its token file or CA file is missing, '
                                 'empty or unreadable.'),
                                 gettext('Check the files MANUAL_SCAN_K8S_TOKEN_FILE and MANUAL_SCAN_K8S_CA_CERT_FILE point to; '
                                 'the application log names the file and the error.')))
        elif not client.available():
            checks.append(_check('kubernetes', gettext('Kubernetes API'), 'unknown',
                                 gettext('The application cannot reach the configured Kubernetes API.')))
        elif not namespace_ok:
            checks.append(_check('kubernetes', gettext('Kubernetes API'), 'unknown',
                                 gettext('The Kubernetes API is not probed until the runner namespace is set.')))
        else:
            try:
                client.list_jobs(namespace=settings.namespace,
                                 label_selector='app.kubernetes.io/managed-by=secops-center')
                checks.append(_check('kubernetes', gettext('Kubernetes API'), 'ready',
                                     gettext('Kubernetes API is reachable in %(namespace)s.', namespace=settings.namespace)))
            except k8s.K8sError as exc:
                status = 'blocked' if exc.status == 403 else 'unknown'
                checks.append(_check('kubernetes', gettext('Kubernetes API'), status,
                                     gettext('The dispatcher cannot list scan Jobs.') if exc.status == 403 else
                                     gettext('Kubernetes API probe failed.'),
                                     gettext('Grant the dispatcher Job/Secret/Pod read permissions.') if exc.status == 403 else None))

    # No cluster client in `runner` mode: the scanner data row comes from what the runners announce (part 4.3).
    updater_row = _runner_updater_check(runners) if runner_mode else _updater_check(settings, client)
    if updater_row is not None:
        checks.append(updater_row)

    if environment is not None:
        from services.project_policy_service import ProjectPolicyService
        verdict = ProjectPolicyService.evaluate_environment_id(session, environment.id)
        if verdict.is_excluded:
            checks.append(_check(
                'project_policy', gettext('Project policy'), 'blocked',
                gettext("Project '%(name)s' is excluded by policy (%(reason)s).", name=verdict.project_name, reason=verdict.reason_code),
                gettext('Project belongs to an excluded portfolio or has not been granted an INCLUDED_PROJECTS exception.')
            ))
        else:
            checks.append(_check(
                'project_policy', gettext('Project policy'), 'ready',
                gettext('Project is active and permitted to intake scans.')
            ))
        # INTG-03 D: the repository is ready when its host has a connection that reads repositories, the rule
        # enqueue applies (`resolve_scm_target`); its sentence says what is missing.
        target = None
        if dast:
            # DAST-20-B: no repository and no clone credential; the target's host list instead.
            checks.append(_dast_hosts_check(session, environment, dast_definition))
        elif not environment.source_code_management_uri:
            checks.append(_check('repository', gettext('Repository'), 'blocked',
                                 gettext('This Environment has no source code management URI.'),
                                 gettext('Configure the Environment SCM URI.')))
        else:
            try:
                # MS-PUBLIC-01: one of the three callers that let a public repository through without a connection.
                target = ms.resolve_scm_target(environment, settings=settings, allow_public=True)
            except ms.ScmTargetError as exc:
                checks.append(_check('repository', gettext('Repository'), 'blocked', exc.user_message(),
                                     gettext('Add or enable a connection for this host in Integrations › Connections, '
                                             'or correct the Environment SCM URI.')))
            else:
                if target.get(ms.TARGET_ANONYMOUS_KEY):
                    checks.append(_check('repository', gettext('Repository'), 'ready',
                                         gettext('Public repository on %(host)s: it is scanned without a token.',
                                                 host=target['host'])))
                else:
                    checks.append(_check('repository', gettext('Repository'), 'ready',
                                         gettext('SCM target is configured.')))
        anonymous = bool((target or {}).get(ms.TARGET_ANONYMOUS_KEY))
        if anonymous:
            # MS-PUBLIC-01: no credential is read or needed; the dispatch gives the job none (`prepare_dispatch`).
            checks.append(_check('clone_credential', gettext('Clone credential'), 'ready',
                                 gettext('Not needed: the repository is cloned without a credential.')))
        else:
            # Do not reveal the credential value; only report whether one of the supported resolution paths is
            # configured for this target: the runner's own order (`clone_credential_available`), with the host's
            # connection in step 3, and without asking a provider for a token.
            from services.scan_runner_service import clone_credential_available
            credential_ok = dast or clone_credential_available(
                session, project_id=readiness_project_id(environment),
                scm_host=(target or {}).get('host'), scm_project_path=(target or {}).get('project_path'),
                settings=settings)
            if not dast:
                checks.append(_check(
                    'clone_credential', gettext('Clone credential'), 'ready' if credential_ok else 'blocked',
                    gettext('A credential or anonymous clone policy is available.') if credential_ok else
                    gettext('No credential is configured for this repository host.'),
                    # MS-PUBLIC-01 (plan 6): the action names the switch that exists, not the setting removed in
                    # 2026-10 (SCAN-ANON-01).
                    gettext('Configure a project/provider SCM token, or, for a public repository on github.com or '
                            'gitlab.com, turn on Scan public repositories without a token (Settings › Scans).')
                    if not credential_ok else None))

    blocked = [row for row in checks if row['status'] == 'blocked']
    unknown = [row for row in checks if row['status'] == 'unknown']
    # AIR-07: `warning` is a check status only. It neither blocks nor makes the answer unknown, so `ready` and
    # `status` keep their three values; the rows that warn are listed on their own.
    return {
        'ready': not blocked and not unknown,
        'status': 'blocked' if blocked else ('unknown' if unknown else 'ready'),
        'warnings': [row['key'] for row in checks if row['status'] == 'warning'],
        'checks': checks,
    }
