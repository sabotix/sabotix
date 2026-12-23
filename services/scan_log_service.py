"""Bounded, read-only runner logs. Pods must belong to the recorded Job UID."""
import base64
import calendar
import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from datetime import timedelta

from services import k8s_scan_job_service as k8s
from services import manual_scan_service as ms
from services.scan_runner_service import clone_credential
from models.manual_scan import ManualScanLogArchive
from utils.errors import N_

logger = logging.getLogger(__name__)

#: Written by the read path, which only ever archives the one container the
#: viewer happened to be looking at. An attempt holding only these rows is
#: incomplete.
SOURCE_VIEWER = 'kubernetes'
#: Written by `capture_job_logs`, which walks every started container of the
#: attempt in one pass. Its presence is what lets the reconcile sweep know an
#: attempt is done and stop re-reading it from the API server.
SOURCE_CAPTURE = 'capture'
#: RUNNER-01 (plan 3.3): written by a pull runner's trace call (`append_runner_trace`). Such a row's `pod_uid` is
#: `RUNNER_POD_UID` and its `received_bytes` is the offset the runner resumes from; the identity key is unchanged.
SOURCE_RUNNER = 'runner'
RUNNER_POD_UID = 'runner'
_RUNNER_POD = {'metadata': {'uid': RUNNER_POD_UID, 'name': RUNNER_POD_UID}}


#: SCAN-DETAIL-01: the most one container's archive row keeps. A code constant, not a setting: when it is reached the
#: oldest lines go and the row says `truncated`.
LOG_ARCHIVE_MAX_BYTES = 256 * 1024
#: The most log text one `log_since` answer carries, and the most `pod_logs` calls it makes. More waiting: `more`.
LOG_ANSWER_MAX_BYTES = 64 * 1024
LOG_ANSWER_MAX_READS = 4
#: A read with less room than this is left for the next answer instead of asking the API server for a sliver.
LOG_MIN_READ_BYTES = 4096
#: Lines the API server returns on the first look at a container (no cursor, no archive).
LOG_FIRST_LOOK_LINES = 200
#: A cursor longer than this is refused (the client holds it opaque, and it is bounded by the pod's container count).
CURSOR_MAX_CHARS = 1024
#: One `capture_job_logs` pass reads a container at most this many times (4 x 64 KiB = the archive cap).
CAPTURE_MAX_READS = 4
#: `attempt_log_text` walks a live pod at most this many answers deep before it renders what the archive holds.
ATTEMPT_TEXT_MAX_ANSWERS = 12


#: The shapes masked in a runner log before anyone reads it. scan-runner/runner.py `_REDACTIONS` is the same table,
#: entry for entry (the runner image cannot import this module), and tests/test_scan_runner_failure_report.py holds
#: the two together. Every pattern runs in linear time on any text; the runner's copy says how, and why the obvious
#: key-name pattern does not.
_SECRET_NAME = (r'(?:token|secret|password|passwd|passphrase|credential|authorization|api[_-]?key|private[_-]?key'
                r'|(?:\b|_)auth\b)')
_REDACTIONS = (
    # Terminal control: an OSC sequence (to BEL or ST; an ESC ends its text), a CSI sequence, any other control.
    (re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'), ''),
    (re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]'), ''),
    (re.compile(r'[\x00-\x08\x0b-\x1f\x7f]'), ''),
    # A login in a URL: https://user:password@host (the user part stops at the first colon).
    (re.compile(r'(?i)(https?://)[^\s/@:]+:[^\s/@]+@'), r'\1[REDACTED]@'),
    # An authorization scheme and its credential: Bearer <token>, Basic <base64>, token <token>.
    (re.compile(r'(?i)(\b(?:bearer|basic|token)\s+)[\w.\-/+=]{8,}'), r'\1[REDACTED]'),
    # A name with a credential word in it, `:` or `=`, the value: password=x, "token": "x", SEMGREP_APP_TOKEN=x,
    # AWS_SECRET_ACCESS_KEY=x, X-Api-Key: x, Authorization: x, //registry/:_authToken=x, _auth=x.
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?' + _SECRET_NAME + r')([\w.-]+["\x27]?\s*[:=]\s*)[^\s,;]+'),
     r'\1[REDACTED]'),
    # A password or API key named, then its quoted value: PASSWORD "x". Not secret or token: Kubernetes says
    # `secrets "<name>" not found` and a parser `unexpected token "}"`, and both are worth reading.
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?(?:password|passwd|passphrase|api[_-]?key))([\w.-]+[ \t]+)'
                r'["\x27][^\s"\x27]+["\x27]'), r'\1[REDACTED]'),
    # Tokens by their published prefix: GitLab, GitHub, Docker Hub and this application's API tokens; npm, Semgrep,
    # AWS access keys and Google OAuth access tokens, with their length.
    (re.compile(r'\b(?:glpat-|gldt-|glcbt-|glrt-|glptt-|glft-|gloas-|gh[pousr]_|github_pat_|dckr_pat_|sec_live_)'
                r'[A-Za-z0-9_-]+'), '[REDACTED]'),
    (re.compile(r'\b(?:npm_[A-Za-z0-9]{30,}|sgp_[A-Za-z0-9]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}\b|ya29\.[\w-]{20,})'),
     '[REDACTED]'),
)


def redact_log(text, secret=None):
    """`text` with the known `secret` (one value, or several: the clone credential and the build sandbox's registry
    credential) and every shape in `_REDACTIONS` masked.

    The terminal-control patterns run first: a credential printed with an escape sequence or a control character inside
    it (`tok-AB<ESC>[0mCD...`) only reads as the credential once they are gone, and the sandbox's own scrubber does the
    same (MS07-02)."""
    text = str(text or '')
    for pattern, replacement in _REDACTIONS[:3]:
        text = pattern.sub(replacement, text)
    secrets = [secret] if isinstance(secret, str) else list(secret or ())
    for value in sorted({value for value in secrets if value}, key=len, reverse=True):
        text = text.replace(value, '[REDACTED]')
    for pattern, replacement in _REDACTIONS[3:]:
        text = pattern.sub(replacement, text)
    return text


def registry_credential_forms(registry, value):
    """Every form of a registry credential that could reach a log line or a report: the sandbox's own list
    (`Credential.variants` in scan-build-sandbox/sandbox.py) and what a JSON or XML document makes of it. The value, its
    URL-encoded forms, the base64 of the bare secret, for basic authentication the base64 of `user:secret`, for bearer
    the `Bearer <secret>` header value (MS07-08)."""
    import base64
    from urllib.parse import quote
    from xml.sax.saxutils import escape as xml_escape
    auth_type = str((registry or {}).get('auth_type') or 'none')
    if not value or auth_type == 'none':
        return []
    found = {value, quote(value, safe=''), quote(value, safe='-_.~'), base64.b64encode(value.encode()).decode()}
    if auth_type == 'basic':
        pair = f"{(registry or {}).get('username') or ''}:{value}".encode()
        found.add(base64.b64encode(pair).decode())
    elif auth_type == 'bearer':
        found.add(f'Bearer {value}')
    # What the same text looks like inside a JSON string and inside XML text: a quote, a backslash or an `&` in the
    # credential is written differently there.
    import json
    for form in list(found):
        found.add(json.dumps(form)[1:-1])
        found.add(json.dumps(form, ensure_ascii=False)[1:-1])
        found.add(xml_escape(form, {'"': '&quot;', "'": '&apos;'}))
    return sorted((form for form in found if form), key=len, reverse=True)


def build_registry_secrets(job, settings=None):
    """Manual scan 07-2: the build sandbox's registry credential as it may appear in a log or a report, in every form
    `registry_credential_forms` knows. Repository build code runs in the sandbox and can read the credential the sandbox
    writes for Maven or Gradle, so what it influences is masked with it like the clone credential. Read from the
    profile's secret setting the job froze the name of; [] without one. SEC-24: a stored credential that cannot be
    opened raises `secret_seal.SecretUnreadable` (through `ManualScanSettings._get`): what cannot be masked is not
    stored."""
    registry = (getattr(job, 'config_snapshot', None) or {}).get('build_registry') or {}
    key = str(registry.get('secret_setting_key') or '')
    forms = []
    if key and str(registry.get('auth_type') or 'none') != 'none':
        settings = settings or ms.get_settings()
        forms = registry_credential_forms(registry, str(settings._get(key, '') or ''))
    return forms + nuget_registry_secrets(job, settings) + image_registry_secrets(job, settings)


def nuget_registry_secrets(job, settings=None):
    """MS-07N: the credentials of the NuGet profiles a job froze (`build_nuget_registries`, basic authentication only),
    in every form `registry_credential_forms` knows. `dotnet restore` runs repository code next to the overlay
    NuGet.Config that holds them, so whatever it influences (a log, `resolve.json`, Trivy's report of the copied lock
    files) is masked with them. Read from each profile's secret setting the job froze the name of; [] without one."""
    forms = []
    for profile in (getattr(job, 'config_snapshot', None) or {}).get('build_nuget_registries') or []:
        if not isinstance(profile, dict) or str(profile.get('auth_type') or 'none') != 'basic':
            continue
        key = str(profile.get('secret_setting_key') or '')
        if key:
            settings = settings or ms.get_settings()
            forms += registry_credential_forms(profile, str(settings._get(key, '') or ''))
    return forms


def image_registry_secrets(job, settings=None):
    """MS-07C: the image registry credential of a Trivy Image scan as it may appear in a log or a report, in every form
    `registry_credential_forms` knows. The snapshot holds only the profile's name; the setting that holds the credential is
    read from the profile as it is now (the same read the dispatcher made). [] for a scan with no frozen profile, or one
    whose profile is gone."""
    name = str((getattr(job, 'config_snapshot', None) or {}).get('image_registry_profile') or '').strip()
    if not name:
        return []
    profile = ms.live_image_registry(name)
    key = str((profile or {}).get('secret_setting_key') or '')
    if not key:
        return []
    settings = settings or ms.get_settings()
    return registry_credential_forms(profile, str(settings._get(key, '') or ''))


def mask_registry_credential(forms, data):
    """`data` (bytes or text) with every credential form replaced by [REDACTED]; unchanged (the same object) when
    `forms` is empty, so a job without a registry credential is byte for byte what it was."""
    if not forms or data is None:
        return data
    if isinstance(data, (bytes, bytearray)):
        data = bytes(data)
        for form in forms:
            data = data.replace(form.encode('utf-8'), b'[REDACTED]')
        return data
    for form in forms:
        data = data.replace(form, '[REDACTED]')
    return data


class MaskingUnavailable(Exception):
    """SEC-24: a credential a log of this job is masked with is stored but cannot be opened with this installation's
    settings encryption key. Masking is not skipped: the text is neither shown nor stored. Carries no text of the
    credential or of the cause (the row's name and the reason are in the log of the read)."""

    def __init__(self):
        super().__init__('a credential this log is masked with is stored but cannot be read')


def _masking_secrets(session, job, settings):
    """Every credential a runner log of this job is masked with: the clone credential and the registry credential.
    DAST-20-B: a DAST job clones nothing, so there is no clone credential to look up. MS-PUBLIC-01 (review finding
    9): neither is there for a job cloned without a token; the credential order answers for any host, so reading it
    would mask the log with (and, unreadable, withhold the log over) a credential the job never had. SEC-24:
    `MaskingUnavailable` when one of them is stored and cannot be read."""
    from services.scan_runner_service import CloneCredentialUnreadable
    from services.settings_service import SettingUnreadable
    try:
        if getattr(job, 'kind', None) == 'dast' or ms.clone_is_anonymous(job):
            return build_registry_secrets(job, settings)
        return [clone_credential(session, job, settings, mint=False)] + build_registry_secrets(job, settings)
    except (SettingUnreadable, CloneCredentialUnreadable):
        pass                        # raised outside the handler: no chained exception
    raise MaskingUnavailable()


#: SEC-24: what the log view says when it cannot mask the log (`MaskingUnavailable`).
MASKING_UNAVAILABLE_SENTENCE = N_('The log is not shown: a credential it is masked with is stored but cannot be read.')


# -- Log lines, positions and the archive (SCAN-DETAIL-01 part 2) ---------------------------------------------------------
#
# `pod_logs` asks for `timestamps=true`, so every line starts with an RFC 3339 time (`2026-10-24T10:01:50.123456789Z `).
# A *position* in one container's log is `(ns, n)`: the time of the last line delivered, in nanoseconds since the epoch,
# and how many delivered lines carry exactly that time. The API server's `sinceTime` has second resolution, so a read
# starts at the second of the position and `_fresh_lines` drops what the position already covers: every line older
# than `ns`, and the first `n` lines at `ns`. Several lines in one second, or at one nanosecond, are neither repeated nor
# lost. The same position can be rebuilt from an archive row's text (`_position_of`), which is how a capture pass
# resumes after a viewer.

_LINE_TS = re.compile(r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z(?: |$)')


def _line_ns(line):
    """The time a log line starts with, in nanoseconds since the epoch; None when it has none (or an impossible one)."""
    found = _LINE_TS.match(line)
    if not found:
        return None
    year, month, day, hour, minute, second = (int(found.group(i)) for i in range(1, 7))
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 59):
        return None
    try:
        whole = calendar.timegm((year, month, day, hour, minute, second))
    except (ValueError, OverflowError):
        return None
    return whole * 10 ** 9 + int((found.group(7) or '').ljust(9, '0'))


def _since_time(ns):
    """The RFC 3339 second a read for position `ns` starts at (rounded down: never skips a line)."""
    try:
        return datetime.fromtimestamp(max(int(ns), 0) // 10 ** 9, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, OSError, ValueError):
        return None


def _split_lines(text):
    """`(complete lines each ending in a newline, the unterminated rest)`. Only a newline ends a line: a form feed or a
    line separator inside a runner's output does not."""
    parts = str(text or '').split('\n')
    rest = parts.pop()
    return [part + '\n' for part in parts], rest


def _timed(lines, floor=0):
    """`[(ns, line)]`: a line without a time of its own takes the one before it (`floor` for the first)."""
    out, last = [], floor
    for line in lines:
        ns = _line_ns(line)
        last = last if ns is None else ns
        out.append((last, line))
    return out


def _fresh_lines(timed, position):
    """The lines of `timed` that `position` does not cover yet."""
    if not position:
        return list(timed)
    ns, count = position
    fresh, skipped = [], 0
    for line_ns, line in timed:
        if line_ns < ns:
            continue
        if line_ns == ns and skipped < count:
            skipped += 1
            continue
        fresh.append((line_ns, line))
    return fresh


def _advance(position, fresh):
    """`position` after `fresh` lines were delivered."""
    ns, count = position if position else (-1, 0)
    for line_ns, _ in fresh:
        if line_ns == ns:
            count += 1
        else:
            ns, count = line_ns, 1
    return (ns, count) if ns >= 0 else None


def _position_of(text):
    """The position a stored log text ends at; None for an empty one."""
    lines, rest = _split_lines(text)
    if rest:
        lines.append(rest + '\n')
    return _advance(None, _timed(lines))


def _cap_text(text):
    """`(text, dropped)`: `text` within `LOG_ARCHIVE_MAX_BYTES`, the oldest whole lines dropped first."""
    data = text.encode('utf-8')
    if len(data) <= LOG_ARCHIVE_MAX_BYTES:
        return text, False
    cut = len(data) - LOG_ARCHIVE_MAX_BYTES
    newline = data.find(b'\n', cut)
    kept = data[newline + 1:] if newline != -1 else data[-LOG_ARCHIVE_MAX_BYTES:]
    return kept.decode('utf-8', errors='replace'), True


def _retention_expiry(settings):
    from services.setting_registry import default_of
    try:
        days = max(1, int(settings._get('MANUAL_SCAN_LOG_RETENTION_DAYS', default_of('MANUAL_SCAN_LOG_RETENTION_DAYS'))))
    except (TypeError, ValueError):
        days = default_of('MANUAL_SCAN_LOG_RETENTION_DAYS')   # an unreadable value: the registry default
    return datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=days)


def _live_rows(session, job, attempt):
    """The attempt's archive rows that have not expired (retention is enforced at read time as well)."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return (session.query(ManualScanLogArchive)
            .filter(ManualScanLogArchive.job_id == job.id, ManualScanLogArchive.attempt == attempt,
                    (ManualScanLogArchive.expires_at.is_(None) | (ManualScanLogArchive.expires_at > now)))
            .all())


def _append_text(session, job, *, attempt, pod, container, text, settings, source=SOURCE_VIEWER, row=None,
                 truncated_hint=False, overlap=False):
    """Append masked `text` to the container's archive row (made when there is none), keeping the row within
    `LOG_ARCHIVE_MAX_BYTES`. `text` is taken as new lines, all of them; `overlap=True` says it may start before the row
    ends (a tail the viewer re-read, a first look after a page reload), and the lines the row already covers are
    dropped by position first. No commit: the caller commits once.
    Returns `(row or None, truncated)`; None when `pod` has no uid or there was nothing to store. Nothing is written
    when nothing is new, apart from promoting a viewer's row to `capture` when a capture pass says so."""
    metadata = (pod or {}).get('metadata') or {}
    uid = metadata.get('uid')
    if not uid:
        return None, False
    if row is None:
        row = (session.query(ManualScanLogArchive)
               .filter_by(job_id=job.id, attempt=attempt, container_name=container, pod_uid=uid).first())
    if row is None:
        if not text:
            return None, False
        stored, dropped = _cap_text(text)
        row = ManualScanLogArchive(job_id=job.id, attempt=attempt, pod_name=metadata.get('name'), pod_uid=uid,
                                   container_name=container, text=stored,
                                   checksum_sha256=hashlib.sha256(stored.encode()).hexdigest(),
                                   truncated=bool(dropped or truncated_hint), source=source,
                                   expires_at=_retention_expiry(settings))
        session.add(row)
        return row, row.truncated
    lines, rest = _split_lines(text)
    if rest:
        lines.append(rest + '\n')
    fresh = _timed(lines)
    if overlap:
        fresh = _fresh_lines(fresh, _position_of(row.text))
    if fresh:
        expires_at = _retention_expiry(settings)      # read before the row changes: one flush, not two
        combined = (row.text if row.text.endswith('\n') or not row.text else row.text + '\n') + \
            ''.join(line for _, line in fresh)
        stored, dropped = _cap_text(combined)
        row.text = stored
        row.checksum_sha256 = hashlib.sha256(stored.encode()).hexdigest()
        row.truncated = bool(row.truncated or dropped or truncated_hint)
        row.expires_at = expires_at
    # Promote a viewer's partial row when a full pass covers it, even when nothing was added -- the sweep reads this
    # to decide the attempt needs no further trips to the API server.
    if source == SOURCE_CAPTURE and row.source != SOURCE_CAPTURE:
        row.source = SOURCE_CAPTURE
    return row, bool(row.truncated)


def _archive(session, job, *, attempt, pod, container, text, settings,
             source=SOURCE_VIEWER):
    """Retain the masked tail the log view just showed so pod TTL does not erase evidence. It is appended to what the
    row holds (never replaces it: a longer row built by the stream stays), and nothing is committed when the tail has
    nothing new."""
    if not text or not pod:
        return
    row, _ = _append_text(session, job, attempt=attempt, pod=pod, container=container, text=text, settings=settings,
                          source=source, overlap=True,
                          truncated_hint=(len(text.encode()) >= k8s.LOG_READ_MAX_BYTES - 3
                                          or text.count('\n') >= LOG_FIRST_LOOK_LINES))
    if row is None or not (session.new or session.dirty):
        return
    _commit_quietly(session)


def append_runner_trace(session, job, *, attempt, stage, first, data, settings, secrets=()):
    """RUNNER-01 plan 4.5: one trace chunk of a pull runner for `stage` of `attempt`, starting at byte `first` of that
    stage. Returns `(outcome, received)`, `received` being the bytes of the stage the dashboard holds afterwards:

    - `appended`: `first` was the stage's offset; the lines are masked (the job's log secrets, the `secrets` given and
      every shape `redact_log` knows), appended to the stage's archive row (made on the first chunk) and the offset
      moves on by the chunk's length;
    - `repeat`: the whole chunk lies within what was already received: nothing changes;
    - `mismatch`: any other offset (a gap, or a chunk that starts inside what was received and runs past it);
    - `over_limit`: the chunk would take the stage past `TRACE_STAGE_MAX_BYTES`: nothing is stored, but the offset
      counts it, so a runner that sends past its limit moves on instead of sending the chunk again;
    - `unmasked` (SEC-24): a credential the chunk is masked with is stored but cannot be read: nothing is stored, and
      the offset counts it, as for `over_limit`.

    The stored text keeps the last `LOG_ARCHIVE_MAX_BYTES` (`_cap_text`, the oldest lines go and the row says
    `truncated`) while `received_bytes` keeps counting. The masking runs before anything is stored. The caller holds the
    job row locked (one job call at a time) and commits."""
    from services import runner_protocol as protocol
    row = (session.query(ManualScanLogArchive)
           .filter_by(job_id=job.id, attempt=attempt, container_name=stage, pod_uid=RUNNER_POD_UID)
           .with_for_update().first())
    received = int(row.received_bytes or 0) if row is not None else 0
    size = len(data)
    if first != received:
        if first < received and first + size <= received:
            return 'repeat', received
        return 'mismatch', received
    if received + size > protocol.TRACE_STAGE_MAX_BYTES:
        outcome = 'over_limit'
    else:
        outcome = 'appended'
    if row is None:
        row = ManualScanLogArchive(job_id=job.id, attempt=attempt, pod_name=RUNNER_POD_UID, pod_uid=RUNNER_POD_UID,
                                   container_name=stage, text='', checksum_sha256=hashlib.sha256(b'').hexdigest(),
                                   truncated=False, source=SOURCE_RUNNER, expires_at=_retention_expiry(settings),
                                   received_bytes=0)
        session.add(row)
    if outcome == 'appended':
        text = data.decode('utf-8', errors='replace')
        try:
            masking = list(_masking_secrets(session, job, settings))
        except MaskingUnavailable:
            # SEC-24: a chunk that cannot be masked is not stored; its bytes are counted, so the runner moves on.
            logger.warning('Manual scan job %s: a trace chunk of %s was not stored: a credential it is masked with '
                           'cannot be read.', job.id, stage)
            row.received_bytes = received + size
            return 'unmasked', row.received_bytes
        masked = redact_log(text, secret=masking + list(secrets or ()))
        if masked:
            _append_text(session, job, attempt=attempt, pod=_RUNNER_POD, container=stage, text=masked,
                         settings=settings, source=SOURCE_RUNNER, row=row)
    row.received_bytes = received + size
    return outcome, row.received_bytes


def _commit_quietly(session):
    try:
        session.commit()
        return True
    except Exception:
        logger.warning('Manual scan log archive: commit failed', exc_info=True)
        session.rollback()
        return False


def _job_pods(client, job, attempt, uid):
    """The attempt's pods that the recorded Job (`uid`) controls, newest last."""
    pods = [p for p in client.list_job_pods(job.id, attempt, namespace=job.k8s_namespace)
            if any(o.get('uid') == uid and o.get('kind') == 'Job' and o.get('controller') is True
                   for o in p.get('metadata', {}).get('ownerReferences', []))]
    return sorted(pods, key=lambda p: p.get('metadata', {}).get('creationTimestamp', ''))


def _container_states(pod):
    return {s['name']: s.get('state', {}) for s in
            (pod.get('status', {}).get('initContainerStatuses') or []) +
            (pod.get('status', {}).get('containerStatuses') or []) if s.get('name')}


def _container_names(pod):
    spec = pod.get('spec', {})
    return [c['name'] for c in (spec.get('initContainers') or []) + (spec.get('containers') or [])]


def _read_container(client, job, pod_name, container, position, *, limit, final):
    """One `pod_logs` read for one container, as new `(ns, line)` pairs after `position`, plus `hit` (the API server
    stopped at the byte limit: there is more) and `head_lost` (a first look, which asks for the last 200 lines, filled
    its window: the start of the log may be gone).

    A line the reader has not finished (no newline yet) is held back for the next read of a running container, and
    delivered once the container is over (`final`). A read that stopped at the limit loses its cut-off last line the same
    way; a single line longer than the limit, which would otherwise never end, is delivered as it was cut."""
    kwargs = {}
    if position:
        kwargs['since_time'] = _since_time(position[0])
    if limit < k8s.LOG_READ_MAX_BYTES:
        kwargs['limit_bytes'] = limit
    raw = client.pod_logs(pod_name, container, namespace=job.k8s_namespace, **kwargs)
    raw = raw if isinstance(raw, str) else ''
    hit = len(raw.encode('utf-8')) >= limit - 3
    lines, rest = _split_lines(raw)
    if rest and ((final and not hit) or (hit and not lines)):
        lines.append(rest + '\n')
    fresh = _fresh_lines(_timed(lines, position[0] if position else 0), position)
    return fresh, hit, position is None and (hit or len(lines) >= LOG_FIRST_LOOK_LINES)


# -- The cursor ------------------------------------------------------------------------------------------------------------

def encode_cursor(attempt, pod_uid, positions, done):
    """The opaque stream cursor: base64url of `{a: attempt, u: pod uid, c: {container: [ns, n]}, d: [done containers]}`,
    at most `CURSOR_MAX_CHARS` long. A container in `d` has been delivered whole and is not read again; its position is
    not kept."""
    positions = {name: list(pos) for name, pos in positions.items() if name not in done and pos}
    while True:
        body = json.dumps({'a': int(attempt), 'u': pod_uid or '', 'c': positions, 'd': sorted(done)},
                          separators=(',', ':'))
        token = base64.urlsafe_b64encode(body.encode()).decode().rstrip('=')
        if len(token) <= CURSOR_MAX_CHARS or not positions:
            return token
        positions.pop(next(iter(positions)))      # too long (many containers): re-reading is safe, losing lines is not


def decode_cursor(cursor, attempt):
    """`{'a', 'u', 'c', 'd'}` for `cursor`; an empty one (read everything fresh) when it is missing, malformed, too long or
    made for another attempt. `c` maps container to `(ns, n)`, `d` is a set."""
    empty = {'a': int(attempt), 'u': '', 'c': {}, 'd': set()}
    if not cursor or not isinstance(cursor, str) or len(cursor) > CURSOR_MAX_CHARS:
        return empty
    try:
        body = json.loads(base64.urlsafe_b64decode(cursor + '=' * (-len(cursor) % 4)).decode())
        if not isinstance(body, dict) or body.get('a') != int(attempt) or not isinstance(body.get('u'), str):
            return empty
        positions = {}
        for name, pos in (body.get('c') or {}).items():
            if (isinstance(name, str) and isinstance(pos, list) and len(pos) == 2
                    and all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10 ** 20 for v in pos)):
                positions[name] = (pos[0], pos[1])
        done = {name for name in (body.get('d') or []) if isinstance(name, str)}
        return {'a': int(attempt), 'u': body['u'], 'c': positions, 'd': done}
    except (ValueError, TypeError, AttributeError, UnicodeDecodeError):
        return empty


# -- Per-container timing --------------------------------------------------------------------------------------------------

def stage_timeline_from_pod(pod):
    """`{container: {started_at, finished_at, exit_code, reason}}` from a pod's container statuses (`started_at` and
    `finished_at` as Kubernetes wrote them, RFC 3339). A container that never left `waiting` has no entry. `reason` is
    Kubernetes' own word (`Completed`, `Error`, `OOMKilled`), masked like any runner text."""
    timeline = {}
    for name, state in _container_states(pod or {}).items():
        if 'terminated' in state:
            done = state.get('terminated') or {}
            timeline[name] = {'started_at': done.get('startedAt'), 'finished_at': done.get('finishedAt'),
                              'exit_code': done.get('exitCode'),
                              'reason': redact_log(done.get('reason'))[:200] or None}
        elif 'running' in state:
            timeline[name] = {'started_at': (state.get('running') or {}).get('startedAt'), 'finished_at': None,
                              'exit_code': None, 'reason': None}
    return timeline


def _naive_utc(value):
    """An RFC 3339 time from the pod (`2026-12-10T09:26:03Z`) as the naive UTC datetime the columns hold; None when it is
    missing or unreadable."""
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc).replace(tzinfo=None) if parsed.tzinfo else parsed


def _earlier_start(current, observed):
    """`observed` when it is known and `current` is missing or later; otherwise `current`. A start never moves later.
    `current` may be a timezone-aware instant that the sweep assigned a moment ago (`task.started_at = now`, with
    `now` aware, not yet reloaded from the database): it is compared as naive UTC, as the column holds it, because
    comparing it with the naive `observed` raises."""
    if observed is None:
        return current
    if current is not None and current.tzinfo is not None:
        current = current.astimezone(timezone.utc).replace(tzinfo=None)
    if current is None or current > observed:
        return observed
    return current


def apply_timeline_start_times(job, timeline):
    """RUNSCAN-04: the job's and each task's `started_at` come from the pod's container timing, because a scan shorter
    than the reconcile window reaches its callback before the sweep ever sees it running (`started_at` was then the
    callback instant, or NULL for a task). The job starts when its earliest container did; a task starts when its own
    scanner container did (`config_snapshot['images'][scanner]['container']`, else the scanner's container name). A
    value already set is only ever moved earlier. No commit. Returns whether anything changed."""
    if not isinstance(timeline, dict):
        return False
    starts = {name: _naive_utc(entry.get('started_at'))
              for name, entry in timeline.items() if isinstance(entry, dict)}
    known = [value for value in starts.values() if value is not None]
    if not known:
        return False
    changed = False
    earliest = _earlier_start(job.started_at, min(known))
    if earliest != job.started_at:
        job.started_at = earliest
        changed = True
    images = (job.config_snapshot or {}).get('images') if isinstance(job.config_snapshot, dict) else None
    for task in job.tasks:
        entry = (images or {}).get(task.scanner) if isinstance(images, dict) else None
        container = (entry.get('container') if isinstance(entry, dict) else None) or \
            k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}')
        started = _earlier_start(task.started_at, starts.get(container))
        if started != task.started_at:
            task.started_at = started
            changed = True
    return changed


def record_stage_timeline(job, pod, *, attempt):
    """Store the pod's container timing on the job when `attempt` is the current one and it differs from what is stored,
    and take the job's and tasks' start times from it (`apply_timeline_start_times`, also when the timeline itself is
    unchanged: a job recorded before RUNSCAN-04 is corrected the next time its pod is read). No commit. Returns
    whether the job changed."""
    if pod is None or int(attempt) != int(job.attempt or 1):
        return False
    timeline = stage_timeline_from_pod(pod)
    if not timeline:
        return False
    changed = apply_timeline_start_times(job, timeline)
    if timeline == job.stage_timeline:
        return changed
    job.stage_timeline = timeline
    return True


def observe_stage_timeline(job, *, client, job_object=None, attempt=None):
    """The reconcile sweep's half: read the attempt's pod (the Kubernetes Job object is already in hand) and record its
    container timing on `job`. No commit; best effort -- it never raises, a failed read leaves the job as it was."""
    try:
        uid = ((job_object or {}).get('metadata') or {}).get('uid')
        if not uid:
            return False
        number = attempt or job.attempt or 1
        pods = _job_pods(client, job, number, uid)
        return bool(pods) and record_stage_timeline(job, pods[-1], attempt=number)
    except Exception:
        logger.debug('Manual scan job %s: reading the pod timing failed', job.id, exc_info=True)
        return False


def capture_job_logs(session, job, *, attempt=None, settings=None, client=None):
    """Archive every container's output for one attempt, with no viewer involved.

    ``get_job_logs`` archives as a *side effect* of somebody opening the log
    view, and then only for the one container they happened to be looking at.
    That makes the archive a function of who clicked what, and the pod's TTL
    wins every race nobody was watching. Measured on the dev cluster: job #7
    finished cleanly and kept no logs at all because nobody opened it before
    the pod was collected, and both failed runs (#1 timed out, #3 never
    submitted) likewise kept nothing -- the two runs most worth reading later.

    This is the collection SCANS-01 asks for "on the terminal transition and
    before retry/cleanup": every container, no request required. Best effort by
    design -- it runs inside cleanup and must never be the reason a Secret is
    left behind, so every failure is swallowed and reported as rows written.

    SCAN-DETAIL-01: a container is read from where its archive row ends (a viewer may have archived most of it), up to
    `CAPTURE_MAX_READS` reads, and the new lines are appended; a container with no row is read as its last 200 lines,
    as before. The current attempt's container timing is stored on the job (`stage_timeline`) in the same pass.
    """
    settings = settings or ms.get_settings()
    attempt = job.attempt if attempt is None else int(attempt)
    job_name = job.k8s_job_name if attempt == job.attempt else k8s.job_name(job.id, attempt)
    if not job_name:
        return 0
    client = client or k8s.default_client(settings)
    if not client.available():
        return 0
    written = 0
    try:
        cluster_job = client.get_job(job_name, namespace=job.k8s_namespace)
        uid = (cluster_job or {}).get('metadata', {}).get('uid')
        if not uid:
            return 0
        pods = _job_pods(client, job, attempt, uid)
        if not pods:
            return 0
        # The credential has to be read before cleanup deletes the Secret,
        # otherwise the masking pass has nothing to mask with.
        secret = _masking_secrets(session, job, settings)
        rows = {(row.pod_uid, row.container_name): row for row in _live_rows(session, job, attempt)}
        for pod in pods:
            states = _container_states(pod)
            pod_uid = pod['metadata'].get('uid')
            for name in _container_names(pod):
                state = states.get(name, {})
                # A container that never left "waiting" has no log to read, and
                # asking for one just returns a 400 from the API server.
                if not state or 'waiting' in state:
                    continue
                row = rows.get((pod_uid, name))
                position = _position_of(row.text) if row is not None else None
                pieces, hint = [], False
                try:
                    for _ in range(CAPTURE_MAX_READS):
                        fresh, hit, head_lost = _read_container(client, job, pod['metadata']['name'], name, position,
                                                                limit=k8s.LOG_READ_MAX_BYTES,
                                                                final='terminated' in state)
                        hint = hint or head_lost
                        if fresh:
                            pieces.append(''.join(line for _, line in fresh))
                            position = _advance(position, fresh)
                        if not hit or not fresh:
                            break
                except k8s.K8sError:
                    continue
                text = redact_log(''.join(pieces), secret=secret)
                if not text and row is None:
                    continue
                stored, _ = _append_text(session, job, attempt=attempt, pod=pod, container=name, text=text,
                                         settings=settings, source=SOURCE_CAPTURE, row=row, truncated_hint=hint)
                if stored is not None:
                    rows[(pod_uid, name)] = stored
                    written += 1
        record_stage_timeline(job, pods[-1], attempt=attempt)
        _commit_quietly(session)
    except k8s.K8sError as exc:
        logger.warning('Manual scan job %s: log capture failed: %s', job.id, exc)
        session.rollback()
    except MaskingUnavailable:
        # SEC-24: nothing is read from the pods or archived without its masking.
        logger.warning('Manual scan job %s: the logs were not captured: a credential they are masked with is stored '
                       'but cannot be read.', job.id)
        session.rollback()
    except Exception:
        logger.warning('Manual scan job %s: log capture failed', job.id, exc_info=True)
        session.rollback()
    return written


def _say(result, msgid):
    """Set the log view's status line (I18N-08 F5): `message` stays the English sentence, which the API answers with;
    `message_i18n` lets the scan page show it in the reader's language (`utils.stored_text.i18n_text`)."""
    result['message'] = msgid
    result['message_i18n'] = {'msgid': msgid, 'params': {}}


def _runner_job_logs(session, job, attempt, container, result):
    """`get_job_logs` for a job a pull runner holds or held: one stage of the archive (`container`, or the last stage that
    has a line), its containers named by stage with their state (`running` while the attempt is, else `terminated`).
    No cluster client is built or asked. What a stage holds was masked before it was stored (`append_runner_trace`)."""
    rows = [row for row in _live_rows(session, job, attempt) if row.pod_uid == RUNNER_POD_UID]
    rank = _container_rank(job)
    rows.sort(key=lambda r: (rank(r.container_name), r.id))
    finished = not job.is_active or attempt != job.attempt
    names = list(dict.fromkeys(row.container_name for row in rows))
    result['containers'] = [{'name': name, 'state': 'terminated' if finished else 'running'} for name in names]
    if container and container not in names:
        if rows:
            raise ms.ManualScanConflict(N_('Container does not belong to this scan.'))
        container = None
    selected = container or (names[-1] if names else None)
    result['container'] = selected
    if not rows:
        _say(result, N_('No log was received from the runner for this attempt.') if finished else
             N_('The runner has not sent any log yet.'))
        return result
    chosen = [row for row in rows if row.container_name == selected]
    result.update({'pod': RUNNER_POD_UID, 'text': ''.join(row.text or '' for row in chosen), 'archived': finished,
                   'truncated': any(bool(row.truncated) for row in chosen)})
    _say(result, N_('Showing archived runner output.') if finished else N_('Following the running stage.'))
    return result


def get_job_logs(session, job, *, container=None, attempt=None, settings=None, client=None):
    settings = settings or ms.get_settings()
    attempt = job.attempt if attempt is None else int(attempt)
    # Retention is enforced at read time as a second line of defence; a small
    # periodic cleanup can remove the rows later without changing this API.
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    result = {'job_id': job.id, 'attempt': attempt, 'pod': None,
              'containers': [], 'container': None, 'text': '',
              'message': '', 'active': job.is_active,
              'tail_lines': 200, 'limit_bytes': 65536,
              'archived': False, 'truncated': False}
    if ms.runner_attempt(job):
        # RUNNER-01 part 1.5 (plan 4.5): a pull runner's job has no Kubernetes Job; its log is the archive its trace
        # calls wrote, by stage, as `log_since` reads it.
        return _runner_job_logs(session, job, attempt, container, result)
    job_name = job.k8s_job_name if attempt == job.attempt else k8s.job_name(job.id, attempt)
    if not job_name:
        _say(result, N_('Runner has not started; no container logs exist yet.'))
        result['text'] = redact_log(job.error)
        return result
    credential_unusable = False
    if client is None:
        try:
            client = k8s.default_client(settings)
        except (ms.ManualScanConflict, OSError):
            # MANUAL-SCAN-09: the message names the token file and the OS error; it stays in the log (SEC-10).
            logger.warning('Manual scan job %s: runner logs: the Kubernetes API client could not be configured.',
                           job.id, exc_info=True)
            credential_unusable = True
    if credential_unusable or not client.available():
        archived = (session.query(ManualScanLogArchive)
                    .filter(ManualScanLogArchive.job_id == job.id,
                            ManualScanLogArchive.attempt == attempt,
                            (ManualScanLogArchive.expires_at.is_(None) |
                             (ManualScanLogArchive.expires_at > now)))
                    .order_by(ManualScanLogArchive.captured_at.desc()).first())
        _say(result, N_('Showing archived runner output.') if archived else
             N_('Runner logs are unavailable: the Kubernetes API credential is not usable.')
             if credential_unusable else
             N_('Runner logs are unavailable: Kubernetes access is not configured.'))
        if archived:
            result.update({'pod': archived.pod_name, 'container': archived.container_name,
                           'text': archived.text, 'archived': True,
                           'truncated': archived.truncated})
        return result
    try:
        cluster_job = client.get_job(job_name, namespace=job.k8s_namespace)
        uid = (cluster_job or {}).get('metadata', {}).get('uid')
        if not uid:
            archived = (session.query(ManualScanLogArchive)
                        .filter(ManualScanLogArchive.job_id == job.id,
                                ManualScanLogArchive.attempt == attempt,
                                (ManualScanLogArchive.expires_at.is_(None) |
                                 (ManualScanLogArchive.expires_at > now)))
                        .order_by(ManualScanLogArchive.captured_at.desc()).first())
            _say(result, N_('Showing archived runner output.') if archived else
                 N_('Runner Job is no longer available. No archived logs exist for this attempt.'))
            if archived:
                result.update({'pod': archived.pod_name, 'container': archived.container_name,
                               'text': archived.text, 'archived': True,
                               'truncated': archived.truncated})
            return result
        pods = client.list_job_pods(job.id, attempt, namespace=job.k8s_namespace)
        pods = [p for p in pods if any(
            o.get('uid') == uid and o.get('kind') == 'Job' and o.get('controller') is True
            for o in p.get('metadata', {}).get('ownerReferences', []))]
        if not pods:
            _say(result, N_('Waiting for a runner pod. No logs are available yet.'))
            return result
        pod = max(pods, key=lambda p: p.get('metadata', {}).get('creationTimestamp', ''))
        result['pod'] = pod['metadata']['name']
        spec = pod.get('spec', {})
        states = {s['name']: s.get('state', {}) for s in
                  pod.get('status', {}).get('initContainerStatuses', []) +
                  pod.get('status', {}).get('containerStatuses', [])}
        names = [c['name'] for c in spec.get('initContainers', []) + spec.get('containers', [])]
        result['containers'] = [{'name': name, 'state': next(iter(states.get(name, {})), 'waiting')}
                                for name in names]
        if container and container not in names:
            raise ms.ManualScanConflict(N_('Container does not belong to this scan.'))
        selected = container or next((n for n in names if 'running' in states.get(n, {})), None)
        selected = selected or next((n for n in names if
                                     states.get(n, {}).get('terminated', {}).get('exitCode', 0)), None)
        selected = selected or (names[-1] if names else None)
        result['container'] = selected
        if selected:
            state = states.get(selected, {})
            if not state or 'waiting' in state:
                waiting = state.get('waiting', {})
                if waiting.get('reason'):
                    result['message'] = redact_log(waiting['reason'])    # Kubernetes' own word: not translated
                else:
                    _say(result, N_('Container has not started.'))
            else:
                try:
                    secret = _masking_secrets(session, job, settings)
                except MaskingUnavailable:
                    secret = None
                if secret is None:
                    # SEC-24: nothing is read from the pod, shown or archived without its masking.
                    _say(result, MASKING_UNAVAILABLE_SENTENCE)
                    return result
                result['text'] = redact_log(client.pod_logs(
                    result['pod'], selected, namespace=job.k8s_namespace), secret=secret)
                _say(result, N_('Showing the latest 200 lines (up to 64 KiB).'))
                _archive(session, job, attempt=attempt, pod=pod, container=selected,
                         text=result['text'], settings=settings)
    except k8s.K8sError as exc:
        _say(result, N_('Log access denied. The dispatcher needs pods list/get and pods/log get permissions.')
             if exc.status == 403 else N_('Kubernetes logs are temporarily unavailable. Try refreshing.'))
    return result


# -- The incremental stream (SCAN-DETAIL-01 part 2) ------------------------------------------------------------------------

def _container_rank(job):
    """Sort key for a container name in pod order: checkout, the build sandbox, the scanners (the order the manifest
    builds them in: scanner name, then task id), anything else, the uploader."""
    order = {'checkout': (0, ''), 'build-sandbox': (1, '')}
    for index, task in enumerate(sorted(job.tasks, key=lambda t: (t.scanner or '', t.id))):
        order[k8s.SCANNER_CONTAINER_NAMES.get(task.scanner, f'scanner-{k8s._slug(task.scanner)}')] = (10 + index, '')
    return lambda name: order.get(name) or ((100, '') if name == 'uploader' else (50, name))


def _stream_result(attempt):
    """The answer `log_since` fills in; every key is always present."""
    return {'available': False, 'attempt': attempt, 'pod': None, 'entries': [], 'complete': [], 'truncated': {},
            'cursor': '', 'more': False, 'archived': False, 'message': '', 'message_i18n': None}


def _open_client(job, settings, client):
    """The Kubernetes client to read with, or None when this process cannot reach the cluster."""
    if client is None:
        try:
            client = k8s.default_client(settings)
        except (ms.ManualScanConflict, OSError):
            # MANUAL-SCAN-09: the message names the token file and the OS error; it stays in the log (SEC-10).
            logger.warning('Manual scan job %s: runner logs: the Kubernetes API client could not be configured.',
                           job.id, exc_info=True)
            return None
    return client if client.available() else None


def _answer_from_archive(session, job, attempt, state, result, rows):
    """Fill `result` from the archive rows of the attempt, in container order, and return True; False when there are
    none. Only lines after the cursor's position are returned, so a client that followed the live stream and then meets
    the archive (the job ended, the pod is gone) receives the rest, not the whole log again; a client with no cursor
    receives every captured container whole. Every container in the rows is `complete`."""
    if not rows:
        return False
    rank = _container_rank(job)
    rows = sorted(rows, key=lambda r: (rank(r.container_name), r.captured_at or datetime.min, r.id))
    done, pod_uid = [], ''
    for row in rows:
        name = row.container_name
        pod_uid = row.pod_uid
        result['pod'] = row.pod_name
        result['truncated'][name] = bool(row.truncated)
        if name not in done:
            done.append(name)
        if name in state['d']:
            continue
        position = state['c'].get(name) if state['u'] == row.pod_uid else None
        lines, rest = _split_lines(row.text)
        if rest:
            lines.append(rest + '\n')
        fresh = _fresh_lines(_timed(lines), position)
        if fresh:
            result['entries'].append({'stage': name, 'text': ''.join(line for _, line in fresh)})
    result.update({'available': True, 'archived': True, 'complete': done, 'more': False,
                   'cursor': encode_cursor(attempt, pod_uid, {}, set(done))})
    return True


def _stream_live(session, job, pod, state, result, *, client, settings, attempt, from_archive):
    """The live half of `log_since`: read the pod's containers within the answer's bounds (64 KiB of text, 4
    `pod_logs` calls), append what is new to the archive, and build the next cursor."""
    pod_uid = pod['metadata'].get('uid') or ''
    pod_name = pod['metadata'].get('name')
    names, states = _container_names(pod), _container_states(pod)
    if state['u'] != pod_uid:
        state = {'a': attempt, 'u': pod_uid, 'c': {}, 'd': set()}       # another pod: the cursor says nothing about it
    positions = {name: pos for name, pos in state['c'].items() if name in names}
    done = {name for name in state['d'] if name in names}
    result.update({'pod': pod_name, 'available': True})
    archived, secrets, unmaskable = None, None, False
    budget, reads, more, appended, running, errors = LOG_ANSWER_MAX_BYTES, 0, False, False, False, []
    for name in names:
        container_state = states.get(name, {})
        if not container_state or 'waiting' in container_state or name in done:
            continue            # not started: nothing to read (the API server answers 400); or delivered whole already
        running = running or 'running' in container_state
        final = 'terminated' in container_state
        if reads >= LOG_ANSWER_MAX_READS or budget < LOG_MIN_READ_BYTES:
            more = True         # left for the next answer
            continue
        position = positions.get(name)
        if position is None and from_archive:
            if archived is None:
                archived = {row.container_name: row for row in _live_rows(session, job, attempt)
                            if row.pod_uid == pod_uid}
            # From where the archive ends, or from the very first line (position (0, 0)): a whole-attempt read does
            # not settle for the last 200 lines.
            position = (_position_of(archived[name].text) if name in archived else None) or (0, 0)
        try:
            fresh, hit, head_lost = _read_container(client, job, pod_name, name, position,
                                                    limit=min(budget, k8s.LOG_READ_MAX_BYTES), final=final)
        except k8s.K8sError as exc:
            errors.append(exc)
            continue
        reads += 1
        if fresh:
            if secrets is None:
                try:
                    secrets = _masking_secrets(session, job, settings)
                except MaskingUnavailable:
                    # SEC-24: what was read is dropped unmasked, neither answered nor archived; the cursor stays.
                    unmaskable = True
                    break
            text = redact_log(''.join(line for _, line in fresh), secret=secrets)
            positions[name] = _advance(position, fresh)
            budget -= len(text.encode('utf-8'))
            result['entries'].append({'stage': name, 'text': text})
            _, result['truncated'][name] = _append_text(session, job, attempt=attempt, pod=pod, container=name,
                                                        text=text, settings=settings, truncated_hint=head_lost,
                                                        overlap=position is None)   # a first look may re-read stored lines
            appended = True
        elif position is not None:
            positions[name] = position
        if final and not hit:
            done.add(name)      # a finished container, read to its end: never read again
        elif hit and fresh:
            more = True
    if appended:
        _commit_quietly(session)
    result['complete'] = [name for name in names if name in done]
    result['cursor'] = encode_cursor(attempt, pod_uid, positions, done)
    result['more'] = more
    if unmaskable:
        _say(result, MASKING_UNAVAILABLE_SENTENCE)
    elif errors and not result['entries']:
        _say(result, N_('Log access denied. The dispatcher needs pods list/get and pods/log get permissions.')
             if errors[0].status == 403 else N_('Kubernetes logs are temporarily unavailable. Try refreshing.'))
    elif running:
        _say(result, N_('Following the running stage.'))
    return result


def _runner_log_since(session, job, attempt, state, result):
    """`log_since` for a job a pull runner holds or held (RUNNER-01 plan 4.5): read from the archive rows the trace
    call writes, with no cluster client. The cursor works as for a pod (a position per stage, `RUNNER_POD_UID` in
    place of the pod's uid), an answer carries at most `LOG_ANSWER_MAX_BYTES` (`more` when lines are left), and a
    stage is `complete` only once the attempt is over (a running stage may still receive lines)."""
    finished = not job.is_active or attempt != job.attempt
    rows = [row for row in _live_rows(session, job, attempt) if row.pod_uid == RUNNER_POD_UID]
    if state['u'] != RUNNER_POD_UID:
        state = {'a': attempt, 'u': RUNNER_POD_UID, 'c': {}, 'd': set()}
    positions = dict(state['c'])
    done = set(state['d'])
    rank = _container_rank(job)
    rows.sort(key=lambda r: (rank(r.container_name), r.id))
    budget, more = LOG_ANSWER_MAX_BYTES, False
    for row in rows:
        name = row.container_name
        result['truncated'][name] = bool(row.truncated)
        if name in done:
            continue
        lines, rest = _split_lines(row.text)
        if rest:
            lines.append(rest + '\n')
        fresh = _fresh_lines(_timed(lines), positions.get(name))
        taken, size = [], 0
        for item in fresh:
            line_size = len(item[1].encode('utf-8'))
            if taken and size + line_size > budget:
                break
            if not taken and line_size > budget and budget < LOG_ANSWER_MAX_BYTES:
                break                       # the next answer starts with it
            taken.append(item)
            size += line_size
        if taken:
            result['entries'].append({'stage': name, 'text': ''.join(line for _, line in taken)})
            positions[name] = _advance(positions.get(name), taken)
            budget -= size
        if len(taken) < len(fresh):
            more = True
        elif finished:
            done.add(name)
    result.update({'available': bool(rows), 'pod': RUNNER_POD_UID if rows else None, 'archived': finished,
                   'complete': [row.container_name for row in rows if row.container_name in done],
                   'more': more, 'cursor': encode_cursor(attempt, RUNNER_POD_UID, positions, done)})
    if not rows:
        _say(result, N_('No log was received from the runner for this attempt.') if finished else
             N_('The runner has not sent any log yet.'))
    elif finished:
        _say(result, N_('Showing archived runner output.'))
    else:
        _say(result, N_('Following the running stage.'))
    return result


def log_since(session, job, cursor=None, *, client=None, settings=None, attempt=None, from_archive=False):
    """The runner log of one attempt from `cursor` on: the lines the caller has not seen, grouped by container, and the
    cursor to ask with next time. Read-only toward the cluster apart from the archive (every line is masked before it is
    stored or returned); the caller decides who may see it (maintainers, owners, admins).

    `cursor` is what the previous answer returned (opaque; None, malformed or from another attempt or pod reads from
    the start). Returned (all keys always present):

    - `entries`: `[{'stage': container, 'text': lines}]` in pod order, each text complete lines with their time stamp
    - `complete`: containers delivered whole (never read again)
    - `truncated`: `{container: bool}` for the containers this answer touched: the head of its log is not in the archive
      (the first look asked for the last 200 lines, or the 256 KiB cap dropped the oldest lines)
    - `cursor`, `more` (True: ask again at once -- the answer stopped at its bounds), `pod`, `attempt`,
      `available` (False when no log source exists yet), `archived` (the lines came from the archive, not the pod)
    - `message` / `message_i18n`: the fixed status sentence (msgid and `{msgid, params}`, as `get_job_logs`); '' and None
      when there is nothing to say

    Bounds of one answer: at most 64 KiB of text (`LOG_ANSWER_MAX_BYTES`) and 4 `pod_logs` calls, plus `get_job` and
    `list_job_pods`. A finished attempt (terminal job, or an earlier attempt) is answered from the archive with no
    cluster call once a capture pass wrote it (`capture_job_logs` runs here once when it has not); the archive answer is
    every captured container in order, bounded by the archive cap, not by the 64 KiB. `from_archive=True` resumes a
    live read from where each container's archive row ends (the first line when there is no row) instead of reading its
    last 200 lines (the whole-attempt download uses it)."""
    settings = settings or ms.get_settings()
    attempt = job.attempt if attempt is None else int(attempt)
    state = decode_cursor(cursor, attempt)
    result = _stream_result(attempt)
    result['cursor'] = encode_cursor(attempt, state['u'], state['c'], state['d'])
    if ms.runner_attempt(job):
        # RUNNER-01 plan 4.5: a pull runner's job has no pod; its log is what the runner sent, in the archive.
        return _runner_log_since(session, job, attempt, state, result)
    job_name = job.k8s_job_name if attempt == job.attempt else k8s.job_name(job.id, attempt)
    if not job_name:
        _say(result, N_('Runner has not started; no container logs exist yet.'))
        return result
    finished = job.is_terminal or attempt != job.attempt
    cluster = _open_client(job, settings, client)
    if finished:
        rows = _live_rows(session, job, attempt)
        if cluster is not None and not any(row.source == SOURCE_CAPTURE for row in rows):
            capture_job_logs(session, job, attempt=attempt, settings=settings, client=cluster)
            rows = _live_rows(session, job, attempt)
        if _answer_from_archive(session, job, attempt, state, result, rows):
            _say(result, N_('Showing archived runner output.'))
        else:
            _say(result, N_('Runner Job is no longer available. No archived logs exist for this attempt.')
                 if cluster is not None else
                 N_('Runner logs are unavailable: Kubernetes access is not configured.'))
        return result
    if cluster is None:
        if _answer_from_archive(session, job, attempt, state, result, _live_rows(session, job, attempt)):
            _say(result, N_('Showing archived runner output.'))
        else:
            _say(result, N_('Runner logs are unavailable: Kubernetes access is not configured.'))
        return result
    try:
        cluster_job = cluster.get_job(job_name, namespace=job.k8s_namespace)
        uid = (cluster_job or {}).get('metadata', {}).get('uid')
        if not uid:
            if _answer_from_archive(session, job, attempt, state, result, _live_rows(session, job, attempt)):
                _say(result, N_('Showing archived runner output.'))
            else:
                _say(result, N_('Runner Job is no longer available. No archived logs exist for this attempt.'))
            return result
        pods = _job_pods(cluster, job, attempt, uid)
        if not pods:
            if _answer_from_archive(session, job, attempt, state, result, _live_rows(session, job, attempt)):
                _say(result, N_('Runner pod is gone; showing archived output.'))
            else:
                _say(result, N_('Waiting for a runner pod. No logs are available yet.'))
            return result
        return _stream_live(session, job, pods[-1], state, result, client=cluster, settings=settings,
                            attempt=attempt, from_archive=from_archive)
    except k8s.K8sError as exc:
        _say(result, N_('Log access denied. The dispatcher needs pods list/get and pods/log get permissions.')
             if exc.status == 403 else N_('Kubernetes logs are temporarily unavailable. Try refreshing.'))
    return result


# -- The whole attempt as one text -----------------------------------------------------------------------------------------

def stage_label(container):
    """A person's name for a container (English: it heads a downloaded text file)."""
    if container == 'checkout':
        return 'Checkout'
    if container == 'uploader':
        return 'Upload & import'
    if container == 'build-sandbox':
        return 'Build sandbox'
    for scanner, name in k8s.SCANNER_CONTAINER_NAMES.items():
        if name == container:
            return scanner
    return container


def attempt_log_text(session, job, *, attempt=None, client=None, settings=None):
    """The whole attempt's runner log as one masked text: every container in order, each under a
    `===== <stage> (<container>) · started … · finished … · exit N =====` line (what the job's `stage_timeline` knows
    of it), and a note when the archive's cap dropped the head of a container. While the pod exists the archive is first
    brought up to date from the cluster (at most `ATTEMPT_TEXT_MAX_ANSWERS` answers deep); a finished attempt is read
    from the archive. Returns `(text, attempt)`; '' when nothing was captured."""
    settings = settings or ms.get_settings()
    attempt = job.attempt if attempt is None else int(attempt)
    if job.is_terminal or attempt != job.attempt:
        log_since(session, job, None, client=client, settings=settings, attempt=attempt)   # one capture pass if needed
    else:
        cursor = None
        for _ in range(ATTEMPT_TEXT_MAX_ANSWERS):
            answer = log_since(session, job, cursor, client=client, settings=settings, attempt=attempt,
                               from_archive=True)
            cursor = answer['cursor']
            if not answer['more']:
                break
    rank = _container_rank(job)
    rows = sorted(_live_rows(session, job, attempt), key=lambda r: (rank(r.container_name), r.id))
    timeline = (job.stage_timeline or {}) if attempt == job.attempt else {}
    blocks = []
    for row in rows:
        timing = timeline.get(row.container_name) or {}
        parts = [f'===== {stage_label(row.container_name)} ({row.container_name})']
        if timing.get('started_at'):
            parts.append(f"started {timing['started_at']}")
        if timing.get('finished_at'):
            parts.append(f"finished {timing['finished_at']}")
        if timing.get('exit_code') is not None:
            parts.append(f"exit {timing['exit_code']}")
        header = ' · '.join(parts) + ' ====='
        body = row.text if row.text.endswith('\n') or not row.text else row.text + '\n'
        note = (f'[earlier output was dropped: the archive keeps the last {LOG_ARCHIVE_MAX_BYTES // 1024} KiB '
                f'of each container]\n') if row.truncated else ''
        blocks.append(f'{header}\n{note}{body}')
    return '\n'.join(blocks), attempt
