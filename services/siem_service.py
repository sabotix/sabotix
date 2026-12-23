"""
services/siem_service.py — SIEM / QRadar Audit Forwarding

Sends audit events and finding alerts to an external SIEM via syslog.
Supports LEEF 2.0 (QRadar), CEF (ArcSight/Splunk), and JSON (generic).

Delivery & Idempotency Contract (AUDIT-05):
-------------------------------------------
* Durable transactional outbox: Audit events stage a delivery obligation in
  `n_lifecycle_outbox` (destination='siem') in the same transaction as the
  audit row. A rolled-back audit never reaches the SIEM.
* At-least-once transport: UDP transmission is connectionless and offers no
  transport-level delivery acknowledgment. TCP transmission verifies write to
  the local kernel socket buffer, but does not guarantee the remote SIEM has
  persisted the event.
* Downstream deduplication: Every forwarded audit payload carries immutable
  identity fields (`auditId` and `eventKey`: "audit:<id>") alongside the original
  timestamp (`occurredAt`) and transmission time (`sendTime`). SIEM collectors
  (QRadar, Splunk, ArcSight) should use `eventKey` / `auditId` for deduplication
  during network retries or worker lease recoveries.
* Multi-worker safety: Delivery is coordinated via atomic row claims in
  `outbox_service.claim_batch`, bounded exponential backoff on transport errors,
  and automatic dead-lettering after maximum attempts.
"""
import datetime
import json
import logging
import queue
import socket
import threading
from services import product_identity
from services.settings_service import parse_bool

logger = logging.getLogger(__name__)

_VENDOR = product_identity.CEF_VENDOR
_PRODUCT = product_identity.CEF_PRODUCT
_VERSION = '1.0'

# Syslog severity: 13 = facility USER (1) × 8 + severity WARNING (4)
_SYSLOG_PRI = '<13>'

AUDIT_EVENT_IDS = {
    'role_change':          '1001',
    'bulk_action':          '1002',
    'note_delete':          '1003',
    'audit_export':         '1004',
    'note_add':             '1005',
    'note_edit':            '1006',
    'mapping_add':          '1007',
    'mapping_delete':       '1008',
    'ownership_update':     '1009',
    'login':                '1010',
    'logout':               '1011',
    'settings_update':      '1012',
    'secret_reveal':        '1013',
    'review_case_resolved': '1014',
    'review_case_assigned': '1015',
    'login_blocked':        '1016',   # LOGIN-02: a sign-in was refused (deactivated, no e-mail; LOGIN-08: unverified relink)
    'login_subject_changed':'1017',   # LOGIN-06: a known e-mail arrived with a new Keycloak subject
    'login_email_unverified_match':'1018',  # LOGIN-08: an e-mail match without a verified e-mail (observed only)
    'role_change_unverified':'1019',  # KC-NEST: a role change whose Keycloak groups do not give the role afterwards
    'profile_viewed':       '1020',   # PROFILE-02: an administrator opened another person's profile (a read, audited)
    'false_p':              '2001',
    'risk_accepted':        '2002',
    'toggle_status':        '2003',
    'finding_text_redacted':'2004',   # SECRETS-01 D6: credentials masked in a finding's stored display text
    'ai_review_revert':     '3001',
    'ai_review_override':   '3002',
    'ai_review_agree':      '3003',
    'ai_review_flagged':    '3004',
    'finding_new':          '4001',
    'finding_mitigated':    '4002',
    'finding_reactivated':  '4003',
    'api_import_scan':      '5001',
    'api_reimport_scan':    '5002',
    'api_import_replay':    '5003',
    'api_reimport_replay':  '5004',
    'api_import_rejected':  '5005',
    'api_reimport_rejected':'5006',
    # IMPORT-AUDIT-STATUS: an import that was taken and stored is no rejection. `inventory`: a BOM with no
    # `vulnerabilities` array (components stored, closes nothing); `unverified`: status unknown, the parser could not
    # vouch for the run; `incomplete`: the scanner's run did not finish. 5005/5006 are only a refused report.
    'api_import_inventory':  '5007',
    'api_reimport_inventory':'5008',
    'api_import_unverified': '5009',
    'api_reimport_unverified':'5010',
    'api_import_incomplete': '5011',
    'api_reimport_incomplete':'5012',
}

# Fallback poll interval for the outbox worker, in seconds.
OUTBOX_POLL_SECONDS = 30

# How long a SIEM outbox row is kept: delivered rows are deleted after this, and
# undelivered ones are retired to dead_letter after it while SIEM is off, so
# turning SIEM back on replays at most this window.
DEFAULT_OUTBOX_RETENTION_HOURS = 72

_CEF_SEV = {'Critical': 10, 'High': 8, 'Medium': 5, 'Low': 3, 'Info': 1}
_MIN_SEV_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info', None]


class SiemDeliveryError(Exception):
    """Raised when syslog transmission to the SIEM destination fails."""
    pass


def _leef_escape(v):
    s = str(v) if v is not None else ''
    return s.replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n').replace('\r', '')


def _cef_ext(v):
    s = str(v) if v is not None else ''
    return s.replace('\\', '\\\\').replace('=', '\\=').replace('\n', '\\n').replace('\r', '')


def _cef_hdr(v):
    s = str(v) if v is not None else ''
    return s.replace('\\', '\\\\').replace('|', '\\|')


class SiemService:
    """
    Thread-safe SIEM forwarder with transactional outbox and background worker.
    Supports LEEF 2.0, CEF, and JSON over UDP or persistent TCP.
    """

    def __init__(self, host, port, protocol='udp', fmt='leef', min_severity=None, app=None):
        self.host = host
        self.port = int(port)
        self.protocol = protocol.lower()
        self.fmt = fmt.lower()
        self.min_severity = min_severity  # None = forward everything
        self.app = app
        self._queue = queue.Queue(maxsize=2000)
        self._wake_event = threading.Event()
        from services.outbox_service import worker_identity
        self._worker_id = worker_identity()
        self._sock = None
        self._running = False
        self._worker = None
        self._hostname = socket.gethostname()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self):
        if self._running:
            return
        self._running = True
        self._worker = threading.Thread(target=self._loop, name='SiemWorker', daemon=True)
        self._worker.start()

    def stop(self):
        self._running = False
        self._wake_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        if self._worker:
            self._worker.join(timeout=3)
        self._close_sock()

    def wake(self):
        """Signal background worker to sweep outbox obligations immediately."""
        self._wake_event.set()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def forward_audit(self, entry):
        """Wake the worker for a committed audit row. Sends nothing itself.

        The row's outbox obligation was staged in its own transaction; the
        worker delivers it from there. Queuing the entry here as well sent every
        audit event twice, and handed a live ORM object to another thread.
        """
        self.wake()

    def forward_finding(self, finding, event_type='finding_new'):
        """Enqueue a NativeFinding-like object. Non-blocking."""
        if self.min_severity:
            sev = getattr(finding, 'severity', None)
            if _MIN_SEV_ORDER.index(sev) > _MIN_SEV_ORDER.index(self.min_severity):
                return
        try:
            self._queue.put_nowait(('finding', finding, event_type))
            self.wake()
        except queue.Full:
            logger.warning('SIEM: queue full — finding event dropped')

    # ------------------------------------------------------------------
    # Worker loop & Outbox Delivery
    # ------------------------------------------------------------------

    def _loop(self):
        while self._running:
            try:
                # 1. Drain in-memory queue (findings and legacy direct calls)
                while not self._queue.empty():
                    try:
                        item = self._queue.get_nowait()
                        if item is None:
                            return
                        msg = self._build(item)
                        if msg:
                            try:
                                self._transmit(msg)
                            except Exception as exc:
                                logger.error(f'SIEM in-memory transmit error: {exc}')
                    except queue.Empty:
                        break

                # 2. Sweep database outbox obligations if application context is available
                if self.app:
                    try:
                        with self.app.app_context():
                            from models import db
                            from sqlalchemy.orm import Session
                            worker_sess = Session(bind=db.engine, expire_on_commit=False)
                            try:
                                self.deliver_outbox_batch(worker_sess, owner=self._worker_id)
                            finally:
                                worker_sess.close()
                    except Exception as outbox_err:
                        logger.error(f"SIEM worker outbox sweep error: {outbox_err}")

                # Commits in this process wake the worker at once; the poll only
                # picks up retries that came due and rows staged by other
                # processes, so it can be slow. Every gunicorn worker runs
                # one of these threads, and each poll borrows a pooled connection.
                self._wake_event.wait(timeout=OUTBOX_POLL_SECONDS)
                self._wake_event.clear()
            except Exception as exc:
                logger.error(f'SIEM worker error: {exc}')

    def deliver_outbox_batch(self, session, *, owner=None, limit=50, now=None):
        """Claim and deliver due SIEM outbox obligations from PostgreSQL.

        Transmits outside long DB transactions; marks delivered or failed.
        Returns (delivered_count, failed_count).
        """
        from services import outbox_service
        now = now or datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        owner = owner or self._worker_id

        claimed = outbox_service.claim_batch(
            session, destination='siem', owner=owner, limit=limit, now=now
        )
        if not claimed:
            return 0, 0

        delivered = 0
        failed = 0
        for row in claimed:
            view = outbox_service.payload_of(row)
            payload = view.get('payload') or {}
            msg = self._build(('audit', payload))
            if not msg:
                outbox_service.mark_failed(session, row.id, "Unable to serialize payload", owner, now=now)
                failed += 1
                continue

            try:
                self._transmit(msg)
                outbox_service.mark_delivered(session, row.id, owner, now=now)
                delivered += 1
            except Exception as exc:
                outbox_service.mark_failed(session, row.id, str(exc), owner, now=now)
                failed += 1

        return delivered, failed

    # ------------------------------------------------------------------
    # Message building
    # ------------------------------------------------------------------

    def _build(self, item):
        try:
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            kind = item[0]

            if kind == 'audit':
                entry = item[1]
                g = lambda attr: getattr(entry, attr, None) if hasattr(entry, attr) else (entry.get(attr) if isinstance(entry, dict) else None)
                action = g('action') or ''
                event_id = AUDIT_EVENT_IDS.get(action, '1000')
                audit_id = str(g('audit_id') or g('id') or '')
                occurred_at = g('occurred_at') or ts
                fields = {
                    'ts':         ts,
                    'auditId':    audit_id,
                    'eventKey':   f"audit:{audit_id}" if audit_id else '',
                    'occurredAt': str(occurred_at),
                    'sendTime':   ts,
                    'actorType':  g('actor_type') or '',
                    'apiTokenId': str(g('api_token_id') or '') if g('api_token_id') else '',
                    'apiTokenPrefix': g('api_token_prefix') or '',
                    'userName':   g('user_name') or '',
                    'user':       g('user_email') or '',
                    'role':       g('user_role') or '',
                    'action':     action,
                    'targetType': g('target_type') or '',
                    'targetId':   str(g('target_id') or '') if g('target_id') is not None else '',
                    'detail':     g('detail') or '',
                    'src':        g('ip_address') or '',
                }
                sev_num = 5
                event_name = action

            elif kind == 'finding':
                finding, event_type = item[1], item[2]
                event_id = AUDIT_EVENT_IDS.get(event_type, '4000')
                sev_label = getattr(finding, 'severity', 'Info') or 'Info'
                sev_num = _CEF_SEV.get(sev_label, 5)
                fields = {
                    'ts':        ts,
                    'findingId': str(getattr(finding, 'id', '') or ''),
                    'title':     getattr(finding, 'title', '') or '',
                    'severity':  sev_label,
                    'cve':       getattr(finding, 'cve', '') or '',
                    'component': getattr(finding, 'component_name', '') or '',
                    'riskLevel': getattr(finding, 'risk_level', '') or '',
                    'priority':  str(getattr(finding, 'priority', '') or ''),
                }
                event_name = event_type

            else:
                return None

            payload = self._format(event_id, event_name, sev_num, fields)
            syslog_line = f'{_SYSLOG_PRI}1 {ts} {self._hostname} {product_identity.SYSLOG_APP_NAME} - - - {payload}'
            return syslog_line.encode('utf-8')

        except Exception as exc:
            logger.error(f'SIEM build error: {exc}')
            return None

    def _format(self, event_id, event_name, sev_num, fields):
        if self.fmt == 'leef':
            pairs = '\t'.join(f'{k}={_leef_escape(v)}' for k, v in fields.items())
            return f'LEEF:2.0|{_VENDOR}|{_PRODUCT}|{_VERSION}|{event_id}|\t{pairs}'
        elif self.fmt == 'cef':
            ext = ' '.join(f'{k}={_cef_ext(v)}' for k, v in fields.items())
            return (f'CEF:0|{_cef_hdr(_VENDOR)}|{_cef_hdr(_PRODUCT)}|{_VERSION}'
                    f'|{event_id}|{_cef_hdr(event_name)}|{sev_num}|{ext}')
        else:
            return json.dumps(fields)

    # ------------------------------------------------------------------
    # Transmission
    # ------------------------------------------------------------------

    def _transmit(self, data: bytes):
        try:
            if self.protocol == 'tcp':
                self._tcp_send(data + b'\n')
            else:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(2.0)
                    s.sendto(data, (self.host, self.port))
        except Exception as exc:
            logger.error(f'SIEM transmit error: {exc}')
            self._close_sock()
            raise SiemDeliveryError(f"SIEM transmission failed: {exc}") from exc

    def _tcp_send(self, data: bytes):
        if not self._sock:
            self._sock = self._new_tcp()
        try:
            self._sock.sendall(data)
        except (OSError, BrokenPipeError):
            self._close_sock()
            self._sock = self._new_tcp()
            self._sock.sendall(data)

    def _new_tcp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect((self.host, self.port))
        return s

    def _close_sock(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None


# ------------------------------------------------------------------
# Module-level singleton & helpers
# ------------------------------------------------------------------

_siem: 'SiemService | None' = None


def get_siem():
    return _siem


def init_siem(app):
    """Initialize the SIEM singleton from app settings. Called once at startup."""
    global _siem
    try:
        settings = app.config.get('SETTINGS_SERVICE')
        if not settings:
            return
        enabled = parse_bool(settings.get('SIEM_ENABLED'), False, key='SIEM_ENABLED')
        host = settings.get('SIEM_HOST') or settings.get('SIEM_SYSLOG_HOST')
        if not enabled or not host:
            return
        port = int(settings.get('SIEM_PORT') or settings.get('SIEM_SYSLOG_PORT') or 514)
        protocol = (settings.get('SIEM_PROTOCOL') or settings.get('SIEM_SYSLOG_MODE') or 'udp').lower()
        fmt = (settings.get('SIEM_FORMAT') or 'leef').lower()
        min_sev = settings.get('SIEM_MIN_SEVERITY') or None
        _siem = SiemService(host, port, protocol, fmt, min_sev, app=app)
        _siem.start()
        logger.info(f'SIEM service started: {protocol}://{host}:{port} format={fmt}')
    except Exception as exc:
        logger.error(f'SIEM init error: {exc}')


def forward_audit_event(entry):
    """Forward an audit entry. Signals worker and enqueues to singleton."""
    siem = get_siem()
    if siem:
        siem.forward_audit(entry)


def forward_finding_event(finding, event_type='finding_new'):
    """Forward a finding event. No-op if SIEM is not configured."""
    siem = get_siem()
    if siem:
        siem.forward_finding(finding, event_type)


def _retention_hours(settings):
    try:
        hours = int((settings.get('SIEM_OUTBOX_RETENTION_HOURS') if settings else None)
                    or DEFAULT_OUTBOX_RETENTION_HOURS)
    except (TypeError, ValueError):
        return DEFAULT_OUTBOX_RETENTION_HOURS
    return hours if hours > 0 else DEFAULT_OUTBOX_RETENTION_HOURS


def prune_siem_outbox(session, *, settings=None, siem_running=None, now=None):
    """Bound the SIEM rows in n_lifecycle_outbox. Commits. Returns (deleted, retired).

    - Delivered rows older than the retention window are deleted: the audit row
      itself is the record, the outbox row was only the obligation.
    - Only while SIEM is off: pending/failed rows older than the window go to
      dead_letter, so re-enabling SIEM replays at most the window. With SIEM on,
      a row that is merely behind is never retired here; backoff and
      MAX_ATTEMPTS decide that.
    """
    from datetime import datetime as dt_, timedelta as td_, timezone as tz_
    from models.native import NativeLifecycleOutbox as Outbox
    from sqlalchemy import delete, update

    now = now or dt_.now(tz_.utc).replace(tzinfo=None)
    if siem_running is None:
        siem_running = get_siem() is not None
    cutoff = now - td_(hours=_retention_hours(settings))

    deleted = session.execute(
        delete(Outbox).where(Outbox.destination == 'siem',
                             Outbox.status == Outbox.STATUS_DELIVERED,
                             Outbox.delivered_at <= cutoff)
    ).rowcount
    retired = 0
    if not siem_running:
        retired = session.execute(
            update(Outbox)
            .where(Outbox.destination == 'siem',
                   Outbox.status.in_([Outbox.STATUS_PENDING, Outbox.STATUS_FAILED]),
                   Outbox.created_at <= cutoff)
            .values(status=Outbox.STATUS_DEAD_LETTER, next_attempt_at=None, updated_at=now,
                    last_error='SIEM disabled past the retention window')
        ).rowcount
    session.commit()
    return deleted, retired


def deliver_siem_outbox(session, *, owner=None, limit=50, now=None):
    """Deliver a batch of SIEM outbox obligations using the singleton if configured."""
    siem = get_siem()
    if not siem:
        return 0, 0
    return siem.deliver_outbox_batch(session, owner=owner, limit=limit, now=now)
