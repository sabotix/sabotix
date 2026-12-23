"""The job's log, sent per stage with byte offsets (design 4.5).

- A stage's log is a byte stream; each chunk names its place with `Content-Range: <first>-<last>` and starts where the
  dashboard's copy ends. A `416` says where that is (`Range: 0-<n>`), and the next chunk starts there.
- A chunk is at most TRACE_PATCH_MAX_BYTES and is made of whole lines, so a secret is never split across two chunks
  (the dashboard masks line by line, and so does this module).
- A stage keeps at most its limit (the runner's `output_limit`, never above TRACE_STAGE_MAX_BYTES). When the next line
  would pass it, one fixed line says so and the rest of that stage is not sent.
- Each line is `<RFC 3339 UTC time> <text>`; a line that already starts with a time (a pod log read with timestamps)
  keeps it.
- Before a line is kept, the job's own secrets (the job token and every credential the job answer carried) are
  replaced, then the pattern redaction the caller passes (`runner.redact`) runs over it. The dashboard masks again; its
  masking is the guarantee, this one keeps the secret off the wire.

The sender is passive: the loop calls `flush()` at the trace interval. `add()` may be called from executor threads.
"""
import json
import logging
import re
import threading
from datetime import datetime, timezone
from urllib.parse import quote

from . import protocol

log = logging.getLogger('runner_agent.trace')

MASK = '[REDACTED]'
#: A credential value shorter than this is not masked on its own (it would mask ordinary words); the dashboard's
#: pattern masking still applies.
MASK_MIN_CHARS = 6
#: The one line sent when a stage reaches its limit (4.5).
LIMIT_NOTICE = 'Trace limit reached: the rest of this stage\'s log is not sent.'
#: Appended to a line cut to fit one chunk.
LINE_CUT_MARK = ' [line cut]'
#: Chunks sent per stage in one flush at most, so a dashboard that keeps answering 416 cannot hold the loop.
MAX_SENDS_PER_STAGE_FLUSH = 128

_STAMPED = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}) ')


def utc_stamp(moment=None):
    moment = moment or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _string_leaves(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            _string_leaves(item, out)
    elif isinstance(value, list):
        for item in value:
            _string_leaves(item, out)


def job_secrets(job):
    """Every secret value the job answer carried: the job token and each credential file's content (and, for a JSON
    file such as `.dockerconfigjson`, each string inside it), with their URL-encoded forms."""
    found = []
    if isinstance(job, dict):
        token = job.get(protocol.JOB_TOKEN)
        if isinstance(token, str):
            found.append(token)
        for credential in job.get(protocol.JOB_CREDENTIALS) or []:
            files = credential.get(protocol.CREDENTIAL_FILES) if isinstance(credential, dict) else None
            if not isinstance(files, dict):
                continue
            for content in files.values():
                if not isinstance(content, str):
                    continue
                found.append(content)
                found.extend(line.strip() for line in content.splitlines())
                try:
                    _string_leaves(json.loads(content), found)
                except ValueError:
                    pass
    values = set()
    for value in found:
        value = value.strip()
        if len(value) >= MASK_MIN_CHARS:
            values.add(value)
            values.add(quote(value, safe=''))
    # Longest first, so a secret that contains another is replaced whole.
    return tuple(sorted(values, key=len, reverse=True))


def _cut_utf8(data, size):
    """`data[:size]` without splitting a UTF-8 character."""
    data = data[:size]
    while data and (data[-1] & 0xC0) == 0x80:
        data = data[:-1]
    if data and data[-1] >= 0xC0:
        data = data[:-1]
    return data


class _Stage:
    __slots__ = ('data', 'sent', 'limited', 'abandoned')

    def __init__(self):
        self.data = bytearray()
        self.sent = 0
        self.limited = False
        self.abandoned = False


class TraceSender:
    def __init__(self, client, job_id, job_token, *, secrets=(), redact=None,
                 stage_limit=protocol.TRACE_STAGE_MAX_BYTES, chunk_limit=protocol.TRACE_PATCH_MAX_BYTES,
                 now=None):
        self._client = client
        self._job_id = int(job_id)
        self._job_token = job_token
        self._secrets = tuple(secrets)
        self._redact = redact
        self._stage_limit = max(1, min(int(stage_limit), protocol.TRACE_STAGE_MAX_BYTES))
        self._chunk_limit = max(1, min(int(chunk_limit), protocol.TRACE_PATCH_MAX_BYTES))
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._stages = {}
        self._lock = threading.Lock()

    def __repr__(self):
        return f'<TraceSender job={self._job_id} stages={len(self._stages)}>'

    # -- intake ---------------------------------------------------------------------------------------------------------

    def mask(self, text):
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, MASK)
        if self._redact is not None:
            text = self._redact(text)
        return text

    def _line_bytes(self, text):
        text = text.rstrip('\r')
        if not _STAMPED.match(text):
            text = f'{utc_stamp(self._now())} {text}'
        data = self.mask(text).encode('utf-8', errors='replace') + b'\n'
        if len(data) > self._chunk_limit:
            mark = LINE_CUT_MARK.encode('ascii')
            data = _cut_utf8(data, self._chunk_limit - len(mark) - 1) + mark + b'\n'
        return data

    def add(self, stage, lines):
        """Keep `lines` (a string, bytes, or a list of either; line breaks inside split them) for `stage`."""
        if isinstance(lines, (str, bytes)):
            lines = [lines]
        texts = []
        for line in lines:
            if isinstance(line, bytes):
                line = line.decode('utf-8', errors='replace')
            texts.extend(str(line).splitlines() or [''])
        encoded = [self._line_bytes(text) for text in texts]
        notice = self._line_bytes(LIMIT_NOTICE)
        with self._lock:
            state = self._stages.setdefault(str(stage), _Stage())
            for data in encoded:
                if state.limited or state.abandoned:
                    return
                if len(state.data) + len(data) > self._stage_limit - len(notice):
                    state.data += notice
                    state.limited = True
                    log.warning('Job %s: the log of stage %s reached its limit; the rest is not sent.', self._job_id,
                                _printable(stage))
                    return
                state.data += data

    # -- sending --------------------------------------------------------------------------------------------------------

    def pending(self):
        with self._lock:
            return any(not s.abandoned and s.sent < len(s.data) for s in self._stages.values())

    def stage_offsets(self):
        """`{stage: (bytes the dashboard holds, bytes kept)}`, for logs and tests."""
        with self._lock:
            return {name: (s.sent, len(s.data)) for name, s in self._stages.items()}

    def _next_chunk(self, name):
        with self._lock:
            state = self._stages[name]
            if state.abandoned or state.sent >= len(state.data):
                return None, None
            start, total = state.sent, len(state.data)
            window = bytes(state.data[start:start + self._chunk_limit])
        if start + len(window) < total:
            # More follows: end this chunk at the last line break in it (lines are never longer than a chunk).
            cut = window.rfind(b'\n')
            if cut >= 0:
                window = window[:cut + 1]
        return start, window

    def flush(self):
        """Send everything kept. Returns the last TraceAnswer (its `job_status` and `trace_interval` matter to the
        loop), or None when nothing was sent. Raises client.Forbidden (the job is not this runner's any more) and
        client.Unavailable (try again later; nothing is lost)."""
        last = None
        with self._lock:
            names = list(self._stages)
        for name in names:
            for _ in range(MAX_SENDS_PER_STAGE_FLUSH):
                start, chunk = self._next_chunk(name)
                if chunk is None:
                    break
                answer = self._client.patch_trace(self._job_id, self._job_token, name, chunk, start)
                last = answer
                if not self._apply(name, start, chunk, answer):
                    break
        return last

    def _apply(self, name, start, chunk, answer):
        """Move the stage's offset after an answer; False when this stage should not be sent further now."""
        with self._lock:
            state = self._stages[name]
            if answer.outcome == 'too_large':
                # Chunks never pass the contract's limit, so the dashboard's limit is smaller than the contract's.
                state.abandoned = True
                log.warning('Job %s: the dashboard refused a log chunk of stage %s as too large; this stage\'s log is '
                            'not sent further.', self._job_id, _printable(name))
                return False
            if answer.outcome == 'refused':
                # 400: the dashboard does not take this stage's log (a stage name it does not know, a range it does
                # not read). Sending it again would be refused again and hold back the state reports.
                state.abandoned = True
                log.warning('Job %s: the dashboard refused the log of stage %s (400); this stage\'s log is not sent '
                            'further.', self._job_id, _printable(name))
                return False
            received = answer.received
            if answer.outcome == 'accepted' and received is None:
                received = start + len(chunk)
            if received > len(state.data):
                state.abandoned = True
                log.warning('Job %s: the dashboard holds more of stage %s than this runner wrote; this stage\'s log is '
                            'not sent further.', self._job_id, _printable(name))
                return False
            if answer.outcome == 'range':
                log.info('Job %s: the dashboard holds %s bytes of stage %s; sending from there.', self._job_id,
                         received, _printable(name))
            state.sent = received
            return True


def _printable(value):
    return ''.join(ch if ch.isprintable() else '?' for ch in str(value))[:64]

