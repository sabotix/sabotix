"""A Content-Disposition header for a file name we did not choose.

A project name or a runner-supplied file name used to be pasted between quotes. A `"` ended the quoted string early,
and a character outside latin-1 (Turkish ş, ğ, ı, İ are common in project names) made the header unencodable, which
gunicorn answers with a 500. `content_disposition()` is the one place that builds the header:

- the name is reduced to its last path component and loses control characters (no header injection, no `../`);
- `filename="..."` is an ASCII fallback with no quote, backslash, slash or semicolon;
- when the cleaned name is not that fallback, `filename*=UTF-8''<percent-encoded>` (RFC 6266 / 5987) carries the name
  as it is, the way werkzeug's `send_file(download_name=...)` does.
"""
import re
import unicodedata
from urllib.parse import quote

MAX_FILENAME_CHARS = 150
_CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]')  # C0, DEL, C1, line and paragraph separators
_UNSAFE_ASCII = re.compile(r'["\\/;%]')
_TURKISH = str.maketrans({'ı': 'i', 'İ': 'I'})


def clean_filename(name, default='download'):
    """The last path component of `name`, without control characters, capped in length. Never empty."""
    text = _CONTROL.sub('', str(name if name is not None else ''))
    text = re.split(r'[/\\]', text)[-1].strip().lstrip('.').strip()
    if len(text) > MAX_FILENAME_CHARS:
        stem, dot, extension = text.rpartition('.')
        if dot and 0 < len(extension) <= 10:
            text = stem[:MAX_FILENAME_CHARS - len(extension) - 1] + '.' + extension
        else:
            text = text[:MAX_FILENAME_CHARS]
    return text or default


def _ascii_fallback(name, default):
    decomposed = unicodedata.normalize('NFKD', name.translate(_TURKISH))
    text = decomposed.encode('ascii', 'ignore').decode('ascii')
    text = _UNSAFE_ASCII.sub('', text).strip()
    if text.startswith('.'):
        text = default + text if len(text) > 1 else default
    return text or default


def content_disposition(filename, disposition='attachment', default='download'):
    """The header value, for example `attachment; filename="Odeme.csv"; filename*=UTF-8''%C3%96deme.csv`."""
    name = clean_filename(filename, default)
    fallback = _ascii_fallback(name, default)
    value = f'{disposition}; filename="{fallback}"'
    if fallback != name:
        value += f"; filename*=UTF-8''{quote(name, safe='')}"
    return value
