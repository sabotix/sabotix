"""Read an environment variable under its new name, with the old name as the fallback (PROD-03 task E).

The rebrand renames the operator-facing variables (`SECOPS_LICENCE_REQUIRED` and its neighbours) but must not break an
installation whose chart still sets the old name. A caller that reads one asks `read_env(new, old)`:

* The new name wins when it holds a value.
* Otherwise the old name is read, and a single WARNING per old name and process says to move to the new one.
* Neither: the caller's default.

A value that is empty or only white space counts as not set, in both names. Every reader this will replace
(`parse_bool(os.environ.get(...), default)`, `if not os.environ.get(...)`) already treats an empty value as unset, and
a chart that renders a blank value for the new name must not hide a real old one.

Both names set to different values is the operator's mistake, not ours to guess: the new name wins and the WARNING says
so. Only variable names are ever logged, never a value (a variable may hold a secret).

Nothing calls this yet. It is wired to a name once the new names are chosen, and a call site then proves the old name
still works with its own test (the `allows()` answer must not change for a deployment that sets only the old name).
"""
import logging
import os
import threading

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_warned_deprecated = set()
_warned_conflict = set()


def _value(environ, name):
    """The variable's value, or None when it is unset, empty or only white space."""
    raw = environ.get(name)
    if raw is None or not str(raw).strip():
        return None
    return raw


def _first_time(seen, key):
    """True the first time `key` is offered to `seen` in this process."""
    with _lock:
        if key in seen:
            return False
        seen.add(key)
        return True


def read_env(new_name, old_name=None, default=None, *, environ=None):
    """The value of `new_name`, else of `old_name`, else `default`.

    `environ` is a mapping to read instead of `os.environ` (tests). The returned string is the variable's value
    exactly as set; interpret it with the caller's own reader (`parse_bool`, `int`...).
    """
    source = os.environ if environ is None else environ
    current = _value(source, new_name)
    legacy = _value(source, old_name) if old_name else None

    if current is not None:
        if legacy is not None and legacy != current and _first_time(_warned_conflict, (new_name, old_name)):
            logger.warning('[ENV] Both %s and the older name %s are set to different values; %s is used. '
                           'Remove %s.', new_name, old_name, new_name, old_name)
        return current
    if legacy is not None:
        if _first_time(_warned_deprecated, old_name):
            logger.warning('[ENV] %s is the older name of %s and is still read. Rename it to %s.',
                           old_name, new_name, new_name)
        return legacy
    return default


def reset_warnings():
    """Forget which names were warned about (tests)."""
    with _lock:
        _warned_deprecated.clear()
        _warned_conflict.clear()
