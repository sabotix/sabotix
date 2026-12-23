"""KC-02: the one place that decides what a person is called.

A display name is never an identifier. Nothing may match on it (n_app_user is
matched by e-mail only, see services.findings_service.find_native_user_by_email).
"""


def _clean(value):
    """A stripped string, or '' for None, non-strings and whitespace."""
    return value.strip() if isinstance(value, str) else ''


def resolve_display_name(name=None, given_name=None, family_name=None, username=None, email=None):
    """The real name first: `name`, then given + family name, then the login name, then the e-mail.

    Whitespace is trimmed and an empty candidate is skipped. Returns None only when every
    candidate is empty, so a caller never stores an empty name by accident.
    """
    candidate = _clean(name)
    if candidate:
        return candidate
    parts = [p for p in (_clean(given_name), _clean(family_name)) if p]
    if parts:
        return ' '.join(parts)
    return _clean(username) or _clean(email) or None


def split_display_name(display_name, email=None):
    """(first_name, last_name) for an n_app_user row; ('', '') when the name is no real name.

    The last word is the last name ("Mary Ann Smith" -> "Mary Ann", "Smith"). A name that is
    just the e-mail address (the last fallback above) is not a name and fills nothing.
    """
    text = _clean(display_name)
    if not text or (email and text.lower() == _clean(email).lower()) or '@' in text:
        return '', ''
    first, _, last = text.rpartition(' ')
    if not first:
        return last, ''
    return first.strip(), last.strip()
