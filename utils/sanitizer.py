"""
Sanitization utilities for preventing XSS attacks.
"""
import bleach
from bleach.html5lib_shim import Filter

SAFE_REL = 'noopener noreferrer'

# Allowed HTML tags for finding descriptions/notes
ALLOWED_TAGS = [
    'p', 'br', 'strong', 'em', 'b', 'i', 'u',
    'ul', 'ol', 'li',
    'a', 'code', 'pre',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'table', 'thead', 'tbody', 'tr', 'th', 'td',
    'blockquote', 'hr', 'span', 'div'
]

ALLOWED_ATTRIBUTES = {
    'a': ['href', 'title', 'target', 'rel'],
    'span': ['class'],
    'div': ['class'],
    'code': ['class'],
    'pre': ['class'],
    'td': ['colspan', 'rowspan'],
    'th': ['colspan', 'rowspan'],
}


def _is_external(href: str) -> bool:
    """An absolute http(s) or protocol-relative address: the page it opens is not ours."""
    value = (href or '').strip().lower()
    return value.startswith(('http://', 'https://', '//'))


class _SafeRelFilter(Filter):
    """Gives a link that opens another page a ``rel`` of ``noopener noreferrer`` (reverse tabnabbing).

    Runs after bleach's sanitizer, so it sees only the attributes that survived; it overwrites a ``rel`` the text
    brought. A link qualifies when it has a ``target`` (it opens a new browsing context); with ``external`` set, an
    absolute address qualifies too."""
    external = False

    def __iter__(self):
        for token in Filter.__iter__(self):
            if token.get('type') == 'StartTag' and token.get('name') == 'a':
                data = token.get('data') or {}
                href = data.get((None, 'href'), '')
                if (None, 'target') in data or (self.external and _is_external(href)):
                    data[(None, 'rel')] = SAFE_REL
                    token['data'] = data
            yield token


class _SafeRelExternalFilter(_SafeRelFilter):
    external = True


def clean_links_safely(dirty_html: str, tags, attributes, *, external: bool = False, strip: bool = False) -> str:
    """``bleach.clean`` plus the ``rel`` rule of `_SafeRelFilter`; ``external`` extends it to every absolute link."""
    cleaner = bleach.Cleaner(
        tags=tags, attributes=attributes, strip=strip,
        filters=[_SafeRelExternalFilter if external else _SafeRelFilter],
    )
    return cleaner.clean(dirty_html)


def sanitize_html(dirty_html: str, extra_attributes: dict | None = None) -> str:
    """
    Sanitizes HTML content to prevent XSS attacks.
    Allows a safe subset of HTML tags for displaying formatted content.

    Args:
        dirty_html: Potentially unsafe HTML string
        extra_attributes: Attributes to allow beyond ``ALLOWED_ATTRIBUTES`` for this call only, in bleach's
            shape (``{tag: [names]}`` or ``{tag: callable(tag, name, value)}``). For documents the repository
            itself ships (``routes/help.py`` lets heading ids through); never for user-written text.

    Returns:
        Sanitized HTML string safe to render
    """
    if not dirty_html:
        return dirty_html

    attributes = ALLOWED_ATTRIBUTES
    if extra_attributes:
        attributes = {**ALLOWED_ATTRIBUTES, **extra_attributes}
    return clean_links_safely(dirty_html, ALLOWED_TAGS, attributes, strip=True)


def sanitize_text(text: str) -> str:
    """
    Strips ALL HTML tags from text, returning plain text only.
    
    Args:
        text: Text that may contain HTML
        
    Returns:
        Plain text with all HTML removed
    """
    if not text:
        return text
    
    return bleach.clean(text, tags=[], strip=True)
