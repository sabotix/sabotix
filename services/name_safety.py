"""What a name may not hold when it can become code (CIGEN-04 review, F1 and F5).

A product, project, environment, test title or service name is free text. The CI generators write it into YAML, shell,
PowerShell, Jenkins and curl, and the agent instructions file carries that code to a coding agent that commits it.
Three kinds of value must never get that far:

* **A line break or another control character.** `[\\x00-\\x1f\\x7f]` is not enough: YAML 1.1 readers (libyaml,
  SnakeYAML) also end a line at NEL (U+0085), LS (U+2028) and PS (U+2029), and the rest of C1 (U+0080 to U+009F) is
  control as well. A service name with one of them added a top-level key to a generated GitLab pipeline.
* **An invisible or direction-changing character** (CIGEN-04-F1): U+202A to U+202E (embedding, override), U+2066 to
  U+2069 (isolates), U+200B to U+200D (zero-width space, non-joiner, joiner), U+2060 (word joiner) and U+FEFF (BOM). They
  draw nothing or reorder what is drawn, so `safe\\u202etxt.exe` reads as another name in a review. U+200E and U+200F
  (LRM, RLM) stay allowed: right-to-left scripts need them. So does every other format character (Cf) not listed.
* **A value shaped like a secret**: one of our API tokens, a well-known provider token, a JWT, a private key header,
  `key=value` pairs that name a secret, or an address with credentials in it (`https://user:password@host/`). A pasted
  secret would be written into the file and into code that gets committed. Nothing here proves a value is a secret
  (that cannot be known); it refuses the shapes that are one in practice.

`problem(text)` answers `'control'`, `'invisible'`, `'secret'` or None. Callers turn that into a sentence at the field
they own: the generator (`GeneratorError`), the wizard (`SelectionError`), the imports (`ScanValidationError`, `V3ImportError`).
`refusal(label, text)` is the English sentence for the imports, which are not translated.

Every other format character (category Cf) is allowed: it does not end a line in any reader, and the instructions
file draws it as `\\uXXXX` in its DATA blocks (a name stored before F1 is shown that way too).
"""
from __future__ import annotations

import re

#: C0, DEL, C1, and the two Unicode separators that end a line (LS, PS). CR and LF are in C0.
CONTROL = re.compile('[\x00-\x1f\x7f-\x9f  ]')

#: The invisible and direction-changing format characters (CIGEN-04-F1). Not LRM/RLM (U+200E, U+200F).
INVISIBLE = re.compile('[\u202a-\u202e\u2066-\u2069\u200b-\u200d\u2060\ufeff]')

_SECRET_SHAPES = tuple(re.compile(pattern) for pattern in (
    r'sec_live_[A-Za-z0-9_-]{8,}',                                  # this application's API token
    r'\bgl(?:pat|ptt|rt|oas|dt|imt|agent|ft|cbt|wt)-[A-Za-z0-9_-]{10,}',    # GitLab tokens
    r'\bgh[pousr]_[A-Za-z0-9]{20,}',                                # GitHub tokens
    r'\bgithub_pat_[A-Za-z0-9_]{20,}',
    r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b',                               # AWS access key id
    r'\bxox[abposr]-[A-Za-z0-9-]{10,}',                             # Slack tokens
    r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}',    # a JWT
    r'-----BEGIN [A-Z ]*PRIVATE KEY-----',
    r'(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)=[^\s&]{6,}',
    r'[A-Za-z][A-Za-z0-9+.-]*://[^/?#\s]*@',                        # credentials (or a user) before the host
))


def has_control(text) -> bool:
    return CONTROL.search(str(text)) is not None


def has_invisible(text) -> bool:
    return INVISIBLE.search(str(text)) is not None


def looks_like_secret(text) -> bool:
    text = str(text)
    return any(shape.search(text) for shape in _SECRET_SHAPES)


def problem(text) -> str | None:
    """'control' (a line break or another control character), 'invisible' (a zero-width or direction-changing
    character), 'secret' (shaped like one) or None."""
    if has_control(text):
        return 'control'
    if has_invisible(text):
        return 'invisible'
    if looks_like_secret(text):
        return 'secret'
    return None


def refusal(label, text) -> str | None:
    """The sentence an import answers with when `text` (the value of the field called `label`) is refused, or None."""
    kind = problem(text)
    if kind == 'control':
        return f'{label} may not contain a line break or another control character.'
    if kind == 'invisible':
        return f'{label} may not contain an invisible or direction-changing character.'
    if kind == 'secret':
        return f'{label} looks like a secret (a token, a password or an address with credentials). Names are written ' \
               f'into scripts and files, so a secret never goes into one.'
    return None


def raw_control(text) -> str | None:
    """The first control character of `text` other than LF and TAB, or None: what a code block of a file may not hold."""
    for char in str(text):
        if char not in '\n\t' and CONTROL.match(char):
            return char
    return None
