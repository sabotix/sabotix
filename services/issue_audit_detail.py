"""The audit detail of an issue creation (AUDIT-11 part B): what the issue was opened for, in words a reader can use.

Before, a row read "Created gitlab issue #156 in northwind/storefront (rule #2)", and nothing in it said which
vulnerability, which Project or which rule. Now:

    Created gitlab issue #156 in northwind/storefront for finding #257033 "libbrotli1 1.1.0-2build2 ·
    CVE-2026-111497" (Medium; northwind-storefront / Development) by rule #2 "Critical images" ·
    https://gitlab.example.com/northwind/storefront/-/issues/156

Plain text only: the audit page turns the ids, the CVE and the address into links when it renders the row
(`services/audit_links.py`); the CSV export and the SIEM outbox carry the text as written. Every value from a scanner
or a person is cut to a bound, its line breaks and double quotes are flattened, and the address is kept only when it
is an http(s) address of a sane length. The phrases are built from what the creation already holds (the finding
dict the creation reads anyway, the group row, the rule object), so they add no query per finding.
"""

#: Bounds of each value, in characters; a longer value ends in an ellipsis.
TITLE_MAX = 60
COMPONENT_MAX = 60
LABEL_MAX = 120
NAME_MAX = 60
URL_MAX = 300

_ELLIPSIS = '…'
_DOT = ' · '


def clip(value, limit):
    """`value` on one line, without double quotes, at most `limit` characters ('' for nothing)."""
    text = ' '.join(str(value or '').replace('"', "'").split())
    if len(text) <= limit:
        return text
    return text[:max(limit - 1, 0)].rstrip() + _ELLIPSIS


def _label(title, component, version, cve):
    """The words that name a finding: component and version, the CVE, and the title when it adds something."""
    parts = []
    named = clip(' '.join(p for p in (str(component or '').strip(), str(version or '').strip()) if p),
                 COMPONENT_MAX)
    if named:
        parts.append(named)
    cve = clip(cve, 40)
    if cve:
        parts.append(cve)
    title = clip(title, TITLE_MAX)
    if title:
        seen = _DOT.join(parts).casefold()
        if title.casefold() not in seen:
            parts.append(title)
    return clip(_DOT.join(parts), LABEL_MAX)


def _where(*names):
    return ' / '.join(clip(n, NAME_MAX) for n in names if clip(n, NAME_MAX))


def finding_phrase(finding_id, finding):
    """`finding #12 "label" (High; project / environment)` from the finding dict of
    `FindingsService.get_finding_by_id` (any missing key is left out)."""
    finding = finding or {}
    phrase = f'finding #{int(finding_id)}'
    label = _label(finding.get('title'), finding.get('component_name'), finding.get('component_version'),
                   finding.get('cve') or finding.get('resolved_cve'))
    if label:
        phrase += f' "{label}"'
    # In that dict `product_name` is the Project and `project_name` the Environment (pre-rename keys).
    facts = [p for p in (clip(finding.get('severity'), 20),
                         _where(finding.get('product_name'), finding.get('project_name'))) if p]
    if facts:
        phrase += f" ({'; '.join(facts)})"
    return phrase


def group_phrase(group_id, *, component=None, version=None, members=None, severity=None, project_name=None):
    """`issue group #5 "component version" (3 finding(s); High; project)`."""
    phrase = f'issue group #{int(group_id)}'
    label = _label(None, component, version, None)
    if label:
        phrase += f' "{label}"'
    facts = []
    if members is not None:
        facts.append(f'{int(members)} finding(s)')
    facts += [p for p in (clip(severity, 20), clip(project_name, NAME_MAX)) if p]
    if facts:
        phrase += f" ({'; '.join(facts)})"
    return phrase


def rule_suffix(rule_id, rule_name=None):
    """The issue rules' `detail_suffix`: ` by rule #2 "Node2Shell"` (without a name, ` by rule #2`)."""
    name = clip(rule_name, NAME_MAX)
    return f' by rule #{int(rule_id)} "{name}"' if name else f' by rule #{int(rule_id)}'


def url_tail(url):
    """` · <url>` for an http(s) address of at most URL_MAX characters, else '' (a cut address is a wrong one)."""
    text = str(url or '').strip()
    if not text or len(text) > URL_MAX or any(c.isspace() for c in text):
        return ''
    if not text.lower().startswith(('http://', 'https://')):
        return ''
    return _DOT + text
