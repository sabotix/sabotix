"""Help pages rendered from the repository's own documents (CIGEN-01).

`/help/api/v3` is `docs/import-api-v3.md`: the document is the source, the page only frames it. The Markdown is
rendered and then sanitized (`utils/sanitizer.py`), like every other HTML this app shows from text.

Language (CIGEN-03, K8): a user whose locale is Turkish gets `docs/import-api-v3.tr.md` when it exists, everyone
else the English document. The two files share one structure (headings, tables, code blocks), which
`tests/test_cigen_03_api_doc_tr.py` enforces.

Heading ids: the `toc` extension gives every heading an id, slugified from the *English* heading text
(`fields`, `dast-routing`, ...). The Turkish document names the same ids explicitly (`## Alanlar {#fields}`, read by
`attr_list`), so a link into this page (`/help/api/v3#preflight`) lands on the same section in both languages. A
Turkish heading without its English id would get a Turkish slug and break such a link; the drift test fails on that.
"""
import os
import re

from flask import Blueprint, current_app, render_template
from flask_login import login_required

help_bp = Blueprint('help', __name__, url_prefix='/help')

API_V3_DOC = os.path.join('docs', 'import-api-v3.md')
API_V3_DOC_TR = os.path.join('docs', 'import-api-v3.tr.md')
# The paged findings list of API v2 has a page of its own: the v3 document describes v3 only
# (tests/test_cigen_01_openapi.py, tests/test_cigen_05_v3_scans.py), and the `Link: rel="deprecation"` header of
# `GET /api/v2/findings/` and its What's new entry open this one.
API_V2_FINDINGS_DOC = os.path.join('docs', 'api-v2-findings.md')
API_V2_FINDINGS_DOC_TR = os.path.join('docs', 'api-v2-findings.tr.md')

MARKDOWN_EXTENSIONS = ['tables', 'fenced_code', 'attr_list', 'toc']

# The one attribute the documents add beyond the sanitizer's defaults: an id on a heading, in the shape the toc
# extension's slugify produces. Anything else on a heading is dropped, as before.
_HEADING_ID = re.compile(r'^[a-z0-9][a-z0-9_-]*$')


def _heading_id(tag, name, value):
    return name == 'id' and bool(_HEADING_ID.match(value or ''))


DOC_HEADING_ATTRIBUTES = {f'h{level}': _heading_id for level in range(1, 7)}


def render_markdown_file(relative_path) -> str:
    """The sanitized HTML of a Markdown document under the app root."""
    import markdown
    from utils.sanitizer import sanitize_html
    with open(os.path.join(current_app.root_path, relative_path), encoding='utf-8') as f:
        text = f.read()
    return sanitize_html(markdown.markdown(text, extensions=MARKDOWN_EXTENSIONS),
                         extra_attributes=DOC_HEADING_ATTRIBUTES)


def _request_locale() -> str:
    try:
        from flask_babel import get_locale
        locale = get_locale()
        return str(locale) if locale else 'en'
    except Exception:
        return 'en'


def api_v3_document() -> tuple[str, str]:
    """``(relative path, language)`` of the document for this request: Turkish for a Turkish locale when the
    translation exists, English otherwise."""
    if _request_locale().split('_')[0] == 'tr' and os.path.isfile(os.path.join(current_app.root_path, API_V3_DOC_TR)):
        return API_V3_DOC_TR, 'tr'
    return API_V3_DOC, 'en'


@help_bp.route('/api/v3', methods=['GET'])
@login_required
def api_v3():
    path, doc_lang = api_v3_document()
    try:
        content = render_markdown_file(path)
    except OSError as exc:
        from utils.errors import log_internal_error
        reference = log_internal_error('help_api_v3', exc)
        return render_template('help/api_v3.html', content=None, reference=reference, doc_lang=doc_lang), 500
    return render_template('help/api_v3.html', content=content, reference=None, doc_lang=doc_lang)


@help_bp.route('/api/v2-findings', methods=['GET'])
@login_required
def api_v2_findings():
    """`docs/api-v2-findings.md`, in Turkish for a Turkish locale when the translation exists."""
    turkish = (_request_locale().split('_')[0] == 'tr'
               and os.path.isfile(os.path.join(current_app.root_path, API_V2_FINDINGS_DOC_TR)))
    path, doc_lang = (API_V2_FINDINGS_DOC_TR, 'tr') if turkish else (API_V2_FINDINGS_DOC, 'en')
    try:
        content = render_markdown_file(path)
    except OSError as exc:
        from utils.errors import log_internal_error
        reference = log_internal_error('help_api_v2_findings', exc)
        return render_template('help/api_v2_findings.html', content=None, reference=reference, doc_lang=doc_lang), 500
    return render_template('help/api_v2_findings.html', content=content, reference=None, doc_lang=doc_lang)
