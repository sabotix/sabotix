"""
Every <form method="POST"> in templates/ must carry a csrf_token() field, or
Flask-WTF's CSRFProtect rejects the submission with "Bad Request - The CSRF
token is missing." Confirmed live twice this session: templates/config/
projects.html's delete/create/edit forms first, then the same copy-pasted
gap in templates/config/products.html, environments.html, findings.html,
and rules.html -- all built from the same action=create/edit/delete pattern
with nobody carrying the token forward. A plain file scan catches the whole
class at once instead of waiting for the next copy-paste to reintroduce it.
"""
import os
import re
import unittest

TEMPLATES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "templates")

_FORM_OPEN_RE = re.compile(r'<form\b[^>]*>', re.IGNORECASE)
_METHOD_POST_RE = re.compile(r'method\s*=\s*"post"', re.IGNORECASE)
_FORM_CLOSE_RE = re.compile(r'</form\s*>', re.IGNORECASE)


def _post_forms_missing_csrf_token(html):
    """Returns a list of (start_line, snippet) for every <form method="POST">
    ... </form> block that contains no csrf_token() call. Deliberately naive
    (regex, not a real HTML/Jinja parser) -- good enough for this template
    set, where forms don't nest."""
    missing = []
    pos = 0
    while True:
        match = _FORM_OPEN_RE.search(html, pos)
        if not match:
            break
        tag = match.group(0)
        if _METHOD_POST_RE.search(tag):
            close = _FORM_CLOSE_RE.search(html, match.end())
            body_end = close.start() if close else len(html)
            body = html[match.end():body_end]
            if "csrf_token()" not in body:
                line_no = html.count("\n", 0, match.start()) + 1
                missing.append((line_no, tag[:80]))
        pos = match.end()
    return missing


class CsrfTokensPresentTestCase(unittest.TestCase):

    def test_every_post_form_carries_a_csrf_token(self):
        offenders = []
        for root, _dirs, files in os.walk(TEMPLATES_DIR):
            for fname in files:
                if not fname.endswith(".html"):
                    continue
                path = os.path.join(root, fname)
                with open(path, encoding="utf-8") as fh:
                    html = fh.read()
                missing = _post_forms_missing_csrf_token(html)
                for line_no, tag in missing:
                    rel = os.path.relpath(path, TEMPLATES_DIR)
                    offenders.append(f"{rel}:{line_no}  {tag}")

        self.assertEqual(
            offenders, [],
            "POST form(s) missing csrf_token() -- will 400 with "
            "'Bad Request - The CSRF token is missing.' on submit:\n" + "\n".join(offenders)
        )

    def test_detector_catches_a_form_with_no_csrf_token(self):
        html = '<form method="POST"><input type="hidden" name="action" value="delete"></form>'
        missing = _post_forms_missing_csrf_token(html)
        self.assertEqual(len(missing), 1)

    def test_detector_ignores_a_form_with_a_csrf_token(self):
        html = '<form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}"></form>'
        missing = _post_forms_missing_csrf_token(html)
        self.assertEqual(missing, [])

    def test_detector_ignores_get_forms(self):
        html = '<form method="GET"><input type="text" name="q"></form>'
        missing = _post_forms_missing_csrf_token(html)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
