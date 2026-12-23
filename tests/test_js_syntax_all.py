"""
Syntax check (``node --check``) of every JavaScript file under ``static/js/`` and
every inline ``<script>`` block in ``templates/``.

A syntax error in one of these files is invisible to the Python suite and breaks the
whole page at runtime (a ``SyntaxError`` stops the script before it runs a line).
``test_project_page_bulk_actions_js.py`` covers ``secops.js`` and the ``project.html``
block only; this module covers everything else.

Node exists only in the extras image; elsewhere the module is skipped (not passed).
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_JS_DIR = BASE_DIR / "static" / "js"
TEMPLATES_DIR = BASE_DIR / "templates"

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(
    NODE is None, reason="node is not installed (it exists only in the extras image)"
)

# Vendored or minified third-party files are not ours to fix. static/vendor/ is outside
# static/js/, so nothing is excluded today; an entry here needs a reason.
JS_FILE_SKIP = {
    # "relative/path.js": "reason",
}

# Inline blocks that cannot be checked meaningfully after Jinja is stripped.
# Key: (template path relative to templates/, 0-based index among that file's
# <script> tags), value: the reason. An entry needs a reason.
TEMPLATE_BLOCK_SKIP = {
    # ("some/template.html", 0): "reason",
}

_SCRIPT_RE = re.compile(
    r"<script\b(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>", re.DOTALL | re.IGNORECASE
)
_JS_TYPES = {"", "text/javascript", "application/javascript", "module"}


def _js_files():
    return sorted(p for p in STATIC_JS_DIR.rglob("*.js") if p.is_file())


def _strip_jinja(body: str) -> str:
    """Replace Jinja so the remaining text is JavaScript.

    ``{{ ... }}`` becomes ``(0)`` (a valid expression anywhere a value goes, also
    before ``.replace(...)`` and inside a string); statements and comments disappear.
    """
    body = re.sub(r"\{#.*?#\}", "", body, flags=re.DOTALL)
    body = re.sub(r"\{\{.*?\}\}", "(0)", body, flags=re.DOTALL)
    body = re.sub(r"\{%.*?%\}", "", body, flags=re.DOTALL)
    return body


def _inline_blocks():
    """(template, index, body, is_module) for every executable inline script."""
    blocks = []
    for path in sorted(TEMPLATES_DIR.rglob("*.html")):
        rel = path.relative_to(TEMPLATES_DIR).as_posix()
        # A Jinja comment may mention "</script>" (base.html does); it is not a tag.
        text = re.sub(r"\{#.*?#\}", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)
        for index, match in enumerate(_SCRIPT_RE.finditer(text)):
            attrs = match.group("attrs")
            if re.search(r"\bsrc\s*=", attrs):
                continue
            type_match = re.search(r"\btype\s*=\s*[\"']([^\"']*)[\"']", attrs)
            script_type = type_match.group(1).strip().lower() if type_match else ""
            if script_type not in _JS_TYPES:
                continue  # application/json, text/template, ...
            if not match.group("body").strip():
                continue
            blocks.append((rel, index, match.group("body"), script_type == "module"))
    return blocks


def _node_check(source: str, tmp_path: Path, name: str, module: bool = False):
    target = tmp_path / (name + (".mjs" if module else ".js"))
    target.write_text(source, encoding="utf-8")
    return subprocess.run(
        [NODE, "--check", str(target)], capture_output=True, text=True, timeout=30
    )


_JS_FILES = _js_files()
_BLOCKS = _inline_blocks()


def test_inventory_is_not_empty():
    """The globs find files; an empty list would turn every check below into a no-op."""
    assert any(p.name == "secops.js" for p in _JS_FILES)
    assert any(rel == "project.html" for rel, *_ in _BLOCKS)


@pytest.mark.parametrize(
    "js_path", _JS_FILES, ids=[p.relative_to(STATIC_JS_DIR).as_posix() for p in _JS_FILES]
)
def test_static_js_file_is_valid_javascript(js_path):
    rel = js_path.relative_to(STATIC_JS_DIR).as_posix()
    if rel in JS_FILE_SKIP:
        pytest.skip(JS_FILE_SKIP[rel])
    result = subprocess.run(
        [NODE, "--check", str(js_path)], capture_output=True, text=True, timeout=30
    )
    assert result.returncode == 0, f"static/js/{rel} has a syntax error:\n{result.stderr}"


@pytest.mark.parametrize(
    "rel,index,body,module",
    _BLOCKS,
    ids=[f"{rel}#{index}" for rel, index, _b, _m in _BLOCKS],
)
def test_template_inline_script_is_valid_javascript(rel, index, body, module, tmp_path):
    if (rel, index) in TEMPLATE_BLOCK_SKIP:
        pytest.skip(TEMPLATE_BLOCK_SKIP[(rel, index)])
    result = _node_check(_strip_jinja(body), tmp_path, "block", module)
    assert result.returncode == 0, (
        f"templates/{rel}, script block #{index} (counting every <script> tag in the "
        f"file) has a syntax error after Jinja was stripped:\n{result.stderr}"
    )
