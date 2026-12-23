"""The generic instructions file for a coding agent, as the user guide publishes it (CIGEN-04 part 3).

The file itself is made by ``services/agent_instructions.py`` (``render_generic``). The documentation build cannot import
the application (the image's ``userdocs`` stage installs the build tools only), so the repository keeps the file as
``userdocs/agent-file/secops-agent.generic.md``: the exact output of ``generic_template()``, with two tokens where the
file changes without its instructions changing (the version and the time). ``tests/test_cigen_04_agent_page.py`` renders
the file again and compares it byte for byte, so the copy cannot drift; ``CIGEN_UPDATE_GOLDEN=1`` rewrites it.

At build time ``tools/hooks.py`` fills the tokens and uses the text twice, from this one function:

- on the page ``agents/secops-agent.md``, where the marker line ``<!-- agent-file -->`` becomes the file in a code block
  (Material gives a code block its copy button), and ``@AGENT_FILE_HREF@`` in the page's raw HTML becomes the address of
  the plain file;
- as the plain Markdown file ``agents/secops-agent-generic.md`` next to the page, in both languages and both profiles,
  which a coding agent or ``llms.txt`` can fetch.

Standard library only: ``hooks.py``, ``build_public.py``, ``check_public.py`` and the tests all load this module.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
USERDOCS_DIR = TOOLS_DIR.parent
SOURCE = USERDOCS_DIR / 'agent-file' / 'secops-agent.generic.md'

#: The page that shows the file, relative to the language directory.
PAGE = 'agents/secops-agent.md'
#: The plain file, relative to the site of each language. Not ``secops-agent.md``: a link to that name would be read as
#: a link to the page.
ASSET = 'agents/secops-agent-generic.md'
MARKER = '<!-- agent-file -->'
#: In the page's raw HTML, ``<a href="@AGENT_FILE_HREF@">``: the plain file's address relative to the built page (the
#: public profile builds directory URLs, so the page sits one level deeper). A Markdown link would be checked by MkDocs
#: against the source files, which do not hold the plain file.
HREF_TOKEN = '@AGENT_FILE_HREF@'

VERSION_TOKEN = '@APP_VERSION@'
TIME_TOKEN = '@GENERATED_AT@'
#: A build that runs one process per language (``build_public.py``) sets this once, so both languages carry the same
#: minute; without it the two processes could straddle a minute boundary and the file would differ between them.
TIME_ENV = 'DOCS_GENERATED_AT'

_BACKTICKS = re.compile(r'`+')


class AgentFileError(Exception):
    """The file is missing or malformed; the build stops."""


def template(source: Path | None = None) -> str:
    path = source or SOURCE
    if not path.is_file():
        raise AgentFileError(f'{path} is missing; rewrite it with CIGEN_UPDATE_GOLDEN=1 on tests/test_cigen_04_agent_page.py')
    text = path.read_text(encoding='utf-8')
    for token in (VERSION_TOKEN, TIME_TOKEN):
        if text.count(token) != 1:
            raise AgentFileError(f'{path} must hold {token} exactly once')
    return text


def current_minute() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%MZ')


def build_time() -> str:
    """The minute of this build, as the file writes ``generated_at``. One value for a whole process, so the page and the
    plain file of a language say the same; ``DOCS_GENERATED_AT`` makes the other language's process say it too."""
    global _BUILD_TIME
    if _BUILD_TIME is None:
        _BUILD_TIME = os.environ.get(TIME_ENV, '').strip() or current_minute()
    return _BUILD_TIME


_BUILD_TIME: str | None = None


def fill(text: str, version: str, generated_at: str) -> str:
    return text.replace(VERSION_TOKEN, version).replace(TIME_TOKEN, generated_at)


def plain(version: str, source: Path | None = None) -> str:
    """The file as an agent reads it."""
    return fill(template(source), version, build_time())


def fence(text: str) -> str:
    """A backtick fence longer than any run of backticks in ``text`` (CommonMark), so the file's own code blocks stay
    inside it."""
    longest = max((len(run) for run in _BACKTICKS.findall(text)), default=0)
    return '`' * max(3, longest + 1)


def code_block(text: str) -> str:
    marks = fence(text)
    return f'{marks}markdown\n{text.rstrip(chr(10))}\n{marks}'


def href_for(use_directory_urls: bool) -> str:
    """The plain file, relative to ``agents/secops-agent.html`` (in-app) or ``agents/secops-agent/index.html`` (public)."""
    name = ASSET.rsplit('/', 1)[1]
    return f'../{name}' if use_directory_urls else name
