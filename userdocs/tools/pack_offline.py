"""Pack the built in-app user guide into the offline zip (DOCS-INFRA-01).

    python userdocs/tools/pack_offline.py [--site userdocs/site]

Reads ``<site>/en`` and ``<site>/tr`` (``mkdocs build -f userdocs/mkdocs.<lang>.yml``, both with the offline plugin)
and writes ``<site>/offline.zip``: one folder, ``user-guide/``, holding both languages and an ``index.html`` that
lets the reader pick one. The dashboard serves the file at /docs/offline.zip (routes/userdocs.py).

The archive is reproducible: entries are sorted and carry a fixed timestamp, so the same site gives the same bytes.
Source maps are left out; nothing in the site needs them.
"""
from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

LANGUAGES = ('en', 'tr')
ROOT = 'user-guide'
FIXED_TIME = (2026, 1, 1, 0, 0, 0)
SKIP_SUFFIXES = ('.map',)

# The page a reader sees after unpacking. No script, nothing from another host, both languages' own words.
CHOOSER = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>User guide · Kullanıcı rehberi</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: Canvas;
         color: CanvasText; }
  main { max-width: 32rem; margin: 15vh auto; padding: 0 16px; }
  h1 { font-size: 1.4rem; font-weight: 600; }
  ul { list-style: none; padding: 0; }
  li { margin: 0.75rem 0; }
  a { font-size: 1.1rem; }
</style>
</head>
<body>
<main>
<h1>User guide · Kullanıcı rehberi</h1>
<ul>
  <li><a href="en/index.html" hreflang="en" lang="en">English</a></li>
  <li><a href="tr/index.html" hreflang="tr" lang="tr">Türkçe</a></li>
</ul>
</main>
</body>
</html>
"""


def _entry(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    return info


def pack(site: Path) -> Path:
    missing = [lang for lang in LANGUAGES if not (site / lang / 'index.html').is_file()]
    if missing:
        raise SystemExit(f'pack_offline: no built site for {", ".join(missing)} under {site}; '
                         f'run mkdocs build -f userdocs/mkdocs.<lang>.yml first')
    for lang in LANGUAGES:
        if not (site / lang / 'search' / 'search_index.js').is_file():
            raise SystemExit(f'pack_offline: {site / lang} was not built with the offline plugin '
                             f'(search/search_index.js is missing); the public profile is not packed')

    target = site / 'offline.zip'
    partial = site / 'offline.zip.partial'
    with zipfile.ZipFile(partial, 'w') as archive:
        archive.writestr(_entry(f'{ROOT}/index.html'), CHOOSER)
        for lang in LANGUAGES:
            base = site / lang
            for path in sorted(p for p in base.rglob('*') if p.is_file()):
                if path.suffix in SKIP_SUFFIXES:
                    continue
                name = f'{ROOT}/{lang}/{path.relative_to(base).as_posix()}'
                archive.writestr(_entry(name), path.read_bytes())
    partial.replace(target)
    return target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--site', default=str(Path(__file__).resolve().parent.parent / 'site'),
                        help='the directory holding en/ and tr/ (default: userdocs/site)')
    args = parser.parse_args(argv)
    target = pack(Path(args.site))
    print(f'pack_offline: wrote {target} ({target.stat().st_size} bytes)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
