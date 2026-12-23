#!/usr/bin/env python3
"""Write third_party/runner_go_modules.json (and the licence texts it keeps) for the Go programs of the scan runner (PROD-02-F2-5).

    # 1. the module list: "go version -m" of each release binary (the file scan-runner/Dockerfile downloads and checks)
    go version -m trivy > trivy.mods; go version -m osv-scanner > osv-scanner.mods; go version -m syft > syft.mods; go version -m grype > grype.mods
    # 2. the licence files: each module's source zip from the Go module proxy, one at a time, in a scratch directory
    python3 -I scripts/runner_go_modules_from_proxy.py Trivy=trivy.mods OSV-Scanner=osv-scanner.mods Syft=syft.mods Grype=grype.mods \\
        --cache /path/to/scratch/cache --go-licence /path/to/go/LICENSE

Syft records a licence for 3 of the 845 Go modules it finds in the runner image, so the licences are read from the sources:
for every ``name@version`` linked into a program, ``https://proxy.golang.org/<escaped module>/@v/<version>.zip`` is downloaded
(upper case letters become ``!`` and the lower case letter, as the proxy protocol says), only the licence files at the root of the
module (LICENSE*, LICENCE*, COPYING*, NOTICE*, UNLICENSE*, COPYRIGHT*, PATENTS*) are read from it, and the zip is deleted before
the next module. Nothing in the zip is extracted or run.

The SPDX identifier comes from ``identify()`` below: a fixed list of phrases that must all occur in the text (after lower
casing and reducing everything but letters and digits to single spaces). A file that matches nothing is "unknown", never a
guess; a module without a licence file at its root is "unknown" too. The licence texts are kept under
``third_party/runner_go_licenses/<first 16 hex digits of the SHA-256>.txt``, unless the text is, apart from white space, one of
the standard texts already in ``third_party/licenses/`` (then the entry names that file).

``--cache`` holds one small JSON file per module, so an interrupted run continues where it stopped.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = Path('third_party') / 'runner_go_modules.json'
TEXT_DIR = Path('third_party') / 'runner_go_licenses'
STANDARD_DIR = Path('third_party') / 'licenses'
PROXY = 'https://proxy.golang.org'
MAX_FILE = 1_000_000
LICENCE_FILE = re.compile(r'^(licen[cs]es?|copying|copyright|notice|unlicen[cs]e|patents)(?![a-z0-9])', re.I)


def escape(value: str) -> str:
    """The proxy protocol's case encoding: every upper case letter becomes '!' and its lower case letter."""
    return re.sub(r'[A-Z]', lambda m: '!' + m.group(0).lower(), value)


def words(text: str) -> str:
    return ' '.join(re.sub(r'[^a-z0-9]+', ' ', text.lower()).split())


def squeeze(text: str) -> str:
    return ' '.join(text.split())


def has(normal: str, *phrases: str) -> bool:
    return all(words(p) in normal for p in phrases)


def identify(text: str) -> list[str]:
    """SPDX identifiers of every licence text found in one file; [] when none is recognised."""
    n = words(text)
    ids = []

    def add(name: str, condition: bool):
        if condition:
            ids.append(name)

    add('Apache-2.0', has(n, 'Apache License Version 2.0, January 2004', 'TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION')
        or has(n, 'Licensed under the Apache License, Version 2.0 (the "License")', 'http://www.apache.org/licenses/LICENSE-2.0',
               'WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND')
        # MS-GRYPE-01: the same header with the https address (github.com/cyberphone/json-canonicalization).
        or has(n, 'Licensed under the Apache License, Version 2.0 (the "License")', 'https://www.apache.org/licenses/LICENSE-2.0',
               'WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND'))
    add('CC-BY-4.0', has(n, 'Creative Commons Attribution 4.0 International'))
    add('blessing', has(n, 'May you do good and not evil'))
    add('LicenseRef-PublicDomain', has(n, 'have been put into the public domain', 'You can do whatever you want with these files'))
    add('MPL-2.0', has(n, 'Mozilla Public License Version 2.0'))
    add('MPL-1.1', has(n, 'Mozilla Public License Version 1.1'))
    add('EPL-2.0', has(n, 'Eclipse Public License - v 2.0'))
    add('EPL-1.0', has(n, 'Eclipse Public License - v 1.0'))
    add('AGPL-3.0', has(n, 'GNU AFFERO GENERAL PUBLIC LICENSE Version 3, 19 November 2007'))
    add('LGPL-3.0', has(n, 'GNU LESSER GENERAL PUBLIC LICENSE Version 3, 29 June 2007'))
    add('LGPL-2.1', has(n, 'GNU LESSER GENERAL PUBLIC LICENSE Version 2.1, February 1999'))
    add('GPL-3.0', has(n, 'GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007'))
    add('GPL-2.0', has(n, 'GNU GENERAL PUBLIC LICENSE Version 2, June 1991'))
    add('CDDL-1.0', has(n, 'COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.0'))
    add('CDDL-1.1', has(n, 'COMMON DEVELOPMENT AND DISTRIBUTION LICENSE (CDDL) Version 1.1'))
    add('CC0-1.0', has(n, 'CC0 1.0 Universal'))
    add('Unlicense', has(n, 'This is free and unencumbered software released into the public domain'))
    add('BSL-1.0', has(n, 'Boost Software License - Version 1.0'))
    add('Python-2.0', has(n, 'PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2'))
    add('BlueOak-1.0.0', has(n, 'Blue Oak Model License'))
    add('WTFPL', has(n, 'DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE'))
    add('Zlib', has(n, 'Altered source versions must be plainly marked as such',
                    'This notice may not be removed or altered from any source distribution'))
    add('OpenSSL', has(n, 'OpenSSL License', 'This product includes software developed by the OpenSSL Project'))
    add('ISC', has(n, 'Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted',
                   'provided that the above copyright notice and this permission notice appear in all copies'))
    add('0BSD', has(n, 'Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted')
        and not has(n, 'provided that the above copyright notice and this permission notice appear in all copies'))
    mit_grant = has(n, 'Permission is hereby granted, free of charge, to any person obtaining a copy',
                    'to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute')
    add('MIT', mit_grant and has(n, 'The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software'))
    add('MIT-0', mit_grant and not has(n, 'The above copyright notice and this permission notice shall be included'))
    if has(n, 'Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met',
           'Redistributions of source code must retain the above copyright notice',
           'Redistributions in binary form must reproduce the above copyright notice'):
        if has(n, 'All advertising materials mentioning features or use of this software'):
            ids.append('BSD-4-Clause')
        elif has(n, 'endorse or promote products derived from this software'):
            ids.append('BSD-3-Clause')
        else:
            ids.append('BSD-2-Clause')
    return sorted(set(ids))


def offers_a_choice(text: str) -> bool:
    """The file says the code may be used "at your option, under either" of the licences it carries."""
    return has(words(text), 'at your option', 'under either')


def read_mods(path: Path) -> tuple[str, str, list[tuple[str, str]]]:
    """(Go version, version of the program, [(module, version)]) from ``go version -m``: the main module (``mod``) and every ``dep`` line."""
    lines = path.read_text(encoding='utf-8').splitlines()
    toolchain = lines[0].split(': ', 1)[1].split('-X')[0].split()[0]
    modules, main = [], ''
    for line in lines[1:]:
        parts = line.split('\t')
        if len(parts) >= 4 and parts[1] in ('mod', 'dep'):
            if parts[1] == 'mod':
                main = parts[3].removesuffix('+dirty').removeprefix('v')
            if parts[3] == '(devel)':
                raise SystemExit(f'{path}: main module without a version: {line!r}')
            modules.append((parts[2], parts[3].removesuffix('+dirty')))
        elif len(parts) >= 3 and parts[1] == '=>':
            raise SystemExit(f'{path}: a replace directive is not handled: {line!r}')
    return toolchain, main, modules


def fetch_zip(module: str, version: str, target: Path) -> None:
    url = f'{PROXY}/{escape(module)}/@v/{escape(version)}.zip'
    last = None
    for attempt in range(4):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'secops-center-licence-sweep'})
            with urllib.request.urlopen(request, timeout=180) as response, target.open('wb') as out:
                while True:
                    block = response.read(1 << 20)
                    if not block:
                        break
                    out.write(block)
            return
        except urllib.error.HTTPError as error:
            last = error
            if error.code in (404, 410):
                break
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            last = error
        time.sleep(2 * (attempt + 1))
    raise RuntimeError(f'{url}: {last}')


def read_licence_files(module: str, version: str, scratch: Path) -> list[dict]:
    """[{name, text}] for the licence files at the root of the module; the zip is gone when this returns."""
    target = scratch / 'module.zip'
    try:
        fetch_zip(module, version, target)
        prefix = f'{module}@{version}/'
        found = []
        with zipfile.ZipFile(target) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.startswith(prefix):
                    continue
                name = info.filename[len(prefix):]
                if '/' in name or not LICENCE_FILE.match(name):
                    continue
                if info.file_size > MAX_FILE:
                    found.append({'name': name, 'text': None, 'size': info.file_size})
                    continue
                raw = archive.read(info)
                found.append({'name': name, 'text': raw.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\r', '\n')})
        return sorted(found, key=lambda f: f['name'])
    finally:
        target.unlink(missing_ok=True)


def newest_toolchain(names) -> str:
    """The newest of toolchain names such as go1.26.6 and go1.27.0 (by number, not by text)."""
    return max(names, key=lambda name: tuple(int(part) for part in re.findall(r'\d+', name)))


def text_key(text: str) -> str:
    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:16]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('programs', nargs='+', help='Program=file with the output of "go version -m <binary>"')
    parser.add_argument('--cache', type=Path, required=True, help='scratch directory outside the repository')
    parser.add_argument('--go-licence', type=Path, help='LICENSE of a Go toolchain (the standard library)')
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--image-id', default='', help='ID of the runner image the binaries were copied from')
    parser.add_argument('--fetch-only', action='store_true', help='fill the cache, write nothing')
    args = parser.parse_args(argv)
    root = args.root.resolve()
    args.cache.mkdir(parents=True, exist_ok=True)

    toolchains, program_versions, modules = {}, {}, {}
    for item in args.programs:
        program, _, path = item.partition('=')
        toolchain, main_version, found = read_mods(Path(path))
        toolchains[program] = toolchain
        program_versions[program] = main_version
        for module, version in found:
            modules.setdefault((module, version), {})[program] = version
    keys = sorted(modules)
    print(f'{len(keys)} distinct module versions', file=sys.stderr)

    for index, (module, version) in enumerate(keys, 1):
        cache_file = args.cache / (hashlib.sha256(f'{module}@{version}'.encode()).hexdigest() + '.json')
        if cache_file.is_file():
            continue
        try:
            files = read_licence_files(module, version, args.cache)
            result = {'module': module, 'version': version, 'files': files}
        except RuntimeError as error:
            result = {'module': module, 'version': version, 'files': [], 'fetch_error': str(error)}
        cache_file.write_text(json.dumps(result), encoding='utf-8')
        print(f'[{index}/{len(keys)}] {module}@{version}: {len(result["files"])} file(s)'
              + (f' ERROR {result["fetch_error"]}' if result.get('fetch_error') else ''), file=sys.stderr, flush=True)
    if args.fetch_only:
        return 0

    standard = {}
    for path in sorted((root / STANDARD_DIR).glob('*.txt')):
        standard.setdefault(hashlib.sha256(squeeze(path.read_text(encoding='utf-8')).encode()).hexdigest(), path.name)

    kept: dict[str, str] = {}
    rows = []
    for (module, version) in keys:
        cache_file = args.cache / (hashlib.sha256(f'{module}@{version}'.encode()).hexdigest() + '.json')
        result = json.loads(cache_file.read_text(encoding='utf-8'))
        if result.get('fetch_error'):
            raise SystemExit(f'{module}@{version} was not fetched: {result["fetch_error"]}')
        entry_files, licences, choices = [], [], []
        for file in result['files']:
            text = file['text']
            if text is None:
                entry_files.append({'name': file['name'], 'spdx': [], 'note': f'larger than {MAX_FILE} bytes, not read'})
                continue
            ids = identify(text)
            known = standard.get(hashlib.sha256(squeeze(text).encode()).hexdigest())
            if known:
                reference = {'standard': known}
            else:
                key = text_key(text)
                kept[key] = text
                reference = {'text': key}
            entry = {'name': file['name'], 'spdx': ids, **reference}
            entry_files.append(entry)
            if re.match(r'(notice|patents)', file['name'], re.I):
                continue
            if len(ids) > 1 and offers_a_choice(text):
                entry['choice'] = True
                choices.append(ids)
            else:
                licences += ids
        chosen = {name for ids in choices for name in ids}
        parts = sorted(set(licences) - chosen) + ['(' + ' OR '.join(ids) + ')' for ids in choices]
        row = {'module': module, 'version': version, 'programs': sorted(modules[(module, version)]),
               'licence': ' AND '.join(parts) if parts else 'unknown', 'files': entry_files}
        licences = licences + sorted(chosen)
        if not licences:
            row['reason'] = ('no licence file at the root of the module' if not entry_files
                             else 'no licence text recognised in ' + ', '.join(f['name'] for f in entry_files))
        rows.append(row)

    go_standard = None
    if args.go_licence:
        text = args.go_licence.read_text(encoding='utf-8').replace('\r\n', '\n')
        key = text_key(text)
        kept[key] = text
        go_standard = {'toolchains': toolchains, 'licence': ' AND '.join(identify(text)) or 'unknown', 'text': key,
                       'source': f'https://raw.githubusercontent.com/golang/go/{newest_toolchain(toolchains.values())}/LICENSE '
                                 '(LICENSE of the Go repository at the newest toolchain tag used)'}

    out_dir = root / TEXT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob('*.txt'):
        if old.stem not in kept:
            old.unlink()
    for key, text in kept.items():
        (out_dir / f'{key}.txt').write_text(text if text.endswith('\n') else text + '\n', encoding='utf-8', newline='\n')

    document = {
        'about': ('Licence of every Go module linked into the scanners of the scan runner image (Trivy, OSV-Scanner, Syft, Grype), read from the '
                  'source of each module (PROD-02-F2-5). Syft records a licence for 3 of the 845 modules it finds, so the licence files at the '
                  'root of each module (LICENSE*, COPYING*, NOTICE*, ...) were fetched from https://proxy.golang.org/<module>/@v/<version>.zip and '
                  'classified by identify() in scripts/runner_go_modules_from_proxy.py: a fixed list of phrases, "unknown" when none fits. '
                  '"licence" joins the identifiers of the licence files with AND (a module that offers its code under a choice of licences '
                  'shows both); NOTICE and PATENTS files are kept but do not decide it. "text" is a file in third_party/runner_go_licenses/, '
                  '"standard" a file in third_party/licenses/. Data for scripts/third_party_notices.py runner.'),
        'image_id': args.image_id,
        'read_for': {program: {'version': program_versions[program], 'go': toolchains[program]} for program in sorted(toolchains)},
        'standard_library': go_standard,
        'modules': rows,
    }
    (root / OUTPUT).write_text(json.dumps(document, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'wrote {OUTPUT}: {len(rows)} modules, {len(kept)} kept texts', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
