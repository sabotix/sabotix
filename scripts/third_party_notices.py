#!/usr/bin/env python3
"""Write the third-party notices that ship inside the Sabotix images (PROD-02-F2).

    third_party_notices.py app    [--output-dir DIR] [--strict] [--contact TEXT] [--include-other-installed]
    third_party_notices.py runner [--output-dir DIR] [--contact TEXT] [--check]
    third_party_notices.py sandbox [--output-dir DIR] [--contact TEXT] [--check]
    third_party_notices.py keycloak --image-root DIR --output-dir DIR [--contact TEXT]

``app`` is run while the application image is built (``.docker/Dockerfile``, final stage). It reads the
Python distributions installed in the interpreter that runs it (the main dependency group of ``poetry.lock``), the
vendored front-end assets, fonts and icons in the tree, and the facts in ``third_party/manifest.json``. It writes
``THIRD_PARTY_NOTICES.txt`` (names, versions, licences and the licence texts the distributions carry) and
``WRITTEN_OFFER.txt`` (where the source of the copyleft components can be had).

``runner`` writes the same two files for the scan runner image from the Dockerfile's pinned versions, the Semgrep
hash lock and the manifest. The runner image builds from ``scan-runner/`` alone, so this output is checked in
(``scan-runner/notices/``); ``runner --check`` fails when the checked-in files differ from what the inputs give.

``sandbox`` does the same for the build sandbox image (``scan-build-sandbox/``: Temurin, Maven, Gradle and the Java archives
they bring). The archives are an inventory (``third_party/sandbox_jars.json``, read with Syft from the built image), split into
those that say under which licence they are distributed and those that do not. Checked in under
``scan-build-sandbox/notices/``; ``sandbox --check`` fails when they are stale.

``keycloak`` is run while the product's Keycloak image is built (``.docker/keycloak.Dockerfile``). It reads the server image
mounted at ``--image-root`` and writes the same two files, plus ``JAVA_ARCHIVES.txt`` (every Java archive with what it says
about its licence) and ``OS_PACKAGES.txt`` (every operating system package with its licence and source package). It stops when
one of the two lists comes out empty.

``runner`` and ``sandbox`` also enforce the notice rule: a component under a BSD, MIT, ISC, Eclipse Distribution or W3C
licence (``NOTICE_FAMILY``) must be reproduced with the binary together with its copyright notice, so an entry of that
family without its text fails ``--check`` (the text is named in ``jar_texts`` for the sandbox archives, in ``texts`` for the
runner's jars and libraries; a Python package of Semgrep must be listed in ``semgrep_python_texts_in_dist_info``).

The output is deterministic: no dates, no absolute paths, sorted, LF line ends. Only the standard library is
needed (``packaging`` is used for dependency markers when it is installed).

Engineering aid, not legal advice: see internal plan PROD-02.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import struct
import sys
import tomllib
import zipfile
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = Path('third_party') / 'manifest.json'
LICENCE_DIR = Path('third_party') / 'licenses'
NOTICES_NAME = 'THIRD_PARTY_NOTICES.txt'
OFFER_NAME = 'WRITTEN_OFFER.txt'
RUNNER_OUTPUT = Path('scan-runner') / 'notices'
SANDBOX_OUTPUT = Path('scan-build-sandbox') / 'notices'
GO_MODULES = Path('third_party') / 'runner_go_modules.json'
GO_TEXT_DIR = Path('third_party') / 'runner_go_licenses'
# Who the written offer names (`--contact`, the NOTICE_CONTACT build argument of the application image; `runner` and
# `sandbox` take `--contact` the same way). A build that passes none gets the public contact address of the product,
# `product.contact` in third_party/manifest.json (the address on the contact line of the NOTICE file), put into
# CONTACT_SENTENCE. Only when the manifest has no address either does the offer carry DEFAULT_CONTACT, which points
# at NOTICE.
CONTACT_SENTENCE = 'the maintainer of the product by writing to {address} and naming the product, the version and the component'
DEFAULT_CONTACT = ('the maintainer of the product, at the contact address in the file NOTICE of its source repository, '
                   'naming the product, the version and the component')

# What the product's own licence is (AGPL-3.0-only); said once in each notices file.
PRODUCT_LICENCE_NOTE = ('The product itself is licensed under the GNU Affero General Public License, version 3 only '
                        '(AGPL-3.0-only). Its licence text is the file LICENSE and its copyright notice is the file NOTICE, '
                        'both next to this file and in the root of its source repository, which also holds its source '
                        'code. The components named in this file keep their own licences, as stated here.')

APP_REPLACE_NOTE = ('The LGPL libraries are shipped as separate, unmodified files (Python packages), so you can '
                    'replace them with a modified version of your own and run the product with it.')
RUNNER_REPLACE_NOTE = ('Semgrep is installed as an ordinary Python package, unmodified, so you can replace it with a '
                       'modified build of your own and run the image with it.')

OS_SOURCE_NOTE = ('Source of the operating system packages: use "apt-get source <source package>=<source version>" with the '
                  'names and versions in OS_PACKAGES.txt, or the distribution\'s archives (Ubuntu: '
                  'https://launchpad.net/ubuntu/+source/<source package>; Debian: https://snapshot.debian.org/).')

HEAVY = '=' * 78
RULE = '-' * 78

_LICENCE_FILE = re.compile(r'^(licen[cs]e|copying|notice)', re.I)

# Licences that let a binary be redistributed only when the copyright notice and the licence text are reproduced (BSD-2,
# BSD-3, MIT, ISC, the Eclipse Distribution License, the W3C licences). An entry under one of them must have its text in
# the notice (or, for a Python package or a Go module, a licence file the image carries and the manifest says so). The
# last alternatives are addresses a POM gives instead of a name (antlr.org, jsoup.org, opensource.org).
NOTICE_FAMILY = re.compile(r'\b(BSD|MIT|ISC|EDL|W3C)\b|Eclipse Distribution|opensource\.org/licen[cs]es?/(mit|bsd)|antlr\.org/license'
                           r'|jsoup\.org/license', re.I)
NOTICE_FAMILY_ID = re.compile(r'^(BSD|MIT|ISC|0BSD|EDL|W3C)', re.I)
MIN_LICENCE_TEXT_CHARS = 200


def notice_text_required(licence: str) -> bool:
    """True when the licence (a name, an expression or an address) is one that must be reproduced with the binary."""
    return bool(NOTICE_FAMILY.search(licence or ''))


def normalize(name: str) -> str:
    return re.sub(r'[-_.]+', '-', name).lower()


def clean(text: str) -> str:
    """One tidy form of a text file: LF line ends, no NUL, no trailing blanks, one final newline."""
    text = text.replace('\r\n', '\n').replace('\r', '\n').replace('\x00', '')
    return '\n'.join(line.rstrip() for line in text.split('\n')).strip('\n') + '\n'


def read_text(path: Path) -> str:
    return clean(path.read_bytes().decode('utf-8', errors='replace'))


# ---------------------------------------------------------------------------------------------------------------
# inputs

def load_manifest(root: Path) -> dict:
    return json.loads((root / MANIFEST).read_text(encoding='utf-8'))


def read_lock(root: Path) -> dict:
    return tomllib.loads((root / 'poetry.lock').read_text(encoding='utf-8'))


def product_version(root: Path) -> str:
    return tomllib.loads((root / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']


def marker_applies(marker: str) -> bool:
    if not marker:
        return True
    try:
        from packaging.markers import Marker
        return bool(Marker(marker).evaluate())
    except Exception:  # packaging missing or a marker it cannot read: list the package, never drop it
        return True


def main_group(lock: dict) -> list[dict]:
    """The packages poetry.lock puts in the main group: name, version, whether they apply here, and the source archive."""
    out = []
    for package in lock['package']:
        if 'main' not in package.get('groups', []):
            continue
        marker = package.get('markers') or ''
        if isinstance(marker, dict):
            marker = marker.get('main', '')
        source = None
        for entry in package.get('files', []):
            if entry['file'].endswith(('.tar.gz', '.zip')):
                source = (entry['file'], entry['hash'].removeprefix('sha256:'))
                break
        out.append({'name': package['name'], 'key': normalize(package['name']), 'version': package['version'],
                    'applies': marker_applies(marker), 'marker': marker, 'source': source})
    return sorted(out, key=lambda p: p['key'])


def licence_text(root: Path, name: str) -> str:
    return read_text(root / LICENCE_DIR / name)


# ---------------------------------------------------------------------------------------------------------------
# Python distributions

def short_licence(meta) -> str:
    expression = (meta.get('License-Expression') or '').strip()
    if expression:
        return expression
    field = (meta.get('License') or '').strip()
    if field and '\n' not in field and len(field) <= 100:
        return field
    names = []
    for classifier in meta.get_all('Classifier') or []:
        if classifier.startswith('License ::'):
            names.append(classifier.split('::')[-1].strip())
    return ' / '.join(sorted(set(names))) if names else 'see the licence text below'


def home_page(meta) -> str:
    if meta.get('Home-page'):
        return meta['Home-page'].strip()
    urls = [value.split(',', 1)[-1].strip() for value in meta.get_all('Project-URL') or []]
    return urls[0] if urls else ''


def licence_files(dist) -> list[tuple[list[str], str]]:
    """[(file names, text)] for the licence files a distribution carries, identical texts together."""
    found: dict[str, list[str]] = {}
    for entry in dist.files or []:
        text = str(entry)
        marker = '.dist-info/' if '.dist-info/' in text else '.egg-info/' if '.egg-info/' in text else ''
        if not marker:
            continue
        relative = text.split(marker, 1)[1]
        base = relative.rsplit('/', 1)[-1]
        if not (relative.startswith('licenses/') or _LICENCE_FILE.match(base)):
            continue
        path = dist.locate_file(entry)
        if not path.is_file():
            continue
        body = read_text(path)
        found.setdefault(body, []).append(relative.removeprefix('licenses/'))
    return sorted(((sorted(names), body) for body, names in found.items()), key=lambda item: item[0])


def python_package(dist, manifest: dict) -> dict:
    meta = dist.metadata
    key = normalize(meta['Name'])
    extras, missing = [], []
    for relative in manifest.get('package_extra_files', {}).get(key, []):
        path = dist.locate_file(relative)
        if path.is_file():
            extras.append((relative, read_text(path)))
        else:
            missing.append(relative)
    supplemental = manifest.get('supplemental_packages', {}).get(key)
    return {'name': meta['Name'], 'key': key, 'version': dist.version, 'licence': short_licence(meta),
            'home': home_page(meta), 'author': (meta.get('Author') or meta.get('Author-email') or '').strip(),
            'files': licence_files(dist), 'extras': extras, 'missing_extras': missing, 'supplemental': supplemental}


def installed_distributions() -> dict[str, object]:
    found = {}
    for dist in metadata.distributions():
        name = dist.metadata['Name']
        if name:
            found.setdefault(normalize(name), dist)
    return found


def collect_python(root: Path, manifest: dict, include_other: bool):
    """(packages, problems): the main group as installed here, and optionally every other installed distribution."""
    installed = installed_distributions()
    problems, packages = [], []
    main = main_group(read_lock(root))
    main_keys = {p['key'] for p in main}
    for wanted in main:
        dist = installed.get(wanted['key'])
        if dist is None:
            if wanted['applies']:
                problems.append(f"{wanted['name']} {wanted['version']} is in the main group of poetry.lock but not installed")
            continue
        if dist.version != wanted['version']:
            problems.append(f"{wanted['name']}: installed {dist.version}, poetry.lock says {wanted['version']}")
        packages.append(python_package(dist, manifest))
    if include_other:
        for key in sorted(installed.keys() - main_keys):
            packages.append(python_package(installed[key], manifest))
    for package in packages:
        if package['key'] not in main_keys:
            continue  # present in the image environment only; listed, but a missing text does not stop the build
        if not package['files'] and not (package['supplemental'] or {}).get('licence'):
            problems.append(f"{package['name']} {package['version']}: no licence file and no supplemental entry")
        for relative in package['missing_extras']:
            problems.append(f"{package['name']}: expected licence file {relative} is missing")
    return sorted(packages, key=lambda p: p['key']), main, problems


# ---------------------------------------------------------------------------------------------------------------
# assets

def frontend_assets(root: Path, manifest: dict):
    """[(asset, [(file name, text)])] and problems."""
    out, problems = [], []
    for asset in manifest['frontend_assets']:
        base = root / asset['path']
        if not base.is_dir():
            if not asset.get('optional'):
                problems.append(f"{asset['path']}: listed in the manifest but not in the tree")
            continue
        texts = []
        for name in asset['licence_files']:
            path = base / name
            if path.is_file():
                texts.append((name, read_text(path)))
            else:
                problems.append(f"{asset['path']}/{name}: licence file missing")
        out.append((asset, texts))
    return out, problems


def bundled_file_location(root: Path, entry: dict) -> str | None:
    """Where a bundled file is in this tree: its own path (the repository), else the built file that carries it
    (`shipped_as`: the application image has the Keycloak theme JAR, not the theme sources), else None."""
    for key in ('path', 'shipped_as'):
        if entry.get(key) and (root / entry[key]).exists():
            return entry[key]
    return None


def bundled_file_problems(root: Path, manifest: dict) -> list[str]:
    """Third-party data and modified third-party files that live in our own tree ("bundled_files" in the manifest)."""
    problems = []
    for entry in manifest.get('bundled_files', []):
        if not (entry.get('name') and entry.get('licence') and entry.get('url') and entry.get('copyright') and entry.get('texts')):
            problems.append(f"bundled_files entry {entry.get('path', '?')} needs name, licence, url, copyright and texts")
        if bundled_file_location(root, entry) is None and not entry.get('optional'):
            problems.append(f"{entry['path']}: listed in \"bundled_files\" of the manifest but not in the tree")
    return problems


def manifest_coverage_problems(root: Path, manifest: dict) -> list[str]:
    """Directories and files under static/ that the manifest does not account for."""
    problems = []
    covered = {asset['path'] for asset in manifest['frontend_assets']}
    vendor = root / 'static' / 'vendor'
    for entry in sorted(vendor.iterdir()) if vendor.is_dir() else []:
        if entry.is_dir() and f'static/vendor/{entry.name}' not in covered:
            problems.append(f'static/vendor/{entry.name} is not in third_party/manifest.json')
    for name in ('static/fonts', 'static/icons'):
        if name not in covered:
            problems.append(f'{name} is not in third_party/manifest.json')
    fonts = root / 'static' / 'fonts'
    if fonts.is_dir() and not (fonts / 'LICENSE-dejavu.txt').is_file():
        problems.append('static/fonts/LICENSE-dejavu.txt is missing')
    if not (root / 'static' / 'icons' / 'LICENSE-lucide.txt').is_file():
        problems.append('static/icons/LICENSE-lucide.txt is missing')
    return problems


# ---------------------------------------------------------------------------------------------------------------
# rendering

def title_block(title: str, subtitle: str) -> list[str]:
    return [title, '=' * len(title), subtitle, '']


def section(title: str) -> list[str]:
    return ['', HEAVY, title, HEAVY, '']


def wrap_lines(text: str, indent: str = '', width: int = 100) -> list[str]:
    import textwrap
    return textwrap.wrap(text, width=width, initial_indent=indent, subsequent_indent=indent) or ['']


def wrap_keep(text: str, indent: str = '', subsequent: str = '', width: int = 100) -> list[str]:
    """Wrap text without cutting addresses or words at hyphens (wrap_lines keeps its older behaviour)."""
    import textwrap
    return textwrap.wrap(text, width=width, initial_indent=indent, subsequent_indent=subsequent,
                         break_long_words=False, break_on_hyphens=False) or ['']


def component_lines(components: list[dict], indent: str = '  ', evidence: bool = True) -> list[str]:
    """One block per library bundled inside a wheel: version, licence, where its source is, and how the version was found."""
    out = []
    pad = indent + '    '
    for component in components:
        out.append(f"{indent}{component['name']} {component['version']}")
        out += wrap_keep('Files:    ' + ', '.join(component['files']), pad, pad + '          ')
        out += wrap_keep('Licence:  ' + component['licence'], pad, pad + '          ')
        out += wrap_keep('Source:   ' + component['source'], pad, pad + '          ')
        if evidence:
            out += wrap_keep('Evidence: ' + component['evidence'], pad, pad + '          ')
        if component['texts']:
            out += wrap_keep('Texts:    ' + ', '.join(name.removesuffix('.txt') for name in component['texts']) + ' (section 7)',
                             pad, pad + '          ')
        if component.get('note'):
            out += wrap_keep('Note:     ' + component['note'], pad, pad + '          ')
    return out


def text_source_line(manifest: dict, name: str) -> list[str]:
    info = manifest.get('licence_texts', {}).get(name)
    return [f"Source: {info['source']}"] if info else []


def licence_text_problems(root: Path, manifest: dict) -> list[str]:
    """Every file in third_party/licenses/ is registered with its source, and every text a manifest entry names exists."""
    problems = []
    registered = manifest.get('licence_texts', {})
    present = {path.name for path in (root / LICENCE_DIR).glob('*.txt')}
    for name in sorted(present - registered.keys()):
        problems.append(f'{LICENCE_DIR}/{name} is not in "licence_texts" of third_party/manifest.json (name, source, origin)')
    for name in sorted(registered.keys() - present):
        problems.append(f'"licence_texts" names {name} but {LICENCE_DIR}/{name} does not exist')
    for name, info in registered.items():
        if not (info.get('name') and str(info.get('source', '')).startswith('https://') and info.get('origin')):
            problems.append(f'licence_texts[{name}] needs a name, an https source and an origin')
    for name in sorted(referenced_texts(manifest) - registered.keys()):
        problems.append(f'{name} is named by a manifest entry but is not in "licence_texts"')
    return problems


def referenced_texts(manifest: dict) -> set[str]:
    names = set()
    for item in manifest['copyleft_items']:
        names.update(item['texts'])
    for item in manifest.get('supplemental_packages', {}).values():
        names.update(item['texts'])
    for entry in manifest['wheel_native_libraries']:
        for component in entry.get('components', []):
            names.update(component['texts'])
    for entry in manifest.get('bundled_files', []):
        names.update(entry['texts'])
    runner = manifest['runner']
    for component in runner['components']:
        names.update(component['texts'])
    for component in runner['semgrep_wheel_libraries']['components']:
        names.update(component['texts'])
    for jar in runner['dependency_check_jars']:
        names.update(jar.get('texts', []))
    sandbox = manifest['sandbox']
    for component in sandbox['components']:
        names.update(component['texts'])
    for note in sandbox['jar_notes']:
        names.update(note['texts'])
    for entry in sandbox['jar_texts']:
        names.update(entry['texts'])
    return names | {'FTL.txt', 'MPL-2.0.txt'}


def _text_stub_problems(root: Path, label: str, names: list[str]) -> list[str]:
    problems = []
    for name in names:
        path = root / LICENCE_DIR / name
        if path.is_file() and len(read_text(path).strip()) < MIN_LICENCE_TEXT_CHARS:
            problems.append(f'{label}: {LICENCE_DIR}/{name} is too short to be a licence text')
    return problems


def sandbox_text_problems(root: Path, sandbox: dict, jars: list[dict], rules: dict) -> tuple[dict, list[str]]:
    """({(name, version): [text names]}, problems): every archive under a BSD, MIT, ISC, EDL or W3C licence has its text(s).

    The licence is the one the archive names itself or, for an archive that names none, the one its distribution rule
    states. The text is reproduced even where the archive carries it too: the notice must stand on its own.
    """
    problems, mapped = [], {}
    known = {(row['name'], row['version']) for row in jars}
    for entry in sandbox['jar_texts']:
        label = ', '.join(f'{name} {version}' for name, version in entry['archives'])
        if not entry['texts'] or not entry.get('evidence'):
            problems.append(f'sandbox jar_texts [{label}] needs its texts and the evidence they were taken from')
        for name, version in entry['archives']:
            if (name, version) not in known:
                problems.append(f'{name} {version} is in "jar_texts" but not in {sandbox["jar_inventory"]}: '
                                f'read the archives again and update the manifest')
            texts = mapped.setdefault((name, version), [])
            texts += [text for text in entry['texts'] if text not in texts]
        problems += _text_stub_problems(root, f'sandbox jar_texts [{label}]', entry['texts'])
    for row in jars:
        licence = row['licence'] or rules.get(row.get('distribution_rule'), {}).get('licence') or ''
        if notice_text_required(licence) and (row['name'], row['version']) not in mapped:
            problems.append(f"{row['name']} {row['version']} ({row['jar']}) is under a licence that must be reproduced with the binary "
                            f"({licence}) but has no text in the notice: add it to \"jar_texts\" in third_party/manifest.json "
                            f"with the text in {LICENCE_DIR}/")
    return mapped, problems


def runner_text_problems(root: Path, runner: dict, go_inventory: dict) -> list[str]:
    """The scan runner's BSD, MIT, ISC, EDL and W3C components have a text in the notice or a stated reason they need none."""
    problems = []
    for jar in runner['dependency_check_jars']:
        if notice_text_required(jar['licence']) and not jar.get('texts'):
            problems.append(f"Dependency-Check jar {jar['jar']} is under {jar['licence']}, which must be reproduced with the binary: "
                            f"name its text in \"texts\" with the evidence")
        problems += _text_stub_problems(root, f"Dependency-Check jar {jar['jar']}", jar.get('texts', []))
    libraries = runner['semgrep_wheel_libraries']['components']
    for component in runner['components'] + libraries:
        if notice_text_required(component['licence']) and not component['texts'] and not component.get('no_notice_required'):
            problems.append(f"{component['name']} is under {component['licence']}, which must be reproduced with the binary: name its text "
                            f"in \"texts\" or give the reason none is required in \"no_notice_required\"")
    travelling = runner['semgrep_python_texts_in_dist_info']['packages']
    listed = {package['name'] for package in runner['semgrep_python']}
    for name in travelling:
        if name not in listed:
            problems.append(f'semgrep_python_texts_in_dist_info names {name}, which is not in semgrep_python')
    for package in runner['semgrep_python']:
        if notice_text_required(package['licence']) and package['name'] not in travelling:
            problems.append(f"Python package {package['name']} {package['version']} of Semgrep is under {package['licence']}, which must be "
                            f"reproduced with the binary: check that its dist-info carries the licence file in the image and add it "
                            f"to \"semgrep_python_texts_in_dist_info\"")
    for row in go_inventory['modules']:
        have = {name for file in row['files'] for name in file.get('spdx', [])}
        for name in licence_ids(row['licence']):
            if NOTICE_FAMILY_ID.match(name) and name not in have:
                problems.append(f"Go module {row['module']} {row['version']} is under {name} but none of its licence files is: its text "
                                f"is not in section 8")
    return problems


def component_problems(label: str, components: list[dict], file_count: int) -> list[str]:
    """The libraries of a wheel are listed once each and add up to the number of files read from it."""
    files = [name for component in components for name in component['files']]
    problems = []
    if len(files) != len(set(files)):
        problems.append(f'{label}: a library file is listed twice')
    if len(files) != file_count:
        problems.append(f'{label}: {len(files)} library files are listed, {file_count} were read from the wheel')
    return problems


def native_entry(manifest: dict, package: str) -> dict | None:
    for entry in manifest['wheel_native_libraries']:
        if normalize(entry['package']) == normalize(package):
            return entry
    return None


def go_module_lines(go: dict) -> list[str]:
    rows = [(item['module'], ', '.join(f'{program} {version}' for program, version in item['versions'].items()))
            for item in go['modules']]
    width = max(len(module) for module, _ in rows)
    return [f'  {module:<{width}}  {versions}' for module, versions in rows]


def resolve_contact(manifest: dict, contact: str = '') -> str:
    """Who the written offer names: the contact the build passes, else the product's public address, else the pointer."""
    contact = contact.strip()
    if contact:
        return contact
    address = str(manifest.get('product', {}).get('contact', '')).strip()
    return CONTACT_SENTENCE.format(address=address) if address else DEFAULT_CONTACT


def offer_text(product: str, replace_note: str, source_blocks: list[str], contact: str) -> str:
    lines = [f'{product}: written offer for source code', '=' * (len(product) + 32), '']
    lines += wrap_lines('This image contains software that is distributed under licences which ask us to make its '
                        'source code available (the GNU General Public Licence and Lesser General Public Licence, the '
                        'Mozilla Public Licence and similar). The components concerned are listed below with the exact '
                        'version in this image and where the corresponding source code is.')
    lines += ['']
    lines += wrap_lines('Source code is available at the addresses given. If you cannot obtain it that way, or you '
                        'want it on a physical medium, ask ' + contact + '. The offer is valid for three years from '
                        'the day you received this image, for anyone who holds a copy of it.')
    lines += ['']
    lines += wrap_lines('The licences of these components apply to them independently of the licence of the product '
                        'as a whole (GNU Affero General Public License, version 3 only). ' + replace_note)
    lines += ['']
    lines += source_blocks
    return clean('\n'.join(lines))


def render_app(root: Path, contact: str = '', include_other: bool = False):
    """(notices text, written offer text, problems)."""
    manifest = load_manifest(root)
    contact = resolve_contact(manifest, contact)
    packages, main, problems = collect_python(root, manifest, include_other)
    assets, asset_problems = frontend_assets(root, manifest)
    problems += asset_problems + manifest_coverage_problems(root, manifest) + licence_text_problems(root, manifest)
    problems += bundled_file_problems(root, manifest)
    product = manifest['product']['name']
    version = product_version(root)
    lock_hash = hashlib.sha256((root / 'poetry.lock').read_bytes()).hexdigest()
    by_key = {p['key']: p for p in main}
    installed_keys = {p['key']: p for p in packages}

    # section 2 / written offer: the components with a source condition
    blocks = []
    for item in manifest['copyleft_items']:
        key = normalize(item['package'])
        locked = by_key.get(key)
        if locked is None:
            problems.append(f"{item['package']}: copyleft item without a main-group package")
            continue
        block = [f"{item['id']}  {item['package']} {locked['version']}", f"    Licence:  {item['licence']}",
                 f"    Use:      {item['use']}", f"    Upstream: {item['upstream']}"]
        if locked['source']:
            block += [f"    Source archive: {locked['source'][0]}",
                      f"    SHA-256:        {locked['source'][1]}",
                      f"    Download:       https://pypi.org/project/{item['package']}/{locked['version']}/#files"]
        else:
            problems.append(f"{item['package']}: poetry.lock lists no source archive")
        if item.get('also'):
            block += [f"    Also:     {line}" if i == 0 else f"              {line}"
                      for i, line in enumerate(wrap_lines(item['also'], width=76))]
        block.append(f"    Licence texts: {', '.join(item['texts'])} (section 7)")
        if item.get('wheel_components_of'):
            entry = native_entry(manifest, item['wheel_components_of'])
            if entry is None or 'components' not in entry:
                problems.append(f"{item['package']}: wheel_components_of names no wheel_native_libraries entry with components")
            else:
                problems += component_problems(f"{item['package']} wheel", entry['components'], entry['wheel']['file_count'])
                block += [f"    Libraries inside the wheel ({entry['wheel']['file']}):"] + component_lines(entry['components'], indent='      ',
                                                                                                         evidence=False)
        blocks.append('\n'.join(block))
    for entry in manifest['wheel_native_libraries']:
        if 'components' in entry:
            locked = by_key.get(normalize(entry['package']))
            if locked is not None and locked['version'] != entry['wheel']['for_version']:
                problems.append(f"{entry['package']}: poetry.lock has {locked['version']}, the library versions in the manifest were read "
                                f"from {entry['wheel']['for_version']}; read the new wheel's libraries again")
    os_lines = wrap_lines(manifest['operating_system_note'])
    os_lines += wrap_lines(OS_SOURCE_NOTE)
    freetype = wrap_lines(manifest['freetype_credit'])
    offer = offer_text(f'{product} {version}', APP_REPLACE_NOTE, ['\n\n'.join(blocks), '', RULE] + os_lines + ['', RULE] + freetype, contact)

    out = title_block(f'{product} {version}: third-party notices',
                      f'Application image. Generated from poetry.lock (SHA-256 {lock_hash}); the main dependency group is listed.')
    out += wrap_lines('This product contains software from third parties. This file names each component, its version '
                      'and licence, and reproduces the licence texts that come with it. The components remain the '
                      'property of their authors and are used under their own licences.')
    out += [''] + wrap_lines(PRODUCT_LICENCE_NOTE)
    out += ['', 'Contents', '  1. Written offer for source code', '  2. Components with a source or relinking condition',
            '  3. Python packages', '  4. Front-end assets, fonts, icons and bundled files', '  5. Native libraries inside Python packages',
            '  6. Operating system packages', '  7. Standard licence texts']

    out += section('1. Written offer for source code')
    out += offer.rstrip('\n').split('\n')[2:]  # the offer without its own title

    out += section('2. Components with a source or relinking condition')
    out += wrap_lines('LGPL libraries are loaded by the application as ordinary Python packages. They are shipped '
                      'unmodified, as separate files in the Python site-packages directory, so they can be replaced '
                      'by a modified version of the same library. See section 1 for where their source is.')
    out += ['']
    for block in blocks:
        out += block.split('\n') + ['']

    out += section('3. Python packages')
    out += wrap_lines(f'{len(packages)} packages. The main dependency group of poetry.lock is listed with the version '
                      'installed in this image.' + (' Other packages found in the same Python environment follow, '
                                                    'because they are in the image too.' if include_other else ''))
    for package in packages:
        out += ['', RULE, f"{package['name']} {package['version']}", RULE, f"Licence: {package['licence']}"]
        if package['key'] not in by_key:
            out.append('Group:   not in the main dependency group (present in the image environment)')
        if package['home']:
            out.append(f"Home:    {package['home']}")
        if package['author']:
            out.append(f"Author:  {package['author']}")
        supplemental = package['supplemental']
        if supplemental and not package['files']:
            out.append(f"Licence (from the package metadata and upstream): {supplemental['licence']}")
            out.append(f"Upstream: {supplemental['url']}")
            out += wrap_lines(supplemental['note'])
            for name in supplemental['texts']:
                out += ['', f'[{name}]'] + text_source_line(manifest, name) + [licence_text(root, name).rstrip('\n')]
        for names, body in package['files']:
            out += ['', f"[{', '.join(names)}]", body.rstrip('\n')]
        for relative, body in package['extras']:
            out += ['', f'[{relative}]', body.rstrip('\n')]

    out += section('4. Front-end assets, fonts, icons and bundled files')
    for asset, texts in assets:
        heading = f"{asset['name']} {asset['version']}".strip()
        out += [RULE, heading, RULE, f"Where:   {asset['path']}", f"Licence: {asset['licence']}", f"Home:    {asset['url']}"]
        if asset.get('notes'):
            out += wrap_lines(asset['notes'])
        for name, body in texts:
            out += ['', f"[{asset['path']}/{name}]", body.rstrip('\n')]
        out.append('')
    if (root / manifest['generated_site_notes']['when_path_exists']).is_dir():
        out += [RULE, 'User guide site', RULE] + wrap_lines(manifest['generated_site_notes']['text']) + ['']
    for entry in manifest.get('bundled_files', []):
        where = bundled_file_location(root, entry)
        if where is None:
            continue
        heading = f"{entry['name']} {entry.get('version', '')}".strip()
        out += [RULE, heading, RULE, f"Where:     {where}"]
        if where != entry['path']:
            out += wrap_keep(f"Built from: {entry['path']}", '', ' ' * 11)
        out += wrap_keep(f"Licence:   {entry['licence']}", '', ' ' * 11)
        out += wrap_keep(f"Copyright: {entry['copyright']}", '', ' ' * 11)
        out += [f"Home:      {entry['url']}"]
        if entry.get('notes'):
            out += wrap_lines(entry['notes'])
        out += wrap_lines('Licence text: ' + ', '.join(name.removesuffix('.txt') for name in entry['texts'])
                          + ' in section 7.')
        out.append('')
    out += [RULE, 'FreeType', RULE] + wrap_lines(manifest['freetype_credit']) + ['']

    out += section('5. Native libraries inside Python packages')
    out += wrap_lines('Some Python packages ship compiled libraries inside their wheel. Where the package carries the '
                      'libraries\' licence texts they are in section 3; otherwise the licences below are the '
                      'libraries\' upstream licences.')
    for entry in manifest['wheel_native_libraries']:
        installed = installed_keys.get(normalize(entry['package']))
        label = f"{entry['package']} {installed['version']}" if installed else entry['package']
        out += ['', label]
        if 'components' in entry:
            out += wrap_keep(f"Wheel: {entry['wheel']['file']} (SHA-256 {entry['wheel']['sha256']}).", '  ', '  ')
            out += wrap_keep(entry['wheel']['note'], '  ', '  ')
            out += [''] + component_lines(entry['components'])
            continue
        out += ['  Libraries: ' + entry['libraries'], '  Licences:  ' + entry['licences']]
        if not entry['verified']:
            out.append('  (named from upstream information; the wheel does not carry these libraries\' licence texts)')

    out += section('6. Operating system packages')
    out += wrap_lines(manifest['operating_system_note'])
    out += [''] + wrap_lines(OS_SOURCE_NOTE)

    out += section('7. Standard licence texts')
    used = {name for item in manifest['copyleft_items'] for name in item['texts']} | {'FTL.txt'}
    for entry in manifest.get('bundled_files', []):
        if bundled_file_location(root, entry) is not None:
            used.update(entry['texts'])
    for entry in manifest['wheel_native_libraries']:
        for component in entry.get('components', []):
            used.update(component['texts'])
    for name in sorted(used):
        out += [RULE, name.removesuffix('.txt'), RULE] + text_source_line(manifest, name) + ['', licence_text(root, name).rstrip('\n'), '']

    return clean('\n'.join(out)), offer, problems


# ---------------------------------------------------------------------------------------------------------------
# runner

def dockerfile_args(root: Path) -> dict[str, str]:
    text = (root / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    return dict(re.findall(r'^ARG ([A-Z0-9_]+)=(\S+)$', text, re.M))


def dockerfile_base(root: Path) -> str:
    text = (root / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    return re.search(r'^FROM (\S+)', text, re.M).group(1)


def licence_ids(licence: str) -> list[str]:
    """The identifiers in a licence expression of runner_go_modules.json, e.g. "(Apache-2.0 OR GPL-2.0) AND CC-BY-4.0"."""
    return [name for name in re.findall(r'[A-Za-z0-9][A-Za-z0-9.+-]*', licence) if name not in ('AND', 'OR')]


def load_go_modules(root: Path) -> dict:
    return json.loads((root / GO_MODULES).read_text(encoding='utf-8'))


def go_module_problems(root: Path, go_mpl: dict, inventory: dict, args: dict[str, str]) -> list[str]:
    """The inventory of every Go module was read for the scanner versions the Dockerfile has, covers the MPL list and its texts exist."""
    problems = []
    for program, (arg, _) in go_mpl['read_for'].items():
        read = inventory['read_for'].get(program, {}).get('version')
        if read != args.get(arg):
            problems.append(f"{GO_MODULES} was read for {program} {read}, the Dockerfile has {args.get(arg)}: run "
                            f"scripts/runner_go_modules_from_proxy.py again (see its docstring) for the new binary")
    rows = {(row['module'], row['version']): row for row in inventory['modules']}
    mpl_listed = set()
    for item in go_mpl['modules']:
        for program, version in item['versions'].items():
            row = rows.get((item['module'], version))
            mpl_listed.add((item['module'], version))
            if row is None or program not in row['programs'] or 'MPL-2.0' not in licence_ids(row['licence']):
                problems.append(f"go_mpl_modules names {item['module']} {version} ({program}), "
                                f"{GO_MODULES} does not have it under MPL-2.0")
    for key, row in sorted(rows.items()):
        if 'MPL-2.0' in licence_ids(row['licence']) and key not in mpl_listed:
            problems.append(f"{GO_MODULES} has {key[0]} {key[1]} under MPL-2.0, go_mpl_modules does not list it")
    files = [file for row in inventory['modules'] for file in row['files']]
    if inventory.get('standard_library'):
        files.append({'text': inventory['standard_library']['text']})
    referenced = {file['text'] for file in files if 'text' in file}
    present = {path.stem for path in (root / GO_TEXT_DIR).glob('*.txt')}
    for name in sorted(referenced - present):
        problems.append(f'{GO_MODULES} names the text {name} but {GO_TEXT_DIR}/{name}.txt does not exist')
    for name in sorted(present - referenced):
        problems.append(f'{GO_TEXT_DIR}/{name}.txt is not named by {GO_MODULES}')
    for file in files:
        if 'standard' in file and not (root / LICENCE_DIR / file['standard']).is_file():
            problems.append(f"{GO_MODULES} names the standard text {file['standard']}, which does not exist")
    return problems


def go_licence_counts(inventory: dict) -> list[tuple[str, int]]:
    """(licence, modules) with the most common first; a module that has several licence files counts under each."""
    counts: dict[str, int] = {}
    for row in inventory['modules']:
        for name in licence_ids(row['licence']):
            counts[name] = counts.get(name, 0) + 1
    return sorted(counts.items(), key=lambda item: (item[0] == 'unknown', -item[1], item[0]))


def go_inventory_lines(inventory: dict) -> list[str]:
    """One line per module version: "module version: licence (programs)". Not padded: the paths and pseudo-versions are long."""
    return [f"  {row['module']} {row['version']}: {row['licence']} ({', '.join(row['programs'])})" for row in inventory['modules']]


def go_text_section(root: Path, inventory: dict) -> list[str]:
    """Every distinct licence text a module carries that is not one of the standard texts, once, with the modules that carry it."""
    users: dict[str, list[str]] = {}
    for row in inventory['modules']:
        for file in row['files']:
            if 'text' in file:
                users.setdefault(file['text'], []).append(f"{row['module']} {row['version']} ({file['name']})")
    library = inventory.get('standard_library')
    if library:
        users.setdefault(library['text'], []).append('Go standard library')
    out = []
    for key in sorted(users, key=lambda k: (sorted(users[k])[0].lower(), k)):
        out += [RULE] + wrap_keep(', '.join(sorted(users[key])), '', '  ')
        out += [RULE, '', read_text(root / GO_TEXT_DIR / f'{key}.txt').rstrip('\n'), '']
    return out


def semgrep_wheel_sentence(libs, args):
    """The sentence that names the Semgrep wheel(s) whose libraries are listed: the amd64 wheel the libraries were read from
    and, when the manifest names one (RUNNER-ARM64-01), the aarch64 wheel the linux/arm64 image installs, with its digest."""
    text = f"Libraries in semgrep/bin/libs of the wheel {libs['wheel']} (SHA-256 {args.get(libs['wheel_sha256_arg'], '')}). " + libs['how']
    if libs.get('arm64_wheel'):
        text += (f" The linux/arm64 image installs the wheel {libs['arm64_wheel']} (SHA-256 "
                 f"{args.get(libs['arm64_sha256_arg'], '')}) instead. " + libs['arm64_note'])
    return text


def render_runner(root: Path, contact: str = ''):
    """(notices text, written offer text, problems)."""
    manifest = load_manifest(root)
    runner = manifest['runner']
    args = dockerfile_args(root)
    base = dockerfile_base(root)
    product = f"{manifest['product']['name']} scan runner"
    version = product_version(root)
    problems = licence_text_problems(root, manifest)
    dockerfile = (root / 'scan-runner' / 'Dockerfile').read_text(encoding='utf-8')
    for name in runner['apt_packages']:
        if not re.search(rf'\b{re.escape(name)}\b', dockerfile):
            problems.append(f'apt package {name} is in the manifest but not in the Dockerfile')

    pins = {normalize(n): v for n, v in re.findall(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==(\S+)',
                                                  (root / 'scan-runner' / 'semgrep-requirements.txt').read_text(encoding='utf-8'), re.M)}
    listed = {normalize(p['name']): p['version'] for p in runner['semgrep_python']}
    for key in sorted(pins.keys() | listed.keys()):
        if pins.get(key) != listed.get(key):
            problems.append(f"semgrep-requirements.txt has {key} {pins.get(key)}, the manifest has {listed.get(key)}")

    blocks, scanner_components = [], []
    for component in runner['components']:
        value = args.get(component['arg'])
        if not value:
            problems.append(f"{component['arg']} is not an ARG of scan-runner/Dockerfile")
            continue
        source = component['source'].format(version=value)
        blocks.append('\n'.join([f"{component['name']} {value}", f"    Licence:  {component['licence']}",
                                 f"    Upstream: {component['url']}", f"    Source:   {source}",
                                 f"    In image: {component['path']}"]))
        scanner_components.append((component, value))
    go = runner['go_mpl_modules']
    for program, (arg, read_version) in go['read_for'].items():
        if args.get(arg) != read_version:
            problems.append(f"the Go module versions were read for {program} {read_version}, the Dockerfile has {args.get(arg)}: "
                            f"read the {program} build information again and update go_mpl_modules")
    inventory = load_go_modules(root)
    problems += go_module_problems(root, go, inventory, args)
    problems += runner_text_problems(root, runner, inventory)
    libs = runner['semgrep_wheel_libraries']
    arg, read_version = libs['read_for']
    if args.get(arg) != read_version:
        problems.append(f"the Semgrep wheel libraries were read for Semgrep {read_version}, the Dockerfile has {args.get(arg)}: "
                        f"read semgrep/bin/libs of the new wheel again and update semgrep_wheel_libraries")
    if libs.get('arm64_wheel') and not args.get(libs.get('arm64_sha256_arg', '')):
        problems.append(f"{libs.get('arm64_sha256_arg')} is not an ARG of scan-runner/Dockerfile")
    problems += component_problems('Semgrep wheel', libs['components'], libs['file_count'])
    semgrep_lines = wrap_keep(semgrep_wheel_sentence(libs, args), '', '')
    semgrep_lines += [''] + component_lines(libs['components'], evidence=False)
    go_lines = wrap_keep('Go modules under MPL-2.0 linked into the scanners, with the version each program links. Their source is in each '
                         'module\'s repository (the module path is the address) or from the Go module proxy as '
                         'https://proxy.golang.org/<module>/@v/<version>.zip:') + [''] + go_module_lines(go)
    debian = wrap_lines(runner['debian_note'])
    debian += wrap_lines('Source for the Debian packages: https://snapshot.debian.org/ or "apt-get source <source package>='
                         '<source version>" with the versions in OS_PACKAGES.txt.')
    offer = offer_text(f'{product} {version}', RUNNER_REPLACE_NOTE, ['\n\n'.join(blocks), '', RULE] + go_lines + ['', RULE]
                       + semgrep_lines + ['', RULE] + debian + ['', RULE] + wrap_lines('Dependency-Check: ' + runner['dependency_check_note']),
                       resolve_contact(manifest, contact))

    out = title_block(f'{product} {version}: third-party notices',
                      'Scan runner image. Generated from scan-runner/Dockerfile, scan-runner/semgrep-requirements.txt '
                      'and third_party/manifest.json.')
    out += wrap_lines('This image contains security scanners and their dependencies from third parties. This file '
                      'names each component, its version and licence, and reproduces the licence texts that do not '
                      'travel with the component. The scanners run as separate programs; they are used under their '
                      'own licences.')
    out += [''] + wrap_lines(PRODUCT_LICENCE_NOTE)
    out += ['', f'Base image: {base}', '', 'Contents', '  1. Written offer for source code', '  2. Bundled scanners',
            '  3. Go modules, Semgrep libraries and Dependency-Check jars', '  4. Python packages of Semgrep',
            '  5. Bundled Semgrep rules', '  6. Operating system packages', '  7. Standard licence texts',
            '  8. Licence texts of the Go modules']
    out += section('1. Written offer for source code')
    out += offer.rstrip('\n').split('\n')[2:]
    out += section('2. Bundled scanners')
    for component, value in scanner_components:
        out += [RULE, f"{component['name']} {value}", RULE, f"Licence:  {component['licence']}", f"Home:     {component['url']}",
                f"Source:   {component['source'].format(version=value)}", f"In image: {component['path']}",
                f"Kind:     {component['kind']}", f"Licence text: {', '.join(component['texts'])} (section 7)", '']
    out += section('3. Go modules, Semgrep libraries and Dependency-Check jars')
    out += wrap_lines(runner['go_note'] + 'see below.') + [''] + go_module_lines(go) + ['']
    out += wrap_lines('The Mozilla Public Licence 2.0 is in section 7. ' + go['how'])
    counts = ', '.join(f'{name} {number}' for name, number in go_licence_counts(inventory))
    out += ['', 'Every Go module linked into these programs, with its licence:']
    out += wrap_keep(f"{len(inventory['modules'])} module versions. The licence is the one named by the licence files at the root of the "
                     f"module's source (https://proxy.golang.org/<module>/@v/<version>.zip), found by "
                     f"scripts/runner_go_modules_from_proxy.py; \"unknown\" means no licence file was found there or its text was not "
                     f"recognised. A module that carries several licence files shows all of them joined with AND: where the module's "
                     f"authors offer the code under a choice of licences, that is a choice, not an obligation under all of them. "
                     f"Modules per licence (a module with several counts under each): {counts}. The texts that are not one of the "
                     f"standard texts in section 7 are in section 8.", '', '')
    out += [''] + go_inventory_lines(inventory) + ['']
    library = inventory.get('standard_library')
    if library:
        toolchains = ', '.join(f"{program} {info['go']}" for program, info in sorted(inventory['read_for'].items()))
        out += wrap_keep(f"Go standard library (compiled into every program; toolchains: {toolchains}): {library['licence']}, "
                         f"text in section 8.", '', '  ') + ['']
    out += ['Semgrep wheel, native libraries:']
    out += wrap_keep(semgrep_wheel_sentence(libs, args), '  ', '  ')
    out += [''] + component_lines(libs['components'])
    out += ['', 'Dependency-Check jars with a licence other than Apache-2.0:']
    for jar in runner['dependency_check_jars']:
        out.append(f"  {jar['jar']}: {jar['licence']}")
        if jar.get('texts'):
            out += wrap_keep('Licence texts: ' + ', '.join(name.removesuffix('.txt') for name in jar['texts']) + ' (section 7). Checked: '
                             + jar['evidence'] + '.', '      ', '      ')
    out += [''] + wrap_lines(runner['dependency_check_note'])
    out += section('4. Python packages of Semgrep')
    out += wrap_lines(runner['semgrep_python_note'])
    out += ['', f'  {"package":<46} {"version":<12} licence']
    for package in runner['semgrep_python']:
        out.append(f"  {package['name']:<46} {package['version']:<12} {package['licence']}")
    out += section('5. Bundled Semgrep rules')
    out += wrap_lines(runner['semgrep_rules_note'])
    for directory in runner['bundled_rules']:
        base_dir = root / directory
        for name in ('SOURCE', 'LICENSE'):
            path = base_dir / name
            if path.is_file():
                out += ['', f'[{directory}/{name}]', read_text(path).rstrip('\n')]
            else:
                problems.append(f'{directory}/{name} is missing')
    out += section('6. Operating system packages')
    out += debian
    out += section('7. Standard licence texts')
    used = {name for c in runner['components'] for name in c['texts']} | {'MPL-2.0.txt'}
    used.update(name for c in libs['components'] for name in c['texts'])
    used.update(name for jar in runner['dependency_check_jars'] for name in jar.get('texts', []))
    used.update(file['standard'] for row in inventory['modules'] for file in row['files'] if 'standard' in file)
    for name in sorted(used):
        out += [RULE, name.removesuffix('.txt'), RULE] + text_source_line(manifest, name) + ['', licence_text(root, name).rstrip('\n'), '']
    out += section('8. Licence texts of the Go modules')
    out += wrap_lines('The licence files of the Go modules listed in section 3 whose text is not one of the standard texts above (they '
                      'carry the copyright holders\' names). Each text is given once, under the modules that carry it; the file name in '
                      'brackets is the file at the root of the module.')
    out += [''] + go_text_section(root, inventory)
    return clean('\n'.join(out)), offer, problems


def sandbox_dockerfile_args(root: Path) -> dict[str, str]:
    text = (root / 'scan-build-sandbox' / 'Dockerfile').read_text(encoding='utf-8')
    return dict(re.findall(r'^ARG ([A-Z0-9_]+)=(\S+)$', text, re.M))


def jar_line(row: dict) -> str:
    return f"  {row['name']} {row['version']}  {row['jar']}"


def render_sandbox(root: Path, contact: str = ''):
    """(notices text, written offer text, problems) for the build sandbox image."""
    manifest = load_manifest(root)
    sandbox = manifest['sandbox']
    args = sandbox_dockerfile_args(root)
    dockerfile = (root / 'scan-build-sandbox' / 'Dockerfile').read_text(encoding='utf-8')
    base = re.search(r'^FROM (\S+)', dockerfile, re.M).group(1)
    product = sandbox['name']
    version = product_version(root)
    problems = licence_text_problems(root, manifest)
    for name in sandbox['apt_packages']:
        if not re.search(rf'\b{re.escape(name)}\b', dockerfile):
            problems.append(f'apt package {name} is in the manifest but not in scan-build-sandbox/Dockerfile')

    inventory = json.loads((root / sandbox['jar_inventory']).read_text(encoding='utf-8'))
    jars = inventory['jars']
    by_key = {(row['name'], row['version'], row['jar']): row for row in jars}
    rules = {rule['id']: rule for rule in inventory.get('distribution_rules', [])}
    distribution_files = inventory.get('distribution_files', {})

    def distribution_licence(row: dict):
        return rules.get(row.get('distribution_rule'), {}).get('licence')

    named = [row for row in jars if row['licence'] is not None]
    by_distribution = [row for row in jars if row['licence'] is None and distribution_licence(row)]
    unnamed = [row for row in jars if row['licence'] is None and not distribution_licence(row)]
    for row in jars:
        if row.get('distribution_rule') and (row['licence'] is not None or row['distribution_rule'] not in rules):
            problems.append(f"{row['name']} {row['version']} ({row['jar']}) names the distribution rule {row['distribution_rule']!r}, "
                            f"which does not exist or belongs to an archive that has a licence of its own")
    for rule in rules.values():
        for path in rule['files']:
            if path not in distribution_files:
                problems.append(f"distribution rule {rule['id']} quotes {path}, whose SHA-256 is not in \"distribution_files\"")
    for note in sandbox['jar_notes']:
        for name, jar_version, path in note['jars']:
            if (name, jar_version, path) not in by_key:
                problems.append(f'{name} {jar_version} ({path}) is in "jar_notes" but not in {sandbox["jar_inventory"]}: '
                                f'read the archives again and update the manifest')
    jar_texts, text_problems = sandbox_text_problems(root, sandbox, jars, rules)
    problems += text_problems

    def texts_line(row: dict) -> list[str]:
        names = jar_texts.get((row['name'], row['version']))
        if not names:
            return []
        return wrap_keep('Texts: ' + ', '.join(name.removesuffix('.txt') for name in names) + ' (section 9)', '      ', '      ')

    blocks, components = [], []
    for component in sandbox['components']:
        value = args.get(component['arg'])
        if not value:
            problems.append(f"{component['arg']} is not an ARG of scan-build-sandbox/Dockerfile")
            continue
        build = args.get(component.get('build_arg', ''), '')
        if component.get('build_arg') and not build:
            problems.append(f"{component['build_arg']} is not an ARG of scan-build-sandbox/Dockerfile")
        source = component['source'].format(version=value, build=build) if component['source'] else ''
        components.append((component, value, source))
        if component['texts'] != ['Apache-2.0.txt']:
            blocks.append('\n'.join([f"{component['name']} {value}", f"    Licence:  {component['licence']}",
                                     f"    Upstream: {component['url']}", f"    Source:   {source}",
                                     f"    In image: {component['path']}"]))
    for note in sandbox['jar_notes']:
        if any(text in ('LGPL-2.1.txt', 'LGPL-3.0.txt', 'GPL-2.0.txt') for text in note['texts']):
            for name, jar_version, path in note['jars']:
                blocks.append('\n'.join([f'{name} {jar_version}', f"    Licence:  {note['licence']}",
                                         f"    In image: {path}", f"    Note:     {note['note']}"]))
    debian = wrap_lines(sandbox['debian_note'])
    debian += wrap_lines('Source for the Debian packages: https://snapshot.debian.org/ or "apt-get source <source package>='
                         '<source version>" with the versions in OS_PACKAGES.txt.')
    offer = offer_text(f'{product} {version}', sandbox['replace_note'], ['\n\n'.join(blocks), '', RULE] + debian,
                       resolve_contact(manifest, contact))

    out = title_block(f'{product} {version}: third-party notices',
                      'Build sandbox image. Generated from scan-build-sandbox/Dockerfile, third_party/sandbox_jars.json '
                      'and third_party/manifest.json.')
    out += wrap_lines('This image contains a Java runtime, two Java build tools and the libraries they bring, and the '
                      '.NET SDKs, from third parties. This file names each component, its version and licence, and reproduces the licence texts that do not '
                      'travel with the component. The tools run as separate programs; they are used under their own '
                      'licences.')
    out += [''] + wrap_lines(PRODUCT_LICENCE_NOTE)
    out += ['', f'Base image: {base}', '', 'Contents', '  1. Written offer for source code', '  2. Bundled tools',
            '  3. Third-party notes of the JDK', '  4. Java archives under EPL, CDDL, LGPL or GPL',
            '  5. Java archives whose metadata names a licence',
            "  6. Licences from the distribution's own licence file",
            '  7. Java archives WITHOUT licence information',
            '  8. Operating system packages', '  9. Standard licence texts']
    out += section('1. Written offer for source code')
    out += offer.rstrip('\n').split('\n')[2:]
    out += section('2. Bundled tools')
    for component, value, source in components:
        out += [RULE, f"{component['name']} {value}", RULE, f"Licence:  {component['licence']}", f"Home:     {component['url']}"]
        if source:
            out += wrap_keep('Source:   ' + source, '', '          ')
        out += [f"In image: {component['path']}", f"Kind:     {component['kind']}"]
        out += wrap_keep('Files:    ' + component['files'], '', '          ')
        out += [f"Licence text: {', '.join(t.removesuffix('.txt') for t in component['texts'])} (section 9)", '']
    out += wrap_keep(sandbox['windows_binaries_note']) + ['']
    out += section('3. Third-party notes of the JDK')
    out += wrap_lines(sandbox['jdk_legal_note']) + ['']
    out += [f'  /opt/java/openjdk/legal/{name}' for name in sandbox['jdk_legal_notes']]
    out += section('4. Java archives under EPL, CDDL, LGPL or GPL')
    out += wrap_lines('These archives are distributed under a copyleft or weak-copyleft licence (EPL, CDDL, LGPL, GPL), or under a dual licence '
                      'that includes one. Each is a separate file; the licence texts are in section 9.')
    for note in sandbox['jar_notes']:
        out += ['']
        for name, jar_version, path in note['jars']:
            out.append(f'{name} {jar_version}')
            out.append(f'    {path}')
        out += wrap_keep('Licence: ' + note['licence'], '    ', '    ')
        out += wrap_keep('Texts:   ' + ', '.join(t.removesuffix('.txt') for t in note['texts']) + ' (section 9)', '    ', '    ')
        out += wrap_keep(note['note'], '    ', '    ')
    out += section('5. Java archives whose metadata names a licence')
    out += wrap_keep(f"{len(named)} entries. The licence is the text Syft read from the archive (POM, manifest or licence file), "
                     "as the archive gives it; licences of the same family are written in several ways. Where an entry has a "
                     "\"Found in\" line, Syft read nothing and the licence was read by hand from the archive's own files (the "
                     "files are named) or, where the line says so, from the archive's published POM and source distribution. An entry can be an "
                     "archive nested in another (the jansi native libraries inside jansi-1.18.jar, reflectasm inside kryo-2.24.0.jar). "
                     "An entry under a BSD, MIT, ISC, Eclipse Distribution or W3C licence, which must be reproduced with the binary "
                     "together with its copyright notice, has a \"Texts\" line naming the text in section 9 (reproduced there even "
                     "where the archive carries it too).")
    out += ['']
    for row in named:
        out.append(jar_line(row))
        out += wrap_keep('Licence: ' + row['licence'], '      ', '      ')
        if row.get('licence_source'):
            out += wrap_keep('Found in: ' + row['licence_source'], '      ', '      ')
        out += texts_line(row)
    out += section("6. Licences from the distribution's own licence file")
    out += wrap_keep(f"{len(by_distribution)} entries. " + sandbox['distribution_licence_note'])
    for rule in rules.values():
        covered = [row for row in by_distribution if row['distribution_rule'] == rule['id']]
        if not covered:
            continue
        names = f"  (only: {', '.join(rule['names'])})" if rule['names'] else ''
        out += ['', RULE, f"Path prefix: {rule['prefix']}{names}", f"Licence:     {rule['licence']}",
                f"Files:       {', '.join(rule['files'])}"]
        out += wrap_keep('What it says: ' + rule['statement'], '', ' ' * 13)
        out += [f"{len(covered)} {'entry' if len(covered) == 1 else 'entries'}:", '']
        for row in covered:
            out.append(jar_line(row))
            out += wrap_keep(f"Licence: {rule['licence']}. Covered by: {rule['id']} (path prefix {rule['prefix']})", '      ', '      ')
            out += texts_line(row)
    out += ['', RULE, 'SHA-256 of the distribution files quoted above (as unpacked from the archives the Dockerfile verifies):']
    out += [f"  {digest}  {path}" for path, digest in sorted(distribution_files.items())]
    out += section('7. Java archives WITHOUT licence information')
    if unnamed:
        out += wrap_keep(f"{len(unnamed)} {'entry' if len(unnamed) == 1 else 'entries'}. " + sandbox['no_licence_note'])
    else:
        out += wrap_keep('No entries. Every Java archive of the image has a licence: one it names itself or one read by hand '
                         "from its published POM (section 5), or one the Gradle, Maven or JDK distribution states in its own "
                         'licence file (section 6).')
    out += ['']
    for row in unnamed:
        out.append(jar_line(row))
        rule = rules.get(row.get('distribution_rule'))
        if rule:
            out += wrap_keep(rule['statement'], '      ', '      ')
    out += section('8. Operating system packages')
    out += debian
    out += section('9. Standard licence texts')
    used = {name for c in sandbox['components'] for name in c['texts']} | {name for n in sandbox['jar_notes'] for name in n['texts']}
    used.update(name for names in jar_texts.values() for name in names)
    for name in sorted(used):
        out += [RULE, name.removesuffix('.txt'), RULE] + text_source_line(manifest, name) + ['', licence_text(root, name).rstrip('\n'), '']
    return clean('\n'.join(out)), offer, problems


# ---------------------------------------------------------------------------------------------------------------
# keycloak

KEYCLOAK_HOME = Path('opt') / 'keycloak'
KEYCLOAK_TEXTS = ('Apache-2.0.txt', 'EPL-2.0.txt', 'GPL-2.0.txt', 'LGPL-2.1.txt')
THEME_TEMPLATE = 'keycloak-theme/theme/secops/login/template.ftl'
#: The header tags of an RPM package that OS_PACKAGES.txt shows.
RPM_TAGS = {1000: 'name', 1001: 'version', 1002: 'release', 1014: 'licence', 1022: 'arch', 1044: 'source'}


def rpm_header(blob: bytes) -> dict[str, str]:
    """The RPM_TAGS of one package header in the RPM database: two counts, an index of 16-byte entries, the data."""
    entries, _ = struct.unpack('>II', blob[:8])
    data = 8 + 16 * entries
    out = {}
    for i in range(entries):
        tag, _, offset, _ = struct.unpack('>IIII', blob[8 + 16 * i:24 + 16 * i])
        if tag in RPM_TAGS:
            start = data + offset
            out[RPM_TAGS[tag]] = blob[start:blob.index(b'\0', start)].decode('utf-8', 'replace')
    return out


def rpm_packages(image: Path) -> list[dict[str, str]]:
    """The packages of the image's RPM database. It has no `rpm` program, so the SQLite file is read here."""
    database = sqlite3.connect(f"file:{image / 'var/lib/rpm/rpmdb.sqlite'}?immutable=1", uri=True)
    try:
        headers = [rpm_header(blob) for (blob,) in database.execute('SELECT blob FROM Packages')]
    finally:
        database.close()
    return sorted((h for h in headers if h.get('source')), key=lambda h: (h['name'], h['version'], h['release']))


def archive_licence(path: Path) -> tuple[str, list[str]]:
    """What a Java archive says about its licence (its manifest, else its Maven files) and the licence files in it."""
    with zipfile.ZipFile(path) as jar:
        names = jar.namelist()
        files = sorted(n for n in names if not n.endswith(('/', '.class')) and _LICENCE_FILE.match(n.rsplit('/', 1)[-1]))
        stated = ''
        if 'META-INF/MANIFEST.MF' in names:
            text = re.sub(r'\r?\n ', '', jar.read('META-INF/MANIFEST.MF').decode('utf-8', 'replace'))
            found = re.search(r'^Bundle-License: *(.+)$', text, re.M)
            stated = found.group(1).strip() if found else ''
        for name in names:
            if not stated and re.fullmatch(r'META-INF/maven/.+/pom\.xml', name):
                block = re.search(r'<licenses>(.*?)</licenses>', jar.read(name).decode('utf-8', 'replace'), re.S)
                stated = '; '.join(' '.join(n.split()) for n in re.findall(r'<name>(.*?)</name>', block.group(1), re.S)) if block else ''
    return stated, files


def render_keycloak(root: Path, image: Path, contact: str = ''):
    """({file name: text}, problems) for the product's Keycloak image, read from the server image at `image`."""
    manifest = load_manifest(root)
    problems = licence_text_problems(root, manifest)
    home = image / KEYCLOAK_HOME
    server = re.search(r'\d[\w.]*', read_text(home / 'version.txt')).group(0)
    product = f"{manifest['product']['name']} Keycloak image"
    version = product_version(root)

    archives = []
    for path in sorted(home.rglob('*.jar')):
        if 'quarkus' in path.relative_to(home).parts:  # lib/quarkus/: what `kc.sh build` writes, no third-party archive
            continue
        stated, files = archive_licence(path)
        archives.append([path.relative_to(home).as_posix(), stated or 'not stated in the archive', ', '.join(files) or '-'])
    packages = [[p['name'], f"{p['version']}-{p['release']}", p.get('arch', ''), p.get('licence', ''), p['source']]
                for p in rpm_packages(image)]
    problems += [f'no {what} found under {image}' for what, rows in (('Java archives', archives), ('operating system packages', packages))
                 if not rows]

    server_block = '\n'.join([
        f'Keycloak {server}', '    Licence:  Apache-2.0 (/opt/keycloak/LICENSE.txt)', '    Upstream: https://www.keycloak.org/',
        f'    Source:   https://github.com/keycloak/keycloak/tree/{server}', '    In image: /opt/keycloak'])
    archive_note = wrap_lines(
        f'Java archives of Keycloak: {len(archives)}, unmodified, listed in JAVA_ARCHIVES.txt with what each says about its licence. '
        'The LGPL is among them. A name there is <group>.<artifact>-<version>.jar; the source archive is published under the same '
        'three on Maven Central (https://repo.maven.apache.org/maven2/). Each archive is a separate file, so you can replace it '
        'and run "kc.sh build" again.')
    os_note = wrap_lines(
        f'Operating system packages and the Java runtime: {len(packages)}, unmodified, from Red Hat Universal Base Image 9, listed in '
        'OS_PACKAGES.txt with licence and source package; the GPL and LGPL are among them (OpenJDK: GPL-2.0 with the Classpath '
        'Exception, notices under /usr/lib/jvm/). The source packages are published at '
        'https://cdn-ubi.redhat.com/content/public/ubi/dist/ubi9/9/.')
    offer = offer_text(f'{product} {version}', 'Every component is a separate file in the image and can be replaced.',
                       [server_block, ''] + archive_note + [''] + os_note, resolve_contact(manifest, contact))

    out = title_block(f'{product} {version}: third-party notices', 'Read from the Keycloak image it is built on.')
    out += wrap_lines(f'This image is Keycloak {server} with one addition, the sign-in theme of {manifest["product"]["name"]} '
                      '(/opt/keycloak/providers/secops-keycloak-theme.jar), and a server build made with it. It is not an image of the '
                      'Keycloak project and is not endorsed by it. The components remain the property of their authors and are '
                      'used under their own licences.')
    out += [''] + wrap_lines(PRODUCT_LICENCE_NOTE)
    out += section('1. Keycloak, its Java archives and the operating system')
    out += server_block.split('\n') + [''] + archive_note + [''] + os_note

    out += section('2. In the sign-in theme')
    template = next(e for e in manifest['bundled_files'] if e['path'] == THEME_TEMPLATE)
    out += [RULE, f"{template['name']} {template['version']}", RULE]
    for label, key in (('Licence:   ', 'licence'), ('Copyright: ', 'copyright'), ('Home:      ', 'url')):
        out += wrap_keep(label + template[key], '', ' ' * 11)
    assets = {a['path']: a for a in manifest['frontend_assets']}
    for path, use in (('static/vendor/ibm-plex', 'The fonts of the pages.'),):
        asset = assets[path]
        out += ['', RULE, f"{asset['name']} {asset['version']}".strip(), RULE, f"Licence: {asset['licence']}", f"Home:    {asset['url']}", use]
        for name in asset['licence_files']:
            out += ['', f'[{name}]', read_text(root / path / name).rstrip('\n')]

    out += section('3. Written offer for source code')
    out += offer.rstrip('\n').split('\n')[2:]
    out += section('4. Standard licence texts')
    for name in KEYCLOAK_TEXTS:
        out += [RULE, name.removesuffix('.txt'), RULE] + text_source_line(manifest, name) + ['', licence_text(root, name).rstrip('\n'), '']

    def table(head, rows):
        return '\n'.join('\t'.join(row) for row in [head] + rows) + '\n'

    return {NOTICES_NAME: clean('\n'.join(out)), OFFER_NAME: offer,
            'JAVA_ARCHIVES.txt': table(['archive (under /opt/keycloak)', 'licence it states', 'licence files in it'], archives),
            'OS_PACKAGES.txt': table(['package', 'version', 'architecture', 'licence', 'source package'], packages)}, problems


# ---------------------------------------------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('image', choices=('app', 'runner', 'sandbox', 'keycloak'))
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--output-dir', type=Path)
    parser.add_argument('--contact', default='')
    parser.add_argument('--strict', action='store_true', help='fail on anything missing instead of warning')
    parser.add_argument('--include-other-installed', action='store_true')
    parser.add_argument('--check', action='store_true', help='runner, sandbox: fail when the checked-in files are stale')
    parser.add_argument('--image-root', type=Path, help='keycloak: where the root of the server image is mounted')
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if args.image == 'keycloak' and not (args.image_root and args.output_dir):
        parser.error('keycloak needs --image-root and --output-dir')

    if args.image == 'app':
        notices, offer, problems = render_app(root, args.contact, args.include_other_installed)
    elif args.image == 'runner':
        notices, offer, problems = render_runner(root, args.contact)
    elif args.image == 'sandbox':
        notices, offer, problems = render_sandbox(root, args.contact)
    else:
        files, problems = render_keycloak(root, args.image_root, args.contact)
    for problem in problems:
        print(f'third_party_notices: {problem}', file=sys.stderr)
    if problems and (args.strict or args.image != 'app'):
        return 1

    if args.image != 'app' and args.output_dir is None:
        args.output_dir = root / (RUNNER_OUTPUT if args.image == 'runner' else SANDBOX_OUTPUT)
    if args.output_dir is None:
        sys.stdout.write(notices)
        return 0
    if args.image != 'keycloak':
        files = {NOTICES_NAME: notices, OFFER_NAME: offer}
    if args.check:
        stale = [name for name, body in files.items()
                 if not (args.output_dir / name).is_file() or (args.output_dir / name).read_text(encoding='utf-8') != body]
        for name in stale:
            print(f'third_party_notices: {args.output_dir / name} is out of date; run scripts/third_party_notices.py {args.image}',
                  file=sys.stderr)
        return 1 if stale else 0
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        (args.output_dir / name).write_text(body, encoding='utf-8', newline='\n')
    return 0


if __name__ == '__main__':
    sys.exit(main())
