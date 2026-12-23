#!/usr/bin/env python3
"""Refresh the open-licensed Semgrep rules bundled with the scan-runner image (AIR-08).

Only rule sets whose license lets us redistribute them without obligations beyond carrying the license text (MIT)
are bundled. The licensed ones (GitLab sast-rules rules/lgpl, Trail of Bits, the Semgrep Registry) are not: see
docs/semgrep-rules.md for where an installation downloads them and how it mounts them.

Run from the repository root, with network access:

    python scan-runner/update-bundled-rules.py

For each set in SETS it downloads the pinned commit's tarball, refuses it unless its sha256 is the pinned one, and
writes scan-runner/rules/bundled/<set>/ afresh:
- the rule files under the included paths, at their original relative paths (a rule's id follows its path, so a
  finding keeps its identity across refreshes that do not move the file). Test fixtures are left out: the `.test.yaml`
  files and every non-YAML file next to a rule;
- LICENSE, byte for byte from the repository, and SOURCE (repository, commit, paths, license, notes);
then scan-runner/rules/bundled/NOTICE and scan-runner/rules/bundled-rules.json, the one manifest the Dockerfile and
the application read. To move a set to a newer commit, change its `commit` and `sha256` here and run it again; the
diff shows every rule that changed.
"""
import hashlib
import io
import json
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
BUNDLED = HERE / 'rules' / 'bundled'
MANIFEST = HERE / 'rules' / 'bundled-rules.json'
#: Where the image carries the rules; the application passes this path to Semgrep.
IMAGE_PATH = '/opt/scan-runner/rules/bundled'
ALLOWED_LICENSES = {'MIT'}

SETS = (
    {
        'name': 'elttam',
        'repository': 'https://github.com/elttam/semgrep-rules',
        'commit': '244268562cc92d33f54b8a60a187df5520f91b26',
        'sha256': '4a1c064f24391ec8423e53b9d423c5ba2cdedd5b481a0c73237ca32d6cd9d748',
        'include': ['rules/'],
        'license': 'MIT',
        'notes': ["Only rules/ (the repository's vulnerability rules). rules-audit/ is left out: by its README it "
                  "enumerates entry points to augment manual review, which would read as findings.",
                  "The repository's LICENSE is MIT with the copyright line 'Copyright (c) 2020 Semgrep', the MIT "
                  "template as copied into it; the grant is MIT. It is carried here unchanged."],
        # Measured with semgrep 1.178.0 (the runner pins 1.177.0), 2026-09-30: `semgrep scan --strict` on an empty
        # directory, and a scan of the repository's own test fixtures.
        'exclude_files': {
            'rules/generic/jsp-likely-xss.yaml':
                'a join-mode rule; Semgrep crashes on it (AttributeError in join_rule.py) and the whole scan fails',
        },
        'exclude_rules': {
            'UnsafeHttpInvokerServiceExporter-extends':
                "its Java pattern does not parse (Stdlib.Parsing.Parse_error); the file's other two rules are kept",
        },
    },
    {
        'name': '0xdea',
        'repository': 'https://github.com/0xdea/semgrep-rules',
        'commit': 'dae50da6e6e629750f1daec73a01ef9206a372ab',
        'sha256': '2fe6c11b0c9b031d9e601d6a9966e28c5b15ba3bf246cb06e2c48c653e2d8b34',
        'include': ['rules/'],
        'license': 'MIT',
        'notes': ['C/C++ rules for vulnerability research (memory safety, integer handling, format strings).'],
    },
)


def _is_rule_file(relative: str) -> bool:
    name = relative.rsplit('/', 1)[-1]
    return name.endswith(('.yaml', '.yml')) and not name.endswith(('.test.yaml', '.test.yml'))


def _download(spec) -> bytes:
    owner_repo = spec['repository'].removeprefix('https://github.com/')
    url = f"https://codeload.github.com/{owner_repo}/tar.gz/{spec['commit']}"
    with urllib.request.urlopen(url, timeout=120) as response:      # noqa: S310 (a fixed https URL)
        data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != spec['sha256']:
        raise SystemExit(f"{spec['name']}: the tarball's sha256 is {digest}, not the pinned {spec['sha256']}")
    return data


def _without_rules(data: bytes, excluded: dict):
    """The file without the excluded rules, or None when it has none of them (then it is copied byte for byte)."""
    document = yaml.safe_load(data.decode('utf-8')) or {}
    rules = document.get('rules') or []
    kept = [rule for rule in rules if rule.get('id') not in excluded]
    if len(kept) == len(rules):
        return None
    document['rules'] = kept
    return yaml.safe_dump(document, sort_keys=False, allow_unicode=True, width=120).encode('utf-8')


def _rules_in(path: Path):
    """(rule count, languages) of one rule file."""
    document = yaml.safe_load(path.read_text(encoding='utf-8')) or {}
    rules = document.get('rules') or []
    languages = {language for rule in rules for language in (rule.get('languages') or [])}
    return len(rules), languages


def refresh(spec) -> dict:
    if spec['license'] not in ALLOWED_LICENSES:
        raise SystemExit(f"{spec['name']}: {spec['license']} is not a license we bundle ({sorted(ALLOWED_LICENSES)})")
    target = BUNDLED / spec['name']
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)
    files, modified = [], []
    exclude_files = spec.get('exclude_files', {})
    exclude_rules = spec.get('exclude_rules', {})
    with tarfile.open(fileobj=io.BytesIO(_download(spec)), mode='r:gz') as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            relative = member.name.split('/', 1)[1]           # drop the <repo>-<commit>/ top directory
            if relative == 'LICENSE':
                (target / 'LICENSE').write_bytes(archive.extractfile(member).read())
            elif (any(relative.startswith(prefix) for prefix in spec['include']) and _is_rule_file(relative)
                  and relative not in exclude_files):
                destination = target / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                data = archive.extractfile(member).read()
                kept = _without_rules(data, exclude_rules)
                if kept is not None:
                    data = kept
                    modified.append(relative)
                destination.write_bytes(data)
                files.append(relative)
    if not (target / 'LICENSE').exists():
        raise SystemExit(f"{spec['name']}: the repository has no LICENSE file at its root")
    rules, languages = 0, set()
    for relative in files:
        count, langs = _rules_in(target / relative)
        rules += count
        languages |= langs
    (target / 'SOURCE').write_text('\n'.join([
        f"Repository: {spec['repository']}",
        f"Commit: {spec['commit']}",
        f"Tarball sha256: {spec['sha256']}",
        f"Included: {', '.join(spec['include'])} (rule files only; test fixtures left out)",
        f"License: {spec['license']} (LICENSE, unchanged)",
        *[f'Note: {note}' for note in spec['notes']],
        *[f'Excluded file: {path}: {reason}' for path, reason in exclude_files.items()],
        *[f'Excluded rule: {rule}: {reason}' for rule, reason in exclude_rules.items()],
        *[f'Modified from upstream: {path} (the excluded rules removed, the others unchanged in content)'
          for path in modified],
        '',
    ]), encoding='utf-8')
    return {'name': spec['name'], 'repository': spec['repository'], 'commit': spec['commit'],
            'sha256': spec['sha256'], 'include': spec['include'], 'license': spec['license'],
            'files': len(files), 'rules': rules, 'languages': sorted(languages),
            'excluded_files': sorted(exclude_files), 'excluded_rules': sorted(exclude_rules)}


def _content_version() -> str:
    """A short digest of every bundled file: the same rules give the same version, whatever the day."""
    digest = hashlib.sha256()
    for path in sorted(p for p in BUNDLED.rglob('*') if p.is_file() and p.name != 'NOTICE'):
        digest.update(str(path.relative_to(BUNDLED)).encode() + b'\0' + path.read_bytes() + b'\0')
    return digest.hexdigest()[:12]


def main():
    BUNDLED.mkdir(parents=True, exist_ok=True)
    known = {spec['name'] for spec in SETS}
    for stale in [p for p in BUNDLED.iterdir() if p.is_dir() and p.name not in known]:
        shutil.rmtree(stale)
    sets = [refresh(spec) for spec in SETS]
    (BUNDLED / 'NOTICE').write_text('\n'.join([
        'Open-licensed Semgrep rules bundled with the Sabotix scan-runner image.',
        'Each directory holds one upstream rule set, its LICENSE (unchanged) and a SOURCE file naming the',
        'repository and the commit it was taken from. See docs/semgrep-rules.md.',
        '',
        *[f"{s['name']}: {s['repository']} @ {s['commit']} ({s['license']})" for s in sets],
        '',
    ]), encoding='utf-8')
    manifest = {
        'version': _content_version(),
        'path': IMAGE_PATH,
        'files': sum(s['files'] for s in sets),
        'rules': sum(s['rules'] for s in sets),
        'languages': sorted({language for s in sets for language in s['languages']}),
        'sets': sets,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(f"{manifest['files']} files, {manifest['rules']} rules, version {manifest['version']}", file=sys.stderr)


if __name__ == '__main__':
    main()
