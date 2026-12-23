#!/usr/bin/env python3
"""K8S-1 A1: copy the part of the feed producer package `intel_feed` (not part of this repository) the scanner data updater runs into the scan runner's build context.

    python scan-runner/update-vendored-intel-feed.py           # copy
    python scan-runner/update-vendored-intel-feed.py --check   # exit 1 when the copy differs (what the test checks)

The runner image is built from `scan-runner/` alone (no file outside it reaches the build), and
`runner.py scanner-data-update` runs the producer's `export_scanner_db.py` and verifies manifests with its `sign`
module. Those files are therefore copied, unchanged, to `scan-runner/vendor/scripts/intel_feed/`; the Dockerfile copies
that directory to `/opt/scan-runner/vendor/`. `tests/test_k8s_1_scanner_data_update.py` fails when the copy is not
byte for byte the repository's file, and when a copied module imports a module of the package that is not copied.
Run this script after changing one of FILES and commit both.
"""
import argparse
import filecmp
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / 'scripts' / 'intel_feed'
TARGET = ROOT / 'scan-runner' / 'vendor' / 'scripts' / 'intel_feed'
#: What the updater needs: the export tool, the signature check it and the updater use, and what both import.
FILES = ('__init__.py', 'common.py', 'export_scanner_db.py', 'sign.py')


def differences():
    """Sentences, one per file that is missing, changed or extra in the copy; [] when it is up to date."""
    problems = []
    for name in FILES:
        source, copy = SOURCE / name, TARGET / name
        if not copy.is_file():
            problems.append(f'{copy.relative_to(ROOT)} is missing')
        elif not filecmp.cmp(source, copy, shallow=False):
            problems.append(f'{copy.relative_to(ROOT)} differs from {source.relative_to(ROOT)}')
    if TARGET.is_dir():
        extra = sorted(path.name for path in TARGET.iterdir() if path.name not in FILES and path.name != '__pycache__')
        problems.extend(f'{(TARGET / name).relative_to(ROOT)} is not one of the copied files' for name in extra)
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--check', action='store_true', help='only report differences (exit 1 when there are any)')
    args = parser.parse_args(argv)
    if args.check:
        problems = differences()
        for problem in problems:
            print(problem, file=sys.stderr)
        return 1 if problems else 0
    TARGET.mkdir(parents=True, exist_ok=True)
    for path in TARGET.iterdir():
        if path.name not in FILES:
            if path.is_dir():
                shutil.rmtree(path)
            else:
                path.unlink()
    for name in FILES:
        shutil.copyfile(SOURCE / name, TARGET / name)
    print(f'copied {", ".join(FILES)} to {TARGET.relative_to(ROOT)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
