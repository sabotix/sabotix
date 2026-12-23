#!/usr/bin/env python3
"""Make the image's site-packages say only what is true (PROD-02-F2-5). Run in the final stage of .docker/Dockerfile.

    prune_site_packages.py dedupe SITE_PACKAGES --reference BUILDER_SITE_PACKAGES
    prune_site_packages.py absent SITE_PACKAGES NAME [NAME ...]

``dedupe``: the final stage lays the builder's site-packages over the base image's own. The builder replaced the older
version of a package (poetry's dependencies came with the base) and removed its ``*.dist-info``; the base layer still
has it. The files on disk are the builder's, so the base's ``*.dist-info`` is stale metadata that scanners (Trivy,
Syft, Fortify) report as a second, wrong version. For every package that has more than one ``*.dist-info`` the one the
builder has stays and the others go. Nothing is guessed: a package with none or several of its directories in the
builder stops the build.

``absent``: fails when a distribution, or the import name it ships, is still in site-packages. It is the check after
``pip uninstall``: ``setuptools`` (with its ``pkg_resources``, ``_distutils_hack`` and the libraries vendored under
``setuptools/_vendor``) and ``wheel`` are build tools; nothing the application runs imports them.
"""
from __future__ import annotations

import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path


def normalize(name: str) -> str:
    return re.sub(r'[-_.]+', '-', name).lower()


def dist_infos(site: Path) -> dict[str, list[Path]]:
    groups: dict[str, list[Path]] = defaultdict(list)
    for path in sorted(site.glob('*.dist-info')):
        if path.is_dir():
            groups[normalize(path.name.removesuffix('.dist-info').rsplit('-', 1)[0])].append(path)
    return groups


def dedupe(site: Path, reference: Path) -> int:
    if not site.is_dir() or not reference.is_dir():
        print(f'prune_site_packages: {site} or {reference} is not a directory', file=sys.stderr)
        return 1
    kept = {path.name for path in reference.glob('*.dist-info')}
    problems, removed = [], []
    for name, paths in sorted(dist_infos(site).items()):
        if len(paths) < 2:
            continue
        keep = [p for p in paths if p.name in kept]
        if len(keep) != 1:
            problems.append(f"{name}: {len(paths)} directories ({', '.join(p.name for p in paths)}), "
                            f"{len(keep)} of them in the builder")
            continue
        for path in paths:
            if path not in keep:
                shutil.rmtree(path)
                removed.append(path.name)
    for line in problems:
        print(f'prune_site_packages: {line}', file=sys.stderr)
    for name in removed:
        print(f'prune_site_packages: removed stale {name}')
    left = {name: [p.name for p in paths] for name, paths in dist_infos(site).items() if len(paths) > 1}
    if left and not problems:
        problems.append(f'still duplicated: {left}')
    print(f'prune_site_packages: {len(removed)} stale dist-info removed')
    return 1 if problems else 0


def absent(site: Path, names: list[str]) -> int:
    wanted = {normalize(n) for n in names}
    problems = []
    for name, paths in dist_infos(site).items():
        if name in wanted:
            problems.append(f"{name}: {', '.join(p.name for p in paths)} is still installed")
    modules = {n.replace('-', '_') for n in wanted}
    if 'setuptools' in wanted:
        modules |= {'pkg_resources', '_distutils_hack'}
    for module in sorted(modules):
        if (site / module).exists() or (site / f'{module}.py').exists():
            problems.append(f'{module} is still in {site}')
    for path in sorted(site.glob('*.pth')):
        if 'distutils' in path.name or 'setuptools' in path.name:
            problems.append(f'{path.name} is still in {site}')
    for line in problems:
        print(f'prune_site_packages: {line}', file=sys.stderr)
    return 1 if problems else 0


def main(argv: list[str]) -> int:
    if len(argv) >= 4 and argv[0] == 'dedupe' and argv[2] == '--reference' and len(argv) == 4:
        return dedupe(Path(argv[1]), Path(argv[3]))
    if len(argv) >= 3 and argv[0] == 'absent':
        return absent(Path(argv[1]), argv[2:])
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
