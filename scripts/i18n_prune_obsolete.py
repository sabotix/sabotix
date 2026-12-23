#!/usr/bin/env python3
"""Drop obsolete (`#~`) entries of the Turkish catalogue whose (context, msgid) is active again.

    python scripts/i18n_prune_obsolete.py            # rewrite the catalogue when something is dropped
    python scripts/i18n_prune_obsolete.py --check    # report only; exit 1 when a duplicate exists

Why this exists: `pybabel update` carries the old catalogue's obsolete entries forward and only ever adds to them.
When a text leaves the source (a branch that is later reverted, a merge that re-adds it) it becomes `#~`; when it
comes back, Babel adds the active entry and leaves the `#~` block behind. GNU `msgfmt --check` then fails with
"duplicate message definition" (the obsolete entry and the active one share a context and msgid), and the count grows
with every such round trip. `scripts/i18n.sh update` runs this after `pybabel update`. Obsolete entries that do not
duplicate an active one are kept (a text that is gone for now keeps its translation).
"""
import argparse
import sys
from pathlib import Path

from babel.messages.pofile import read_po, write_po

ROOT = Path(__file__).resolve().parent.parent
PO = ROOT / 'translations' / 'tr' / 'LC_MESSAGES' / 'messages.po'


def _identity(message):
    """(context, msgid) the way msgfmt reads it: a plural entry is identified by its singular msgid."""
    msgid = message.id[0] if isinstance(message.id, (tuple, list)) else message.id
    return message.context, msgid


def duplicate_obsolete(catalog):
    """{key in catalog.obsolete: (context, msgid)} for every obsolete entry that an active entry duplicates."""
    active = {_identity(m) for m in catalog if m.id}
    return {key: _identity(m) for key, m in catalog.obsolete.items() if _identity(m) in active}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--check', action='store_true', help='report only; exit 1 when a duplicate exists')
    parser.add_argument('po', nargs='?', default=str(PO), help='catalogue to prune (default: the Turkish one)')
    args = parser.parse_args(argv)

    path = Path(args.po)
    with path.open('rb') as handle:
        catalog = read_po(handle, locale='tr')
    duplicates = duplicate_obsolete(catalog)
    if args.check:
        for context, msgid in duplicates.values():
            print(f'obsolete duplicate of an active entry: {context!r} {msgid[:80]!r}')
        return 1 if duplicates else 0
    if not duplicates:
        return 0
    for key in duplicates:
        del catalog.obsolete[key]
    with path.open('wb') as handle:
        write_po(handle, catalog, width=76)
    print(f'dropped {len(duplicates)} obsolete entries that an active entry duplicates', file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main())
