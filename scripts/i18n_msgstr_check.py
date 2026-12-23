"""Compare the Turkish catalogue with a git ref: keys unchanged, placeholders and tags equal.

Usage:
  python -I scripts/i18n_msgstr_check.py [--base HEAD] [--po translations/tr/LC_MESSAGES/messages.po]
  python -I scripts/i18n_msgstr_check.py --list templates/base.html [--lines 1-400]
Exit 1 on any error. Lock hits (old msgstr found in tests/ or userdocs/content/tr/) are reported, not errors.
"""
import argparse, io, re, subprocess, sys, pathlib
from babel.messages.pofile import read_po

PH = re.compile(r'%\([^)]+\)[sdifr]|%[sdifr%]|\{[^{}]*\}')
TAG = re.compile(r'<[^<>]+>')
FLAGS = ('başarıyla', 'Lütfen', 'tarafından', 'mektedir', 'maktadır', '!', 'sahip olma', 'ihtiyacınız')

def load(data):
    cat = read_po(io.BytesIO(data), locale='tr')
    return {(m.context, m.id): m for m in cat if m.id}, cat

def strs(m):
    return list(m.string) if isinstance(m.string, tuple) else [m.string]

def ident(m):
    return m.id[0] if isinstance(m.id, tuple) else m.id

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--base', default='HEAD')
    ap.add_argument('--po', default='translations/tr/LC_MESSAGES/messages.po')
    ap.add_argument('--base-po', metavar='FILE', help='compare with this .po file instead of a git ref')
    ap.add_argument('--list', metavar='PREFIX', help='print entries whose #: location starts with PREFIX')
    ap.add_argument('--lines', metavar='A-B', help='with --list: only #: line numbers in A..B')
    a = ap.parse_args()
    work, cat = load(pathlib.Path(a.po).read_bytes())
    if a.list:
        lo, hi = (int(x) for x in a.lines.split('-')) if a.lines else (0, 10**9)
        n = 0
        for (ctx, _), m in work.items():
            if any(f.startswith(a.list) and lo <= ln <= hi for f, ln in m.locations):
                n += 1
                c = f' [ctx={ctx}]' if ctx else ''
                print(f'{m.locations[0][0]}:{m.locations[0][1]}{c}\n  EN: {ident(m)}\n  TR: {strs(m)[0]}')
        print(f'-- {n} entries', file=sys.stderr)
        return 0
    if a.base_po:
        base_bytes = pathlib.Path(a.base_po).read_bytes()
    else:
        base_bytes = subprocess.run(['git', 'show', f'{a.base}:{a.po}'], capture_output=True, check=True).stdout
    base, _ = load(base_bytes)
    errors, changed, locks = [], [], []
    if set(base) != set(work):
        errors.append(f'key set differs from {a.base}: +{len(set(work)-set(base))} -{len(set(base)-set(work))}')
    if 'nplurals=1' not in (cat.plural_forms or ''):
        errors.append('plural_forms header changed')
    for key, m in work.items():
        b = base.get(key)
        if b is None or strs(b) == strs(m):
            continue
        changed.append(key)
        if m.fuzzy:
            errors.append(f'fuzzy: {ident(m)[:80]!r}')
        for s in strs(m):
            if not s:
                errors.append(f'empty msgstr: {ident(m)[:80]!r}')
                continue
            src = ident(m)
            if sorted(PH.findall(src)) != sorted(PH.findall(s)):
                errors.append(f'placeholders differ: {src[:70]!r} -> {s[:70]!r}')
            if sorted(TAG.findall(src)) != sorted(TAG.findall(s)):
                errors.append(f'tags differ: {src[:70]!r} -> {s[:70]!r}')
            if (src[-1:] in ':…') != (s[-1:] in ':…'):
                errors.append(f'trailing punctuation class differs: {src[:70]!r} -> {s[:70]!r}')
            if src[:1] == ' ' and s[:1] != ' ' or src[-1:] == ' ' and s[-1:] != ' ':
                errors.append(f'edge whitespace differs: {src[:70]!r}')
            hits = [f for f in FLAGS if f in s]
            if hits:
                print(f'style flag {hits}: {s[:90]!r}')
        if isinstance(m.string, tuple) and len(m.string) != 1:
            errors.append(f'plural entry must have one msgstr: {ident(m)[:70]!r}')
        for old in strs(b):
            if len(old) < 6:
                continue
            r = subprocess.run(['grep', '-rlF', '--', old, 'tests', 'userdocs/content/tr', 'userdocs/tools'],
                               capture_output=True, text=True)
            if r.stdout:
                locks.append((old, r.stdout.split()))
    print(f'changed: {len(changed)}  errors: {len(errors)}  locks: {len(locks)}')
    for e in errors:
        print('ERROR', e)
    for old, files in locks:
        print('LOCK', repr(old[:80]), '->', ', '.join(files))
    return 1 if errors else 0

if __name__ == '__main__':
    sys.exit(main())
