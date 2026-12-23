"""Load every real parser sample into a LOCAL instance, for a person to browse (PARSE-04).

Reads `tests/fixtures/parsers/<parser>/real-*` (the folder, not a list, so every
parser's samples are included) and uploads each file through the v3 import API
of an app running on this machine. Layout: Product `parser-preview`, one Project
per parser (`preview-<parser>`), Environment `Preview`, one stream per file.
Then it counts what landed and writes the table to
internal review evidence PARSE-04.

LOCAL ONLY. Both the app URL and the database URL must name localhost; anything
else is refused before a connection is made. The database should be a fresh,
disposable one (not a dump): the script creates the Product, an admin `dev-id`
user for /auth/dev_login, SARIF catalog entries for the sample drivers and an
import-scope API token in it.

Usage (see the evidence file for the full walkthrough):

    DATABASE_URL=postgresql://USER:PASS@127.0.0.1:PORT/parser_preview \\
      FLASK_SECRET_KEY=local-preview poetry run flask --app app run --port 5055 --debug   # terminal 1
    poetry run python scripts/parser_preview.py --url http://127.0.0.1:5055 \\
      --database-url postgresql://USER:PASS@127.0.0.1:PORT/parser_preview               # terminal 2
    # browse http://127.0.0.1:5055/auth/dev_login
"""
import argparse
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, 'tests', 'fixtures', 'parsers')
DEFAULT_EVIDENCE = os.path.join(ROOT, 'plans', 'review-evidence', 'parse-04-preview-2026-09-29.md')

PRODUCT = 'parser-preview'
ENVIRONMENT = 'Preview'
SERVICE = 'preview'
MIN_FINDINGS = 5
LOCAL_HOSTS = frozenset({'localhost', '127.0.0.1', '::1'})
SEVERITIES = ('Critical', 'High', 'Medium', 'Low', 'Info')


class NotLocal(SystemExit):
    pass


def require_local(url, what):
    """Refuse anything but this machine: the preview never talks to a shared or production system."""
    host = urlparse(url).hostname if '://' in url else None
    if what == 'database':
        from sqlalchemy.engine import make_url
        try:
            host = make_url(url).host
        except Exception:
            host = None
    if host not in LOCAL_HOSTS:
        raise NotLocal(f'Refusing {what} URL {_redact(url)!r}: the parser preview runs against localhost only.')
    return url


def _redact(url):
    return re.sub(r'//([^:/@]+):[^@]*@', r'//\1:***@', url)


def project_name(parser):
    return 'preview-' + re.sub(r'[^a-z0-9]+', '-', parser.lower()).strip('-')


def real_samples():
    """(parser, filename, path) for every real sample, by folder."""
    out = []
    for parser in sorted(os.listdir(FIXTURES)):
        folder = os.path.join(FIXTURES, parser)
        if not os.path.isdir(folder):
            continue
        for name in sorted(os.listdir(folder)):
            if name.startswith('real-') and not name.endswith('.expected.json'):
                out.append((parser, name, os.path.join(folder, name)))
    return out


def build_app(database_url):
    os.environ['DATABASE_URL'] = database_url
    os.environ['DISABLE_SCHEDULER'] = '1'
    os.environ.setdefault('FLASK_SECRET_KEY', 'local-parser-preview')
    sys.path.insert(0, ROOT)
    from app import create_app
    return create_app()


def prepare(app, samples):
    """Product, admin user, SARIF drivers and an import token, in the local database. Returns the token."""
    from models import db, User
    from models.native import NativeProduct
    from services import scanner_catalog_service as catalog
    from services.api_token_service import generate_api_token
    from services.parsers.sarif import SARIFParser
    from services.whats_new import version_for_new_account

    with app.app_context():
        if not NativeProduct.query.filter_by(name=PRODUCT).first():
            db.session.add(NativeProduct(name=PRODUCT))
        user = db.session.get(User, 'dev-id')
        if user is None:
            user = User('dev-id', 'Dev User', 'dev@example.com')
            user.whats_new_dismissed_version = version_for_new_account()
        user.role = 'admin'          # /auth/dev_login signs in as dev-id and keeps this role
        db.session.merge(user)
        db.session.commit()

        # scan_type=SARIF reads the scanner from the file and refuses drivers
        # the catalog does not know; register each sample's driver.
        for parser, name, path in samples:
            if parser != 'SARIF':
                continue
            with open(path, 'rb') as fh:
                drivers = SARIFParser.driver_names(fh)
            for driver in drivers:
                try:
                    catalog.resolve_sarif_scanner(db.session, [driver])
                except catalog.CatalogError:
                    _tool, errors = catalog.create_entry(db.session, name=driver, parser_key='SARIF',
                                                         category='sast', sarif_drivers=[driver])
                    if errors:
                        print(f'  ! could not register SARIF driver {driver!r}: {errors}')
        db.session.commit()
        _token, raw = generate_api_token('parser-preview (local)', scopes='import', all_projects=True)
        return raw


def upload(base_url, token, parser, name, path):
    import requests
    with open(path, 'rb') as fh:
        response = requests.post(
            base_url.rstrip('/') + '/api/v3/import-scan/',
            headers={'Authorization': f'Token {token}'},
            data={'product_name': PRODUCT, 'project_name': project_name(parser), 'environment': ENVIRONMENT,
                  'scan_type': parser, 'test_title': name, 'service': SERVICE, 'close_old_findings': 'false'},
            files={'file': (name, fh)}, timeout=600)
    try:
        body = response.json()
    except ValueError:
        body = {'detail': response.text[:200]}
    return response.status_code, body


def count(app):
    """{parser project: {test title: Counter(severity)}} from the database."""
    from sqlalchemy import func
    from models import db
    from models.native import NativeEnvironment, NativeFinding, NativeProduct, NativeProject, NativeTest
    with app.app_context():
        rows = (db.session.query(NativeProject.name, NativeTest.title, NativeFinding.severity, func.count())
                .join(NativeTest, NativeFinding.test_id == NativeTest.id)
                .join(NativeEnvironment, NativeTest.environment_id == NativeEnvironment.id)
                .join(NativeProject, NativeEnvironment.product_id == NativeProject.id)
                .join(NativeProduct, NativeProject.prod_type_id == NativeProduct.id)
                .filter(NativeProduct.name == PRODUCT)
                .group_by(NativeProject.name, NativeTest.title, NativeFinding.severity).all())
    out = defaultdict(lambda: defaultdict(Counter))
    for project, title, severity, n in rows:
        out[project][title][severity] += n
    return out


def report(samples, uploads, counts, base_url, database_url, evidence):
    by_parser = defaultdict(list)
    for parser, name, _path in samples:
        by_parser[parser].append(name)
    lines, short = [], []
    header = f"| Parser | Project | Findings | {' | '.join(SEVERITIES)} | Samples (file: findings) |"
    lines += [header, '|' + '---|' * (4 + len(SEVERITIES))]
    print(f"\n{'Parser':24} {'Findings':>8}  " + '  '.join(f'{s[:4]:>4}' for s in SEVERITIES) + '  Samples')
    for parser in sorted(by_parser):
        project = project_name(parser)
        per_file = counts.get(project, {})
        total = Counter()
        for c in per_file.values():
            total.update(c)
        n = sum(total.values())
        files = ', '.join(f'{name}: {sum(per_file.get(name, Counter()).values())}' for name in by_parser[parser])
        failed = [f'{name} (HTTP {uploads[(parser, name)][0]})' for name in by_parser[parser]
                  if uploads[(parser, name)][0] not in (200, 201)]
        flag = '' if n >= MIN_FINDINGS else ' **UNDER 5**'
        if n < MIN_FINDINGS:
            short.append(parser)
        if failed:
            files += ' — upload failed: ' + ', '.join(failed)
        lines.append(f"| {parser}{flag} | `{project}` | {n} | " + ' | '.join(str(total[s]) for s in SEVERITIES)
                     + f" | {files} |")
        colour = '' if n >= MIN_FINDINGS else '\033[31m'
        reset = '\033[0m' if colour else ''
        print(f"{colour}{parser:24} {n:>8}  " + '  '.join(f'{total[s]:>4}' for s in SEVERITIES)
              + f"  {files}{reset}")
    summary = (f"{len(by_parser)} parsers, {len(samples)} sample files, "
               f"{sum(sum(sum(c.values()) for c in f.values()) for f in counts.values())} findings")
    print('\n' + summary + ('; under 5 findings: ' + ', '.join(short) if short else '; every parser has 5 or more.'))

    os.makedirs(os.path.dirname(evidence), exist_ok=True)
    now = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    with open(evidence, 'w', encoding='utf-8') as fh:
        fh.write(f'''# PARSE-04 — local parser preview

Generated {now} by `scripts/parser_preview.py` against a local instance ({base_url}, database
`{_redact(database_url)}`, fresh, no dump). Every file is a real third-party sample from
`tests/fixtures/parsers/*/real-*` (sources and licences: `tests/fixtures/parsers/THIRD_PARTY.md`),
imported through `POST /api/v3/import-scan/` into Product `{PRODUCT}`, one Project per parser, Environment
`{ENVIRONMENT}`, one stream per file. Counts are read back from the database.

{summary}{'; **under 5 findings: ' + ', '.join(short) + '**' if short else '; every parser has 5 or more.'}

''' + '\n'.join(lines) + f'''

## Browsing it

1. Start the app on the preview database (debug mode enables the local login):
   `DATABASE_URL=<the database URL above> FLASK_SECRET_KEY=local-preview poetry run flask --app app run --port 5055 --debug`
2. Open {base_url}/auth/dev_login — it signs in as `dev-id`, which the script made an admin.
3. The Product `{PRODUCT}` lists one Project per parser; open a Project for its findings, then any finding for its
   detail page.
''')
    print(f'Written {os.path.relpath(evidence, ROOT)}')
    return short


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--url', default='http://127.0.0.1:5055', help='the local app (localhost only)')
    parser.add_argument('--database-url', default=os.environ.get('PREVIEW_DATABASE_URL'),
                        help='the local preview database (localhost only); or PREVIEW_DATABASE_URL')
    parser.add_argument('--evidence', default=DEFAULT_EVIDENCE)
    args = parser.parse_args(argv)
    if not args.database_url:
        parser.error('--database-url (or PREVIEW_DATABASE_URL) is required')
    require_local(args.url, 'app')
    require_local(args.database_url, 'database')

    samples = real_samples()
    app = build_app(args.database_url)
    token = prepare(app, samples)
    uploads = {}
    for parser_key, name, path in samples:
        status, body = upload(args.url, token, parser_key, name, path)
        uploads[(parser_key, name)] = (status, body)
        stats = body.get('statistics') or {}
        note = body.get('scan_status') or body.get('detail') or body.get('error') or ''
        print(f'  {status} {parser_key} / {name}: new={stats.get("new", "-")} {note}'[:200])
    short = report(samples, uploads, count(app), args.url, args.database_url, args.evidence)
    return 1 if short or any(s not in (200, 201) for s, _ in uploads.values()) else 0


if __name__ == '__main__':
    sys.exit(main())
