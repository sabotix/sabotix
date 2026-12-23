#!/usr/bin/env python
"""CPE-02-F4-F3: load NVD CVE data into an installation that does not take the intel feed.

The product-history signal of the CPE check (`cpe_product_history`) reads `n_nvd_product_cve`, which only the feed's
`nvd-cve` section and an NVD JSON 2.0 upload fill. An installation without the feed has no data for it. The same JSON
lines the feed's `nvd-cve` section carries (one CVE per line: `{"cve": {...}, "cna_packages": [...]}`, plain or gzipped;
`nvd-cve/nvd-cve.jsonl.gz` of a package the feed producer builds with its NVD option; the producer is not part of this repository) go through the writer the feed
uses (`nvd_cve_service.ingest_feed_file`): every CVE feeds the product map with the CNA's ecosystems, the CVEs in the
CPE check's scope also get their full record in `n_nvd_cve`. The rows are `feed:import:<label>`.

DRY RUN BY DEFAULT: everything is written and rolled back, and the counts say what an `--apply` would write.

    python scripts/import_nvd_cve.py --label nvd-2026-10-16 --as-of 2026-10-16 FILE [FILE ...]
    python scripts/import_nvd_cve.py --label nvd-2026-10-16 --as-of 2026-10-16 --apply FILE [FILE ...]
    python scripts/import_nvd_cve.py --label nvd-2026-10-16 --as-of 2026-10-16 --apply --full FILE ...

- `--as-of`: the date the file's NVD data is current as of (the section's `as_of`); the map shows it. Required, because
  the import date is not the data's date.
- `--full`: the files are a whole snapshot: afterwards the map drops the `feed:` rows of every other source (the CVEs
  NVD no longer ties to an application product), as a snapshot's apply does. Without it the import only adds and
  updates (a delta). Never use it with a part of NVD.
- `--actor-email`: the audit row names this dashboard user instead of the system actor.

Do not run it during the nightly chain's window (it holds the map's writer lock for the whole run). All files are
one transaction: a file that cannot be read, or has no readable line, writes nothing. Re-running the same
files is idempotent (the rows are replaced per CVE, and a stored newer record is not taken back). The CPE check sweep is
not run here; the nightly chain runs it (or run it by hand). A file of NVD JSON 2.0 (a year file) is not this format:
load it on the Advisory tab. Pointed at a live database this is a separately authorized operation; it sets
SKIP_MIGRATIONS=1 so a run never migrates, and needs migration 226.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

JOB_NAME = 'nvd_cve_import'


def _actor(session, email):
    from utils.audit import human_actor, system_actor
    if not email:
        return system_actor(JOB_NAME)
    from models import User
    user = session.query(User).filter(User.email == email).first()
    if user is None:
        raise SystemExit(f'no dashboard user with the e-mail {email!r}')
    return human_actor(user)


def _as_of(text):
    """A date or an RFC 3339 time, as a naive UTC datetime; not in the future."""
    try:
        value = datetime.fromisoformat(text.strip().replace('Z', '+00:00'))
    except ValueError:
        raise argparse.ArgumentTypeError(f'{text!r} is not a date (2026-10-16) or a time (2026-10-16T04:00:00Z)') from None
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    if value > datetime.now(timezone.utc).replace(tzinfo=None):
        raise argparse.ArgumentTypeError(f'{text!r} is in the future')
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('files', nargs='+', help='JSONL or JSONL.gz files of the nvd-cve section')
    parser.add_argument('--label', required=True, help='the import label (source feed:import:<label>)')
    parser.add_argument('--as-of', required=True, type=_as_of, dest='as_of',
                        help='the date the NVD data is current as of')
    parser.add_argument('--apply', action='store_true', help='commit; without it nothing is written')
    parser.add_argument('--full', action='store_true',
                        help='the files are a whole snapshot: drop the map rows of every other feed source')
    parser.add_argument('--actor-email', help='the dashboard user the audit row names')
    args = parser.parse_args(argv)

    os.environ.setdefault('SKIP_MIGRATIONS', '1')
    os.environ.setdefault('DISABLE_SCHEDULER', '1')
    from app import create_app
    from models import db
    from services import nvd_cve_service as nvd

    app = create_app()
    with app.app_context():
        try:
            nvd.import_source(args.label)
        except ValueError as exc:
            parser.error(str(exc))
        actor = _actor(db.session, args.actor_email)      # also in a dry run: a wrong e-mail fails early
        try:
            summary = nvd.import_feed_files(db.engine, args.files, label=args.label, as_of=args.as_of,
                                            full=args.full, dry_run=not args.apply, actor=actor)
        except nvd.NvdFeedError as exc:
            print(f'Not imported: {exc}', file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=2, sort_keys=True))
        if not args.apply:
            print('Dry run: nothing was written. Re-run with --apply to import.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
