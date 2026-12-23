#!/usr/bin/env python
"""FEED-ENRICH-01 part 3: load advisory enrichment rows into an installation that does not take the intel feed.

The same JSON lines the feed's `advisory-enrichment` section carries (the feed producer's
`advisory-enrichment.jsonl.gz`, the reviewed `enrichment/<date>/<kind>.jsonl` of its LLM enrichment step; the producer is not part of this repository),
plain or gzipped, go through the same writer the feed uses (`advisory_enrichment_service.apply_rows`) as
`import:<label>`. A row a model derived and no person reviewed is skipped and counted, as in the feed.

DRY RUN BY DEFAULT: the rows are written and rolled back, and the counts say what an `--apply` would write.

    python scripts/import_advisory_enrichment.py --label fe01-2026-10-21 FILE [FILE ...]
    python scripts/import_advisory_enrichment.py --label fe01-2026-10-21 --apply FILE [FILE ...]
    python scripts/import_advisory_enrichment.py --label fe01-2026-10-21 --apply --replace FILE ...
    python scripts/import_advisory_enrichment.py --label ... --apply --recompute-verdicts FILE ...

- `--replace`: afterwards delete the rows of this label the import did not write (a corrected batch replaces its
  predecessor). Without it the import only adds and updates.
- `--recompute-verdicts`: after the commit, judge the name verdicts of the open findings of the imported CVEs and
  advisories again, instead of waiting for the nightly sweep. The content check's holds read the rows at once.
- `--actor-email`: the audit row names this dashboard user instead of the system actor.

Re-running the same files is idempotent (each row is keyed by its fact). Pointed at a live database this is a
separately authorized operation; it sets SKIP_MIGRATIONS=1 so a run never migrates, and needs migration 232.
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

JOB_NAME = 'advisory_enrichment_import'


def _finding_ids(session, keys):
    """The open findings whose CVE or advisory id is among `keys`."""
    from sqlalchemy import func, or_
    from models.native import NativeFinding
    from services.findings_service import FindingsService
    keys = sorted({key.upper() for key in keys})
    ids = set()
    for start in range(0, len(keys), 1000):
        chunk = keys[start:start + 1000]
        ids.update(fid for (fid,) in session.query(NativeFinding.id).filter(
            FindingsService._robust_active_filter(),
            or_(func.upper(func.trim(NativeFinding.cve)).in_(chunk), func.upper(NativeFinding.advisory_id).in_(chunk),
                func.upper(NativeFinding.resolved_cve).in_(chunk))))
    return sorted(ids)


def _actor(session, email):
    from utils.audit import human_actor, system_actor
    if not email:
        return system_actor(JOB_NAME)
    from models import User
    user = session.query(User).filter(User.email == email).first()
    if user is None:
        raise SystemExit(f'no dashboard user with the e-mail {email!r}')
    return human_actor(user)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('files', nargs='+', help='JSONL or JSONL.gz files of enrichment rows')
    parser.add_argument('--label', required=True, help='the import label (origin import:<label>)')
    parser.add_argument('--apply', action='store_true', help='commit; without it nothing is written')
    parser.add_argument('--replace', action='store_true', help="delete this label's rows the import did not write")
    parser.add_argument('--recompute-verdicts', action='store_true',
                        help='judge the name verdicts of the affected open findings again after the commit')
    parser.add_argument('--actor-email', help='the dashboard user the audit row names')
    args = parser.parse_args(argv)
    if args.recompute_verdicts and not args.apply:
        parser.error('--recompute-verdicts needs --apply')

    os.environ.setdefault('SKIP_MIGRATIONS', '1')
    os.environ.setdefault('DISABLE_SCHEDULER', '1')
    from app import create_app
    from models import db
    from services import advisory_enrichment_service as enrichment

    app = create_app()
    with app.app_context():
        session = db.session
        try:
            enrichment.import_origin(args.label)
        except ValueError as exc:
            parser.error(str(exc))
        actor = _actor(session, args.actor_email) if args.apply else None
        try:
            counts = enrichment.import_files(session, args.files, label=args.label, replace=args.replace,
                                             dry_run=not args.apply)
        except enrichment.EnrichmentFileError as exc:
            print(f'Not imported: {exc}', file=sys.stderr)
            return 2
        keys = counts.pop('keys')
        summary = {key: counts[key] for key in ('origin', 'dry_run', 'lines', 'written', 'skipped', 'dropped', 'kinds')}
        summary['cve_or_advisory_ids'] = len(keys)
        if args.apply:
            from utils.audit import log_action
            log_action('advisory_enrichment_imported', target_type='advisory_enrichment', target_id=counts['origin'],
                       detail=json.dumps(summary, sort_keys=True), actor=actor)
            if args.recompute_verdicts:
                from services.advisory_verdict_service import recompute_advisory_verdicts
                ids = _finding_ids(session, keys)
                summary['verdicts'] = recompute_advisory_verdicts(session, finding_ids=ids) if ids else {'total': 0}
        print(json.dumps(summary, indent=2, sort_keys=True))
        if not args.apply:
            print('Dry run: nothing was written. Re-run with --apply to import.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
