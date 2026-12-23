"""Write the demo's scanner reports and the plan of uploads that loads them.

    python deploy/demo/generate.py --as-of 2026-12-23 --out /tmp/demo

Standard library only and deterministic: the same `--as-of` gives the same bytes, another date gives the same history
moved to that date (the random choices are seeded by the stream's name, never by the date or the clock).
"""
import argparse
import hashlib
import json
import random
import sys
from datetime import date, timedelta
from pathlib import Path

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from deploy.demo import catalog, company, reports  # noqa: E402

SEED = 'wobblewick-1'

#: The product's default remediation deadlines, in days (migration 011). The generator only uses them to keep most
#: open findings inside their deadline.
SLA_DAYS = {'Critical': 7, 'High': 30, 'Medium': 90, 'Low': 180}

#: The scan type the import takes for each scanner of company.STREAMS.
SCAN_TYPES = {
    'trivy': 'Trivy Scan', 'trivy-image': 'Trivy Scan', 'grype': 'Anchore Grype',
    'dependency-check': 'Dependency Check Scan', 'semgrep': 'Semgrep SARIF', 'gitleaks': 'Gitleaks Scan',
    'zap': 'ZAP Scan', 'cyclonedx': 'CycloneDX SBOM',
}
_EXTENSION = {'zap': 'xml', 'semgrep': 'sarif'}

PROJECT_ECOSYSTEM = {
    'parcel-api': 'maven', 'parcel-tracking-web': 'npm', 'parcel-label-service': 'maven', 'portal-web': 'npm',
    'portal-bff': 'npm', 'portal-notify': 'pypi', 'warehouse-api': 'maven', 'warehouse-scanner-app': 'npm',
    'warehouse-sorter': 'pypi', 'office-billing': 'maven', 'office-hr-portal': 'pypi', 'office-reports': 'pypi',
}
#: Secrets a stream always carries besides its stories.
_STREAM_SECRETS = {'parcel-label-service': ('label-key',), 'office-hr-portal': ('hr-cloud-key',)}
#: Findings the generator never picks by itself: a story decides where they appear.
_STORY_ONLY = frozenset({'react2shell', 'next-middleware', 'log4shell', 'log4j-incomplete', 'spring4shell',
                         'sql-format-test', 'log4shell-wrong-jar', 'snakeyaml-wrong-jar'})


def image_name(project):
    return f'registry.wobblewick.example.com/{project}:release'


def trial_projects(count):
    return [company.TRIAL_PROJECT_NAME.format(number=n) for n in range(1, count + 1)]


def _rng(*parts):
    digest = hashlib.sha256('|'.join((SEED,) + parts).encode()).hexdigest()
    return random.Random(int(digest, 16))


def upload_days(project, environment, scanner):
    """The "days ago" of the stream's uploads, oldest first. Each stream has its own days, so the company's numbers move
    on many days and not in steps; the latest upload is two or three days old."""
    rng = _rng('offset', project, environment, scanner)
    offset = rng.randrange(10)
    days = [d + offset for d in company.CADENCE[:-1]] + [company.CADENCE[-1] + rng.randrange(2)]
    if project == 'office-hr-portal':
        days = [d for d in days if d >= company.STOPPED_DAYS_AGO]
    return days


def _pool(project, scanner):
    """What the generator may add to a stream besides its stories."""
    ecosystem = PROJECT_ECOSYSTEM[project]
    if scanner in ('trivy', 'cyclonedx', 'dependency-check'):
        wanted = {ecosystem}
    elif scanner == 'grype':
        wanted = {'deb'}
    elif scanner == 'trivy-image':
        wanted = {'deb'}
    elif scanner == 'semgrep':
        return [k for k, r in catalog.CODE_RULES.items() if r['language'] == ecosystem and k not in _STORY_ONLY]
    elif scanner == 'zap':
        return list(company.ALERTS)
    else:
        return []
    return [k for k, v in catalog.VULNERABILITIES.items() if v['ecosystem'] in wanted and k not in _STORY_ONLY]


def _severity(item):
    if item in catalog.VULNERABILITIES:
        return catalog.VULNERABILITIES[item]['severity']
    if item in catalog.CODE_RULES:
        return {'error': 'High', 'warning': 'Medium', 'note': 'Low'}[catalog.CODE_RULES[item]['level']]
    if item in company.ALERTS:
        return {3: 'High', 2: 'Medium', 1: 'Low'}[company.ALERTS[item][2]]
    return 'High'


def stream_lives(project, environment, scanner):
    """Every finding's life in one stream: the stories first, then background chosen from the stream's name."""
    lives = list(company.STORIES.get((project, environment, scanner), ()))
    taken = {entry['item'] for entry in lives}
    rng = _rng('lives', project, environment, scanner)
    days = upload_days(project, environment, scanner)
    pool = [item for item in _pool(project, scanner) if item not in taken]
    rng.shuffle(pool)
    if project == 'office-hr-portal':
        pool = []  # the stopped pipeline tells its story with its own findings
    fixed_count, open_count = {'trivy': (4, 3), 'zap': (2, 2), 'semgrep': (1, 1)}.get(scanner, (2, 1))
    for item in pool[:fixed_count]:
        first = rng.choice([d for d in days if d >= 90] or days[:1])
        until = rng.randrange(8, max(9, first - 20))
        lives.append(company.life(item, first, until=until))
    for item in pool[fixed_count:fixed_count + open_count]:
        limit = SLA_DAYS[_severity(item)]
        inside = [d for d in days if d < limit] or [days[-1]]
        lives.append(company.life(item, rng.choice(inside)))
    for item in _STREAM_SECRETS.get(project, ()) if scanner == 'gitleaks' else ():
        lives.append(company.life(item, days[-1] if project != 'office-hr-portal' else days[1]))
    return lives


def present(lives, days_ago):
    """The items a scan `days_ago` days ago reports, sorted."""
    items = []
    for entry in lives:
        if days_ago > entry['first']:
            continue
        gone = entry['until'] is not None and days_ago <= entry['until']
        returned = entry['back'] is not None and days_ago <= entry['back']
        if not gone or returned:
            items.append(entry['item'])
    return sorted(items)


def render(project, environment, scanner, items, day):
    ecosystem = PROJECT_ECOSYSTEM[project]
    if scanner == 'trivy':
        return reports.trivy(project, ecosystem, items, day)
    if scanner == 'trivy-image':
        return reports.trivy(project, ecosystem, items, day, image=image_name(project))
    if scanner == 'grype':
        return reports.grype(project, items, day, image=image_name(project))
    if scanner == 'dependency-check':
        return reports.dependency_check(project, items, day)
    if scanner == 'semgrep':
        return reports.semgrep(items)
    if scanner == 'gitleaks':
        return reports.gitleaks(items, day)
    if scanner == 'zap':
        return reports.zap(project, items, day)
    if scanner == 'cyclonedx':
        return reports.cyclonedx(project, ecosystem, items, day)
    raise ValueError(f'unknown scanner {scanner!r}')


def _trial_streams(count):
    for name in trial_projects(count):
        lives = [company.life('lodash-template', 30), company.life('lodash-redos', 30)]
        yield (name, 'main', 'trivy'), lives, [2]


def build(as_of, trial_count=2):
    """(plan, {file name: report text})."""
    files, uploads = {}, []
    streams = [(key, stream_lives(*key), upload_days(*key)) for key in company.STREAMS]
    trial = list(_trial_streams(trial_count))
    for index, ((project, environment, scanner), lives, days) in enumerate(streams + trial):
        reported = False
        for days_ago in days:
            items = present(lives, days_ago)
            if not items and not reported:
                continue  # the stream's first upload is the first one with something in it
            reported = True
            day = as_of - timedelta(days=days_ago)
            if project in PROJECT_ECOSYSTEM:
                text = render(project, environment, scanner, items, day)
            else:
                text = reports.trivy(project, 'npm', items, day)
            name = f'{project}.{environment}.{scanner}.d{days_ago:03d}.{_EXTENSION.get(scanner, "json")}'
            files[name] = text
            uploads.append({
                'days_ago': days_ago, 'order': index, 'project': project, 'environment': environment,
                'scanner': scanner, 'scan_type': SCAN_TYPES[scanner], 'file': name, 'items': items,
            })
    uploads.sort(key=lambda u: (-u['days_ago'], u['order']))
    for number, upload in enumerate(uploads, 1):
        upload['build_id'] = str(1000 + number)
        upload['commit'] = hashlib.sha1(f"{upload['project']}|{upload['build_id']}".encode()).hexdigest()
        del upload['order']
    plan = {'version': 1, 'as_of': as_of.isoformat(), 'company': company.COMPANY,
            'trial_projects': trial_projects(trial_count), 'uploads': uploads}
    return plan, files


def write(out, as_of, trial_count=2):
    plan, files = build(as_of, trial_count)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding='utf-8')
    (out / 'plan.json').write_text(json.dumps(plan, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    return plan


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--out', required=True, help='directory the reports and plan.json are written to')
    parser.add_argument('--as-of', default=None, help='the day the history ends, YYYY-MM-DD (default: today)')
    parser.add_argument('--trial-projects', type=int, default=2)
    args = parser.parse_args(argv)
    as_of = date.fromisoformat(args.as_of) if args.as_of else date.today()
    plan = write(args.out, as_of, args.trial_projects)
    print(f"{len(plan['uploads'])} reports and plan.json written to {args.out} (as of {plan['as_of']})")


if __name__ == '__main__':
    main()
