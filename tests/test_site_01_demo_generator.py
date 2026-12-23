"""SITE-01 part F: the generator of the public demo's reports (deploy/demo/generate.py).

The same date gives the same bytes, another date gives the same history moved; every report is read by the product's own
parser, complete, with one finding per item the plan put in it (nothing dropped, nothing merged); and nothing in the
files names a host or an address that is not an example or a public advisory source.
"""
import io
import json
import re
from datetime import date, timedelta

import pytest

from deploy.demo import catalog, company, generate
from services.parsers import get_parser

AS_OF = date(2026, 12, 23)
PLAN, FILES = generate.build(AS_OF)

PUBLIC_HOSTS = {'osv.dev', 'avd.aquasec.com', 'pypi.org', 'www.zaproxy.org', 'json.schemastore.org'}


def stream(upload):
    return upload['project'], upload['environment'], upload['scanner']


def test_the_same_date_gives_the_same_bytes():
    assert generate.build(AS_OF) == (PLAN, FILES)


def test_another_date_moves_the_history_and_changes_nothing_else():
    later = AS_OF + timedelta(days=41)
    plan, files = generate.build(later)
    assert plan['as_of'] == later.isoformat()
    assert plan['uploads'] == PLAN['uploads']
    assert set(files) == set(FILES)
    moved = 0
    for name, text in FILES.items():
        if files[name] != text:
            moved += 1
            old = sorted(set(re.findall(r'\d{4}-\d{2}-\d{2}(?=T02:00:00Z)', text)))
            new = sorted(set(re.findall(r'\d{4}-\d{2}-\d{2}(?=T02:00:00Z)', files[name])))
            assert [date.fromisoformat(d) + timedelta(days=41) for d in old] == [date.fromisoformat(d) for d in new]
    assert moved > len(FILES) / 2


@pytest.mark.parametrize('upload', PLAN['uploads'], ids=[u['file'] for u in PLAN['uploads']])
def test_every_report_is_read_complete_with_nothing_dropped(upload):
    parser = get_parser(upload['scan_type'], None)
    result = parser.parse_report(io.BytesIO(FILES[upload['file']].encode()), upload['file'])
    assert result.format_valid is True, result.diagnostics
    assert len(result.findings) == len(upload['items']), (upload['items'], [f.title for f in result.findings])
    if upload['items']:
        assert result.scan_complete is True, result.diagnostics
    identities = [(f.title, f.file_path, f.line, f.cve, f.component_name) for f in result.findings]
    assert len(set(identities)) == len(identities)
    for finding in result.findings:
        if finding.cve:
            known = [v for v in catalog.VULNERABILITIES.values() if v['cve'] == finding.cve]
            assert known and finding.severity == known[0]['severity'], finding.title


def test_the_history_covers_six_months_and_one_pipeline_stopped():
    by_stream = {}
    for upload in PLAN['uploads']:
        by_stream.setdefault(stream(upload), []).append(upload['days_ago'])
    assert set(company.STREAMS) <= set(by_stream)
    assert max(max(days) for days in by_stream.values()) >= 175
    for key, days in by_stream.items():
        assert days == sorted(days, reverse=True), key
        if key[0] == 'office-hr-portal':
            assert min(days) >= company.STOPPED_DAYS_AGO
        elif not key[0].startswith('trial-'):
            assert min(days) <= 3, key
    builds = [int(u['build_id']) for u in PLAN['uploads']]
    assert builds == sorted(builds) and len(set(builds)) == len(builds)


def test_the_stories_are_in_the_plan():
    seen = {}
    for upload in PLAN['uploads']:
        for item in upload['items']:
            seen.setdefault(item, set()).add(upload['project'])
    for item in ('react2shell', 'log4shell', 'spring4shell', 'sql-format-test', 'test-credential',
                 'licence-mysql-connector'):
        assert item in seen, item
    assert len(seen['lodash-template']) >= 4
    # Fixed and came back: present, then absent, then present again.
    came_back = [('jinja-attribute' in u['items']) for u in PLAN['uploads']
                 if stream(u) == ('warehouse-sorter', 'main', 'trivy')]
    changes = [now for before, now in zip(came_back, came_back[1:]) if before != now]
    assert False in changes and changes[-1] is True
    for project, scanner, item, days_ago, *_ in company.FALSE_POSITIVES:
        assert any(item in u['items'] for u in PLAN['uploads']
                   if (u['project'], u['scanner']) == (project, scanner) and u['days_ago'] >= days_ago), item
    for entry in company.RISK_ACCEPTANCES:
        assert any(entry['item'] in u['items'] for u in PLAN['uploads']
                   if (u['project'], u['scanner']) == (entry['project'], entry['scanner'])
                   and u['days_ago'] >= entry['requested']), entry['name']
        assert entry['approver'] != entry['requester']


def test_the_reports_name_only_example_and_public_hosts_and_carry_no_secret():
    for name, text in FILES.items():
        for host in re.findall(r'https?://([A-Za-z0-9.-]+)', text):
            assert host in PUBLIC_HOSTS or host.endswith('.example.com'), (name, host)
        for address in re.findall(r'[A-Za-z0-9._+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}', text):
            assert address.endswith('@example.com'), (name, address)
        if '.gitleaks.' in name:
            for finding in json.loads(text):
                assert finding['Secret'] == finding['Match'] == 'REDACTED'


def test_the_catalogue_is_complete_and_every_entry_has_its_source():
    for key, vuln in catalog.VULNERABILITIES.items():
        assert vuln['source'].startswith('https://osv.dev/vulnerability/'), key
        assert vuln['cve'].startswith('CVE-') and vuln['severity'] in generate.SLA_DAYS, key
        assert vuln['fixed'] != vuln['version'], key
    known = set(catalog.VULNERABILITIES) | set(catalog.CODE_RULES) | set(company.SECRETS) | set(company.ALERTS) \
        | set(company.LICENCES)
    for key, lives in company.STORIES.items():
        assert key in company.STREAMS
        assert {entry['item'] for entry in lives} <= known


def test_the_command_writes_the_files(tmp_path):
    generate.main(['--as-of', AS_OF.isoformat(), '--out', str(tmp_path), '--trial-projects', '0'])
    plan = json.loads((tmp_path / 'plan.json').read_text(encoding='utf-8'))
    assert plan['trial_projects'] == [] and plan['as_of'] == AS_OF.isoformat()
    assert {u['file'] for u in plan['uploads']} == {p.name for p in tmp_path.iterdir()} - {'plan.json'}
