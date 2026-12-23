"""DAST-03 part 1: the evidence that a scan visited a URL, and which target Project each visited URL speaks for.

The import that closes on it is part 2. Here, without a database:

- one normaliser on both sides (review note 1): a finding's URL and a visited URL meet as `url_parts` keys;
- GitLab DAST's `scan.scanned_resources` becomes `visited_urls`; a `visited_urls` file (ZAP's `export` job) is read;
- evidence counts only from a report that may close (review note 5), and past the cap it is cut, not refused (3);
- a visited URL belongs to its longest matching rule's target; the rest is counted, not lost (4).
"""
import copy
import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import dast_route_service as svc
from services.parsers import _predefined_parsers
from services.parsers.base import ScanParseResult

FIXTURES = Path(__file__).resolve().parent / 'fixtures' / 'parsers' / 'GitLab DAST Report'


def _route(prefix, target, host='app.example.com'):
    return SimpleNamespace(id=hash((host, prefix)), host=host, path_prefix=prefix, target_project_id=target,
                           enabled=True)


def _parse(data, scan_type='GitLab DAST Report'):
    return _predefined_parsers()[scan_type].parse_report(io.BytesIO(json.dumps(data).encode()), 'gl.json')


def _complete(visited=None):
    return ScanParseResult(findings=[], format_valid=True, scan_complete=True, visited_urls=visited)


# -- one normaliser -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('a, b', [
    ('https://app.example.com/api/billing', 'https://app.example.com/api/billing/'),
    ('https://app.example.com', 'https://app.example.com/'),
    ('https://APP.Example.com:443/api//billing', 'https://app.example.com/api/billing'),
    ('http://app.example.com:80/a?x=1#top', 'http://app.example.com/a'),
])
def test_one_key_for_the_same_place(a, b):
    assert svc.url_parts(a) == svc.url_parts(b)


def test_the_root_stays_a_slash_and_other_ports_and_path_case_stay_apart():
    assert svc.url_parts('https://app.example.com') == ('app.example.com', '/')
    assert svc.url_parts('https://app.example.com:8443/a') != svc.url_parts('https://app.example.com/a')
    assert svc.url_parts('https://app.example.com/API') != svc.url_parts('https://app.example.com/api')


def test_a_finding_and_a_visit_meet_on_the_same_key():
    finding = SimpleNamespace(dast_evidence={'uri': 'https://App.example.com/api/billing/?page=2'}, file_path=None)
    evidence = svc.visit_evidence(_complete(('https://app.example.com:443/api/billing',)))
    assert svc.finding_url_key(finding) in evidence.keys


@pytest.mark.parametrize('finding', [
    SimpleNamespace(dast_evidence=None, file_path=None),
    SimpleNamespace(dast_evidence={'method': 'GET'}, file_path='src/app.py'),
    SimpleNamespace(dast_evidence={'uri': 'not a url'}, file_path='internal-host'),
    SimpleNamespace(dast_evidence={'uri': 'https://[bad'}, file_path=None),
])
def test_a_finding_without_a_usable_url_has_no_key(finding):
    """Review note 2: such a finding can never count as visited, so it is never closed by evidence."""
    assert svc.finding_url_key(finding) is None


# -- GitLab DAST: evidence in the report ----------------------------------------------------------------------------

def test_gitlab_scanned_resources_become_visited_urls():
    for name, count in (('findings.json', 2), ('real-defectdojo-gitlab-dast-many-vul-v15.json', 6),
                        ('empty.json', 1)):
        with open(FIXTURES / name, 'rb') as handle:
            result = _predefined_parsers()['GitLab DAST Report'].parse_report(handle, name)
        assert len(result.visited_urls) == count, name
        assert 'visited_urls' not in result.coverage          # the list does not travel in coverage
        assert result.coverage['scanned_resources'] == count


def test_gitlab_keeps_only_url_resources():
    data = json.loads((FIXTURES / 'findings.json').read_text())
    data['scan']['scanned_resources'] = [
        {'method': 'GET', 'type': 'url', 'url': 'https://app.example.com/a'},
        {'method': 'POST', 'type': 'url', 'url': 'https://app.example.com/a'},
        {'method': 'GET', 'type': 'graphql', 'url': 'https://app.example.com/graphql'},
        {'method': 'GET', 'type': 'url', 'url': ''}, 'garbage']
    result = _parse(data)
    assert result.visited_urls == ('https://app.example.com/a', 'https://app.example.com/a')
    assert svc.visit_evidence(result).keys == {('app.example.com', '/a')}      # the method is not part of the key


def test_a_failed_gitlab_run_carries_no_evidence():
    data = json.loads((FIXTURES / 'findings.json').read_text())
    failed = copy.deepcopy(data)
    failed['scan']['status'] = 'failure'
    result = _parse(failed)
    assert result.visited_urls                                 # the list is read ...
    assert svc.visit_evidence(result) is None                  # ... but a run that did not finish proves nothing
    assert svc.visit_evidence(result, uploaded=['https://app.example.com/a']) is None
    assert svc.visit_evidence(_parse(data)).source == svc.EVIDENCE_REPORT


def test_other_gitlab_reports_carry_no_visit_list():
    data = {'version': '15.0.0', 'vulnerabilities': [],
            'scan': {'type': 'sast', 'status': 'success', 'scanned_resources': [
                {'method': 'GET', 'type': 'url', 'url': 'https://app.example.com/a'}],
                'scanner': {'id': 'x', 'name': 'x'}, 'analyzer': {'id': 'x', 'name': 'x'}}}
    assert _parse(data, 'GitLab SAST Report').visited_urls is None


def test_the_list_never_stays_in_coverage_even_for_a_refused_report():
    """A parser that fills the list and then refuses the report must not leave the list in `coverage`."""
    from services.parsers.base import COVERAGE_VISITED_URLS, BaseScanParser

    class Refusing(BaseScanParser):
        def describe_report(self, file_obj, filename):
            return False, None, ['not mine'], {'sites': 1, COVERAGE_VISITED_URLS: ['https://app.example.com/a']}

        def parse(self, file_obj, filename):
            raise AssertionError('a refused report is not parsed')

    result = Refusing().parse_report(io.BytesIO(b'x'), 'x')
    assert result.format_valid is False
    assert result.coverage == {'sites': 1}
    assert result.visited_urls is None


# -- the visited_urls file (ZAP export) ------------------------------------------------------------------------------

def test_the_visited_urls_file_is_one_url_a_line():
    content = ('# ZAP export\r\nhttps://app.example.com/a\n\n  https://app.example.com/b  \nnot a url\nftp://app.example.com/c\n'
               ).encode() + b'https://app.example.com/\xff\n'
    lines = svc.read_visited_urls(io.BytesIO(content))
    assert lines[:2] == ['https://app.example.com/a', 'https://app.example.com/b']
    evidence = svc.visit_evidence(_complete(), uploaded=lines)
    assert evidence.source == svc.EVIDENCE_UPLOAD
    assert evidence.keys == {('app.example.com', '/a'), ('app.example.com', '/b'), ('app.example.com', '/�')}
    assert (evidence.skipped, evidence.truncated) == (2, False)


def test_the_report_s_own_evidence_wins_and_none_is_not_empty():
    assert svc.visit_evidence(_complete()) is None
    assert svc.visit_evidence(_complete(())).keys == frozenset()           # evidence of nothing visited
    own = svc.visit_evidence(_complete(('https://app.example.com/a',)), uploaded=['https://app.example.com/b'])
    assert (own.source, own.keys) == (svc.EVIDENCE_REPORT, {('app.example.com', '/a')})
    incomplete = ScanParseResult(findings=[], format_valid=True, scan_complete=None)
    assert svc.visit_evidence(incomplete, uploaded=['https://app.example.com/b']) is None


def test_past_the_cap_the_evidence_is_cut_and_a_url_there_is_not_visited():
    urls = ['https://app.example.com/1', 'https://app.example.com/1/', 'https://app.example.com/2', 'https://app.example.com/3',
            'https://app.example.com/4']
    with patch.object(svc, 'VISITED_URLS_MAX', 3):
        evidence = svc.visit_evidence(_complete(), uploaded=urls)
    assert evidence.truncated
    assert evidence.keys == {('app.example.com', '/1'), ('app.example.com', '/2'), ('app.example.com', '/3')}   # a repeat is free
    assert ('app.example.com', '/4') not in evidence.keys
    with patch.object(svc, 'VISITED_URLS_MAX', 4):
        assert not svc.visit_evidence(_complete(), uploaded=urls).truncated


# -- which target a visit speaks for ---------------------------------------------------------------------------------

def test_a_visit_belongs_to_its_longest_rule_and_the_rest_is_counted():
    routes = [_route('/api/billing', 2), _route('/api/billing/admin', 3), _route('/home', 1), _route('', 4,
                                                                                                 host='b.example.com')]
    visited = ('https://app.example.com/api/billing/7', 'https://app.example.com/api/billing/', 'https://app.example.com/api/billingx',
               'https://app.example.com/api/billing/admin/users', 'https://app.example.com/home', 'https://b.example.com/anything',
               'https://c.example.com/', 'nonsense')
    assignment = svc.assign_visits(routes, svc.visit_evidence(_complete(visited)), origin_project_id=1)
    assert assignment.keys_for(2) == {('app.example.com', '/api/billing/7'), ('app.example.com', '/api/billing')}
    assert assignment.keys_for(3) == {('app.example.com', '/api/billing/admin/users')}
    assert assignment.keys_for(4) == {('b.example.com', '/anything')}
    assert assignment.keys_for(99) == frozenset()
    summary = assignment.summary()
    assert summary == {'source': 'scanned_resources', 'urls': 7, 'targets': 4, 'origin': 1, 'unmatched': 2,
                       'skipped': 1, 'truncated': False}
    assert summary['urls'] == summary['targets'] + summary['origin'] + summary['unmatched']
