"""DAST-08 + DAST-19: the ZAP parser's streamed read, stable identity, tool-meta suppression and site-wide alerts.

Plan: internal plan DAST-REVIEW-1 (DAST-08, DAST-19, owner answer Q3 a). The parser tests need no database; the
import tests at the end do (TEST_DATABASE_URL, like every import test).

- identity: `alert key (alertRef/pluginid, else the name) | URL without query | METHOD | param`;
- `ZAP_META_PLUGINS` ("ZAP is Out of Date") are no findings, and the diagnostics say so;
- `ZAP_SITE_WIDE_PLUGINS` are one finding per alert key, host and parameter, at the host root, with the URLs listed;
- confidence in `dast_evidence.confidence`, references as one URL per line;
- the fuzz smoke tier over the ZAP fixtures (`parser_fuzz.DAST_08_KEYS`).
"""
import io
import os
import sys
import unittest
from types import SimpleNamespace
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services.parsers import ParseError  # noqa: E402
from services.parsers import zap  # noqa: E402
from services.parsers.zap import ZAPParser  # noqa: E402
from tests import parser_fixtures as fx  # noqa: E402

HOST = 'https://shop.example.test'


def _alert(pid, name, instances, *, ref=None, risk='Low (Medium)', riskcode='1', confidence='2', cwe='693',
           reference='', desc='Observed.'):
    """One <alertitem>; `instances` are (uri, method, param) or (uri, method, param, evidence). `pid=None` leaves the
    plugin id out (an old or hand-made report)."""
    rows = []
    for row in instances:
        uri, method, param = row[:3]
        evidence = row[3] if len(row) > 3 else ''
        rows.append(f'<instance><uri>{escape(uri)}</uri><method>{method}</method><param>{param}</param>'
                    f'<attack></attack><evidence>{evidence}</evidence></instance>')
    pid_xml = '' if pid is None else f'<pluginid>{pid}</pluginid><alertRef>{ref or pid}</alertRef>'
    return (f'<alertitem>{pid_xml}<alert>{name}</alert><riskcode>{riskcode}</riskcode>'
            f'<confidence>{confidence}</confidence><riskdesc>{risk}</riskdesc><desc>{desc}</desc>'
            f'<solution>Fix it.</solution><reference>{reference}</reference><cweid>{cwe}</cweid>'
            f'<instances>{"".join(rows)}</instances></alertitem>')


def _report(*alerts, site=HOST):
    return (f'<?xml version="1.0"?><OWASPZAPReport version="2.16.1"><site name="{site}"><alerts>'
            + ''.join(alerts) + '</alerts></site></OWASPZAPReport>').encode()


def _parse(payload):
    return ZAPParser().parse_report(io.BytesIO(payload), 'zap.xml')


def _sqli(uri, param='id', method='GET', name='SQL Injection'):
    return _alert('40018', name, [(uri, method, param)], risk='High (Medium)', riskcode='3', cwe='89')


class ZapIdentityTests(unittest.TestCase):

    def test_a_changed_query_string_is_the_same_finding(self):
        first = _parse(_report(_sqli(f'{HOST}/search?id=1&_=1729850000'))).findings
        second = _parse(_report(_sqli(f'{HOST}/search?id=1&_=1729859999'))).findings
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0].unique_id_from_tool, f'40018|{HOST}/search|GET|id')
        self.assertEqual(first[0].unique_id_from_tool, second[0].unique_id_from_tool)
        # The full URI stays as evidence.
        self.assertEqual(first[0].file_path, f'{HOST}/search?id=1&_=1729850000')
        self.assertEqual(first[0].dast_evidence['uri'], f'{HOST}/search?id=1&_=1729850000')

    def test_a_different_parameter_is_a_different_finding(self):
        findings = _parse(_report(_alert('40018', 'SQL Injection', [
            (f'{HOST}/search?id=1', 'GET', 'id'), (f'{HOST}/search?id=1', 'GET', 'sort')]))).findings
        self.assertEqual(sorted(f.unique_id_from_tool for f in findings),
                         [f'40018|{HOST}/search|GET|id', f'40018|{HOST}/search|GET|sort'])

    def test_a_different_method_is_a_different_finding(self):
        findings = _parse(_report(_alert('40018', 'SQL Injection', [
            (f'{HOST}/search', 'GET', 'id'), (f'{HOST}/search', 'POST', 'id')]))).findings
        self.assertEqual(len(findings), 2)

    def test_scheme_and_host_case_and_the_default_port_are_not_identity_the_path_case_is(self):
        self.assertEqual(zap.zap_location('HTTPS://Shop.Example.TEST:443/Cart/?x=1#top'),
                         'https://shop.example.test/Cart')
        self.assertEqual(zap.zap_location('http://shop.example.test:80'), 'http://shop.example.test/')
        self.assertEqual(zap.zap_location('https://shop.example.test:8443/cart'), 'https://shop.example.test:8443/cart')
        self.assertEqual(zap.zap_location('https://user:secret@shop.example.test/cart'), 'https://shop.example.test/cart')
        self.assertNotEqual(zap.zap_location(f'{HOST}/Admin'), zap.zap_location(f'{HOST}/admin'))
        self.assertEqual(zap.zap_location('internal'), 'internal')

    def test_a_renamed_alert_keeps_its_identity(self):
        old = _parse(_report(_sqli(f'{HOST}/search?id=1', name='SQL Injection'))).findings[0]
        new = _parse(_report(_sqli(f'{HOST}/search?id=1', name='SQL Injection - MySQL'))).findings[0]
        self.assertEqual(old.unique_id_from_tool, new.unique_id_from_tool)

    def test_alert_ref_variants_of_one_plugin_stay_apart(self):
        findings = _parse(_report(
            _alert('10020', 'Missing Anti-clickjacking Header', [(f'{HOST}/', 'GET', 'x-frame-options')],
                   ref='10020-1'),
            _alert('10020', 'Multiple X-Frame-Options Header Entries', [(f'{HOST}/', 'GET', 'x-frame-options')],
                   ref='10020-2'))).findings
        self.assertEqual(sorted(f.unique_id_from_tool for f in findings),
                         [f'10020-1|{HOST}/||x-frame-options', f'10020-2|{HOST}/||x-frame-options'])

    def test_an_alert_ref_that_is_not_a_variant_of_the_plugin_is_ignored(self):
        finding = _parse(_report(_alert('40018', 'SQL Injection', [(f'{HOST}/a', 'GET', 'id')],
                                        ref='something-else'))).findings[0]
        self.assertEqual(finding.unique_id_from_tool, f'40018|{HOST}/a|GET|id')

    def test_without_a_plugin_id_the_alert_name_is_the_rule(self):
        finding = _parse(_report(_alert(None, 'Hand Made Alert', [(f'{HOST}/a?x=1', 'GET', 'x')]))).findings[0]
        self.assertEqual(finding.unique_id_from_tool, f'Hand Made Alert|{HOST}/a|GET|x')

    def test_the_hash_is_the_uid_alone(self):
        from services.dedup_service import DedupService
        self.assertEqual(DedupService.HASH_FIELDS_PER_SCAN_TYPE['ZAP Scan'], ['unique_id_from_tool'])


class ZapToolMetaTests(unittest.TestCase):

    def test_zap_is_out_of_date_is_no_finding_and_the_diagnostics_say_so(self):
        result = _parse(_report(
            _alert('10116', 'ZAP is Out of Date', [(HOST, 'GET', '')], risk='Low (High)'),
            _sqli(f'{HOST}/search?id=1')))
        self.assertEqual([f.title for f in result.findings], ['SQL Injection'])
        self.assertEqual(result.coverage['tool_meta_alerts'], 1)
        self.assertIn('1 ZAP alert about ZAP itself was not imported as findings (10116 ZAP is Out of Date)',
                      result.diagnostics)
        # Leaving out a meta alert is no reason to doubt the report: it may still close.
        self.assertTrue(result.may_close_old)

    def test_a_report_with_only_the_meta_alert_is_a_clean_complete_run(self):
        result = _parse(_report(_alert('10116', 'ZAP is Out of Date', [(HOST, 'GET', '')])))
        self.assertEqual(result.findings, [])
        self.assertTrue(result.may_close_old)

    def test_the_lists_are_plugin_ids_and_do_not_overlap(self):
        for pid in list(zap.ZAP_META_PLUGINS) + list(zap.ZAP_SITE_WIDE_PLUGINS):
            self.assertTrue(pid.isdecimal(), pid)
        self.assertFalse(set(zap.ZAP_META_PLUGINS) & set(zap.ZAP_SITE_WIDE_PLUGINS))
        self.assertIn('10116', zap.ZAP_META_PLUGINS)


class ZapSiteWideTests(unittest.TestCase):
    PAGES = ['/', '/login?next=%2F', '/static/app.js?v=1', '/static/app.css?v=1', '/robots.txt', '/health',
             '/api/orders/1', '/api/orders/2', '/api/billing', '/about', '/contact', '/static/logo.png']

    def _spectre(self, pages, host=HOST):
        return _alert('90004', 'Insufficient Site Isolation Against Spectre Vulnerability',
                      [(host + p, 'GET', 'Cross-Origin-Resource-Policy') for p in pages], ref='90004-1')

    def test_a_header_policy_alert_is_one_finding_per_host_with_its_urls(self):
        result = _parse(_report(self._spectre(self.PAGES), _sqli(f'{HOST}/api/orders/1?id=1')))
        spectre = [f for f in result.findings if f.title.startswith('Insufficient Site Isolation')]
        self.assertEqual(len(spectre), 1)
        f = spectre[0]
        self.assertEqual(f.unique_id_from_tool, f'90004-1|{HOST}/||Cross-Origin-Resource-Policy')
        self.assertEqual(f.file_path, f'{HOST}/')
        self.assertEqual(f.endpoint_method, '')
        self.assertEqual(f.dast_evidence['uri'], f'{HOST}/')
        self.assertNotIn('method', f.dast_evidence)
        self.assertEqual(f.dast_evidence['url_count'], 12)
        self.assertEqual(f.dast_evidence['urls'], sorted(zap.zap_location(HOST + p) for p in self.PAGES))
        self.assertIn('**Site-wide:** ZAP raised this alert on 12 URLs', f.description)
        self.assertIn('- ... and 2 more', f.description)
        # The per-request alert stays one per URL.
        self.assertEqual([x.unique_id_from_tool for x in result.findings if x.title == 'SQL Injection'],
                         [f'40018|{HOST}/api/orders/1|GET|id'])
        self.assertEqual(result.coverage['site_wide_findings'], 1)

    def test_the_url_list_is_capped_with_the_count(self):
        pages = [f'/page/{n}' for n in range(60)]
        f = _parse(_report(self._spectre(pages))).findings[0]
        self.assertEqual(f.dast_evidence['url_count'], 60)
        self.assertEqual(len(f.dast_evidence['urls']), zap.SITE_WIDE_URLS_KEPT)
        self.assertIn(f'- ... and {60 - zap.SITE_WIDE_URLS_LISTED} more', f.description)

    def test_each_host_gets_its_own_finding(self):
        other = 'https://api.example.test:8443'
        findings = _parse(_report(self._spectre(['/', '/a']) + self._spectre(['/x'], host=other))).findings
        self.assertEqual(sorted(f.file_path for f in findings), [f'{other}/', f'{HOST}/'])

    def test_the_grouped_finding_does_not_depend_on_report_order(self):
        forward = _parse(_report(self._spectre(self.PAGES))).findings
        backward = _parse(_report(self._spectre(self.PAGES[::-1]))).findings
        self.assertEqual(forward, backward)

    def test_the_most_severe_instance_rates_the_host_finding(self):
        findings = _parse(_report(
            _alert('10038', 'Content Security Policy (CSP) Header Not Set', [(f'{HOST}/a', 'GET', '')],
                   ref='10038-1', risk='Low (High)', riskcode='1'),
            _alert('10038', 'Content Security Policy (CSP) Header Not Set', [(f'{HOST}/b', 'GET', '')],
                   ref='10038-1', risk='Medium (High)', riskcode='2'))).findings
        self.assertEqual([(f.severity, f.dast_evidence['url_count']) for f in findings], [('Medium', 2)])

    def test_the_host_finding_routes_where_the_root_rule_points(self):
        from services.dast_route_service import finding_url, match, url_parts
        f = _parse(_report(self._spectre(self.PAGES))).findings[0]
        root = SimpleNamespace(host='shop.example.test', path_prefix='', enabled=True, name='root')
        api = SimpleNamespace(host='shop.example.test', path_prefix='/api/orders', enabled=True, name='api')
        self.assertEqual(url_parts(finding_url(f)), ('shop.example.test', '/'))
        self.assertIs(match([root, api], finding_url(f)), root)

    def test_a_visited_listed_url_counts_the_host_finding_visited(self):
        from services.dast_route_service import finding_was_visited, url_parts
        f = _parse(_report(self._spectre(['/about', '/contact']))).findings[0]
        stored = SimpleNamespace(dast_evidence=f.dast_evidence, file_path=f.file_path)
        self.assertTrue(finding_was_visited(stored, {url_parts(f'{HOST}/contact')}))
        self.assertTrue(finding_was_visited(stored, {url_parts(f'{HOST}/')}))
        self.assertFalse(finding_was_visited(stored, {url_parts(f'{HOST}/elsewhere')}))
        plain = SimpleNamespace(dast_evidence={'uri': f'{HOST}/a?x=1'}, file_path=f'{HOST}/a?x=1')
        self.assertTrue(finding_was_visited(plain, {url_parts(f'{HOST}/a')}))
        self.assertFalse(finding_was_visited(plain, {url_parts(f'{HOST}/b')}))


class ZapEvidenceAndReferencesTests(unittest.TestCase):

    def test_references_are_one_url_per_line(self):
        reference = ('&lt;p&gt;https://owasp.org/a&lt;/p&gt;&lt;p&gt;https://cwe.mitre.org/x?a=1&amp;amp;b=2&lt;/p&gt;'
                     '&lt;p&gt;https://owasp.org/a&lt;/p&gt;')
        f = _parse(_report(_alert('10021', 'X', [(f'{HOST}/a', 'GET', 'x')], reference=reference))).findings[0]
        self.assertEqual(f.refs, 'https://owasp.org/a\nhttps://cwe.mitre.org/x?a=1&b=2')

    def test_a_reference_without_a_url_is_kept_as_plain_text(self):
        self.assertEqual(zap.reference_urls('<p>See the OWASP guide.</p>'), 'See the OWASP guide.')
        self.assertEqual(zap.reference_urls(''), '')

    def test_confidence_is_kept(self):
        high = _parse(_report(_sqli(f'{HOST}/a'))).findings[0]
        self.assertEqual(high.dast_evidence['confidence'], 'Medium')
        for code, word in (('0', 'False Positive'), ('1', 'Low'), ('3', 'High'), ('4', 'Confirmed')):
            with self.subTest(code=code):
                f = _parse(_report(_alert('40018', 'S', [(f'{HOST}/a', 'GET', 'id')], confidence=code))).findings[0]
                self.assertEqual(f.dast_evidence['confidence'], word)
        no_code = _parse(_report(_alert('40018', 'S', [(f'{HOST}/a', 'GET', 'id')], confidence='',
                                        risk='Low (High)'))).findings[0]
        self.assertEqual(no_code.dast_evidence['confidence'], 'High')


class ZapStreamedReadTests(unittest.TestCase):

    def test_malformed_xml_is_our_parse_error(self):
        payload = _report(_sqli(f'{HOST}/a'))[:-30]
        with self.assertRaises(ParseError):
            ZAPParser().parse(io.BytesIO(payload), 'zap.xml')
        result = _parse(payload)
        self.assertIs(result.format_valid, False)
        self.assertFalse(result.may_close_old)

    def test_an_entity_declaration_is_refused(self):
        payload = (b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "y">]><OWASPZAPReport>'
                   b'<site name="https://a.test"><alerts/></site></OWASPZAPReport>')
        self.assertIs(_parse(payload).format_valid, False)

    def test_another_xml_document_is_not_a_zap_report(self):
        result = _parse(b'<?xml version="1.0"?><issues/>')
        self.assertIs(result.format_valid, False)
        self.assertIn('not a ZAP report', result.diagnostics[0])

    def test_a_report_without_a_site_scanned_nothing(self):
        fv, complete, diagnostics, coverage = ZAPParser().describe_report(
            io.BytesIO(b'<OWASPZAPReport></OWASPZAPReport>'), 'zap.xml')
        self.assertEqual((fv, complete, coverage), (True, False, {'sites': 0}))

    def test_the_baseline_shaped_fixture_gives_seven_findings_and_no_meta_alert(self):
        result = fx.parse_fixture('ZAP Scan', 'findings-baseline-shape.xml')
        self.assertEqual(len(result.findings), 7)
        self.assertNotIn('ZAP is Out of Date', [f.title for f in result.findings])
        self.assertEqual(result.coverage['tool_meta_alerts'], 1)
        self.assertEqual(result.coverage['site_wide_findings'], 6)
        self.assertTrue(result.may_close_old)

    def test_the_zap_fixtures_survive_the_fuzz_smoke_tier(self):
        import logging
        from tests import parser_fuzz as pf
        from tests.test_parse_09_fuzz_smoke import check_against_known
        logging.disable(logging.CRITICAL)
        try:
            report = pf.run(pf.DAST_08_KEYS, pf.SMOKE)
        finally:
            logging.disable(logging.NOTSET)
        self.assertEqual(set(report.per_key), set(pf.DAST_08_KEYS))
        self.assertGreater(report.cases, 50, report.summary())
        check_against_known(self, report, {})


# ---------------------------------------------------------------------------
# Import: the identity holds across a reimport, and the one-time transition from the old identity
# ---------------------------------------------------------------------------

from tests import pg_support  # noqa: E402


class ZapIdentityImportTests(unittest.TestCase):

    def setUp(self):
        pg_support.reset_schema()
        from app import create_app
        self.app = create_app()
        self.app.config['TESTING'] = True
        self.ctx = self.app.app_context()
        self.ctx.push()
        from services.migration_service import run_migrations
        run_migrations(self.app)
        from models import db as _db
        self.db = _db

    def tearDown(self):
        self.db.session.remove()
        self.ctx.pop()

    def _run(self, payload, *, reimport, **kw):
        from services.import_service import ImportService
        kw.setdefault('product_name', 'Shop')
        kw.setdefault('project_name', 'Shop')
        kw.setdefault('environment_name', 'DAST Baseline')
        svc = ImportService(self.db.session)
        method = svc.reimport_scan if reimport else svc.import_scan
        return method(scan_type='ZAP Scan', file_obj=io.BytesIO(payload), filename='zap.xml', **kw)

    def _findings(self):
        from models.native import NativeFinding
        self.db.session.expire_all()
        return self.db.session.query(NativeFinding).order_by(NativeFinding.id).all()

    def _report(self, stamp):
        spectre = _alert('90004', 'Insufficient Site Isolation Against Spectre Vulnerability',
                         [(f'{HOST}/?_={stamp}', 'GET', 'Cross-Origin-Resource-Policy'),
                          (f'{HOST}/static/app.js?v={stamp}', 'GET', 'Cross-Origin-Resource-Policy')], ref='90004-1')
        meta = _alert('10116', 'ZAP is Out of Date', [(HOST, 'GET', '')])
        return _report(_sqli(f'{HOST}/search?id=1&_={stamp}'), spectre, meta)

    def test_a_reimport_with_changed_query_strings_opens_nothing_new(self):
        first = self._run(self._report('1729850000'), reimport=False, build_id='1')
        self.assertEqual(first.findings_new, 2)
        second = self._run(self._report('1729859999'), reimport=True, build_id='2')
        self.assertEqual((second.findings_new or 0, second.findings_closed or 0), (0, 0))
        findings = self._findings()
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.active and f.mitigated is None for f in findings))
        self.assertNotIn('ZAP is Out of Date', [f.title for f in findings])
        # The stored evidence follows the latest run; the identity does not.
        sqli = next(f for f in findings if f.title == 'SQL Injection')
        self.assertEqual(sqli.file_path, f'{HOST}/search?id=1&_=1729859999')
        self.assertEqual(sqli.unique_id_from_tool, f'40018|{HOST}/search|GET|id')
        self.assertIn('ZAP is Out of Date', second.diagnostics or '')

    def _as_old_identity(self, finding):
        """Rewrite a stored row as the pre-DAST-08 parser wrote it: alert name and full URI in the uid, the old
        six-field hash."""
        from services.dedup_service import DedupService
        from services.parsers.base import ParsedFinding
        evidence = finding.dast_evidence or {}
        method, param = evidence.get('method', ''), evidence.get('param', '')
        old_uid = f'{finding.title}|{finding.file_path}|{method}|{param}'
        pf = ParsedFinding(title=finding.title, severity=finding.severity, description='', cwe=finding.cwe or '',
                           file_path=finding.file_path, endpoint_method=method, endpoint_param=param)
        finding.unique_id_from_tool = old_uid
        finding.hash_code = DedupService(self.db.session).compute_hash(
            pf, 'ZAP Scan', fields=['title', 'cwe', 'severity', 'file_path', 'endpoint_method', 'endpoint_param'])

    def _transition(self, close_old_findings):
        self._run(_report(_sqli(f'{HOST}/search?id=1')), reimport=False, build_id='1')
        [old] = self._findings()
        self._as_old_identity(old)
        self.db.session.commit()
        result = self._run(_report(_sqli(f'{HOST}/search?id=1')), reimport=True, build_id='2',
                           close_old_findings=close_old_findings)
        return old.id, result, self._findings()

    def test_the_transition_with_close_old_findings_closes_the_old_row(self):
        old_id, result, findings = self._transition(True)
        self.assertEqual((result.findings_new, result.findings_closed), (1, 1))
        by_id = {f.id: f for f in findings}
        self.assertFalse(by_id[old_id].active)
        self.assertIsNotNone(by_id[old_id].mitigated)
        [new] = [f for f in findings if f.id != old_id]
        self.assertTrue(new.active)
        self.assertEqual(new.unique_id_from_tool, f'40018|{HOST}/search|GET|id')

    def test_the_transition_without_close_old_findings_keeps_both_open(self):
        old_id, result, findings = self._transition(False)
        self.assertEqual((result.findings_new, result.findings_closed or 0), (1, 0))
        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f.active and f.mitigated is None for f in findings))


if __name__ == '__main__':
    unittest.main()
