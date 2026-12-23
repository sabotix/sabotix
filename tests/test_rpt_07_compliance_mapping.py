"""RPT-07 part 2: the compliance mapping appendix of the scan report.

Two layers. The mapping itself (`services/compliance_mapping.py`) is data and pure functions: the tables are checked for
integrity and the rule for one finding (scanner tag, then OWASP Top 10 2025 category, then the CVE rule) is checked case by
case. The report (`services/scan_report_service.py`, `templates/reports/scan_report.html`) is checked on PostgreSQL with
the same world as the RPT-01 service tests: the option is off by default and then the data and the document are the ones
of 0.8.5; on, the data holds the section, a finding's rows and the snapshot moves with the mapping version; the PDF is
read back in Turkish and English; the Turkish regulatory context is a second opt-in with article citations and no counts.
"""
import os
import re
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import compliance_mapping as cm  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base, _Result, pdf_text  # noqa: E402


def flat(text):
    """A PDF's text on one line: a sentence wrapped inside a table cell comes back with line breaks."""
    return ' '.join(text.split())


class TableTestCase(unittest.TestCase):

    def test_every_category_is_a_2025_category_and_has_both_mappings(self):
        from services.scan_report_service import OWASP_CODES
        self.assertEqual(tuple(sorted(cm.OWASP_2025_TO_PCI)), OWASP_CODES)
        self.assertEqual(tuple(sorted(cm.OWASP_2025_TO_ISO)), OWASP_CODES)

    def test_every_code_a_table_uses_has_a_name(self):
        for cls, primary, related in cm.OWASP_2025_TO_PCI.values():
            self.assertTrue(cls is None or cls in cm.PCI_624_CLASSES)
            for req in list(primary) + list(related):
                self.assertIn(req, cm.PCI_REQUIREMENTS)
        for controls in cm.OWASP_2025_TO_ISO.values():
            for ctrl in controls:
                self.assertIn(ctrl, cm.ISO_CONTROLS)
        for scheme, code in cm.EVIDENCE:
            self.assertIn(code, cm.EVIDENCE_NAMES[scheme])
        for req in ('6.3.1', '6.3.3', '11.3.1'):
            self.assertIn(req, cm.PCI_REQUIREMENTS)
        for ctrl in ('A.8.8', 'A.8.28', 'A.8.29'):
            self.assertIn(ctrl, cm.ISO_CONTROLS)

    def test_the_624_classes_are_a_to_f(self):
        self.assertEqual(sorted(cm.PCI_624_CLASSES), list('abcdef'))

    def test_the_rows_of_findings_leave_out_what_the_report_is_evidence_for(self):
        self.assertNotIn('11.3.1', cm.pci_rows_known())
        self.assertNotIn('A.8.29', cm.iso_rows_known())
        self.assertIn('6.3.1', cm.pci_rows_known())
        self.assertIn('A.8.8', cm.iso_rows_known())
        self.assertEqual(cm.pci_rows_known(), sorted(cm.pci_rows_known(), key=cm.requirement_key))

    def test_numbers_sort_as_numbers(self):
        self.assertEqual(sorted(['10.2', '6.4', '2.2', '6.2.4', '11.3.1'], key=cm.requirement_key),
                         ['2.2', '6.2.4', '6.4', '10.2', '11.3.1'])
        self.assertEqual(sorted(['A.8.15', 'A.8.8', 'A.5.15'], key=cm.requirement_key), ['A.5.15', 'A.8.8', 'A.8.15'])

    def test_the_version_and_sources_are_stated(self):
        self.assertRegex(cm.MAPPING_VERSION, r'^\d{4}-\d{2}$')
        self.assertTrue(cm.SOURCES)
        for _title, url in cm.SOURCES:
            self.assertTrue(url.startswith('https://'))
        self.assertNotIn('2021', repr((cm.PCI_REQUIREMENTS, cm.ISO_CONTROLS, cm.OWASP_2025_TO_PCI)))


class RuleTestCase(unittest.TestCase):

    def one(self, owasp=(), tags=(), cve=None, state='open', severity='Medium', kev=False):
        return cm.map_finding(owasp=list(owasp), tags=list(tags), cve=cve, state=state, severity=severity, kev=kev)

    def pci(self, mapped):
        return {e['req']: e for e in mapped['pci']}

    def test_the_scanner_tag_beats_the_category_and_the_category_beats_the_cve_rule(self):
        mapped = self.pci(self.one(owasp=['A05'], tags=['PCI-4.0.1:6.2.4', 'PCI-4.0.1:3.3.2'], cve='CVE-2024-1'))
        self.assertEqual(mapped['6.2.4']['basis'], 'tag')
        self.assertEqual(mapped['3.3.2']['basis'], 'tag')
        self.assertEqual(mapped['6.3.1']['basis'], 'cve')
        mapped = self.pci(self.one(owasp=['A03'], cve='CVE-2024-1'))
        self.assertEqual(mapped['6.3.1']['basis'], 'category')       # A03 names 6.3.1 itself
        self.assertEqual(mapped['6.3.3']['basis'], 'category')
        self.assertEqual(mapped['6.3.2']['basis'], 'category')

    def test_the_attack_class_stays_on_a_tag_found_requirement(self):
        entry = self.pci(self.one(owasp=['A05'], tags=['PCI-4.0.1:6.2.4']))['6.2.4']
        self.assertEqual((entry['basis'], entry['cls']), ('tag', 'a'))
        entry = self.pci(self.one(owasp=['A05']))['6.2.4']
        self.assertEqual((entry['basis'], entry['cls']), ('category', 'a'))

    def test_a_finding_with_a_cve_is_6_3_1_and_a_8_8_and_6_3_3_only_while_open(self):
        for state, patch_wanted in (('open', True), ('fixed', False), ('risk_accepted', False)):
            mapped = self.one(cve='CVE-2024-1', state=state)
            self.assertIn('6.3.1', self.pci(mapped))
            self.assertEqual('6.3.3' in self.pci(mapped), patch_wanted, state)
            self.assertEqual([e['ctrl'] for e in mapped['iso']], ['A.8.8'])

    def test_a_finding_without_a_cve_is_secure_coding_and_not_a_known_vulnerability(self):
        mapped = self.one(owasp=['A07'])
        self.assertEqual([e['ctrl'] for e in mapped['iso']], ['A.5.17', 'A.8.5', 'A.8.28'])
        self.assertNotIn('A.8.8', [e['ctrl'] for e in mapped['iso']])
        self.assertNotIn('6.3.1', self.pci(mapped))

    def test_an_unmapped_category_and_no_cve_is_secure_coding_only_and_no_pci(self):
        mapped = self.one()
        self.assertEqual(mapped, {'pci': [], 'pci_classes': [], 'iso': [{'ctrl': 'A.8.28', 'basis': 'rule'}]})

    def test_the_category_adds_its_related_requirements(self):
        self.assertEqual(sorted(self.pci(self.one(owasp=['A04']))), ['3.5.1', '4.2.1', '6.2.4'])
        self.assertEqual(sorted(self.pci(self.one(owasp=['A02']))), ['2.2', '6.4'])
        self.assertEqual(sorted(self.pci(self.one(owasp=['A09']))), ['10.2'])
        self.assertEqual([e['ctrl'] for e in self.one(owasp=['A05'])['iso']], ['A.8.28'])

    def test_only_the_first_category_counts(self):
        self.assertEqual(sorted(self.pci(self.one(owasp=['A09', 'A05']))), ['10.2'])

    def test_class_f_is_an_open_cve_finding_that_is_kev_or_critical_or_high(self):
        self.assertEqual(self.one(cve='CVE-1', severity='Critical')['pci_classes'], ['f'])
        self.assertEqual(self.one(cve='CVE-1', severity='Low', kev=True)['pci_classes'], ['f'])
        self.assertEqual(self.one(cve='CVE-1', severity='Low')['pci_classes'], [])
        self.assertEqual(self.one(cve='CVE-1', severity='Critical', state='fixed')['pci_classes'], [])
        self.assertEqual(self.one(owasp=['A05'], cve='CVE-1', severity='High')['pci_classes'], ['a', 'f'])
        self.assertEqual(self.one(owasp=['A03'])['pci_classes'], ['f'])

    def test_only_well_formed_scanner_tags_name_a_requirement(self):
        self.assertEqual(cm.scanner_requirements(['PCI-4.0.1:6.2.4', 'PCI-4.0.1', 'PCI-3.2.1:6.5.1', 'PCI-4.0.1:x',
                                                  'PCI-4.0.1:6.2.4', 'PCI-4.0.1:<script>', None, 7]), ['6.2.4'])


class ReportBase(_Base):

    def collect(self, **opts):
        from services import scan_report_service as svc
        return svc.collect(self.scope(scan_tool=self.fortify, options={'min_severity': 'Info', **opts}))

    def html_of(self, data, language='en'):
        from services import scan_report_service as svc
        html = []

        def fake(source, dest=None, **_kw):
            html.append(source.getvalue().decode('utf-8'))
            return _Result()
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        with patch('services.scan_report_service.pisa.CreatePDF', side_effect=fake):
            svc.render_pdf(data, language)
        return html[0]

    def text_of(self, data, language='en'):
        from services import scan_report_service as svc
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        return flat(pdf_text(svc.render_pdf(data, language)))


class OptionTestCase(ReportBase):

    def test_the_appendix_is_off_by_default_and_the_context_needs_it(self):
        from services import scan_report_service as svc
        self.assertEqual((svc.normalize_options({})['compliance'], svc.normalize_options({})['regulatory_context']),
                         (False, False))
        alone = svc.normalize_options({'regulatory_context': True})
        self.assertEqual((alone['compliance'], alone['regulatory_context']), (False, False))
        both = svc.normalize_options({'compliance': '1', 'regulatory_context': '1'})
        self.assertEqual((both['compliance'], both['regulatory_context']), (True, True))

    def test_with_the_option_off_there_is_no_section_no_row_key_and_no_appendix(self):
        data = self.collect()
        self.assertEqual(data['schema'], 6)
        self.assertNotIn('compliance', data)
        self.assertTrue(all('compliance' not in f for f in data['findings']))
        self.assertEqual((data['options']['compliance'], data['options']['regulatory_context']), (False, False))
        html = self.html_of(data)
        self.assertNotIn('Compliance Mapping', html)
        self.assertNotIn('PCI DSS v4.0.1', html)
        self.assertNotIn('for information only', html)

    def test_the_option_is_part_of_the_snapshot(self):
        from services import scan_report_service as svc
        self.assertNotEqual(svc.snapshot_hash(self.collect()), svc.snapshot_hash(self.collect(compliance=True)))


class SectionTestCase(ReportBase):

    def setUp(self):
        super().setUp()
        self.f_ra.tags = ['OWASP-A02:2021']                # Cryptographic Failures (A04) in 2025
        self.f_fp.cwe = '566'                              # A01 through the CWE
        self.f_fixed.tags = ['PCI-4.0.1', 'PCI-4.0.1:3.3.2', 'PCI-4.0.1:6.2.4']
        self.f_none = self.finding(self.test, 'Nothing maps', 'Low', file_path='src/G.java', line=9)
        self.observe(self.new_import, self.f_none)
        self.db.session.commit()
        self.data = self.collect(compliance=True)
        self.rows = {f['id']: f for f in self.data['findings']}
        self.section = self.data['compliance']

    def test_a_finding_carries_its_mapping(self):
        row = self.rows[self.f_open.id]['compliance']             # A05 tag, CVE, Critical, KEV in the intel table
        self.assertEqual({e['req']: e['basis'] for e in row['pci']}, {'6.2.4': 'category', '6.3.1': 'cve', '6.3.3': 'cve'})
        self.assertEqual({e['ctrl']: e['basis'] for e in row['iso']}, {'A.8.28': 'category', 'A.8.8': 'rule'})
        self.assertEqual(row['pci_classes'], ['a', 'f'])
        fixed = self.rows[self.f_fixed.id]['compliance']          # the scanner's own tag, no category, no CVE
        self.assertEqual({e['req']: e['basis'] for e in fixed['pci']}, {'3.3.2': 'tag', '6.2.4': 'tag'})
        self.assertEqual([e['ctrl'] for e in fixed['iso']], ['A.8.28'])
        stale = self.rows[self.f_stale_kev.id]['compliance']      # a CVE and nothing else
        self.assertEqual([e['req'] for e in stale['pci']], ['6.3.1', '6.3.3'])
        self.assertEqual([e['ctrl'] for e in stale['iso']], ['A.8.8'])

    def test_the_section_counts_every_requirement_a_finding_relates_to(self):
        pci = {r['req']: r for r in self.section['pci']}
        # open (A05), fixed (the scanner's tag), risk accepted (A04), false positive (A01 through the CWE)
        self.assertEqual((pci['6.2.4']['total'], pci['6.2.4']['open']), (4, 1))
        self.assertEqual(pci['6.2.4']['by_basis'], {'tag': 1, 'category': 3, 'cve': 0})
        self.assertEqual((pci['6.3.1']['total'], pci['6.3.1']['open']), (2, 2))
        self.assertEqual(pci['6.3.3']['total'], 2)
        self.assertEqual(pci['3.3.2']['total'], 1)                       # a requirement only the scanner named
        self.assertEqual(pci['6.2.4']['top'][0], self.f_open.id)         # open first
        self.assertEqual(pci['10.2']['total'], 0)                        # zero rows stay
        self.assertEqual([r['req'] for r in self.section['pci']],
                         sorted((r['req'] for r in self.section['pci']), key=cm.requirement_key))
        self.assertNotIn('11.3.1', pci)

    def test_totals_can_exceed_the_findings_and_nothing_is_lost(self):
        total = self.data['counts']['total']
        mapped = sum(1 for f in self.data['findings'] if f['compliance']['pci'])
        self.assertEqual(self.section['pci_unmapped']['total'] + mapped, total)
        self.assertGreater(sum(r['total'] for r in self.section['pci']), mapped)
        iso = {r['ctrl']: r for r in self.section['iso']}
        self.assertEqual(iso['A.8.28']['total'] + iso['A.8.8']['total'] - sum(
            1 for f in self.data['findings'] if {e['ctrl'] for e in f['compliance']['iso']} >= {'A.8.28', 'A.8.8'}), total)
        self.assertNotIn('A.8.29', iso)
        classes = {c['cls']: c for c in self.section['pci_classes']}
        self.assertEqual(sorted(classes), list('abcdef'))
        self.assertEqual({c: classes[c]['total'] for c in 'abcdef'}, {'a': 1, 'b': 0, 'c': 1, 'd': 0, 'e': 1, 'f': 1})
        self.assertEqual(self.section['pci_unmapped'], {'open': 1, 'total': 1})

    def test_the_mapping_version_moves_the_snapshot_and_a_language_does_not(self):
        from services import scan_report_service as svc
        before = svc.snapshot_hash(self.data)
        self.assertEqual(self.section['mapping_version'], cm.MAPPING_VERSION)
        with patch('services.scan_report_service.MAPPING_VERSION', '2099-01'):
            changed = self.collect(compliance=True)
        self.assertEqual(changed['compliance']['mapping_version'], '2099-01')
        self.assertNotEqual(before, svc.snapshot_hash(changed))
        self.assertEqual(before, svc.snapshot_hash(self.collect(compliance=True)))
        self.html_of(self.data, 'tr')
        self.html_of(self.data, 'en')
        self.assertEqual(before, svc.snapshot_hash(self.data))      # names are looked up when drawn, never stored
        self.assertNotIn('Injection', repr(self.section))

    def test_the_requirement_tags_are_not_appendix_a_rows(self):
        from services import scan_report_service as svc
        standards = svc._standards([{'tags': ['PCI-4.0.1', 'PCI-4.0.1:6.2.4', 'CWE-Top25']}])
        self.assertEqual(standards['pci'], [{'tag': 'PCI-4.0.1', 'count': 1}])


class DocumentTestCase(ReportBase):

    def setUp(self):
        super().setUp()
        self.f_open.tags = ['OWASP-A05:2025', 'CWE-Top25', 'PCI-4.0.1', 'PCI-4.0.1:6.2.4']
        self.db.session.commit()

    def test_the_english_appendix(self):
        text = self.text_of(self.collect(compliance=True))
        for word in ('Appendix B — Compliance Mapping', 'This appendix is for information only',
                     'It is not a statement that any requirement is or is not met',
                     'This document can be used as evidence for', 'PCI DSS 11.3.1', 'Internal vulnerability scans',
                     'ISO/IEC 27001 A.8.29', 'Requirement 6.2.4: attack classes', 'Injection', 'A.8.28', 'Secure coding',
                     'A.8.8', 'Management of technical vulnerabilities', 'ISO/IEC 27001:2022 — Annex A controls',
                     'Not mapped to a requirement', 'the totals can be higher than the number of findings',
                     'Compliance mapping', 'relates the findings to PCI DSS v4.0.1 and ISO/IEC 27001:2022'):
            self.assertIn(word, text)
        self.assertNotIn('2021', text)
        self.assertNotIn('Regulatory context', text)
        self.assertNotIn('BDDK', text)

    def test_the_turkish_appendix(self):
        text = self.text_of(self.collect(compliance=True), 'tr')
        for word in ('bilgilendirme amaçlıdır', '6.2.4', 'A.8.28', 'A.8.8', 'Uyum Eşlemesi'):
            self.assertIn(word, text)
        self.assertNotIn('This appendix is for information only', text)
        self.assertNotIn('2021', text)

    def test_the_appendix_is_listed_in_the_contents_after_standards_and_appendix_a_loses_its_pci_list(self):
        html = self.html_of(self.collect(compliance=True))
        self.assertLess(html.index('Appendix A — Standards'), html.index('Appendix B — Compliance Mapping'))
        self.assertNotIn('Requirement set', html)
        self.assertIn('<h2>Appendix B — Compliance Mapping</h2>', html)
        self.assertNotIn('Compliance Mapping', self.html_of(self.collect()))
        self.assertIn('Requirement set', self.html_of(self.collect()))      # the list is there without the appendix

    def test_a_finding_s_details_name_its_requirements_and_controls(self):
        html = self.html_of(self.collect(compliance=True))
        self.assertIn('<td class="k">PCI DSS v4.0.1</td>', html)
        self.assertIn('6.2.4 (a — Injection)', html)
        self.assertIn('6.3.1 Security vulnerabilities are identified and risk-ranked', html)
        self.assertIn('A.8.28 Secure coding', html)
        self.assertNotIn('<td class="k">PCI DSS v4.0.1</td>', self.html_of(self.collect()))

    def test_the_summary_says_it_in_one_sentence(self):
        html = self.html_of(self.collect(compliance=True))
        self.assertEqual(html.count('relates the findings to PCI DSS v4.0.1 and ISO/IEC 27001:2022, for information only'), 1)

    def test_the_definition_says_what_it_is_not(self):
        html = self.html_of(self.collect(compliance=True))
        self.assertIn('It is not a statement of compliance.', html)

    def test_the_regulatory_context_is_a_second_opt_in_with_citations_and_no_counts(self):
        off = self.html_of(self.collect(compliance=True))
        self.assertNotIn('BDDK', off)
        self.assertNotIn('Regulatory context', off)
        on = self.html_of(self.collect(compliance=True, regulatory_context=True))
        start = on.index('Regulatory context (Türkiye)')
        block = on[start:on.index('Categories Excluded by the Scan Policy', start)]
        for citation in ('Article 16', 'Article 18(7)', 'Article 22(4)', 'Article 24(3)(b)', 'VII-128.9', 'Article 8(4)',
                         'Article 8(5)', 'Article 25(1)(a)', 'Section 3.2.6.7', 'Section 3.2.6.8'):
            self.assertIn(citation, block)
        self.assertIn('relates no finding to a provision', block)
        self.assertNotIn('class="n"', block)                 # no count cell
        self.assertNotIn('#', re.sub(r'&#\d+;', '', block))       # and no finding number
        self.assertNotIn('Regulatory context', self.html_of(self.collect(regulatory_context=True)))

    def test_the_turkish_context_cites_the_articles(self):
        text = self.text_of(self.collect(compliance=True, regulatory_context=True), 'tr')
        for word in ('BDDK', 'Madde 16', 'Madde 24(3)(b)', 'VII-128.9', '3.2.6.7'):
            self.assertIn(word, text)


if __name__ == '__main__':
    unittest.main()
