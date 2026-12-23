"""AUD-01 part 1: the SOC 2, NIST SP 800-53 and KVKK evidence rows of the compliance appendix.

The mapping tables are data (`services/compliance_mapping.py`): every evidence row has a scheme label and a name, no
finding is mapped to the new rows (owner decision K10 a: evidence rows only), the KVKK row cites the Law's article and
no Guide section (the Guide's sentence on scanning and penetration tests was not verified), and the sources are the
plan's. The report is checked on PostgreSQL: the appendix prints the rows in English and Turkish, and the snapshot
carries them.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import compliance_mapping as cm  # noqa: E402
from tests import test_rpt_07_compliance_mapping as rpt07  # noqa: E402

NEW_ROWS = (('soc2', 'CC7.1'), ('nist', 'RA-5'), ('nist', 'SI-2'), ('kvkk', '12'))


def flat(text):
    return ' '.join(text.split())


class MappingTestCase(unittest.TestCase):

    def test_every_evidence_row_has_a_scheme_label_and_a_name(self):
        for scheme, code in cm.EVIDENCE:
            self.assertIn(scheme, cm.EVIDENCE_SCHEME_LABELS)
            self.assertTrue(cm.EVIDENCE_NAMES[scheme][code], (scheme, code))

    def test_the_new_rows_are_there_after_the_old_ones(self):
        self.assertEqual(cm.EVIDENCE[:4], (('pci', '11.3.1'), ('pci', '6.3.1'), ('iso', 'A.8.29'), ('iso', 'A.8.8')))
        self.assertEqual(cm.EVIDENCE[4:], NEW_ROWS)

    def test_the_version_moved(self):
        self.assertEqual(cm.MAPPING_VERSION, '2026-11')

    def test_no_finding_is_mapped_to_the_new_rows(self):
        mapped = cm.map_finding(owasp=['A05'], tags=['PCI-4.0.1:6.2.4'], cve='CVE-2024-1111', state='open',
                                severity='Critical', kev=True)
        self.assertEqual(sorted(mapped), ['iso', 'pci', 'pci_classes'])
        text = repr(mapped) + repr(cm.OWASP_2025_TO_PCI) + repr(cm.OWASP_2025_TO_ISO)
        for _scheme, code in NEW_ROWS:
            self.assertNotIn(f"'{code}'", text)
        self.assertNotIn('RA-5', cm.iso_rows_known() + cm.pci_rows_known())

    def test_the_kvkk_row_names_the_article_and_no_guide_section(self):
        self.assertEqual(cm.KVKK_PROVISIONS, {'12': 'Technical and administrative measures for data security'})
        self.assertIn('Article', cm.EVIDENCE_SCHEME_LABELS['kvkk'])
        for text in list(cm.KVKK_PROVISIONS.values()) + [cm.EVIDENCE_SCHEME_LABELS['kvkk']]:
            self.assertNotIn('Guide', text)
            self.assertNotIn('4.1', text)

    def test_the_sources_are_the_plans(self):
        urls = [url for _title, url in cm.SOURCES]
        for url in ('https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022',
                    'https://linfordco.com/?p=3919', 'https://csrc.nist.gov/Pubs/sp/800/53/r5/upd1/Final',
                    'https://www.turmob.org.tr/arsiv/mbs/resmigazete/-veri_guvenligi_rehberi.pdf'):
            self.assertIn(url, urls)
        self.assertEqual(len(urls), 13)
        self.assertTrue(all(url.startswith('https://') and '...' not in url for url in urls))
        self.assertEqual(cm.SOURCES_EXTENDED_ACCESSED, '2026-10-23')


class ReportTestCase(rpt07.ReportBase):

    def test_the_snapshot_lists_the_rows(self):
        data = self.collect(compliance=True)
        self.assertEqual(data['compliance']['evidence'],
                         ['pci:11.3.1', 'pci:6.3.1', 'iso:A.8.29', 'iso:A.8.8', 'soc2:CC7.1', 'nist:RA-5', 'nist:SI-2',
                          'kvkk:12'])

    def test_the_english_appendix_prints_the_rows_without_a_count(self):
        text = flat(self.text_of(self.collect(compliance=True)))
        for word in ('SOC 2 CC7.1', 'Vulnerabilities are monitored for continuously', 'NIST SP 800-53 RA-5',
                     'Vulnerability monitoring and scanning', 'NIST SP 800-53 SI-2', 'Flaw remediation',
                     'KVKK (Law No. 6698), Article 12', 'Technical and administrative measures for data security'):
            self.assertIn(word, text)
        self.assertNotIn('Personal Data Security Guide', text)

    def test_the_view_looks_the_names_up_in_the_report_language(self):
        from services import scan_report_service as svc
        from flask_babel import force_locale
        data = self.collect(compliance=True)
        with force_locale('en'):
            view = svc._compliance_view(data['compliance'], {})
        rows = {(e['scheme'], e['code']): e for e in view['evidence']}
        self.assertEqual(rows[('nist', 'SI-2')]['scheme_label'], 'NIST SP 800-53')
        self.assertEqual(rows[('soc2', 'CC7.1')]['name'], 'Vulnerabilities are monitored for continuously')

    def test_the_turkish_appendix_prints_the_rows(self):
        text = flat(self.text_of(self.collect(compliance=True), 'tr'))
        for word in ('SOC 2 CC7.1', 'NIST SP 800-53 RA-5', 'NIST SP 800-53 SI-2', 'KVKK (6698 sayılı Kanun), madde 12'):
            self.assertIn(word, text)
        self.assertNotIn('Technical and administrative measures for data security', text)


if __name__ == '__main__':
    unittest.main()
