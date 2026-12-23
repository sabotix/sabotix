"""FEED-ENRICH-01 part 7 follow-up: the finding card and the reopen note say WHY a file-name hit holds a finding.

- the finding page's content-check card carries one sentence when the scanned file's whole name is one of the
  advisory's packages (`artifact_file_name` rows), and none without a hit (nor for a hit that is out of range);
- the file name comes from scan data and is escaped;
- a closure the content check made is reopened with the same reason in its note when the hit moved the result off
  `absent`.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.feed_enrich_01_support import XERCES, XERCES_CVE, XERCES_FILE_ROW, EnrichmentCase, file_name_row

SENTENCE = ('is a known file of <code class="text-body">xerces:xercesImpl</code> (feed: artifact file names), '
            'so this check needs a person.')


class FileNameCardTestCase(EnrichmentCase):
    PREFIX = 'fe01fn'

    def page(self, finding):
        finding_id = finding.id
        self.db.session.remove()
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = self.admin_id
            sess['_fresh'] = True
        response = client.get(f'/finding/{finding_id}')
        self.assertEqual(response.status_code, 200)
        return response.data.decode()

    def test_the_card_says_why_a_file_name_hit_holds_the_finding(self):
        finding, _verdict = self.xerces()
        self.enrich(file_name_row(XERCES_CVE))
        html = self.page(finding)
        self.assertIn(f'data-file-name-hit="{XERCES}"', html)
        self.assertIn('The scanned file <code class="text-body">xercesImpl-2.12.1.jar</code> ' + SENTENCE, html)

    def test_no_sentence_without_a_hit(self):
        finding, _verdict = self.xerces()
        html = self.page(finding)
        self.assertNotIn('data-file-name-hit', html)
        self.assertNotIn('feed: artifact file names', html)

    def test_no_sentence_for_a_row_that_does_not_hold_the_finding(self):
        finding, _verdict = self.xerces(version='2.12.2')               # outside `< 2.12.2`
        self.enrich(file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, file_name='xercesImpl-2.12.2.jar',
                                                   version='2.12.2')))
        self.assertNotIn('data-file-name-hit', self.page(finding))

    def test_a_hostile_file_name_is_escaped(self):
        hostile = '<img src=x onerror=alert(1)>-2.12.1.jar'
        finding = self.finding('xercesImpl', '2.12.1', group='apache-xerces', cve=XERCES_CVE, jar=hostile)
        self.intel(XERCES_CVE, 'Maven', XERCES, '< 2.12.2')
        self.verdict(finding, [(XERCES, '< 2.12.2')])
        self.enrich(file_name_row(XERCES_CVE, dict(XERCES_FILE_ROW, file_name=hostile)))
        html = self.page(finding)
        self.assertIn('data-file-name-hit="xerces:xercesImpl"', html, 'the hostile name must still match the row')
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;-2.12.1.jar</code> ' + SENTENCE, html)
        self.assertNotIn('<img src=x onerror=alert(1)>', html)


class FileNameReopenNoteTestCase(EnrichmentCase):
    PREFIX = 'fe01fn'

    def closed_by_the_check(self):
        """A finding the check closed on an `absent` result; the sweep has since recorded the file-name hit."""
        from services import advisory_content_service as acs
        finding, verdict = self.xerces()
        finding.false_p, finding.active = True, False
        verdict.auto_action = acs.AUTO_DISMISSED
        verdict.content_result = acs.UNDECIDED
        verdict.content_evidence = [{'advisory_package': XERCES, 'outcome': acs.DISJOINT,
                                     'artifact_file_name': {'package': XERCES, 'version': '2.12.1', 'in_range': True,
                                                            'file': 'xercesImpl-2.12.1.jar'}}]
        self.db.session.commit()
        return finding, verdict

    def test_the_reopen_note_carries_the_file_name_reason(self):
        from services import advisory_content_service as acs
        finding, _verdict = self.closed_by_the_check()
        self.assertEqual(acs.apply_content_reopens(self.db.session, [finding.id]), {'reopened': 1})
        detail = self.fresh(type(_verdict), finding.id).auto_action_detail
        self.assertIn("its result is now 'undecided'", detail)
        self.assertTrue(detail.endswith('The scanned file xercesImpl-2.12.1.jar is a known file of xerces:xercesImpl '
                                        '(feed: artifact file names), so this check needs a person.'), detail)

    def test_the_reopen_note_is_as_before_without_a_hit(self):
        from services import advisory_content_service as acs
        finding, verdict = self.closed_by_the_check()
        verdict.content_evidence = [{'advisory_package': XERCES, 'outcome': acs.DISJOINT}]
        self.db.session.commit()
        acs.apply_content_reopens(self.db.session, [finding.id])
        detail = self.fresh(type(verdict), finding.id).auto_action_detail
        self.assertNotIn('artifact file names', detail)

    def test_the_sentence_collapses_whitespace_and_caps_a_long_name(self):
        from services import advisory_content_service as acs
        text = acs.file_name_hold_sentence({'file': 'a\nb\tc' + 'x' * 500, 'package': 'p:q'})
        self.assertNotIn('\n', text)
        self.assertLess(len(text), 400)


if __name__ == '__main__':
    unittest.main()
