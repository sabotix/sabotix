"""
tests/test_stream_10_f1_waiting_digest.py

STREAM-10-F1 -- the first paragraph of the scan-stream queue digest by case (user decision 2026-10-09):

* every stream only waits for its successor's valid runs: "No action is needed" and when they close;
* at least one stream needs a person: the paragraph that says a person has to choose, byte for byte as before;
* both kinds: how many need a decision and how many only wait.

Each case is a whole sentence (or whole sentences) per language; Turkish has no plural form, so the count is
checked in both English forms.
"""
import os
import re
import sys
from html import unescape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests.test_stream_10_auto_close_min_rounds import _MinRoundsFixture

DECISION_EN = (
    'These streams hold 20 open findings that no scan can close any more: the pipeline that produced them now '
    'imports under a different title or service. The daily job adopts the unambiguous renames by itself; these are '
    'the ones where the evidence could not tell which current scan they belong to, so a person has to choose.')


class FirstParagraphTestCase(_MinRoundsFixture):

    WAITING = {'rounds': 2, 'min_rounds': 3, 'successor': 'Trivy Container Scan / backend', 'estimated_close': None}

    def setUp(self):
        super().setUp()
        self.db.session.commit()

    def _row(self, label, waiting=None, findings=10):
        return {'product_name': 'driftwood-dataquality', 'environment_name': 'Development',
                'stream_label': label, 'active_findings': findings, 'suggested_target': None, 'waiting': waiting}

    def _paragraphs(self, streams, locale):
        from flask import render_template
        from flask_babel import force_locale, refresh
        with self.app.test_request_context():
            refresh()
            with force_locale(locale):
                html = render_template('email/scan_stream_queue_digest.html', streams=streams,
                                       total_findings=sum(s['active_findings'] for s in streams),
                                       dashboard_url='https://dash.example', site_name='Acme Sec')
        content = html.split('<div class="content">', 1)[1]
        return [re.sub(r'\s+', ' ', unescape(re.sub(r'<[^>]+>', '', p))).strip()
                for p in re.findall(r'<p>(.*?)</p>', content, re.S)]

    def _first_paragraph(self, streams, locale):
        return self._paragraphs(streams, locale)[0]

    def test_every_stream_waiting_english(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING)]
        self.assertEqual(self._first_paragraph(streams, 'en'), (
            'No action is needed. These streams hold 20 open findings that no scan can close any more: the pipeline '
            'that produced them now imports under a different title or service. They are only waiting for valid '
            'runs of a newer stream: the daily job closes their findings by itself after 3 valid runs of it, unless '
            'a newer run stops coming.'))

    def test_a_single_finding_and_a_single_required_run_use_the_singular(self):
        waiting = dict(self.WAITING, min_rounds=1)
        paragraph = self._first_paragraph([self._row('A', waiting, findings=1)], 'en')
        self.assertIn('hold 1 open finding that', paragraph)
        self.assertIn('after 1 valid run of it', paragraph)

    def test_every_stream_waiting_turkish(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING)]
        paragraph = self._first_paragraph(streams, 'tr')
        self.assertEqual(paragraph, (
            'Herhangi bir işlem gerekmiyor. Bu akışlar artık hiçbir taramanın kapatamayacağı 20 açık bulgu tutuyor: '
            'onları üreten pipeline artık başka bir başlık ya da servis altında içe aktarıyor. Yalnızca daha yeni '
            'bir akışın geçerli koşularını bekliyorlar: günlük iş, o akışın 3 geçerli koşusundan sonra bulgularını '
            'kendiliğinden kapatır; daha yeni koşular gelmeyi bırakmadıkça.'))
        self.assertNotIn('seçmesi', paragraph)

    def test_a_decision_queue_keeps_its_paragraph_byte_for_byte_english(self):
        streams = [self._row('A'), self._row('B')]
        self.assertEqual(self._first_paragraph(streams, 'en'), DECISION_EN)

    def test_a_decision_queue_keeps_its_paragraph_turkish(self):
        paragraph = self._first_paragraph([self._row('A'), self._row('B')], 'tr')
        self.assertEqual(paragraph, (
            'Bu akışlar artık hiçbir taramanın kapatamayacağı 20 açık bulgu tutuyor: onları üreten pipeline artık '
            'başka bir başlık ya da servis altında içe aktarıyor. Günlük iş belirsiz olmayan yeniden adlandırmaları '
            'kendisi devralır; bunlar, kanıtın hangi güncel taramaya ait olduklarını söyleyemediği akışlar, bu '
            'yüzden bir kişinin seçmesi gerekiyor.'))

    def test_a_mixed_queue_counts_both_kinds_english(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING), self._row('C')]
        self.assertEqual(self._first_paragraph(streams, 'en'), (
            'These streams hold 30 open findings that no scan can close any more: the pipeline that produced them '
            'now imports under a different title or service. 1 stream needs a decision: the evidence could not '
            'tell which current scan it belongs to, so a person has to choose. 2 streams are only waiting and need '
            'no action: the daily job closes their findings by itself once the newer stream has made the required '
            'valid runs (3), unless a newer run stops coming.'))

    def test_a_mixed_queue_uses_the_plural_forms_english(self):
        streams = [self._row('A', self.WAITING), self._row('B'), self._row('C')]
        paragraph = self._first_paragraph(streams, 'en')
        self.assertIn('2 streams need a decision: the evidence could not tell which current scan each belongs to',
                      paragraph)
        self.assertIn('1 stream is only waiting and needs no action: the daily job closes its findings', paragraph)

    def test_a_mixed_queue_counts_both_kinds_turkish(self):
        streams = [self._row('A', self.WAITING), self._row('B', self.WAITING), self._row('C')]
        paragraph = self._first_paragraph(streams, 'tr')
        self.assertIn('1 tarama akışı için karar gerekiyor', paragraph)
        self.assertIn('2 tarama akışı yalnızca bekliyor ve işlem gerektirmiyor', paragraph)
        self.assertIn('(3)', paragraph)
        self.assertNotIn('stream', paragraph)
        self.assertNotIn('Herhangi bir işlem gerekmiyor', paragraph)

    def test_the_three_cases_have_three_different_paragraphs(self):
        waiting_only = [self._row('A', self.WAITING)]
        mixed = [self._row('A', self.WAITING), self._row('B')]
        decision = [self._row('B')]
        for locale in ('en', 'tr'):
            paragraphs = {self._first_paragraph(case, locale) for case in (waiting_only, mixed, decision)}
            self.assertEqual(len(paragraphs), 3, locale)

    def test_the_adoption_paragraph_is_hidden_only_when_every_stream_waits(self):
        adoption = {'en': 'Until they are adopted', 'tr': 'Devralınana kadar'}
        waiting_only = [self._row('A', self.WAITING)]
        mixed = [self._row('A', self.WAITING), self._row('B')]
        decision = [self._row('B')]
        for locale, text in adoption.items():
            self.assertFalse(any(text in p for p in self._paragraphs(waiting_only, locale)), locale)
            self.assertTrue(any(text in p for p in self._paragraphs(mixed, locale)), locale)
            self.assertTrue(any(text in p for p in self._paragraphs(decision, locale)), locale)
