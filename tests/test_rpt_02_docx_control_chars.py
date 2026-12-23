"""Review 086 R2: a control character in scanner text (an ANSI escape in a path, a description or a code block) made
python-docx raise ValueError, so every Word report of that scope failed after its retries while the PDF rendered.
The Word writer now drops XML-invalid characters in one place (`scan_report_docx._xml_safe`) for every text it
writes."""
import copy
import io

from tests.test_rpt_02_docx import _DocxBase


def _all_text(payload):
    from docx import Document
    doc = Document(io.BytesIO(payload))
    parts = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.extend(p.text for p in cell.paragraphs)
    return '\n'.join(parts)


class DocxControlCharacters(_DocxBase):

    def test_control_characters_in_any_scanner_field_do_not_fail_the_word_report(self):
        from services import scan_report_service as svc
        options = {'prepared_for': 'Review', 'language': 'en'}
        data, _payload = self.docx_for(self.scope(scan_tool=self.fortify, options=options), 'en')
        dirty = copy.deepcopy(data)
        first = dirty['findings'][0]
        first['location'] = 'src/\x1b[31mapp.py\x00'
        first['category'] = 'Inj\x07ection'
        first['cve'] = 'CVE-2026-\x0b0001'
        target = next(f for f in dirty['findings'] if 'text' in f)
        target['title'] = 'Ti\x1ftle'
        target['text']['description'] = [
            {'kind': 'text', 'text': 'Colour output \x1b[0m from the scanner.'},
            {'kind': 'code', 'caption': 'Cap\x08tion', 'lines': ['line\x01 one', 'line two￾']}]
        self.assertTrue(svc.render(dirty, 'en', 'pdf').startswith(b'%PDF'))
        payload = svc.render(dirty, 'en', 'docx')
        text = _all_text(payload)
        for bad in ('\x1b', '\x00', '\x07', '\x0b', '\x1f', '\x08', '\x01', '￾'):
            self.assertNotIn(bad, text)
        self.assertIn('Colour output [0m from the scanner.', text)
        self.assertIn('src/[31mapp.py', text)

    def test_the_cleaner_keeps_tab_newline_and_carriage_return(self):
        from services.scan_report_docx import _xml_safe
        self.assertEqual(_xml_safe('a\tb\nc\rd\x1be\x00'), 'a\tb\nc\rde')
        self.assertEqual(_xml_safe(None), '')
