"""A stream without a title is labelled in English; pages and e-mails translate only that placeholder.

`StreamKey.label` is data: API responses (`stream_label` in v2, `stream.label` in v3), audit detail, logs, repair
manifests and the queue-digest fingerprint carry it, so it never depends on anyone's language. Templates show it
through the `stream_label` filter, which puts the placeholder in the reader's language at render time.
"""
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services.scan_stream_service import StreamKey, display_stream_label  # noqa: E402

TR = {'(untitled)': '(başlıksız)'}


class UntitledStreamLabelTest(unittest.TestCase):

    def test_the_label_of_an_untitled_stream_is_english(self):
        self.assertEqual(StreamKey(1, 2, None, 'platform', '1.7.3').label, '(untitled) / platform / 1.7.3')
        self.assertEqual(StreamKey(1, 2, '', None, None).label, '(untitled)')
        self.assertEqual(StreamKey(1, 2, 'Trivy Scan', 'api', None).label, 'Trivy Scan / api')

    def test_display_translates_only_the_placeholder(self):
        with patch('flask_babel.gettext', side_effect=lambda s: TR.get(s, s)):
            self.assertEqual(display_stream_label('(untitled) / platform / 1.7.3'), '(başlıksız) / platform / 1.7.3')
            self.assertEqual(display_stream_label('(untitled)'), '(başlıksız)')
            # A stream whose own title merely starts with the same characters is left as stored.
            self.assertEqual(display_stream_label('(untitled)-scan / api'), '(untitled)-scan / api')
            self.assertEqual(display_stream_label('Trivy Scan / api'), 'Trivy Scan / api')
        self.assertIsNone(display_stream_label(None))
        self.assertEqual(display_stream_label(''), '')


if __name__ == '__main__':
    unittest.main()
