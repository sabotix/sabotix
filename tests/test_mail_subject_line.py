"""MAIL-SUBJECT-LINE: a notification subject is always one safe line.

Flask-Mail refuses a subject holding a bare line break (`Message.has_bad_headers`). `_send_by_locale` swallows that,
logs it and returns False, and its callers retry a False, so an alert whose subject carried a finding title with a line
break (a SonarQube `message`, a gosec `details`) never went out. `_site_prefixed` is where every notification subject
passes; it folds whitespace and control characters and caps the length.
"""
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask_mail import Message

from tests import test_i18n_notifications as notifications


class SubjectLineTest(unittest.TestCase):

    def test_line_breaks_tabs_and_unicode_spaces_fold_to_one_space(self):
        from services.email_service import subject_line
        self.assertEqual(subject_line('a\nb'), 'a b')
        self.assertEqual(subject_line('a\r\nb'), 'a b')
        self.assertEqual(subject_line('a\rb'), 'a b')
        self.assertEqual(subject_line('a\tb'), 'a b')
        self.assertEqual(subject_line('a b'), 'a b')            # no-break space
        self.assertEqual(subject_line('a b c'), 'a b c')   # line and paragraph separators
        self.assertEqual(subject_line('a\x85b'), 'a b')              # NEL
        self.assertEqual(subject_line('line one\n\n  line two \r\n\tline three'), 'line one line two line three')

    def test_other_control_characters_are_removed(self):
        from services.email_service import subject_line
        self.assertEqual(subject_line('a\x00b\x07c\x1bd\x7fe\x9ff'), 'abcdef')

    def test_a_clean_subject_is_unchanged(self):
        from services.email_service import subject_line
        for clean in ('Risk Acceptance needs your approval: Deploy 1.2', 'AI inceleme: Yanlış pozitif — başlık',
                      'URGENT: 3 SLA Breach Detected in contoso', 'x' * 200):
            self.assertEqual(subject_line(clean), clean)

    def test_the_length_is_capped_with_an_ellipsis(self):
        from services.email_service import SUBJECT_MAX_LENGTH, subject_line
        cut = subject_line('word ' * 200)
        self.assertEqual(len(cut), SUBJECT_MAX_LENGTH)
        self.assertTrue(cut.endswith('…'))
        self.assertEqual(len(subject_line('y' * (SUBJECT_MAX_LENGTH + 1))), SUBJECT_MAX_LENGTH)
        self.assertEqual(len(subject_line('y' * SUBJECT_MAX_LENGTH)), SUBJECT_MAX_LENGTH)

    def test_none_is_an_empty_subject(self):
        from services.email_service import subject_line
        self.assertEqual(subject_line(None), '')

    def test_the_raw_subject_was_refused_by_flask_mail(self):
        # The premise of the fix: this is what `_send_by_locale` used to hit.
        message = Message(subject='[Site] AI Review: x — line one\nline two', recipients=['a@example.com'], sender='s@example.com')
        self.assertTrue(message.has_bad_headers())


class SitePrefixedTest(notifications._AppCase):

    def test_every_break_shape_gives_a_message_flask_mail_accepts(self):
        from services.email_service import _site_prefixed
        for title in ('one\ntwo', 'one\r\ntwo', 'one two', 'one\ttwo', 'one\x0btwo', 'one\x00two', '\none\n',
                      'one\n\ntwo'):
            subject = _site_prefixed(f'Risk Acceptance needs your approval: {title}')
            self.assertTrue(subject.startswith(f'[{self._site()}] Risk Acceptance needs your approval: '))
            message = Message(subject=subject, recipients=['a@example.com'], sender='s@example.com')
            self.assertFalse(message.has_bad_headers(), repr(title))

    def test_the_site_name_and_a_clean_subject_are_kept_byte_identical(self):
        from services.email_service import _site_prefixed
        self.assertEqual(_site_prefixed('New Scan Results (trivy): contoso'),
                         f'[{self._site()}] New Scan Results (trivy): contoso')

    def test_a_long_subject_is_capped(self):
        from services.email_service import SUBJECT_MAX_LENGTH, _site_prefixed
        self.assertEqual(len(_site_prefixed('z' * 1000)), SUBJECT_MAX_LENGTH)


class AIReviewAlertSubjectTest(notifications._AppCase):

    def test_a_three_line_finding_title_gives_a_sendable_message(self):
        from services.ai_review_service import _send_result_email
        title = 'Hardcoded credential\r\nfound in config\nplease rotate'
        finding = SimpleNamespace(id=77, title=title, severity='High', file_path='app.py', test=None)
        self.assertTrue(_send_result_email(self.app, finding, 'false_p', 'confirmed', 'Looks right.',
                                           'bob@example.com', 'Bob', 'contoso', False))
        (msg,) = self.sent
        self.assertFalse(msg.has_bad_headers())
        self.assertEqual(msg.subject, f'[{self._site()}] AI Review: False Positive Decision Verified — '
                                      f'Hardcoded credential found in config please rotate')

    def test_a_title_made_only_of_line_breaks_still_sends(self):
        from services.ai_review_service import _send_result_email
        finding = SimpleNamespace(id=78, title='\n\n', severity='Low', file_path=None, test=None)
        self.assertTrue(_send_result_email(self.app, finding, 'risk_accepted', 'flagged', 'No.',
                                           'bob@example.com', 'Bob', 'contoso', False))
        (msg,) = self.sent
        self.assertFalse(msg.has_bad_headers())


if __name__ == '__main__':
    unittest.main()
