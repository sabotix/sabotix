"""Review 086 A2: the AI review bot has no user-1 fallback (as LOGIN-07-F3 removed it for people). When the bot's
user cannot be resolved, its note is skipped and logged instead of being attributed to `n_app_user` 1."""
import inspect
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import ai_review_service  # noqa: E402


class BotNoteTestCase(unittest.TestCase):

    def test_an_unresolved_bot_writes_no_note(self):
        dojo = MagicMock()
        dojo.resolve_auth_user_id.return_value = None
        with self.assertLogs('services.ai_review_service', level='WARNING') as logs:
            self.assertFalse(ai_review_service._add_bot_note(dojo, 42, 'note'))
        dojo.add_finding_note.assert_not_called()
        self.assertIn('no note was written on finding #42', logs.output[0])

    def test_a_resolved_bot_writes_the_note_as_itself(self):
        dojo = MagicMock()
        dojo.resolve_auth_user_id.return_value = 7
        self.assertTrue(ai_review_service._add_bot_note(dojo, 42, 'note'))
        dojo.resolve_auth_user_id.assert_called_once_with('ai-review@secops.local', 'AI-Review-Bot')
        dojo.add_finding_note.assert_called_once_with(42, 'note', 7)

    def test_no_call_site_falls_back_to_user_one(self):
        source = inspect.getsource(ai_review_service)
        self.assertNotIn("'AI-Review-Bot') or 1", source)
        self.assertNotIn('author_id = 1', source)
        self.assertEqual(source.count('resolve_auth_user_id('), 1)       # only inside _add_bot_note


if __name__ == '__main__':
    unittest.main()
