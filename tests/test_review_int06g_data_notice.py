"""Security review of INT-06 part G (cloud/review-int06-g): the data notice an administrator accepts before the gateway
is used covers less than what the gateway is sent.

FINDING 5 (medium). The gateway is also the provider of the parser builder (`raw_completion` -> `_request_gateway(flow=
'parser_builder')`, docs/ai-gateway-protocol.md section 8 last paragraph, Connected features row `ai_gateway`): an
administrator's AI proposal sends the redacted skeleton of an uploaded sample report to the gateway. The notice
(`ai_gateway_service.data_notice`, version 1) describes only reviews of findings ("sends each AI review", "What is sent
for a review", "Nothing is sent while the service is off"). The acceptance recorded with `AI_GATEWAY_ACKNOWLEDGED_AT`
and in the `ai_gateway_enabled` audit row therefore does not cover the second kind of data, and the second kind is
sent without any other consent step (`ai_step_state` asks only for AI review, a usable provider and the licence).

The test passes once the notice names the parser builder (its sample report skeleton) as data that is sent. Raising
`NOTICE_VERSION` for it is the organizer's decision (see REPORT.md).
"""
import os
import unittest
from unittest.mock import patch

from tests import pg_support

os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')
os.environ.setdefault('DISABLE_SCHEDULER', '1')


class DataNoticeCoversTheParserBuilderTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        pg_support.reset_schema()
        cls._env = patch.dict(os.environ, {'DEFAULT_LOCALE': 'en'})
        cls._env.start()
        from app import create_app
        cls.app = create_app()
        cls.app.config['TESTING'] = True

    @classmethod
    def tearDownClass(cls):
        with cls.app.app_context():
            from models import db
            db.session.remove()
            db.drop_all()
        cls._env.stop()

    def test_the_notice_says_the_parser_builder_sample_is_sent(self):
        from services import ai_gateway_service
        with self.app.test_request_context('/'):
            notice = ai_gateway_service.data_notice()
            text = ' '.join(str(paragraph) for paragraph in notice['paragraphs']).lower()
        self.assertTrue('parser' in text and ('sample' in text or 'skeleton' in text),
                        'the notice an administrator accepts does not mention that the parser builder sends the '
                        'structure of an uploaded sample report to the gateway')


if __name__ == '__main__':
    unittest.main()
