"""PROD-05-E: the AI review limit notices (user decision "PROD-05 scope", a follow-up of PROD-05 part E).

Three surfaces, all behind `SECOPS_LICENCE_REQUIRED` and all fed by a cached look, never a count per page view:
- the AI Review settings page shows used / limit / period / reset (and, when reached, that reviews through the included
  AI service wait, or, with a usable own provider, that reviews through it continue);
- the finding page shows a fixed notice instead of a Retry the limit would refuse;
- the admin band (`licence_service.intel_band`) says "The included AI service has reached its review limit for this
  period" to admins and security administrators only, linking to the licence page.

Since INT-06 K3 a the limit stops only the included AI service. With one of the customer's own providers usable (a key
for OpenRouter or Google AI Studio, or the custom endpoint) nothing waits: the finding page and the admin band say
nothing, the settings page keeps the count and says reviews through the own provider continue.
"""
import os
import sys
import unittest
import uuid
from contextlib import contextmanager
from datetime import date

from sqlalchemy import text

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import licence_service as ls, licence_usage_service as usage
from tests.prod_05_support import ORDINARY_PAGE, Prod05Case
from tests import sql_counter

AI_SETTINGS = '/config/settings/ai-review'
LIMIT_BAND = 'data-status-band="ai_review_limit"'
MESSAGE_REACHED = 'The included AI service has reached its review limit for this period'
WAIT_COUNT = 'Reviews through the included AI service wait until the count starts again.'
OWN_CONTINUES = 'Reviews through your own provider continue.'
OWN_KEYS = ('OPENAI_API_KEY', 'OPENROUTER_API_KEY', 'OPENROUTER_ENABLED', 'GOOGLE_AI_STUDIO_API_KEY',
            'CUSTOM_OPENAI_ENABLED', 'CUSTOM_OPENAI_API_KEY', 'CUSTOM_OPENAI_ENDPOINT', 'CUSTOM_OPENAI_MODEL',
            'AI_GATEWAY_ENABLED')


def limits(count=2):
    return {'ai_reviews': {'count': count, 'period': 'month'}}


class _NoticeCase(Prod05Case):

    def setUp(self):
        super().setUp()
        for key in OWN_KEYS:
            os.environ.pop(key, None)
        self.forget_own_providers()
        self.addCleanup(self.forget_own_providers)

    def forget_own_providers(self):
        from models import SystemSetting
        self.db.session.rollback()
        self.db.session.query(SystemSetting).filter(SystemSetting.key.in_(OWN_KEYS)).delete(synchronize_session=False)
        self.db.session.commit()

    def own_provider(self, kind='google'):
        """One of the customer's own providers, configured (the gateway stays off)."""
        settings = self.app.config['SETTINGS_SERVICE']
        if kind == 'google':
            settings.set('GOOGLE_AI_STUDIO_API_KEY', 'fake-google-key-xxxxxxxx')
        elif kind == 'openrouter':
            settings.set('OPENAI_API_KEY', 'fake-openrouter-key-xxxxxxxx')
        else:
            settings.set('CUSTOM_OPENAI_ENABLED', '1')
            settings.set('CUSTOM_OPENAI_API_KEY', 'fake-custom-key-xxxxxxxx')
            settings.set('CUSTOM_OPENAI_ENDPOINT', 'https://llm.example.test/v1')
            settings.set('CUSTOM_OPENAI_MODEL', 'some-model')

    @contextmanager
    def statements(self):
        """The SQL statements run inside the block, as text."""
        with sql_counter.statements(self.db.engine, include_parameters=True) as seen:
            yield seen

    def page(self, role, path):
        response = self.client_for(role).get(path)
        self.assertEqual(response.status_code, 200, (role, path))
        return response.get_data(as_text=True)

    def reach_the_limit(self, count=2, **licence):
        """Install a licence with `count` AI reviews and take all of them (the cached look then says reached)."""
        self.flag()
        self.install(kind='trial', limits=limits(count), **licence)
        for _ in range(count):
            usage.reserve_ai_review(self.db.session).confirm()
        self.assertTrue(usage.ai_review_cap_reached(self.db.session))

    def finding(self, review_verdict=None):
        """A source-backed finding whose project opts in to AI review, with an optional latest review."""
        from models.dashboard import AIReview
        from models.native import (NativeEngagement, NativeEnvironment, NativeFinding, NativeProduct, NativeProject,
                                   NativeScanTool, NativeTest)
        tag = uuid.uuid4().hex[:8]
        db = self.db
        portfolio = NativeProduct(name=f'Type {tag}')
        db.session.add(portfolio)
        db.session.flush()
        project = NativeProject(name=f'Project {tag}', prod_type_id=portfolio.id, ai_review_enabled=True)
        db.session.add(project)
        db.session.flush()
        engagement = NativeEngagement(name=f'Engagement {tag}', product_id=project.id)
        db.session.add(engagement)
        db.session.flush()
        env = NativeEnvironment(name='dev', project_id=engagement.id, product_id=project.id)
        db.session.add(env)
        db.session.flush()
        tool = db.session.query(NativeScanTool).filter_by(name='Semgrep Scan').first()
        if tool is None:
            tool = NativeScanTool(name='Semgrep Scan')
            db.session.add(tool)
            db.session.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=tool.id, scan_date=date.today())
        db.session.add(test)
        db.session.flush()
        finding = NativeFinding(test_id=test.id, title=f'Finding {tag}', severity='High', date=date.today(),
                                file_path='app.py', line=10)
        db.session.add(finding)
        db.session.flush()
        if review_verdict:
            db.session.add(AIReview(finding_id=finding.id, status_type='AUTO_TRIAGE', user_email='system@ai-review',
                                    user_name='AI-Review-Bot', verdict=review_verdict, reasoning='test',
                                    model_used='test-model'))
        db.session.commit()
        return finding.id


class SettingsPageTestCase(_NoticeCase):

    def test_flag_off_nothing_is_shown(self):
        self.install(kind='trial', limits=limits())
        html = self.page('admin', AI_SETTINGS)
        self.assertNotIn('data-status-band="ai_review_limit"', html)

    def test_under_the_limit_the_page_shows_the_use(self):
        self.flag()
        self.install(kind='trial', limits=limits(5))
        usage.reserve_ai_review(self.db.session).confirm()
        html = self.page('admin', AI_SETTINGS)
        self.assertIn(LIMIT_BAND, html)
        self.assertIn('Included AI service reviews used: 1 of 5.', html)
        self.assertIn('This month; the count starts again on', html)
        self.assertIn('findings created in the last', html)
        self.assertIn('href="/licence/"', html)
        self.assertNotIn(MESSAGE_REACHED, html)
        self.assertNotIn('wait until', html)
        self.assertIn('status-band-info', html[html.index(LIMIT_BAND) - 120:html.index(LIMIT_BAND)])

    def test_reached_the_page_says_new_reviews_wait(self):
        self.reach_the_limit(2)
        html = self.page('sec_admin', AI_SETTINGS)
        self.assertIn('The included AI service has used its 2 reviews for this period.', html)
        self.assertIn(WAIT_COUNT, html)
        self.assertNotIn(OWN_CONTINUES, html)
        self.assertIn('findings created in the last', html)
        self.assertIn('status-band-warning', html[html.index(LIMIT_BAND) - 120:html.index(LIMIT_BAND)])

    def test_reached_a_licence_long_limit_says_a_higher_licence(self):
        self.flag()
        self.install(kind='trial', limits={'ai_reviews': {'count': 1, 'period': 'licence'}})
        usage.reserve_ai_review(self.db.session).confirm()
        html = self.page('admin', AI_SETTINGS)
        self.assertIn('Reviews through the included AI service wait until a licence with a higher limit is installed.',
                      html)

    def test_reached_with_an_own_provider_the_page_keeps_the_count_and_nothing_waits(self):
        for kind in ('google', 'openrouter', 'custom'):
            with self.subTest(kind=kind):
                self.clean()                        # a fresh count for each kind of provider
                self.forget_own_providers()
                self.own_provider(kind)
                self.reach_the_limit(2)
                html = self.page('sec_admin', AI_SETTINGS)
                band = html[html.index(LIMIT_BAND) - 120:html.index(LIMIT_BAND) + 900]
                self.assertIn('The included AI service has used its 2 reviews for this period.', band)
                self.assertIn('This month; the count starts again on', band)
                self.assertIn(OWN_CONTINUES, band)
                self.assertNotIn('wait until', band)
                self.assertIn('status-band-info', band[:120])

    def test_under_the_limit_an_own_provider_changes_nothing(self):
        self.own_provider()
        self.flag()
        self.install(kind='trial', limits=limits(5))
        html = self.page('admin', AI_SETTINGS)
        self.assertIn('Included AI service reviews used: 0 of 5.', html)
        self.assertNotIn(OWN_CONTINUES, html)

    def test_a_licence_without_an_ai_review_limit_shows_nothing(self):
        self.flag()
        self.install(kind='trial', limits={'projects': 3})
        self.assertNotIn(LIMIT_BAND, self.page('admin', AI_SETTINGS))

    def test_the_licence_page_keeps_its_wording(self):
        self.reach_the_limit(2)
        html = self.page('admin', '/licence/')
        self.assertIn('2 / 2', html)
        self.assertIn('This month; the count starts again on', html)
        self.assertIn('for findings created in the last', html)


class FindingPageTestCase(_NoticeCase):

    def test_flag_off_no_notice_and_retry_stays(self):
        finding_id = self.finding('failed')
        html = self.page('admin', f'/finding/{finding_id}')
        self.assertNotIn('data-ai-limit-notice', html)
        self.assertIn('/ai-review/retry', html)

    def test_under_the_limit_no_notice(self):
        self.flag()
        self.install(kind='trial', limits=limits(5))
        finding_id = self.finding('failed')
        html = self.page('admin', f'/finding/{finding_id}')
        self.assertNotIn('data-ai-limit-notice', html)
        self.assertIn('/ai-review/retry', html)

    def test_reached_the_notice_replaces_the_retry(self):
        self.reach_the_limit(1)
        finding_id = self.finding('failed')
        html = self.page('admin', f'/finding/{finding_id}')
        self.assertIn('data-ai-limit-notice', html)
        self.assertIn(MESSAGE_REACHED, html)
        self.assertNotIn('/ai-review/retry', html)

    def test_reached_with_an_own_provider_there_is_no_notice_and_the_retry_stays(self):
        for kind in ('google', 'openrouter', 'custom'):
            with self.subTest(kind=kind):
                self.clean()                        # a fresh count for each kind of provider
                self.forget_own_providers()
                self.own_provider(kind)
                self.reach_the_limit(1)
                html = self.page('admin', f'/finding/{self.finding("failed")}')
                self.assertNotIn('data-ai-limit-notice', html)
                self.assertNotIn(MESSAGE_REACHED, html)
                self.assertIn('/ai-review/retry', html)

    def test_reached_an_own_provider_in_its_cooldown_is_not_usable_so_the_notice_stays(self):
        from datetime import datetime, timedelta, timezone
        settings = self.app.config['SETTINGS_SERVICE']
        self.own_provider('google')
        settings.set('AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO',
                     (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat())
        self.addCleanup(settings.delete, 'AI_REVIEW_QUOTA_COOLDOWN_UNTIL__GOOGLE_AI_STUDIO')
        self.reach_the_limit(1)
        self.assertIn('data-ai-limit-notice', self.page('admin', f'/finding/{self.finding("failed")}'))

    def test_reached_an_unreviewed_finding_says_so_to_everyone_who_can_open_it(self):
        self.reach_the_limit(1)
        finding_id = self.finding()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertIn('data-ai-limit-notice', self.page(role, f'/finding/{finding_id}'))

    def test_a_finding_outside_ai_review_scope_gets_no_notice(self):
        from models.native import NativeProject
        self.reach_the_limit(1)
        finding_id = self.finding()
        self.db.session.query(NativeProject).update({'ai_review_enabled': False})
        self.db.session.commit()
        self.assertNotIn('data-ai-limit-notice', self.page('admin', f'/finding/{finding_id}'))

    def test_a_review_in_progress_is_not_covered_by_the_notice(self):
        self.reach_the_limit(1)
        finding_id = self.finding('pending')
        self.assertNotIn('data-ai-limit-notice', self.page('admin', f'/finding/{finding_id}'))

    # PROD-05-E-F1: the notice also says when a monthly count starts again.

    def reset_text(self):
        """The reset day as the page writes it (the first of next month, UTC, `ldate('yMMMd')`)."""
        from datetime import datetime, timezone
        from services.locale_service import format_ldate
        with self.app.test_request_context('/'):
            return format_ldate(usage.period_resets_on('month', datetime.now(timezone.utc)), 'yMMMd')

    def test_reached_a_monthly_limit_the_notice_names_the_reset_day(self):
        self.reach_the_limit(1)
        finding_id = self.finding('failed')
        html = self.page('admin', f'/finding/{finding_id}')
        notice = html[html.index('data-ai-limit-notice'):][:900]
        self.assertIn(f'A new review of this finding waits until the count starts again on {self.reset_text()}.', notice)
        self.assertNotIn('until the licence allows it again', notice)

    def test_reached_a_licence_long_limit_keeps_the_plain_sentence(self):
        self.flag()
        self.install(kind='trial', limits={'ai_reviews': {'count': 1, 'period': 'licence'}})
        usage.reserve_ai_review(self.db.session).confirm()
        self.assertTrue(usage.ai_review_cap_reached(self.db.session))
        html = self.page('admin', f'/finding/{self.finding()}')
        self.assertIn('A new review of this finding waits until the licence allows it again.', html)
        self.assertNotIn('the count starts again on', html)

    def test_flag_off_no_reset_day_anywhere(self):
        html = self.page('admin', f'/finding/{self.finding("failed")}')
        self.assertNotIn('the count starts again on', html)

    def test_a_warm_cache_costs_no_counter_read_per_finding_page(self):
        self.reach_the_limit(1)
        finding_id = self.finding()
        self.page('admin', f'/finding/{finding_id}')                    # warms the cached look
        with self.statements() as seen:
            for _ in range(3):
                html = self.page('admin', f'/finding/{finding_id}')
                self.assertIn(f'starts again on {self.reset_text()}', html)
        self.assertFalse([s for s in seen if 'n_licence_usage' in s])

    def test_a_finding_outside_ai_review_scope_names_no_reset_day(self):
        from models.native import NativeProject
        self.reach_the_limit(1)
        finding_id = self.finding()
        self.db.session.query(NativeProject).update({'ai_review_enabled': False})
        self.db.session.commit()
        self.assertNotIn('the count starts again on', self.page('admin', f'/finding/{finding_id}'))


class AdminBandTestCase(_NoticeCase):

    def test_flag_off_no_band_and_no_counter_read(self):
        self.install(kind='trial', limits=limits())
        with self.statements() as seen:
            for role in ('admin', 'sec_admin', 'po', 'user'):
                self.assertNotIn(LIMIT_BAND, self.page(role, ORDINARY_PAGE))
        self.assertFalse([s for s in seen if 'n_licence_usage' in s], 'the counter is not read without the flag')

    def test_under_the_limit_no_band(self):
        self.flag()
        self.install(kind='trial', limits=limits(5))
        usage.reserve_ai_review(self.db.session).confirm()
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                self.assertNotIn('data-status-band', self.page(role, ORDINARY_PAGE))

    def test_reached_managers_read_it_and_link_to_the_licence(self):
        self.reach_the_limit(2)
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                html = self.page(role, ORDINARY_PAGE)
                self.assertIn(LIMIT_BAND, html)
                self.assertIn(MESSAGE_REACHED, html)
                band = html[html.index(LIMIT_BAND):]
                self.assertRegex(band[:900], r'href="/licence/"[^>]*>\s*Open the licence')
                self.assertIn('Reviews through the included AI service wait until the limit allows them again.',
                              band[:900])

    def test_reached_with_an_own_provider_there_is_no_band(self):
        self.own_provider()
        self.reach_the_limit(2)
        for role in ('admin', 'sec_admin'):
            with self.subTest(role=role):
                html = self.page(role, ORDINARY_PAGE)
                self.assertNotIn(LIMIT_BAND, html)
                self.assertNotIn(MESSAGE_REACHED, html)

    def test_reached_nobody_else_reads_it(self):
        self.reach_the_limit(2)
        for role in ('po', 'user'):
            with self.subTest(role=role):
                html = self.page(role, ORDINARY_PAGE)
                self.assertNotIn('data-status-band', html)
                self.assertNotIn(MESSAGE_REACHED, html)

    def test_a_warm_cache_costs_no_counter_read_per_page(self):
        self.reach_the_limit(2)
        self.page('admin', ORDINARY_PAGE)                      # warms the cached look
        with self.statements() as seen:
            for _ in range(3):
                self.assertIn(LIMIT_BAND, self.page('admin', ORDINARY_PAGE))
        self.assertFalse([s for s in seen if 'n_licence_usage' in s])

    def test_a_licence_that_does_not_grant_ai_review_has_no_limit_band(self):
        self.flag()
        self.install(kind='trial', limits=limits(1), rights=('intel_feed',))
        self.db.session.execute(text(
            "INSERT INTO n_licence_usage (meter, period_key, used, updated_at) VALUES ('ai_reviews', :k, 1, now())"),
            {'k': usage.ai_review_limit(self.db.session).key})
        self.db.session.commit()
        self.drop_cap_cache()
        self.assertNotIn(LIMIT_BAND, self.page('admin', ORDINARY_PAGE))

    def test_the_limit_band_comes_before_the_expiry_reminder(self):
        from datetime import timedelta
        from tests.prod_05_support import now
        self.reach_the_limit(1, not_after=now() + timedelta(days=5))
        self.assertTrue(ls.licence_status(self.db.session)['expiring'])
        html = self.page('admin', ORDINARY_PAGE)
        self.assertEqual(html.count('data-status-band='), 1)
        self.assertIn(LIMIT_BAND, html)

    def test_the_period_turning_over_clears_the_cached_look(self):
        from datetime import datetime, timedelta, timezone
        self.reach_the_limit(1)
        later = datetime.now(timezone.utc) + timedelta(days=32)      # always another calendar month
        self.assertFalse(usage.ai_review_cap_reached(self.db.session, now=later))


if __name__ == '__main__':
    unittest.main()
