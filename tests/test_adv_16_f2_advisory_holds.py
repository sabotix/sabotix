"""ADV-16-F2, fix 1 - the advisory side of the content check says why it gave no answer.

Plan: internal plan ADV-16, board row ADV-16-F2. `check_pair` writes `advisory_holds` (or
`reason: no_versions`) beside an advisory-side `unavailable`; the outcome and `combine` do not change. The finding card
and the AI review's evidence text show the reason. Nothing here uses the network.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs
from services import advisory_evidence_service as aes
from tests.test_adv_16_evidence_view import FINDING, CARD, _stored, _verdict

MAVEN_FINDING = ('maven', 'org.example:app', '1.0')
MAVEN_ADVISORY = ('maven', 'org.example:lib', '2.0')
PYPI_FINDING = ('pypi', 'some-app', '1.0')
PYPI_ADVISORY = ('pypi', 'apache-airflow', '3.2.1')
CODE = {'org/example/App.class'}


def _pair(finding, advisory, *, paths, status=None, no_code_known=False, pom_kind=None, versions=None, unindexed=False):
    """check_pair over a hand-made context: the finding holds code, the advisory side is whatever is preset."""
    ctx = acs.ContentContext(session=None, catalog=None, allow_public=False)
    ctx.paths_cache[finding], ctx.sources[finding], ctx.statuses[finding] = CODE, 'public', 'ok'
    ctx.versions_cache[(advisory[0], advisory[1])] = [advisory[2]] if versions is None else versions
    ctx.paths_cache[advisory] = paths
    if status:
        ctx.statuses[advisory] = status
    if no_code_known:
        ctx.no_code_known.add(advisory)
    if pom_kind:
        ctx.pom_kinds[advisory] = pom_kind
    if unindexed:
        ctx.unindexed.add(advisory)
    return acs.check_pair(ctx, finding[0], finding[1], finding[2], advisory[1], ['< 3.9'] if advisory[0] == 'pypi'
                          else ['< 3.0'])


class AdvisoryHoldsTestCase(unittest.TestCase):

    def _hold(self, result):
        self.assertEqual((result['outcome'], result['missing']), (acs.UNAVAILABLE, 'advisory'))
        return result.get('advisory_holds')

    def test_a_resources_only_jar(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=None, status=acs.RESOURCES)
        self.assertEqual(self._hold(result), 'resources')

    def test_a_classless_jar_that_was_read_for_resources(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=set(), status='ok', no_code_known=True)
        self.assertEqual(self._hold(result), 'no_class_checked')

    def test_a_classless_jar_nobody_read_for_resources(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=set(), status='ok')
        self.assertEqual(self._hold(result), 'no_class_unchecked')

    def test_an_empty_pypi_package_is_a_checked_empty_list(self):
        # Since Airflow 3 `apache-airflow` is a meta-package: its wheel holds no module (ok, 0 entries, no error).
        result = _pair(PYPI_FINDING, PYPI_ADVISORY, paths=set(), status='ok')
        self.assertEqual(self._hold(result), 'no_class_checked')

    def test_each_index_status_that_gave_no_list(self):
        for status in ('not_found', 'error', 'too_large'):
            with self.subTest(status):
                result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=None, status=status)
                self.assertEqual(self._hold(result), status)

    def test_a_pom_kind_already_explains_the_pair(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=None, status='not_found', pom_kind='parent')
        self.assertEqual((result['outcome'], result['pom_kind']), (acs.UNAVAILABLE, 'parent'))
        self.assertNotIn('advisory_holds', result)

    def test_no_local_index_keeps_its_own_reason(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths=None, unindexed=True)
        self.assertEqual((result['outcome'], result['reason']), (acs.UNAVAILABLE, 'no_index'))
        self.assertNotIn('advisory_holds', result)

    def test_a_version_list_that_gave_no_version(self):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=False)
        ctx.paths_cache[MAVEN_FINDING], ctx.sources[MAVEN_FINDING], ctx.statuses[MAVEN_FINDING] = CODE, 'public', 'ok'
        ctx.versions_cache[('maven', MAVEN_ADVISORY[1])] = []
        result = acs.check_pair(ctx, 'maven', MAVEN_FINDING[1], MAVEN_FINDING[2], MAVEN_ADVISORY[1], ['< 3.0'])
        self.assertEqual((result['outcome'], result['missing'], result['reason']),
                         (acs.UNAVAILABLE, 'advisory', acs.NO_VERSIONS))
        self.assertNotIn('advisory_holds', result)

    def test_no_version_and_no_list_at_all_is_no_index(self):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=False)
        ctx.paths_cache[MAVEN_FINDING], ctx.sources[MAVEN_FINDING], ctx.statuses[MAVEN_FINDING] = CODE, 'public', 'ok'
        ctx.versions_cache[('maven', MAVEN_ADVISORY[1])] = None
        ctx.unindexed.add(('maven', MAVEN_ADVISORY[1]))
        result = acs.check_pair(ctx, 'maven', MAVEN_FINDING[1], MAVEN_FINDING[2], MAVEN_ADVISORY[1], ['< 3.0'])
        self.assertEqual(result['reason'], 'no_index')

    def test_a_compared_pair_carries_no_hold(self):
        result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, paths={'org/example/Lib.class'}, status='ok')
        self.assertNotEqual(result['outcome'], acs.UNAVAILABLE)
        self.assertNotIn('advisory_holds', result)
        self.assertNotIn('reason', result)

    def test_the_outcome_and_combine_are_what_they_were(self):
        """The hold only explains: removing it leaves the same `unavailable` pair, and `combine` is undecided."""
        for kwargs in (dict(paths=None, status=acs.RESOURCES), dict(paths=set(), status='ok'),
                       dict(paths=None, status='not_found'), dict(paths=None, status='error'),
                       dict(paths=None, status='too_large')):
            with self.subTest(kwargs):
                result = _pair(MAVEN_FINDING, MAVEN_ADVISORY, **kwargs)
                self.assertEqual(result['outcome'], acs.UNAVAILABLE)
                self.assertEqual(acs.combine([result['outcome']]), acs.UNDECIDED)
                self.assertEqual(acs.combine([acs.DISJOINT, result['outcome']]), acs.UNDECIDED)
                self.assertEqual(acs.combine([acs.NO_CODE, result['outcome']]), acs.UNDECIDED)
                self.assertEqual(acs.combine([acs.BUNDLED, result['outcome']]), acs.CARRIES_CODE)
                self.assertEqual(acs.combine([acs.PARTIAL, result['outcome']]), acs.PARTIAL_RESULT)
                self.assertEqual(set(result) - {'advisory_holds'},
                                 {'advisory_package', 'finding_version', 'ranges', 'finding_source',
                                  'advisory_version', 'outcome', 'missing'}, 'no other field came with the hold')

    def test_the_fingerprint_does_not_read_the_evidence(self):
        # A stored `undecided` row is checked again by the sweep because of its result, not its evidence.
        import inspect
        self.assertNotIn('content_evidence', inspect.getsource(acs.advisory_fingerprint))
        source = inspect.getsource(acs.record_content_results)
        self.assertIn("verdict.content_result not in (None, UNDECIDED)", source)


class AiEvidenceTestCase(unittest.TestCase):

    def _package(self, item):
        item = {'advisory_package': 'org.example:lib', 'outcome': 'unavailable', 'missing': 'advisory', **item}
        content = aes.content_check_evidence(_stored('undecided', [item]))
        return content['packages'][0], content['meanings']

    def test_every_hold_reaches_the_model_with_its_meaning(self):
        for hold in ('resources', 'no_class_checked', 'no_class_unchecked', 'not_found', 'error', 'too_large'):
            with self.subTest(hold):
                package, meanings = self._package({'advisory_holds': hold})
                self.assertEqual(package['advisory_holds'], hold)
                self.assertIn("the advisory package's artifact", meanings[f'advisory_{hold}'])
                self.assertIn('undecided', meanings[f'advisory_{hold}'])

    def test_no_versions_reaches_the_model(self):
        package, meanings = self._package({'reason': 'no_versions'})
        self.assertEqual(package['advisory_holds'], 'no_versions')
        self.assertIn('no version of the advisory package', meanings['advisory_no_versions'])

    def test_the_finding_side_meanings_are_not_overwritten(self):
        item = {'advisory_package': 'org.example:ui', 'outcome': 'unavailable', 'missing': 'finding',
                'finding_holds': 'resources'}
        meanings = aes.content_check_evidence(_stored('undecided', [item]))['meanings']
        self.assertEqual(meanings['resources'], aes.CONTENT_HOLDS_MEANINGS['resources'])
        self.assertNotIn('advisory_resources', meanings)

    def test_a_pair_without_a_hold_has_none(self):
        package, meanings = self._package({})
        self.assertNotIn('advisory_holds', package)
        self.assertFalse([k for k in meanings if k.startswith('advisory_')])


ADVISORY_TEXTS = {
    'resources': ("the advisory package's artifact has no classes but carries web resources, scripts or native "
                  'libraries, so there is nothing to compare',
                  'güvenlik duyurusundaki paketin yapıtında sınıf yok ama web kaynakları, betikler ya da yerel '
                  'kütüphaneler var; karşılaştıracak bir şey yok'),
    'no_class_checked': ("the advisory package's artifact holds no code files, so there is nothing to compare",
                         'güvenlik duyurusundaki paketin yapıtında kod dosyası yok; karşılaştıracak bir şey yok'),
    'no_class_unchecked': ("the advisory package's artifact has no classes, and nobody has checked whether it "
                           'carries web resources, scripts or native libraries, so there is nothing to compare',
                           'güvenlik duyurusundaki paketin yapıtında sınıf yok ve web kaynakları, betikler ya da '
                           'yerel kütüphaneler taşıyıp taşımadığını kimse kontrol etmedi; karşılaştıracak bir şey '
                           'yok'),
    'not_found': ("the advisory package's artifact was not found in the registry",
                  'güvenlik duyurusundaki paketin yapıtı depoda bulunamadı'),
    'error': ("reading the advisory package's artifact failed", 'güvenlik duyurusundaki paketin yapıtı okunamadı'),
    'too_large': ("the advisory package's artifact is too large to read",
                  'güvenlik duyurusundaki paketin yapıtı okunamayacak kadar büyük'),
    'no_versions': ('no version of the advisory package could be chosen',
                    'güvenlik duyurusundaki paket için karşılaştırılacak bir sürüm seçilemedi'),
}
GENERIC_EN = 'the advisory package could not be read'


def _item(hold):
    item = {'advisory_package': 'org.example:lib', 'finding_version': '1.0', 'outcome': 'unavailable',
            'missing': 'advisory'}
    if hold == 'no_versions':
        item['reason'] = 'no_versions'
    elif hold:
        item['advisory_holds'] = hold
    return item


class CardTestCase(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        os.environ['DISABLE_SCHEDULER'] = '1'
        from tests import pg_support
        pg_support.reset_schema()
        from app import create_app
        from services.migration_service import run_migrations
        cls.app = create_app()
        cls.app.config['TESTING'] = True
        with cls.app.app_context():
            run_migrations(cls.app)

    def render(self, evidence, locale=None):
        from flask_babel import force_locale
        with self.app.test_request_context('/'):
            template = self.app.jinja_env.from_string(CARD)
            if locale:
                with force_locale(locale):
                    return template.render(finding=FINDING, v=_verdict('undecided', evidence))
            return template.render(finding=FINDING, v=_verdict('undecided', evidence))

    def test_each_reason_is_drawn_in_english(self):
        for hold, (english, _turkish) in ADVISORY_TEXTS.items():
            with self.subTest(hold):
                html = self.render([_item(hold)])
                self.assertIn(f'data-content-advisory-hold="{hold}"', html)
                self.assertIn(english, html)
                self.assertNotIn(GENERIC_EN, html)
                for other, (other_english, _t) in ADVISORY_TEXTS.items():
                    if other != hold:
                        self.assertNotIn(other_english, html)

    def test_each_reason_is_drawn_in_turkish(self):
        for hold, (_english, turkish) in ADVISORY_TEXTS.items():
            with self.subTest(hold):
                html = self.render([_item(hold)], locale='tr')
                self.assertIn(turkish, html)

    def test_a_pair_without_a_reason_keeps_the_generic_text(self):
        html = self.render([_item(None)])
        self.assertIn(GENERIC_EN, html)
        self.assertNotIn('data-content-advisory-hold', html)

    def test_the_finding_side_texts_are_unchanged(self):
        finding_side = {'advisory_package': 'org.example:ui', 'finding_version': '1.0', 'outcome': 'unavailable',
                        'missing': 'finding', 'finding_holds': 'resources'}
        html = self.render([finding_side])
        self.assertIn('data-content-resources', html)
        self.assertNotIn('data-content-advisory-hold', html)


if __name__ == '__main__':
    unittest.main()
