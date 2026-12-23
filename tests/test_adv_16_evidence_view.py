"""ADV-16 part 3 — the finding card's two new labels, the AI review's content evidence, and the webjar guard.

Plan: internal plan ADV-16. Round two (review items 8 and 9): the Turkish test renders
through the real catalogue in the tree (`translations/tr`, regenerated with `scripts/i18n.sh`), the stand-in basis
line shows only for a pair that was compared, and `_dependency_identity_and_evidence` is tested against PostgreSQL
with a real `NativeFindingAdvisoryVerdict` row. Nothing here uses the network.
"""
import io
import os
import sys
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from services import advisory_content_service as acs
from services import advisory_evidence_service as aes

# Round three: "distribution" only (round two narrowed `aggregate` to a pure distribution POM).
AGGREGATE_EN = 'a coordinate without code (a distribution POM); the decision comes from the other named packages'
RESOURCES_EN = ('this artifact has no classes but carries web resources, scripts or native libraries, so it is not '
                'taken as holding no code')
# Text round (2026-10-04): the finding side's `no_class_unchecked` has its own sentence.
UNCHECKED_EN = ('this artifact has no classes, and nobody has checked whether it carries web resources, scripts or '
                'native libraries, so it is not taken as holding no code')
GENERIC_EN = 'this artifact could not be read'
NEAREST_EN = ('The vulnerable versions are no longer in the registry; compared with the nearest published version '
              '%(version)s.')
#: As `translations/tr/LC_MESSAGES/messages.po` holds them (the organizer's wording, not the handoff's proposal).
TURKISH = {
    AGGREGATE_EN: "kod taşımayan bir koordinat (dağıtım POM'u); karar adı geçen diğer paketlerden çıkar",
    RESOURCES_EN: ('bu yapıtta sınıf yok ama web kaynakları, betikler ya da yerel kütüphaneler var; bu yüzden '
                   'kodsuz sayılmaz'),
    UNCHECKED_EN: ('bu yapıtta sınıf yok ve web kaynakları, betikler ya da yerel kütüphaneler taşıyıp taşımadığını '
                   'kimse kontrol etmedi; bu yüzden kodsuz sayılmaz'),
    GENERIC_EN: 'bu yapıt okunamadı',
    NEAREST_EN: 'Zafiyetli sürümler artık depoda yok; yayımlanmış en yakın sürüm %(version)s ile karşılaştırıldı.',
}

FINDING = SimpleNamespace(id=1, component_name='tomcat-embed-core', component_version='10.1.53',
                          cve='CVE-2026-34486', file_path='pom.xml')
CARD = "{% import 'partials/components.html' as ui %}{{ ui.identity_block(finding, 'package', advisory_verdict=v) }}"

TOMCAT = {'advisory_package': 'org.apache.tomcat:tomcat', 'advisory_version': '10.1.53', 'outcome': 'aggregate',
          'packaging': 'pom', 'advisory_source': 'public', 'finding_source': 'public'}
TRIBES = {'advisory_package': 'org.apache.tomcat:tomcat-tribes', 'advisory_version': '10.1.53', 'outcome': 'disjoint',
          'shared': 0, 'advisory_entries': 152, 'finding_entries': 1541, 'advisory_source': 'public',
          'finding_source': 'public'}
LITELLM = {'advisory_package': 'litellm', 'advisory_version': '1.44.0', 'outcome': 'disjoint', 'shared': 0,
           'advisory_entries': 400, 'finding_entries': 12, 'advisory_version_basis': 'nearest_published',
           'vulnerable_versions_published': 0}
WEBJAR = {'advisory_package': 'org.example:ui', 'finding_version': '1.0', 'outcome': 'unavailable',
          'missing': 'finding', 'finding_holds': 'resources'}
UNCHECKED = {'advisory_package': 'org.example:ui', 'finding_version': '1.0', 'outcome': 'unavailable',
             'missing': 'finding', 'finding_holds': 'no_class_unchecked'}
UNREAD = {'advisory_package': 'org.example:ui', 'finding_version': '1.0', 'outcome': 'unavailable',
          'missing': 'finding'}


def _stored(result, evidence, *, verdict='mismatch', stale=False):
    """A verdict row as `content_check_evidence` reads it: its fingerprint matches its advisory data unless `stale`."""
    row = SimpleNamespace(verdict=verdict, content_result=result, content_evidence=evidence,
                          advisory_ids=['GHSA-69r9-qgr7-g2wj'],
                          advisory_packages=[{'canonical_ecosystem': 'maven', 'name': e['advisory_package'],
                                              'vulnerable_version_range': '= 10.1.53'} for e in evidence])
    row.content_advisory_fingerprint = acs.advisory_fingerprint(row)
    if stale:
        row.advisory_packages = [dict(p, vulnerable_version_range='< 10.1.60') for p in row.advisory_packages]
    return row


def _verdict(result, evidence):
    return {'verdict': 'mismatch', 'advisory_ids': ['GHSA-69r9-qgr7-g2wj'],
            'advisory_packages': [{'name': e['advisory_package']} for e in evidence], 'advisory_data_as_of': None,
            'named_package_status': None, 'human_action': None, 'human_action_at': None,
            'content_result': result, 'content_evidence': evidence, 'auto_action': None, 'auto_action_at': None}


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

    def render(self, result, evidence, locale=None):
        from flask_babel import force_locale
        with self.app.test_request_context('/'):
            template = self.app.jinja_env.from_string(CARD)
            if locale:
                with force_locale(locale):
                    return template.render(finding=FINDING, v=_verdict(result, evidence))
            return template.render(finding=FINDING, v=_verdict(result, evidence))

    def test_the_aggregate_label(self):
        html = self.render('absent', [TOMCAT, TRIBES])
        self.assertIn('data-content-aggregate', html)
        self.assertIn(AGGREGATE_EN, html)
        self.assertIn('data-content-pair="aggregate"', html)

    def test_the_nearest_published_label_names_the_version(self):
        html = self.render('absent', [LITELLM])
        self.assertIn('data-content-basis="nearest_published"', html)
        self.assertIn(NEAREST_EN % {'version': '1.44.0'}, html)

    def test_no_basis_line_for_a_vulnerable_version(self):
        html = self.render('absent', [TRIBES])
        self.assertNotIn('data-content-basis', html)
        self.assertNotIn('data-content-aggregate', html)

    def test_no_basis_line_for_a_pair_that_was_not_compared(self):
        # Round two, item 8: a stand-in was chosen, but its file list could not be read: nothing was compared.
        unread = {'advisory_package': 'litellm', 'advisory_version': '1.44.0', 'outcome': 'unavailable',
                  'missing': 'advisory', 'advisory_version_basis': 'nearest_published',
                  'vulnerable_versions_published': 0}
        html = self.render('undecided', [unread])
        self.assertNotIn('data-content-basis', html)
        self.assertNotIn(NEAREST_EN % {'version': '1.44.0'}, html)

    def test_the_basis_line_for_every_compared_outcome(self):
        for outcome in ('disjoint', 'bundled', 'relocated_bundle', 'partial'):
            with self.subTest(outcome):
                item = {'advisory_package': 'litellm', 'advisory_version': '1.44.0', 'outcome': outcome,
                        'advisory_version_basis': 'nearest_published'}
                self.assertIn('data-content-basis="nearest_published"', self.render('absent', [item]))
        counted = dict(LITELLM, outcome='something_new')
        self.assertIn('data-content-basis="nearest_published"', self.render('absent', [counted]),
                      'file counts mean the pair was compared, whatever the outcome is called')

    def test_the_webjar_line(self):
        html = self.render('undecided', [WEBJAR])
        self.assertIn('data-content-resources', html)
        self.assertIn(RESOURCES_EN, html)

    def test_the_unchecked_line_has_its_own_text(self):
        html = self.render('undecided', [UNCHECKED])
        self.assertIn('data-content-unchecked', html)
        self.assertIn(UNCHECKED_EN, html)
        self.assertNotIn('data-content-resources', html)
        self.assertNotIn(RESOURCES_EN, html)
        self.assertNotIn(GENERIC_EN, html, 'no_class_unchecked no longer falls through to the generic text')

    def test_the_resources_line_names_native_libraries(self):
        html = self.render('undecided', [WEBJAR])
        self.assertIn('native libraries', html)
        self.assertNotIn('data-content-unchecked', html)
        self.assertNotIn(UNCHECKED_EN, html)
        self.assertNotIn(GENERIC_EN, html)

    def test_an_unread_artifact_keeps_the_generic_text(self):
        html = self.render('undecided', [UNREAD])
        self.assertIn(GENERIC_EN, html)
        self.assertNotIn('data-content-unchecked', html)
        self.assertNotIn('data-content-resources', html)

    def test_turkish_for_each_finding_holds_case(self):
        for item, expected in ((WEBJAR, RESOURCES_EN), (UNCHECKED, UNCHECKED_EN), (UNREAD, GENERIC_EN)):
            with self.subTest(item.get('finding_holds')):
                html = self.render('undecided', [item], locale='tr')
                self.assertIn(TURKISH[expected], html)
                for other in (RESOURCES_EN, UNCHECKED_EN, GENERIC_EN):
                    self.assertNotIn(other, html)
                others = [TURKISH[o] for o in (RESOURCES_EN, UNCHECKED_EN, GENERIC_EN) if o != expected]
                for text in others:
                    self.assertNotIn(text, html)

    def test_turkish_through_the_catalogue(self):
        html = self.render('absent', [TOMCAT, TRIBES, LITELLM], locale='tr')
        webjar = self.render('undecided', [WEBJAR], locale='tr')
        self.assertIn(TURKISH[AGGREGATE_EN], html)
        self.assertIn(TURKISH[NEAREST_EN] % {'version': '1.44.0'}, html)
        self.assertIn(TURKISH[RESOURCES_EN], webjar)
        self.assertNotIn(AGGREGATE_EN, html)


class AiEvidenceTestCase(unittest.TestCase):

    def test_the_two_new_names_are_explained(self):
        content = aes.content_check_evidence(_stored('absent', [TOMCAT, TRIBES, LITELLM]))
        self.assertEqual(content['result'], 'absent')
        self.assertIn('aggregate', content['meanings'])
        self.assertIn('packaging=pom', content['meanings']['aggregate'])
        self.assertIn('nearest_published', content['meanings'])
        self.assertIn('published any more', content['meanings']['nearest_published'])
        litellm = next(p for p in content['packages'] if p['advisory_package'] == 'litellm')
        self.assertEqual((litellm['advisory_version_basis'], litellm['vulnerable_versions_published']),
                         ('nearest_published', 0))
        self.assertNotIn('advisory_source', litellm, 'only what the model needs')

    def test_the_basis_is_explained_only_for_a_compared_pair(self):
        unread = {'advisory_package': 'litellm', 'advisory_version': '1.44.0', 'outcome': 'unavailable',
                  'missing': 'advisory', 'advisory_version_basis': 'nearest_published',
                  'vulnerable_versions_published': 0}
        self.assertNotIn('nearest_published', aes.content_check_evidence(_stored('undecided', [unread]))['meanings'])
        self.assertIn('nearest_published', aes.content_check_evidence(_stored('absent', [LITELLM]))['meanings'])

    def test_the_webjar_note_is_explained(self):
        content = aes.content_check_evidence(_stored('undecided', [WEBJAR]))
        self.assertIn('resources', content['meanings'])

    def test_an_unchecked_finding_has_no_content_evidence(self):
        self.assertIsNone(aes.content_check_evidence(_stored(None, [])))
        self.assertIsNone(aes.content_check_evidence(None))

    def test_a_verdict_the_check_does_not_apply_to_gives_nothing(self):
        # Round two, item 5: the name verdict moved to match after the content was checked.
        for verdict in ('match', 'unknown_package', None):
            with self.subTest(verdict=verdict):
                self.assertIsNone(aes.content_check_evidence(_stored('absent', [TRIBES], verdict=verdict)))
        self.assertIsNotNone(aes.content_check_evidence(_stored('absent', [TRIBES], verdict='undecided')))

    def test_a_result_of_older_advisory_data_gives_nothing(self):
        self.assertIsNone(aes.content_check_evidence(_stored('absent', [TRIBES], stale=True)))
        unrecorded = _stored('absent', [TRIBES])
        unrecorded.content_advisory_fingerprint = None
        self.assertIsNone(aes.content_check_evidence(unrecorded))

    def test_the_prompt_version_moved_with_the_contract(self):
        # Round two, item 6: the evidence the model sees changed, so earlier answers are a different cohort.
        from services import ai_review_service
        self.assertEqual(ai_review_service.AI_REVIEW_PROMPT_VERSION, 'structured-v3')

    def test_the_prompt_tells_the_model_what_they_mean(self):
        from services import ai_review_service
        finding = SimpleNamespace(title='t', component_name='tomcat-embed-core', component_version='10.1.53',
                                  cve='CVE-2026-34486', severity='High', description='d', advisory_id=None)
        content = aes.content_check_evidence(_stored('absent', [TOMCAT]))
        with mock.patch.object(ai_review_service, 'default_of', return_value=4000), \
                mock.patch.object(ai_review_service, '_finalize_prompt', side_effect=lambda prompt, _task: prompt), \
                mock.patch.object(ai_review_service, '_structured_output_contract', return_value=''), \
                mock.patch.object(ai_review_service, '_prompt_cve_line', return_value='CVE-2026-34486'), \
                mock.patch.object(ai_review_service, '_sanitized_evidence', side_effect=lambda v, *a: (v, False)), \
                mock.patch.object(ai_review_service, '_completeness_note', return_value=''):
            prompt = ai_review_service._build_dependency_prompt(
                finding, advisory_evidence={'lookup_status': 'found', 'content_check': content})
        self.assertIn('outcome=aggregate', prompt)
        self.assertIn('advisory_version_basis=nearest_published', prompt)
        self.assertIn('"aggregate"', prompt, 'the evidence itself carries the meanings')


class DependencyEvidenceDbTestCase(unittest.TestCase):
    """Round two, item 9: `_dependency_identity_and_evidence` reads a real verdict row from PostgreSQL."""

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

    def setUp(self):
        from models import db
        from models.native import NativeEnvironment, NativeProduct, NativeProject, NativeScanTool, NativeTest
        self.ctx = self.app.app_context()
        self.ctx.push()
        self.addCleanup(self.ctx.pop)
        self.addCleanup(db.session.remove)
        self.addCleanup(db.session.rollback)
        self.db = db
        product = NativeProduct(name=f'adv16ai-{self._testMethodName}')
        db.session.add(product)
        db.session.flush()
        project = NativeProject(name=f'adv16ai-project-{self._testMethodName}', prod_type_id=product.id)
        db.session.add(project)
        db.session.flush()
        env = NativeEnvironment(name='Production', product_id=project.id)
        tool = NativeScanTool(name=f'dc-{self._testMethodName}')
        db.session.add_all([env, tool])
        db.session.flush()
        test = NativeTest(title='SCA Scan', environment_id=env.id, scan_tool_id=tool.id)
        db.session.add(test)
        db.session.flush()
        from models.native import NativeFinding
        self.finding = NativeFinding(
            title='tomcat-embed-core - CVE-2026-34486', severity='High', active=True, false_p=False,
            duplicate=False, out_of_scope=False, risk_accepted=False, component_name='tomcat-embed-core',
            component_version='10.1.53', cve='CVE-2026-34486', file_path='pom.xml', test_id=test.id,
            tags=['sca', 'ecosystem:maven', 'purl-namespace:org.apache.tomcat.embed'])
        db.session.add(self.finding)
        db.session.commit()

    def _verdict(self, *, verdict='mismatch', stale=False):
        from models.native import NativeFindingAdvisoryVerdict
        packages = [{'ecosystem': 'Maven', 'canonical_ecosystem': 'maven', 'name': e['advisory_package'],
                     'vulnerable_version_range': '= 10.1.53', 'first_patched_version': '10.1.54'}
                    for e in (TOMCAT, TRIBES)]
        row = NativeFindingAdvisoryVerdict(
            finding_id=self.finding.id, ecosystem='maven', cve=self.finding.cve, verdict=verdict,
            advisory_ids=['GHSA-69r9-qgr7-g2wj'], advisory_packages=packages, advisory_data_as_of=acs._now(),
            content_result='absent', content_evidence=[TOMCAT, TRIBES], content_checked_at=acs._now())
        row.content_advisory_fingerprint = acs.advisory_fingerprint(row)
        if stale:
            # The advisory changed after the check: its fingerprint no longer matches the stored one.
            row.advisory_packages = [dict(p, vulnerable_version_range='< 10.1.60') for p in packages]
        self.db.session.add(row)
        self.db.session.commit()
        self.db.session.expire_all()
        from models.native import NativeFinding
        return self.db.session.get(NativeFinding, self.finding.id)

    def _evidence(self, finding):
        from services import ai_review_service
        with mock.patch('services.advisory_evidence_service.collect_advisory_evidence',
                        return_value={'lookup_status': 'not_found'}) as collect:
            evidence = ai_review_service._dependency_identity_and_evidence(finding)
        self.assertEqual(collect.call_args.kwargs.get('advisory_id'), None)
        return evidence

    def test_a_checked_verdict_with_its_current_fingerprint_gives_the_content_check(self):
        evidence = self._evidence(self._verdict())
        content = evidence['content_check']
        self.assertEqual(content['result'], 'absent')
        self.assertEqual([p['advisory_package'] for p in content['packages']],
                         ['org.apache.tomcat:tomcat', 'org.apache.tomcat:tomcat-tribes'])
        self.assertIn('aggregate', content['meanings'])
        self.assertEqual(evidence['installed_version'], '10.1.53')

    def test_a_verdict_outside_the_checked_ones_gives_none(self):
        self.assertNotIn('content_check', self._evidence(self._verdict(verdict='match')))

    def test_a_stale_fingerprint_gives_none(self):
        self.assertNotIn('content_check', self._evidence(self._verdict(stale=True)))

    def test_no_verdict_row_gives_none(self):
        self.assertNotIn('content_check', self._evidence(self.finding))


def _jar(names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as jar:
        for name in names:
            jar.writestr(name, b'')
    return buffer.getvalue()


class WebjarGuardTestCase(unittest.TestCase):

    def _fetch(self, names):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        with mock.patch.object(acs, 'http_get', return_value=('ok', _jar(names))):
            return acs.fetch_maven_paths(ctx, 'org.webjars:swagger-ui', '5.0.0')

    def test_a_webjar_without_classes_is_resources_not_an_empty_list(self):
        status, paths, _source, error = self._fetch(['META-INF/MANIFEST.MF',
                                                     'META-INF/resources/webjars/swagger-ui/5.0.0/index.css'])
        self.assertEqual((status, paths), (acs.RESOURCES, None))
        self.assertIn('web resources', error)

    def test_a_js_file_anywhere_counts(self):
        self.assertEqual(self._fetch(['META-INF/MANIFEST.MF', 'static/app.js'])[0], acs.RESOURCES)

    def test_a_starter_jar_is_still_an_empty_list(self):
        # spring-boot-starter-*: only metadata. Still "no code", as the 174 closures in production.
        self.assertEqual(self._fetch(['META-INF/MANIFEST.MF', 'META-INF/maven/x/pom.xml'])[:2], ('ok', set()))

    def test_classes_win_over_resources(self):
        status, paths, _source, _error = self._fetch(['a/B.class', 'META-INF/resources/webjars/x/1/y.js'])
        self.assertEqual((status, paths), ('ok', {'a/B.class'}))

    def test_the_finding_side_is_unavailable_not_no_code(self):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        key = ('maven', 'org.webjars:swagger-ui', '5.0.0')
        ctx.paths_cache[key], ctx.statuses[key], ctx.sources[key] = None, acs.RESOURCES, 'public'
        result = acs.check_pair(ctx, 'maven', 'org.webjars:swagger-ui', '5.0.0', 'org.example:ui', ['< 2.0'])
        self.assertEqual((result['outcome'], result['missing'], result['finding_holds']),
                         (acs.UNAVAILABLE, 'finding', 'resources'))
        self.assertEqual(acs.combine([result['outcome']]), acs.UNDECIDED)

    def test_an_empty_list_on_the_finding_side_is_still_no_code(self):
        ctx = acs.ContentContext(session=None, catalog=None, allow_public=True)
        key = ('maven', 'org.springframework.boot:spring-boot-starter-web', '3.3.0')
        ctx.paths_cache[key], ctx.statuses[key], ctx.sources[key] = set(), 'ok', 'public'
        ctx.no_code_known.add(key)      # round three: the jar was read for resources too (RESOURCES_CHECKED_NOTE)
        result = acs.check_pair(ctx, 'maven', key[1], key[2], 'org.springframework:spring-web', ['< 6.1.14'])
        self.assertEqual(result['outcome'], acs.NO_CODE)


if __name__ == '__main__':
    unittest.main()
