"""ADV-15 step (e): what a person sees of where the content check's lists came from, and why it could not answer.

- `content_source_service` turns the stored strings (`public`, `feed:<snapshot>`, a registry profile's name) into a
  kind and a name; a source learned later (step c's scan upload) is one more row of SOURCE_KINDS, and a cause one more
  row of CAUSES, with nothing else changed;
- the finding card says, beside each pair, which lists were read from where, and "no local index" when nothing local
  had them; evidence written before the source was recorded still draws;
- the dry run splits `undecided` by cause without moving any number it had, and counts the answers by source;
- the Advisory tab shows the index by source and how many findings wait for an index;
- Connected features lists the registry profiles as a row of their own.

Plan: internal plan ADV-15, "Görünüm". Nothing here reaches the network.
"""
import os
import re
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from flask_babel import force_locale, lazy_gettext

from services import content_source_service as css
from tests.test_adv_13_auto_dismiss import _DbCase, acs


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _pair(outcome='disjoint', **extra):
    base = {'advisory_package': 'io.netty:netty-resolver-dns', 'advisory_version': '4.1.132.Final',
            'finding_version': '4.1.132.Final', 'ranges': ['< 4.1.135.Final'], 'outcome': outcome}
    base.update(extra)
    return base


def _read(outcome='disjoint', finding='public', advisory='public', versions='public', **extra):
    """A pair that was compared, with the source of each list it read."""
    fields = {'finding_source': finding, 'advisory_source': advisory, 'versions_source': versions, 'shared': 0,
              'advisory_entries': 91, 'finding_entries': 64}
    fields.update(extra)
    return _pair(outcome, **fields)


def _conflict(side='finding', index='feed:2026-09-30'):
    """The pair step (c) writes when the scan's list for one side disagrees with the stored index."""
    extra = {'finding_source': 'scan:812', 'versions_source': 'feed:2026-09-30'} if side == 'advisory' else {}
    return _pair('unavailable', missing=side, reason='conflict', conflict=f'scan_vs_{acs.source_kind(index)}',
                 scan_source='scan:812', index_source=index, **extra)


class SourceWordsTestCase(unittest.TestCase):

    def test_the_three_forms_of_a_stored_source(self):
        public, feed, profile = css.describe('public'), css.describe('feed:feed-1050'), css.describe('nexus')
        self.assertEqual((public.key, public.name), ('public', None))
        self.assertEqual((feed.key, feed.name), ('feed', 'feed-1050'))
        self.assertEqual((profile.key, profile.name), ('registry', 'nexus'))
        self.assertEqual((css.describe(' public ').key, css.describe('feed:').name), ('public', None))
        for nothing in (None, '', '  ', 7, {}):
            self.assertIsNone(css.describe(nothing))

    def test_a_profile_is_a_registry_whatever_its_name_looks_like(self):
        # Only the exact word and the `feed:` prefix are taken; "feed" or "registry" alone are profile names.
        self.assertEqual([css.describe(name).key for name in ('feed', 'registry', 'unknown', 'Public')],
                         ['registry'] * 4)

    def test_a_profile_cannot_be_named_like_a_source_that_is_not_a_profile(self):
        """`describe` reads the exact word `public` and the `feed:` prefix as the public registry and the intel feed, so
        a profile with such a name would be drawn and counted as one of them. The save refuses the names
        (`reserved_source_name`); a name that only looks like one, in another case, is refused too."""
        for name in ('public', 'Public', 'PUBLIC', ' public ', 'feed:', 'feed:x', 'FEED:snapshot', 'Feed: 1050'):
            with self.subTest(reserved=name):
                self.assertTrue(css.reserved_source_name(name))
        for name in ('nexus', 'public-mirror', 'my public', 'publicly', 'feed', 'feedback', 'feeds:x', 'x feed:y',
                     'registry', 'unknown', '', '  ', None):
            with self.subTest(free=name):
                self.assertFalse(css.reserved_source_name(name))

    def test_every_name_describe_takes_for_another_source_is_reserved(self):
        """Both read the same rows, so they cannot drift: whatever `describe` does not call a profile is reserved."""
        for raw in ('public', 'feed:', 'feed:feed-1050'):
            self.assertNotEqual(css.describe(raw).key, 'registry')
            self.assertTrue(css.reserved_source_name(raw), raw)
        self.assertEqual(css.describe('nexus').key, 'registry')
        self.assertFalse(css.reserved_source_name('nexus'))

    def test_a_source_learned_later_reserves_its_own_form(self):
        # Step (c)'s scan upload is a real row now and reserves `scan:` itself; a made-up later source stands in.
        self.assertTrue(css.reserved_source_name('scan:42'))
        later = css.SourceKind('mirror', lazy_gettext('Mirror'), lazy_gettext('From a mirror.'), reach=0,
                               prefix='mirror:')
        self.assertFalse(css.reserved_source_name('mirror:42'))
        with mock.patch.object(css, 'SOURCE_KINDS', (later,) + css.SOURCE_KINDS):
            self.assertTrue(css.reserved_source_name('mirror:42'))
            self.assertTrue(css.reserved_source_name('public'))
        self.assertFalse(css.reserved_source_name('mirror:42'), 'and nothing is left behind')

    def test_kinds_are_ordered_by_reach_and_what_is_not_recorded_comes_last(self):
        rows = [('public', 5), ('feed:a', 1), ('feed:b', 2), ('nexus', 3), ('artifactory', 4), (None, 6), ('public', 0)]
        entries = css.stored_counts(rows)
        self.assertEqual([(e['key'], e['count']) for e in entries],
                         [('feed', 3), ('registry', 7), ('public', 5), ('unknown', 6)])
        self.assertEqual([e['key'] for e in css.kind_counts({'public': 2, 'feed': 1, 'unknown': 9, 'gone': 4})],
                         ['feed', 'public', 'unknown'])
        self.assertEqual(css.kind_counts({'gone': 4})[0]['key'], 'unknown', 'a kind that no longer exists')
        self.assertEqual(css.stored_counts([]), [])

    def test_a_source_learned_later_is_one_row(self):
        # Step (c)'s scan upload came as one row of SOURCE_KINDS, the nearest source: nothing that draws changed.
        self.assertEqual([(k.key, k.reach) for k in css.SOURCE_KINDS],
                         [('scan', 0), ('feed', 1), ('registry', 2), ('public', 3)])
        self.assertEqual((css.describe('scan:42').key, css.describe('scan:42').name), ('scan', '42'))
        self.assertEqual([css.describe(name).key for name in ('nexus', 'scan', 'scan-mirror')], ['registry'] * 3,
                         'only the `scan:` prefix is a scan; a profile may be called scan')
        self.assertEqual([e['key'] for e in css.stored_counts([('public', 1), ('scan:7', 2), ('feed:x', 3)])],
                         ['scan', 'feed', 'public'])
        evidence = [_read(finding='scan:42', advisory='feed:f', versions='feed:f')]
        self.assertEqual(css.answer_source_key(evidence), 'feed', 'the farthest list decides, not the nearest')
        self.assertEqual(css.answer_source_key([_read(finding='scan:42', advisory='scan:42', versions='feed:f')]),
                         'feed')
        view = css.pair_view(evidence[0])
        self.assertEqual([(g['key'], g['name'], g['roles']) for g in view['sources']],
                         [('scan', '42', ['this artifact']), ('feed', 'f', ['advisory package', 'version list'])])
        self.assertEqual(css.summary_breakdown({'by_source': {'closed': {'scan': 4}}})['closed'][0]['key'], 'scan')
        # The step (c) code that names a source for its evidence reads it the same way.
        self.assertEqual([acs.source_kind(raw) for raw in ('scan:42', 'feed:f', 'nexus', 'public', None)],
                         ['scan', 'feed', 'registry', 'public', 'unknown'])
        # And the next source is one row too, and leaves nothing behind.
        mirror = css.SourceKind('mirror', lazy_gettext('Mirror'), lazy_gettext('From a mirror.'), reach=1,
                                prefix='mirror:')
        with mock.patch.object(css, 'SOURCE_KINDS', (mirror,) + css.SOURCE_KINDS):
            self.assertEqual((css.describe('mirror:m').key, acs.source_kind('mirror:m')), ('mirror', 'mirror'))
        self.assertEqual(css.describe('mirror:m').key, 'registry')

    def test_a_cause_learned_later_is_one_row(self):
        # Step (c)'s conflict came as one row of CAUSES, before `unavailable`, whose outcome a conflicting pair has.
        self.assertEqual([key for key, _label, _hint in css.CAUSES],
                         ['no_index', 'conflict', 'unavailable', 'unsupported'])
        pair = _pair('unavailable', conflict='scan_vs_feed')
        self.assertEqual(css.pair_cause(pair), 'conflict')
        self.assertEqual(css.undecided_cause([_pair('unsupported'), pair]), 'conflict')
        self.assertEqual([e['key'] for e in css.summary_breakdown(
            {'undecided_by': {'conflict': 2, 'no_index': 1, 'unavailable': 3}})['undecided']],
            ['no_index', 'conflict', 'unavailable'])
        # And the next cause is one row too.
        stale = ('stale', lazy_gettext('Stale'), lazy_gettext('An old list.'))
        with mock.patch.object(css, 'CAUSES', css.CAUSES + (stale,)):
            self.assertEqual(css.pair_cause(_pair('disjoint', stale=True)), 'stale')
        self.assertIsNone(css.pair_cause(_pair('disjoint', stale=True)))

    def test_a_conflict_counts_as_a_conflict_not_as_could_not_be_read(self):
        """The pair step (c) writes when a scan's list and the index disagree: `outcome: unavailable` like a failed
        read, told apart by its `reason` and its `conflict` field."""
        for side in ('finding', 'advisory'):
            with self.subTest(side=side):
                conflict = _conflict(side)
                self.assertEqual(css.pair_cause(conflict), 'conflict')
                self.assertEqual(css.undecided_cause([_pair('unavailable', missing='advisory'), conflict]),
                                 'conflict')
                view = css.pair_view(conflict)
                self.assertEqual(str(view['why']), {
                    'finding': "the scan's list for this artifact differs from the local index",
                    'advisory': "the scan's list for this package differs from the local index"}[side])
                self.assertEqual([(c['key'], c['name']) for c in view['conflict']],
                                 [('scan', '812'), ('feed', '2026-09-30')])
                self.assertIsNone(view['set_aside'])
        # A pair with no local index still counts there first: the index is what is missing.
        self.assertEqual(css.undecided_cause([_conflict('finding'), _pair('unavailable', missing='finding',
                                                                          reason='no_index')]), 'no_index')

    def test_an_empty_scan_list_set_aside_is_named_but_is_no_cause_of_its_own(self):
        empty = _pair('unavailable', missing='finding', reason='no_index', scan_source='scan:812', scan_entries=0)
        view = css.pair_view(empty)
        self.assertEqual((view['cause'], str(view['why'])), ('no_index', 'no local index for this artifact'))
        self.assertEqual((view['set_aside']['key'], view['set_aside']['name']), ('scan', '812'))
        self.assertEqual(view['conflict'], [])
        # Answered from the index's empty list, the scan's agreed: nothing is set aside.
        agreed = _read('no_code', finding='feed:f', scan_source='scan:812', scan_entries=0)
        self.assertIsNone(css.pair_view(agreed)['set_aside'])

    def test_one_source_for_every_list_is_said_once(self):
        view = css.pair_view(_read(finding='feed:feed-1050', advisory='feed:feed-1050', versions='feed:feed-1050'))
        self.assertEqual([(g['key'], g['name'], g['roles']) for g in view['sources']],
                         [('feed', 'feed-1050', [])])
        self.assertEqual((view['why'], view['cause']), (None, None))

    def test_different_sources_say_which_list_came_from_where(self):
        view = css.pair_view(_read(finding='public', advisory='nexus', versions='nexus'))
        self.assertEqual([(g['key'], g['name'], g['roles']) for g in view['sources']],
                         [('public', None, ['this artifact']), ('registry', 'nexus', ['advisory package',
                                                                                        'version list'])])

    def test_a_version_list_counts_only_when_a_version_was_picked_from_it(self):
        # The evidence names the route tried for the version list even when none came back.
        view = css.pair_view(_pair('unavailable', missing='advisory', finding_source='public',
                                   versions_source='public', advisory_version=None))
        self.assertEqual([(g['key'], g['roles']) for g in view['sources']], [('public', [])])
        read = css.pair_view(_pair('unavailable', missing='advisory', finding_source='feed:x', versions_source='public'))
        self.assertEqual([(g['key'], g['roles']) for g in read['sources']],
                         [('feed', ['this artifact']), ('public', ['version list'])])

    def test_a_pair_that_read_nothing_has_no_sources(self):
        for item in (_pair('unavailable', missing='finding', reason='no_index'), {'outcome': 'unsupported'}, None,
                     'not a pair'):
            self.assertEqual(css.pair_view(item)['sources'], [])

    def test_why_a_pair_was_not_compared(self):
        why = lambda **kw: str(css.pair_view(_pair('unavailable', **kw))['why'])
        self.assertEqual(why(missing='finding', reason='no_index'), 'no local index for this artifact')
        self.assertEqual(why(missing='advisory', reason='no_index'), 'no local index for this package')
        self.assertEqual(why(missing='finding'), 'this artifact could not be read')
        self.assertEqual(why(missing='advisory'), 'the advisory package could not be read')
        self.assertIsNone(css.pair_view(_pair('unsupported'))['why'])
        self.assertIsNone(css.pair_view(_read())['why'])

    def test_a_finding_counts_under_the_first_cause_of_its_pairs(self):
        no_index = _pair('unavailable', missing='finding', reason='no_index')
        unread = _pair('unavailable', missing='advisory')
        unsupported = _pair('unsupported')
        self.assertEqual(css.undecided_cause([unsupported, unread, no_index, _read()]), 'no_index')
        self.assertEqual(css.undecided_cause([unsupported, unread]), 'unavailable')
        self.assertEqual(css.undecided_cause([unsupported, _read()]), 'unsupported')
        for nothing in ([], None):
            self.assertEqual(css.undecided_cause(nothing), 'unsupported', 'no pair at all: nothing to compare')
        self.assertEqual(css.undecided_cause([{'outcome': 'unsupported', 'reason': 'no supported package identity'}]),
                         'unsupported')

    def test_an_answer_counts_under_the_farthest_source_any_of_its_lists_came_from(self):
        self.assertEqual(css.answer_source_key([_read(finding='feed:a', advisory='feed:a', versions='feed:a')]), 'feed')
        self.assertEqual(css.answer_source_key([_read(finding='feed:a', advisory='nexus', versions='feed:a')]),
                         'registry')
        self.assertEqual(css.answer_source_key([_read(finding='feed:a'), _read(advisory='public')]), 'public')
        # Evidence from before the source was recorded names none.
        self.assertEqual(css.answer_source_key([_pair(shared=0, advisory_entries=91)]), 'unknown')
        self.assertEqual(css.answer_source_key([]), 'unknown')

    def test_a_corrupt_evidence_column_is_nothing_to_compare_not_an_error(self):
        # The dry run runs at the end of the nightly sweep and the card on every finding page.
        for corrupt in (7, 'text', {'a': 1}, [None, 3, 'x', {'outcome': ['unavailable']}]):
            with self.subTest(corrupt=corrupt):
                self.assertEqual(css.undecided_cause(corrupt), 'unsupported')
                self.assertEqual(css.answer_source_key(corrupt), 'unknown')
        view = css.pair_view({'outcome': 'unavailable', 'missing': ['finding'], 'reason': ['no_index']})
        self.assertEqual((view['why'], view['sources']), (None, []))
        self.assertEqual(css.pair_view({'outcome': 'unavailable', 'missing': None})['why'], None)

    def test_the_breakdown_of_a_summary_stored_before_it_was_counted_is_empty(self):
        for old in ({}, None, {'would_close': 3, 'undecided': 9}):
            self.assertEqual(css.summary_breakdown(old), {'undecided': [], 'closed': [], 'open': []})
        counted = css.summary_breakdown({'undecided_by': {'unsupported': 1, 'no_index': 40, 'unavailable': 0},
                                         'by_source': {'closed': {'public': 6, 'feed': 2}, 'open': {}}})
        self.assertEqual([(e['key'], e['count']) for e in counted['undecided']],
                         [('no_index', 40), ('unsupported', 1)])
        self.assertEqual([(e['key'], e['count']) for e in counted['closed']], [('feed', 2), ('public', 6)])
        self.assertEqual(counted['open'], [])

    def test_no_label_or_hint_puts_a_quote_in_an_attribute(self):
        with force_locale('en'):
            texts = [str(k.hint) for k in css.SOURCE_KINDS] + [str(hint) for _k, _l, hint in css.CAUSES]
        self.assertFalse([t for t in texts if '"' in t])


class _AppCase(_DbCase):
    """The schema, the app and a test's own product, as the ADV-13 tests have them."""

    def render(self, source, *, locale=None, **context):
        with self.app.test_request_context('/'):
            if locale:
                with force_locale(locale):
                    return self.app.jinja_env.from_string(source).render(**context)
            return self.app.jinja_env.from_string(source).render(**context)

    def client(self, role):
        from flask import g
        from models import User
        uid = f'adv15e-{role}'
        if self.db.session.get(User, uid) is None:
            user = User(id=uid, name=uid, email=f'{uid}@example.com')
            user.role = role
            self.db.session.add(user)
            self.db.session.commit()
        self.app.config['WTF_CSRF_ENABLED'] = False
        client = self.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = uid
            sess['_fresh'] = True
        return client


FINDING = SimpleNamespace(id=1, component_name='netty-codec-mqtt', component_version='4.1.132.Final',
                          cve='CVE-2026-45674', file_path='pom.xml')
CARD = "{% import 'partials/components.html' as ui %}{{ ui.identity_block(finding, 'package', advisory_verdict=v) }}"
PANEL = ("{% import 'partials/workbench.html' as wb %}"
         "{{ wb.advisory_content_panel(run, can_recompute, 'dashboard.all_findings') }}")


def _verdict(result, evidence, **more):
    base = {'verdict': 'mismatch', 'advisory_ids': ['GHSA-aaaa-bbbb-cccc'],
            'advisory_packages': [{'name': 'io.netty:netty-resolver-dns'}], 'advisory_data_as_of': None,
            'named_package_status': None, 'human_action': None, 'human_action_at': None,
            'content_result': result, 'content_evidence': evidence, 'auto_action': None, 'auto_action_at': None}
    base.update(more)
    return base


class CardTestCase(_AppCase):

    def card(self, result, evidence, *, locale=None, **more):
        return self.render(CARD, locale=locale, finding=FINDING, v=_verdict(result, evidence, **more))

    def section(self, html):
        start = html.index('id="advisoryContentCheck"')
        return html[start:html.index('</ul>', start) if '</ul>' in html[start:] else len(html)]

    def test_one_source_for_all_three_lists_is_named_once(self):
        html = self.card('absent', [_read(finding='public', advisory='public', versions='public')])
        part = self.section(html)
        self.assertIn('Read from:', part)
        self.assertIn('data-source-kind="public"', part)
        self.assertEqual(part.count('data-source-kind='), 1)
        self.assertIn('Public registry', part)
        self.assertNotIn('(this artifact', part, 'one group covers every list')

    def test_two_sources_say_which_list_is_from_which(self):
        part = self.section(self.card('carries_code', [
            _read('bundled', finding='public', advisory='feed:feed-1050', versions='feed:feed-1050',
                  shared=676, advisory_entries=676)]))
        self.assertIn('676 of its 676 code files are in this artifact', part)
        self.assertIn('Public registry', part)
        self.assertRegex(part, r'Intel feed <code class="text-body">feed-1050</code> \(advisory package, version list\)')
        self.assertIn('(this artifact)', part)

    def test_a_registry_profile_is_shown_by_its_name_and_escaped(self):
        part = self.section(self.card('absent', [_read(finding='<b>nexus</b>', advisory='<b>nexus</b>',
                                                       versions='<b>nexus</b>')]))
        self.assertIn('Registry profile', part)
        self.assertIn('&lt;b&gt;nexus&lt;/b&gt;', part)
        self.assertNotIn('<b>nexus</b>', part)

    def test_no_local_index_is_said_for_the_artifact_and_for_the_package(self):
        finding_side = self.section(self.card('undecided', [
            _pair('unavailable', missing='finding', reason='no_index')]))
        self.assertIn('no local index for this artifact', finding_side)
        self.assertIn('data-content-cause="no_index"', finding_side)
        self.assertNotIn('data-content-sources', finding_side, 'nothing was read')
        advisory_side = self.section(self.card('undecided', [
            _pair('unavailable', missing='advisory', reason='no_index', advisory_version=None,
                  finding_source='public')]))
        self.assertIn('no local index for this package', advisory_side)
        self.assertIn('Read from:', advisory_side)
        self.assertNotIn('not compared', advisory_side)

    def test_a_failed_read_and_an_unsupported_pair_keep_their_own_words(self):
        unread = self.section(self.card('undecided', [_pair('unavailable', missing='finding')]))
        self.assertIn('this artifact could not be read', unread)
        self.assertIn('data-content-cause="unavailable"', unread)
        unsupported = self.section(self.card('undecided', [_pair('unsupported')]))
        self.assertIn('not compared', unsupported)
        self.assertIn('data-content-cause="unsupported"', unsupported)

    def test_an_answer_from_the_scan_names_the_scan_upload(self):
        part = self.section(self.card('carries_code', [
            _read('bundled', finding='scan:812', advisory='scan:812', versions='feed:2026-09-30', shared=676,
                  advisory_entries=676)]))
        self.assertIn('676 of its 676 code files are in this artifact', part)
        self.assertRegex(part, r'data-source-kind="scan">Scan upload <code class="text-body">812</code> '
                               r'\(this artifact, advisory package\)</span>, ')
        self.assertRegex(part, r'data-source-kind="feed">Intel feed <code class="text-body">2026-09-30</code> '
                               r'\(version list\)</span>')
        self.assertNotIn('data-content-conflict', part)

    def test_a_conflict_says_why_and_names_both_lists(self):
        for side, why in (('finding', "the scan's list for this artifact differs from the local index"),
                          ('advisory', "the scan's list for this package differs from the local index")):
            with self.subTest(side=side):
                part = self.section(self.card('undecided', [_conflict(side)]))
                self.assertIn('data-content-cause="conflict"', part)
                self.assertIn(why, part)
                self.assertRegex(part, r'data-content-conflict>Lists that disagree: <span[^>]*data-source-kind="scan">'
                                       r'Scan upload <code class="text-body">812</code></span>, <span[^>]*'
                                       r'data-source-kind="feed">Intel feed <code class="text-body">2026-09-30</code>'
                                       r'</span>')
                self.assertNotIn('not compared', part)
                self.assertNotIn('could not be read', part)
        # A conflict with a registry profile's list names the profile, escaped.
        part = self.section(self.card('undecided', [_conflict('finding', index='<i>nexus</i>')]))
        self.assertRegex(part, r'data-source-kind="registry">Registry profile <code class="text-body">'
                               r'&lt;i&gt;nexus&lt;/i&gt;</code>')

    def test_an_empty_scan_list_that_was_set_aside_is_named(self):
        part = self.section(self.card('undecided', [
            _pair('unavailable', missing='finding', reason='no_index', scan_source='scan:812', scan_entries=0)]))
        self.assertIn('no local index for this artifact', part)
        self.assertIn('data-content-cause="no_index"', part)
        self.assertRegex(part, r'data-content-set-aside>Listed no code, not taken as proof: <span[^>]*'
                               r'data-source-kind="scan">Scan upload <code class="text-body">812</code></span>')
        agreed = self.section(self.card('absent', [
            _read('no_code', finding='feed:f', scan_source='scan:812', scan_entries=0)]))
        self.assertIn('this artifact holds no code at all', agreed)
        self.assertNotIn('data-content-set-aside', agreed)

    def test_the_scan_words_are_turkish_for_a_turkish_reader(self):
        part = self.section(self.card('undecided', [
            _conflict('advisory'),
            _pair('unavailable', missing='finding', reason='no_index', scan_source='scan:9', scan_entries=0)],
            locale='tr'))
        for text in ('Çelişen listeler:', 'Tarama yüklemesi', 'İstihbarat beslemesi',
                     'Kod listelemedi, kanıt sayılmadı:', 'taramanın bu paket için listesi yerel dizindekinden farklı',
                     'bu yapıt için yerel dizin yok'):
            with self.subTest(text=text):
                self.assertIn(text, part)
        self.assertNotIn('Lists that disagree', part)

    def test_evidence_from_before_the_source_was_recorded_still_draws(self):
        old = {'advisory_package': 'org.apache.tomcat:tomcat-catalina', 'advisory_version': '10.1.16',
               'outcome': 'bundled', 'shared': 676, 'advisory_entries': 676}
        part = self.section(self.card('carries_code', [old]))
        self.assertIn('676 of its 676 code files are in this artifact', part)
        self.assertNotIn('Read from:', part)
        self.assertNotIn('data-content-sources', part)

    def test_the_words_are_turkish_for_a_turkish_reader(self):
        part = self.section(self.card('undecided', [
            _pair('unavailable', missing='advisory', reason='no_index', advisory_version=None,
                  finding_source='feed:feed-1050')], locale='tr'))
        mixed = self.section(self.card('carries_code', [
            _read('bundled', finding='public', advisory='nexus', versions='nexus', shared=3, advisory_entries=5)],
            locale='tr'))
        self.assertIn('bu paket için yerel dizin yok', part)
        self.assertIn('Okunduğu yer:', part)
        self.assertIn('İstihbarat beslemesi', part)
        self.assertIn('Herkese açık depo', mixed)
        self.assertIn('Depo profili', mixed)
        self.assertIn('(bu yapıt)', mixed)
        self.assertNotIn('Read from', part + mixed)


class DryRunTestCase(_AppCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeFinding, NativeFindingAdvisoryVerdict, NativeVulnIntel
        self.db.session.query(NativeFindingAdvisoryVerdict).delete()
        self.db.session.query(NativeVulnIntel).delete()
        self.db.session.query(NativeFinding).filter(NativeFinding.test_id == self.test.id).delete()
        self.db.session.commit()
        self._cves = iter(range(1000, 2000))

    def _row(self, result, evidence, *, auto_action=None, kev=False):
        from models.native import NativeFindingAdvisoryVerdict, NativeVulnIntel
        cve = f'CVE-2026-{next(self._cves)}'
        finding = self._finding(cve=cve)
        if kev:
            self.db.session.add(NativeVulnIntel(cve=cve, kev_listed=True))
        as_of = _now() - timedelta(days=1)
        self.db.session.add(NativeFindingAdvisoryVerdict(
            finding_id=finding.id, ecosystem='maven', package_name='io.netty:netty-codec-mqtt', cve=cve,
            verdict='undecided', advisory_ids=['GHSA-test'],
            advisory_packages=[{'ecosystem': 'Maven', 'canonical_ecosystem': 'maven',
                                'name': 'io.netty:netty-resolver-dns', 'vulnerable_version_range': '< 4.1.135.Final'}],
            advisory_data_as_of=as_of, content_result=result, content_checked_at=_now(),
            content_advisory_as_of=as_of, content_evidence=evidence, auto_action=auto_action))
        self.db.session.commit()
        return finding

    def _dataset(self):
        no_index = _pair('unavailable', missing='finding', reason='no_index')
        unread = _pair('unavailable', missing='advisory')
        self._row('absent', [_read(finding='public', advisory='public', versions='public')])       # would close: public
        self._row('absent', [_read(finding='feed:f1', advisory='feed:f1', versions='feed:f1')])    # would close: feed
        self._row('absent', [_read(finding='feed:f1', advisory='nexus', versions='nexus')])        # would close: registry
        self._row('absent', [_pair(shared=0, advisory_entries=91)])                                # would close: unknown
        self._row('absent', [_read(finding='feed:f1', advisory='feed:f1', versions='feed:f1')], kev=True)   # held: KEV
        self._row('carries_code', [_read('bundled', finding='public', advisory='feed:f1', versions='feed:f1')])
        self._row('partial', [_read('partial', finding='feed:f1', advisory='feed:f1', versions='feed:f1')])
        self._row('absent', [_read(finding='feed:f2', advisory='feed:f2', versions='feed:f2')],
                  auto_action='dismissed_fp')                                                       # closed already
        self._row('undecided', [no_index])
        self._row('undecided', [_read(), no_index, unread, _pair('unsupported')])                  # no_index first
        self._row('undecided', [unread, _pair('unsupported')])
        self._row('undecided', [_pair('unsupported')])
        self._row('undecided', [{'outcome': 'unsupported', 'reason': 'no supported package identity'}])
        self._row('undecided', [])                                                                 # nothing to compare
        self._row(None, None)                                                                      # not checked

    def test_undecided_is_split_by_cause_and_nothing_else_moves(self):
        self._dataset()
        with mock.patch.object(acs, 'auto_dismiss_enabled', return_value=False):
            summary = acs.dry_run_summary(self.db.session)
        # The numbers the dry run had before this step, unchanged.
        self.assertEqual({key: summary[key] for key in ('would_close', 'held_by_full_blocker', 'carries_code', 'partial',
                                                        'undecided', 'not_checked', 'auto_dismissed')},
                         {'would_close': 4, 'held_by_full_blocker': 0, 'carries_code': 1, 'partial': 1,
                          'undecided': 6, 'not_checked': 1, 'auto_dismissed': 1})
        self.assertEqual(summary['left_to_people'], {'kev_listed': 1})
        # The causes add up to `undecided`.
        self.assertEqual(summary['undecided_by'], {'no_index': 2, 'unavailable': 1, 'unsupported': 3})
        self.assertEqual(sum(summary['undecided_by'].values()), summary['undecided'])

    def test_answers_are_counted_by_the_farthest_source_they_read_from(self):
        self._dataset()
        summary = acs.dry_run_summary(self.db.session)
        # closed: would close (public, feed, registry, unknown) + already closed (feed)
        self.assertEqual(summary['by_source']['closed'], {'public': 1, 'feed': 2, 'registry': 1, 'unknown': 1})
        # open with an answer: the KEV one (feed), carries the code (feed, the farthest list is the advisory's from the
        # feed and the artifact's from public: public), partial (feed)
        self.assertEqual(summary['by_source']['open'], {'feed': 2, 'public': 1})
        closed = sum(summary['by_source']['closed'].values())
        self.assertEqual(closed, summary['would_close'] + summary['auto_dismissed'])
        self.assertEqual(sum(summary['by_source']['open'].values()),
                         sum(summary['left_to_people'].values()) + summary['carries_code'] + summary['partial'])

    def test_the_stored_summary_is_drawn_with_its_breakdown(self):
        self._dataset()
        acs.store_dry_run_summary(self.db.session, trigger='manual')
        run = acs.latest_dry_run_summary(self.db.session)
        html = self.render(PANEL, run=run, can_recompute=False)
        self.assertRegex(html, r'data-undecided-by[\s\S]*?Undecided, by cause:')
        self.assertRegex(html, r'data-cause="no_index"[^>]*>No local index <span class="m">2</span>')
        self.assertRegex(html, r'data-cause="unavailable"[^>]*>Could not be read <span class="m">1</span>')
        self.assertRegex(html, r'data-cause="unsupported"[^>]*>Not comparable <span class="m">3</span>')
        closed = html[html.index('data-closed-by-source'):html.index('data-open-by-source')]
        self.assertEqual(re.findall(r'data-source-kind="(\w+)"', closed), ['feed', 'registry', 'public', 'unknown'])
        self.assertRegex(closed, r'Intel feed <span class="m">2</span>')
        self.assertRegex(closed, r'Not recorded <span class="m">1</span>')
        opened = html[html.index('data-open-by-source'):]
        self.assertIn('Answered, left open, by source:', opened)
        self.assertEqual(re.findall(r'data-source-kind="(\w+)"', opened.split('</div>')[0]), ['feed', 'public'])
        # The rule the two source lines follow is text on the page, once, not a tooltip.
        self.assertEqual(html.count('data-source-rule'), 1)
        self.assertRegex(html, r'data-source-rule>A finding counts once, under the farthest source any of its file '
                               r'lists came from\.</div>')

    def test_a_conflict_is_counted_and_drawn_as_its_own_cause(self):
        self._row('undecided', [_conflict('finding')])
        self._row('undecided', [_pair('unavailable', missing='advisory'), _conflict('advisory')])
        self._row('undecided', [_pair('unavailable', missing='advisory')])
        summary = acs.dry_run_summary(self.db.session)
        self.assertEqual(summary['undecided_by'], {'conflict': 2, 'unavailable': 1})
        run = SimpleNamespace(computed_at=datetime(2026, 10, 1, 9, 30), summary=summary)
        html = self.render(PANEL, run=run, can_recompute=False)
        self.assertRegex(html, r'data-cause="conflict"[^>]*>Scan and index disagree <span class="m">2</span>')
        self.assertRegex(html, r'data-cause="unavailable"[^>]*>Could not be read <span class="m">1</span>')
        self.assertLess(html.index('data-cause="conflict"'), html.index('data-cause="unavailable"'))
        self.assertIn('Tarama ile dizin çelişiyor', self.render(PANEL, locale='tr', run=run, can_recompute=False))

    def test_a_summary_stored_before_the_breakdown_draws_what_it_always_did(self):
        old = SimpleNamespace(computed_at=datetime(2026, 9, 29, 9, 30), summary={
            'would_close': 7637, 'held_by_full_blocker': 12, 'left_to_people': {'kev_listed': 200},
            'carries_code': 28, 'partial': 27, 'undecided': 102, 'not_checked': 0, 'auto_dismissed': 0})
        html = self.render(PANEL, run=old, can_recompute=False)
        self.assertIn('7637', html)
        for marker in ('data-undecided-by', 'data-closed-by-source', 'data-open-by-source', 'data-source-rule', 'by cause'):
            self.assertNotIn(marker, html)

    def test_the_words_are_turkish_for_a_turkish_reader(self):
        self._dataset()
        run = SimpleNamespace(computed_at=datetime(2026, 10, 1, 9, 30), summary=acs.dry_run_summary(self.db.session))
        html = self.render(PANEL, locale='tr', run=run, can_recompute=False)
        for text in ('Karar verilmeyen, nedenine göre:', 'Yerel dizin yok', 'Okunamadı', 'Karşılaştırılamıyor',
                     'İstihbarat beslemesi', 'Kaydedilmedi'):
            with self.subTest(text=text):
                self.assertIn(text, html)
        self.assertNotIn('Undecided, by cause', html)


class AdvisoryTabTestCase(_AppCase):

    def setUp(self):
        super().setUp()
        from models.native import NativeAdvisoryContentRun, NativeArtifactContentIndex, NativePackageVersions
        for model in (NativeAdvisoryContentRun, NativeArtifactContentIndex, NativePackageVersions):
            self.db.session.query(model).delete()
        self.db.session.commit()

    def _index(self, source, n=1, status='ok'):
        from models.native import NativeArtifactContentIndex
        for i in range(n):
            self.db.session.add(NativeArtifactContentIndex(
                ecosystem='maven', artifact=f'g:{source}-{status}-{i}', version='1.0', status=status, source=source,
                fetched_at=_now(), paths_gz=acs.pack_paths({'a/B.class'}) if status == 'ok' else None,
                entry_count=1 if status == 'ok' else None))
        self.db.session.commit()

    def _run(self, **summary):
        from models.native import NativeAdvisoryContentRun
        base = {'would_close': 10, 'held_by_full_blocker': 0, 'left_to_people': {}, 'carries_code': 0, 'partial': 0,
                'undecided': 0, 'not_checked': 0, 'auto_dismissed': 0}
        base.update(summary)
        self.db.session.add(NativeAdvisoryContentRun(computed_at=_now(), trigger='sweep', summary=base))
        self.db.session.commit()

    def _tab(self):
        response = self.client('admin').get('/config/settings/advisory')
        self.assertEqual(response.status_code, 200)
        return response.get_data(as_text=True)

    def test_the_index_is_shown_by_source(self):
        self._index('public', 2)
        self._index('feed:feed-7', 1)
        self._index('feed:feed-8', 1)
        self._index('nexus', 1)
        self._index('public', 3, status='not_found')                 # a failed read is not a list
        html = self._tab()
        self.assertRegex(html, r'data-content-index-counts[^>]*>5 artifact path lists, 0 package version lists\.')
        block = html[html.index('data-content-index-sources'):]
        block = block[:block.index('</div>')]
        self.assertEqual(re.findall(r'data-source-kind="(\w+)"[^>]*>([\w ]+) <span class="m">(\d+)</span>', block),
                         [('feed', 'Intel feed', '2'), ('registry', 'Registry profile', '1'),
                          ('public', 'Public registry', '2')])

    def test_an_empty_index_names_no_source(self):
        self.assertNotIn('data-content-index-sources', self._tab())

    def test_the_index_card_points_at_the_registry_profiles_row(self):
        self.assertIn('href="/config/connected-features#outbound-registry_profiles"', self._tab())

    def test_how_many_findings_wait_for_an_index_is_said_beside_the_dry_run(self):
        self._run(undecided=30, undecided_by={'no_index': 12, 'unavailable': 10, 'unsupported': 8})
        html = self._tab()
        self.assertRegex(html, r'data-no-index="12"[^>]*>12 undecided: no local index')

    def test_nothing_is_said_when_none_wait_or_the_run_did_not_count(self):
        from models.native import NativeAdvisoryContentRun
        self._run(undecided=30, undecided_by={'unavailable': 30})
        self.assertNotIn('data-no-index', self._tab())
        self.db.session.query(NativeAdvisoryContentRun).delete()
        self._run(undecided=30)                                      # stored before the causes were counted
        self.assertNotIn('data-no-index', self._tab())


class RegistryProfilesRowTestCase(_AppCase):

    def setUp(self):
        super().setUp()
        from models import SystemSetting
        from models.native import NativePackageRegistry, NativePackageRegistryRoute
        self.db.session.query(NativePackageRegistryRoute).delete()
        self.db.session.query(NativePackageRegistry).delete()
        for key in ('NO_FIX_AUTO_RA_ENABLED', 'ADV_CONTENT_CHECK_ENABLED'):
            row = self.db.session.get(SystemSetting, key)
            if row is not None:
                self.db.session.delete(row)
        self.db.session.commit()
        self.settings = self.app.config['SETTINGS_SERVICE']

    def _profile(self, name='nexus', url='https://nexus.corp.example:8443/repository/maven-public/', *, ecosystem='maven',
                 enabled=True, route=True, route_enabled=True, route_ecosystem=None):
        from models.native import NativePackageRegistry, NativePackageRegistryRoute
        profile = NativePackageRegistry(name=name, ecosystem=ecosystem, protocol={'maven': 'maven_layout',
                                                                                  'pypi': 'pypi_simple'}[ecosystem],
                                        base_url=url, auth_type='none', enabled=enabled)
        self.db.session.add(profile)
        self.db.session.flush()
        if route:
            self.db.session.add(NativePackageRegistryRoute(
                name=f'{name} route', registry_id=profile.id, ecosystem=route_ecosystem or ecosystem,
                match_type='default', pattern='', enabled=route_enabled))
        self.db.session.commit()
        return profile

    def _row(self):
        from services.outbound_registry import evaluate
        return {r['key']: r for r in evaluate(self.settings)}['registry_profiles']

    def test_it_is_a_row_of_the_services_you_configure(self):
        from services.outbound_registry import BY_KEY
        path = BY_KEY['registry_profiles']
        self.assertEqual((path.group, path.enables, path.settings_link), ('configured', (), ('config.package_registries', {})))
        self.assertEqual(path.switches, ('NO_FIX_AUTO_RA_ENABLED', 'ADV_CONTENT_CHECK_ENABLED'))
        self.assertEqual(path.callers, (), 'the calls are the ones the two checks already list')

    def test_no_profile_is_not_configured(self):
        row = self._row()
        self.assertEqual((row['state'], row['destination']), ('not_configured', ''))

    def test_a_profile_nothing_routes_to_is_not_configured_either(self):
        self._profile(route=False)
        self.assertEqual(self._row()['state'], 'not_configured')
        self._profile(name='off', enabled=False)
        self._profile(name='route-off', route_enabled=False)
        self._profile(name='other-ecosystem', route_ecosystem='pypi')
        row = self._row()
        self.assertEqual((row['state'], row['destination']), ('not_configured', ''))

    def test_a_routed_profile_is_off_until_a_check_that_asks_it_is_on(self):
        self._profile()
        row = self._row()
        self.assertEqual((row['state'], row['destination']), ('off', 'nexus.corp.example:8443'))
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'true')
        self.assertEqual(self._row()['state'], 'on')
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'false')
        self.settings.set('NO_FIX_AUTO_RA_ENABLED', 'true')
        self.assertEqual(self._row()['state'], 'on')

    def test_the_hosts_are_listed_once_sorted_and_without_a_path(self):
        self._profile('a', 'https://b.corp.example/maven/')
        self._profile('b', 'https://a.corp.example:8081/pypi/simple/', ecosystem='pypi')
        self._profile('c', 'https://b.corp.example/maven-snapshots/')
        self.assertEqual(self._row()['destination'], 'a.corp.example:8081, b.corp.example')

    def test_a_setting_that_cannot_be_read_makes_it_unknown_whatever_the_profiles_are(self):
        from services.outbound_registry import evaluate

        class Broken:
            def get(self, key, default=None):
                raise RuntimeError('database gone')
        self._profile()
        self.assertEqual({r['key']: r['state'] for r in evaluate(Broken())}['registry_profiles'], 'unknown')

    def test_a_database_that_cannot_be_read_makes_it_unknown_and_frees_the_session(self):
        from services.outbound_registry import evaluate
        with mock.patch.object(self.db.session, 'query', side_effect=RuntimeError('database gone')), \
                mock.patch.object(self.db.session, 'rollback') as rollback:
            row = {r['key']: r for r in evaluate(self.settings)}['registry_profiles']
        self.assertEqual((row['state'], row['destination']), ('unknown', ''))
        rollback.assert_called()

    def test_the_page_shows_the_row_among_the_services_you_configure(self):
        self._profile()
        self.settings.set('ADV_CONTENT_CHECK_ENABLED', 'true')
        html = self.client('admin').get('/config/connected-features').get_data(as_text=True)
        group = html[html.index('data-outbound-group="configured"'):]
        self.assertIn('data-outbound="registry_profiles"', group[:group.index('data-outbound-group="on_demand"')])
        self.assertRegex(html, r'data-outbound="registry_profiles"[^>]*data-state="on"')
        row = html[html.index('data-outbound="registry_profiles"'):]
        row = row[:row.index('</tr>')]
        self.assertIn('Package registry profiles', row)
        self.assertIn('nexus.corp.example:8443', row)
        self.assertIn('href="/config/package-registries"', row)

    def test_the_content_check_row_points_offline_installations_at_the_index_first(self):
        from services.outbound_registry import BY_KEY
        offline = str(BY_KEY['package_content'].offline)
        self.assertIn('content index package', offline)
        self.assertIn('registry profiles', offline)
        self.assertNotEqual(offline, str(BY_KEY['no_fix_registries'].offline), 'No-Fix has no index to load')

    def test_the_words_are_turkish_for_a_turkish_reader(self):
        from services.outbound_registry import BY_KEY

        def words():
            return [str(getattr(BY_KEY[key], field)) for key, field in (
                ('registry_profiles', 'label'), ('registry_profiles', 'purpose'), ('registry_profiles', 'offline'),
                ('package_content', 'offline'))]
        english = words()
        with force_locale('tr'):
            turkish = words()
        self.assertEqual(turkish[0], 'Paket deposu profilleri')
        self.assertEqual([t == e for t, e in zip(turkish, english)], [False] * 4)


if __name__ == '__main__':
    unittest.main()
