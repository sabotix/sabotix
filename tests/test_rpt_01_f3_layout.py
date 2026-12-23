"""RPT-01-F3: the environment report's PDF must render when the latest run recorded no (or almost no) scan metadata.

xhtml2pdf cannot split one table row across pages, so a single row whose cell is taller than the frame raises
reportlab's `LayoutError` and the whole report fails. Old imports have `scan_metadata` NULL, so this is the shape of
real data, not an edge case. The cause was a key/value row with an EMPTY value cell ("Files scanned", "Lines of code",
"Scan duration" were drawn for a run that recorded none, because Jinja's `Undefined is not none` is true); the page that
row fell on decided whether the render failed.
"""
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import test_rpt_06_delta_render as delta_render  # noqa: E402
from tests import test_rpt_08_portfolio_render as portfolio_render  # noqa: E402
from tests.test_rpt_01_scan_report_service import _Base, pdf_text  # noqa: E402


def long_recommendation():
    """A recommendation of 40 paragraphs and 12 code blocks: about three pages of text, as the segments `_segments`
    makes from a scanner's mitigation (the real builder bounds the prose, but not the number of code blocks)."""
    code = {'kind': 'code', 'caption': None, 'lines': ['statement_%d(argument, argument);' % n for n in range(24)]}
    return [{'kind': 'p', 'text': 'Validate the input before it reaches the query. ' * 6}] * 40 + [code] * 12


def lengthen_recommendations(node):
    """Replace every finding's recommendation in `node` (any nesting) by `long_recommendation()`; how many."""
    done = 0
    if isinstance(node, dict):
        if 'recommendation' in node and 'description' in node:
            node['recommendation'] = long_recommendation()
            done += 1
        for value in node.values():
            done += lengthen_recommendations(value)
    elif isinstance(node, list):
        for value in node:
            done += lengthen_recommendations(value)
    return done


class FillEmptyCellsTestCase(unittest.TestCase):

    def test_an_empty_cell_gets_a_non_breaking_space_and_nothing_else_changes(self):
        from services.scan_report_service import _fill_empty_cells
        self.assertEqual(_fill_empty_cells('<tr><td class="k">a</td><td></td></tr>'),
                         '<tr><td class="k">a</td><td>&nbsp;</td></tr>')
        self.assertEqual(_fill_empty_cells('<td style="x">\n   </td><th></th>'),
                         '<td style="x">&nbsp;</td><th>&nbsp;</th>')
        kept = '<td>0</td><td><font color="#fff"></font></td><td colspan="2">x</td><table><tr></tr></table>'
        self.assertEqual(_fill_empty_cells(kept), kept)


class PrintableMetaTestCase(unittest.TestCase):

    def test_long_texts_are_cut_and_everything_else_is_kept(self):
        from services.scan_report_service import (_COMMAND_LINE_PRINTED, _META_ITEM_PRINTED, _META_TEXT_PRINTED,
                                                  _printable_meta)
        warning = 'w' * 900
        meta = {'tool_version': '26.1.0.0059', 'loc': 53002, 'files_scanned': 0, 'source_base_path': '/x' * 5000,
                'rulepacks': [{'name': 'n' * 900, 'version': '1'}], 'warnings': [warning],
                'command_line': ['-scan'] + ['a' * 100] * 500, 'scan_host': {'hostname': 'h' * 900}}
        out = _printable_meta(meta)
        self.assertEqual((out['tool_version'], out['loc'], out['files_scanned']), ('26.1.0.0059', 53002, 0))
        self.assertEqual(len(out['source_base_path']), _META_TEXT_PRINTED)
        self.assertTrue(out['source_base_path'].endswith('…'))
        self.assertEqual(len(out['rulepacks'][0]['name']), _META_ITEM_PRINTED)
        self.assertEqual(out['rulepacks'][0]['version'], '1')
        self.assertEqual(out['warnings'], [warning])                      # paragraphs break across pages: not cut
        self.assertEqual(out['command_line'][-1], '…')
        self.assertLessEqual(sum(len(a) + 1 for a in out['command_line'][:-1]), _COMMAND_LINE_PRINTED)
        self.assertEqual(len(out['scan_host']['hostname']), _META_ITEM_PRINTED)
        self.assertEqual(len(meta['source_base_path']), 10000)            # the caller's dict is not changed

    def test_a_command_line_stored_before_the_masking_rule_prints_masked(self):
        # Review 086 O1: the page masks again; the stored value (and so the snapshot hash) is not changed.
        from services.scan_report_service import _printable_meta
        stored = ['-scan', '-Dsonar.login=sqp_abc', '-p', 'hunter2', 'https://admin:pw@host.example/x']
        meta = {'command_line': list(stored)}
        out = _printable_meta(meta)
        self.assertEqual(out['command_line'], ['-scan', '-Dsonar.login=***', '-p', '***', 'https://***@host.example/x'])
        self.assertEqual(meta['command_line'], stored)

    def test_a_short_value_is_returned_as_it_was(self):
        from services.scan_report_service import _printable_meta
        meta = {'scan_policy': 'security', 'command_line': ['-scan', '-b', 'x'], 'filtered_categories': ['A', 'B']}
        self.assertEqual(_printable_meta(meta), meta)


class MissingMetadataLayoutTestCase(_Base):

    def report(self, metadata, language='en', mutate=None, **options):
        from services import scan_report_service as svc
        self.new_import.scan_metadata = copy.deepcopy(metadata)
        self.db.session.commit()
        report = svc.enqueue(self.scope(scan_tool=self.fortify,
                                        options={'prepared_for': 'Ağrı Güvenlik İşleri', **options}), None, self.user)
        data = svc.collect(svc.scope_for_report(report))
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        if mutate:
            mutate(data)
        return pdf_text(svc.render_pdf(data, language))

    def test_a_latest_run_without_any_metadata_renders(self):
        self.assertIn('Executive Summary', self.report(None))

    def test_a_latest_run_with_only_a_tool_version_renders(self):
        self.assertIn('Executive Summary', self.report({'tool_version': '1'}))

    def test_missing_metadata_renders_in_turkish(self):
        self.assertIn('Yönetici özeti', self.report(None, 'tr'))

    def test_a_run_that_recorded_no_counts_has_no_rows_for_them(self):
        text = self.report({'tool_version': '1'})
        for label in ('Files scanned', 'Lines of code', 'Scan duration'):
            self.assertNotIn(label, text)

    def test_recorded_counts_are_still_printed_and_a_zero_is_a_value(self):
        text = self.report({'tool_version': '1', 'files_scanned': 0, 'loc': 53002, 'scan_duration_s': 237})
        for label in ('Files scanned', 'Lines of code', 'Scan duration', '53002', '237 s'):
            self.assertIn(label, text)

    def test_a_very_long_scan_detail_does_not_fail_the_render(self):
        long_path = '/build/' + 'directory-name/' * 340                       # ~5,000 characters, breaks only at /
        long_words = ' '.join(['analysis'] * 700)                              # ~5,000 characters with spaces
        for key, value in (('source_base_path', long_path), ('build_label', long_words),
                           ('scan_policy', long_words), ('scan_filter', long_path),
                           ('artifact_name', long_path), ('paths_scanned', long_words)):
            with self.subTest(key=key):
                self.assertIn('Executive Summary', self.report({'tool_version': '1', key: value}))

    def test_a_very_long_target_name_does_not_fail_the_render(self):
        self.env.source_code_management_uri = 'https://git.example.com/' + 'group/' * 70    # the column holds 500
        self.db.session.commit()
        self.assertIn('Executive Summary', self.report(None))

    def test_a_very_long_description_and_recommendation_do_not_fail_the_render(self):
        block = '<pre>' + '\n'.join('statement_%d(argument, argument);' % n for n in range(60)) + '</pre>'
        self.f_open.description = 'Tainted data reaches the query. ' * 160 + block * 12
        self.f_open.mitigation = ('Use parameters. ' * 100 + block) * 12
        self.db.session.commit()
        self.assertIn('Executive Summary', self.report(None))

    def test_a_very_long_command_line_in_appendix_b_does_not_fail_the_render(self):
        meta = {'tool_version': '1', 'command_line': ['-scan'] + ['/very/long/argument/%d' % n for n in range(400)],
                'warnings': ['A warning that goes on. ' * 40] * 30}
        self.assertIn('Executive Summary', self.report(meta, appendix_b=True))


class OtherReportsLongRecommendationTestCase(delta_render._RenderBase):
    """The recommended-fix box is shared by the three report kinds (`fix_box` in `_scan_report_base.html`)."""

    def test_a_comparison_with_a_very_long_recommendation_renders(self):
        data = self.comparison(self.run_a, self.run_b)
        self.assertGreater(lengthen_recommendations(data), 0)
        self.assertIn('Executive Summary', self.text(data, 'en'))


class PortfolioLongRecommendationTestCase(portfolio_render._Render):

    def test_a_portfolio_report_with_a_very_long_recommendation_renders(self):
        from services import scan_report_service as svc
        data = svc.collect_for(self.scope(detail=True))
        self.assertGreater(lengthen_recommendations(data), 0)
        self.assertIn('Executive Summary', '\n'.join(portfolio_render.pdf_pages(svc.render_pdf(data, 'en'))))


if __name__ == '__main__':
    unittest.main()
