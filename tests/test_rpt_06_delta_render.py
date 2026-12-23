"""RPT-06 part 3b: the comparison (delta) report's PDF (`templates/reports/scan_report_delta.html`, `_view_delta`).

The data is the delta engine's own sample world (`tests/test_rpt_06_delta_service`): one Fortify stream with runs
before, at, between and after the two points, so every bucket has findings. The real `render_pdf` draws it (xhtml2pdf,
the fonts, the locale) and the text is read back with pypdf. What is checked: the five group headings and the Turkish
letters in both languages; the document control naming both points; the "rebuilt from dates" note only for a baseline
without a stored snapshot; no word "2021" anywhere; the sentence of an empty group; the marks of a reopened finding
and of a decision no record dates; and a delta of up to 1,250 + 1,250 findings (`RPT06_DELTA_ROWS`, default small)
that must draw inside the plan's time and memory bound (the memory the drawing adds).
"""
import datetime as dt
import io
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault('FLASK_SECRET_KEY', 'test-secret')

from tests.test_rpt_06_delta_service import T_A, T_B, T_REPORT_A, D, _Base  # noqa: E402

EN_HEADINGS = ('New Findings', 'Fixed Findings', 'Findings with a Changed Status', 'Ongoing Findings',
               'Not Seen, Not Closed')
TR_HEADINGS = ('Yeni bulgular', 'Giderilen bulgular', 'Durumu değişen bulgular', 'Devam eden bulgular',
               'Görülmedi, kapanmadı')


def pdf_text(pdf):
    from pypdf import PdfReader
    return '\n'.join(page.extract_text() or '' for page in PdfReader(io.BytesIO(pdf)).pages)


def flat(text):
    """pypdf breaks the text at line ends: a sentence is compared with its white space folded."""
    return ' '.join(text.split())


class _RenderBase(_Base):

    def comparison(self, baseline, target='latest', *, env=None, **options):
        """The data of a comparison, as the queue would hand it to `render_pdf`."""
        from services import scan_report_delta as delta
        options.setdefault('min_severity', 'Medium')
        options.setdefault('prepared_for', 'Ağrı Güvenlik İşleri')
        scope = delta.resolve_delta_scope(env or self.env, baseline, target, options)
        data = delta.collect_delta(scope)
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        data['document']['report_no'] = 'SR-2026-000777'
        data['document']['revision'] = 1
        return data

    def text(self, data, language):
        from services import scan_report_service as svc
        return pdf_text(svc.render_pdf(data, language))

    def with_snapshot(self):
        """A baseline report whose stored snapshot says what the states were."""
        states = {self.f1: 'open', self.f2: 'open', self.f3: 'open', self.f4: 'risk_accepted', self.f5: 'open',
                  self.f6: 'open'}
        return self.report(T_REPORT_A, snapshot=self.snapshot_of(states, self.run_a))


class DeltaRenderTestCase(_RenderBase):

    def test_a_turkish_comparison_has_the_five_groups_and_draws_the_letters(self):
        text = self.text(self.comparison(self.run_a, self.run_b), 'tr')
        flat_text = flat(text)
        for heading in TR_HEADINGS:
            self.assertIn(heading, flat_text)
        for word in ('Karşılaştırma Raporu', 'Belge kontrolü', 'Yönetici özeti', 'Kapsam ve yöntem',
                     'Ağrı Güvenlik İşleri', 'Temel', 'Hedef'):
            self.assertIn(word, flat_text)
        for letter in 'ğüşıöç':
            self.assertIn(letter, text)
        self.assertNotIn('Comparison Report', text)
        self.assertNotIn('2021', text)

    def test_an_english_comparison_has_the_five_groups(self):
        text = self.text(self.comparison(self.run_a, self.run_b), 'en')
        flat_text = flat(text)
        for heading in EN_HEADINGS:
            self.assertIn(heading, flat_text)
        for word in ('Comparison Report', 'Document control', 'Executive Summary', 'Scope and Method',
                     'OWASP Top 10 2025', 'Baseline', 'Target', 'Appendix A — Standards', 'Definitions',
                     'Finding Details'):
            self.assertIn(word, flat_text)
        self.assertNotIn('Karşılaştırma', text)
        self.assertNotIn('2021', text)

    def test_the_finding_tables_hold_each_finding_under_its_group(self):
        text = flat(self.text(self.comparison(self.run_a, self.run_b), 'en'))
        for title in ('F1 ongoing', 'F2 fixed by B', 'F3 fixed by M', 'F4 accepted after A', 'F5 dismissed after A',
                      'F6 not seen by B', 'N1 new in B', 'N2 reopened by B'):
            self.assertIn(title, text)
        self.assertNotIn('Duplicate', text)                        # a duplicate is in neither point
        self.assertNotIn('Under review', text)
        self.assertIn('Reopened', text)                            # N2 was fixed before the baseline
        self.assertIn('Open → Risk accepted', text)                # F4: the change, not just the state
        self.assertIn('Open → False positive', text)

    def test_the_document_control_names_both_points(self):
        data = self.comparison(self.run_a, self.run_b)
        text = flat(self.text(data, 'en'))
        self.assertIn(f'Scan run {self.run_a.id}, Sep 1, 2026', text)
        self.assertIn(f'Scan run {self.run_b.id}, Sep 10, 2026', text)
        self.assertIn('SR-2026-000777', text)
        base_report = self.with_snapshot()
        data = self.comparison(f'report:{base_report.id}')
        text = flat(self.text(data, 'en'))
        self.assertIn(f'Report {base_report.report_no}, Sep 1, 2026', text)
        self.assertIn('Latest scan, as of Oct 7, 2026', text)
        turkish = flat(self.text(data, 'tr'))
        self.assertIn(f'Rapor {base_report.report_no}, 1 Eyl 2026', turkish)
        self.assertIn('Son tarama, 7 Eki 2026 itibarıyla', turkish)

    def test_the_rebuilt_note_is_for_a_baseline_without_a_snapshot_only(self):
        plain = self.comparison(self.run_a, self.run_b)
        self.assertIn('baseline_reconstructed', plain['limits'])
        text = flat(self.text(plain, 'en'))
        self.assertIn('was rebuilt from the dates of risk acceptances', text)
        self.assertIn('Rebuilt from the dates of decisions and scan runs', text)
        turkish = flat(self.text(plain, 'tr'))
        self.assertIn('yeniden kuruldu', turkish)

        stored = self.comparison(f'report:{self.with_snapshot().id}')
        self.assertNotIn('baseline_reconstructed', stored['limits'])
        for language, marker in (('en', 'rebuilt'), ('tr', 'yeniden kuruldu')):
            with self.subTest(language=language):
                text = flat(self.text(stored, language))
                self.assertNotIn(marker, text.lower())
        text = flat(self.text(stored, 'en'))
        self.assertIn('Taken from the data snapshot of the baseline report', text)
        self.assertIn('Baseline data snapshot (SHA-256)', text)

    def test_2021_is_nowhere_in_the_document(self):
        for baseline in (self.run_a, f'report:{self.with_snapshot().id}'):
            data = self.comparison(baseline, min_severity='Low')
            for language in ('en', 'tr'):
                with self.subTest(baseline=str(baseline), language=language):
                    self.assertNotIn('2021', self.text(data, language))

    def test_an_empty_group_says_so(self):
        # At High and above F6 (Medium) drops out: nothing is left that was not seen and not closed.
        data = self.comparison(self.run_a, self.run_b, min_severity='High')
        self.assertEqual(data['buckets']['unseen_open'], [])
        self.assertIn('No findings in this group', flat(self.text(data, 'en')))
        self.assertIn('Bu grupta bulgu yok', flat(self.text(data, 'tr')))
        full = self.comparison(self.run_a, self.run_b)
        self.assertTrue(all(full['buckets'].values()))
        self.assertNotIn('No findings in this group', flat(self.text(full, 'en')))

    def test_the_group_that_was_not_seen_is_never_called_fixed(self):
        text = flat(self.text(self.comparison(self.run_a, self.run_b), 'en'))
        self.assertIn('did not close them either', text)
        self.assertIn('not counted as fixed', text)

    def test_a_decision_no_record_dates_is_marked_and_explained(self):
        self.f6.out_of_scope, self.f6.active = True, False          # set by an old path: no lifecycle event
        self.db.session.commit()
        data = self.comparison(self.run_a, self.run_b)
        self.assertIn('undated_decisions', data['limits'])
        text = flat(self.text(data, 'en'))
        self.assertIn('† At the baseline: out-of-scope decision not dated', text)
        self.assertIn('† marks a finding for which no record dates a decision', text)
        self.assertIn('† Temelde: kapsam dışı kararı tarihli değil', flat(self.text(data, 'tr')))

    def test_one_template_serves_both_languages_in_one_process(self):
        data = self.comparison(self.run_a, self.run_b)
        first, second, third = (self.text(data, language) for language in ('tr', 'en', 'tr'))
        self.assertIn('Açık', first)
        self.assertNotIn('Açık', second)
        self.assertIn('Açık', third)

    def test_the_details_cover_the_new_and_the_changed_findings(self):
        text = flat(self.text(self.comparison(self.run_a, self.run_b), 'en'))
        self.assertIn('Finding Details', text)
        self.assertIn('Since the baseline', text)
        self.assertIn('Details are given for the new findings and the findings with a changed status', text)
        without = flat(self.text(self.comparison(self.run_a, self.run_b, detail=False), 'en'))
        self.assertNotIn('Finding Details', without)

    def test_a_comparison_with_the_current_state_says_nothing_is_checked_against_runs(self):
        base_report = self.report(T_REPORT_A, options={'run': 'current', 'min_severity': 'Low',
                                                       'scan_tool_id': self.fortify.id})
        data = self.comparison(f'report:{base_report.id}')
        self.assertIn('current_state_membership', data['limits'])
        text = flat(self.text(data, 'en'))
        self.assertIn('findings are not checked against scan runs and no finding can be listed as not seen', text)


def _hwm_mb():
    """The process's peak resident size in MB (Linux `VmHWM`; the platform's `ru_maxrss` elsewhere)."""
    try:
        with open('/proc/self/status', encoding='ascii') as handle:
            for line in handle:
                if line.startswith('VmHWM:'):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    import resource
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024.0 * 1024.0 if sys.platform == 'darwin' else 1024.0)


class DeltaSizeTestCase(_RenderBase):
    """A big comparison draws inside the plan's bound: at most 60 s and 500 MB (added by the drawing, measured as the
    growth of the process's peak resident size) for 1,250 + 1,250 findings. The suite
    runs it at `RPT06_DELTA_ROWS` findings per point (default 125); the full size is one run with 1250."""

    ROWS = int(os.environ.get('RPT06_DELTA_ROWS', '125'))
    #: The share of a point's findings in each group: ongoing, fixed, changed status, not seen (the rest of the
    #: baseline), and the new ones (the rest of the target).
    SHARES = {'ongoing': 300, 'fixed': 450, 'changed': 100, 'unseen_open': 400, 'new': 850}

    def build(self):
        from models.native import (
            NativeEnvironment, NativeFinding, NativeFindingObservation, NativeRiskAcceptance,
            NativeRiskAcceptanceFinding, NativeTest,
        )
        s = self.db.session
        k = self.ROWS / 1250.0
        size = {name: max(1, round(share * k)) for name, share in self.SHARES.items()}
        env = NativeEnvironment(name='Big', product_id=self.project.id, project_id=None)
        s.add(env)
        s.flush()
        test = NativeTest(environment_id=env.id, scan_tool_id=self.fortify.id, title='Fortify Scan')
        s.add(test)
        s.flush()
        run_a, run_b = self.scan_run(test, T_A), self.scan_run(test, T_B)
        severities = ('Critical', 'High', 'Medium', 'Low')
        description = ('The value read from the request reaches the query without being checked.\n\n'
                       'An attacker who controls it can change what the query does. ' * 3)
        mitigation = 'Validate the value against an allow list and use a parameterised query. ' * 3
        made = {name: [] for name in size}
        n = 0
        for name, count in size.items():
            for _i in range(count):
                n += 1
                fixed, accepted = name == 'fixed', name == 'changed'
                row = NativeFinding(
                    test_id=test.id, title=f'{name} finding {n:05d} in module {n % 37}',
                    severity=severities[n % 4], active=not (fixed or accepted), risk_accepted=accepted,
                    mitigated=D(2026, 9, 10, 10, 0, 5) if fixed else None, date=dt.date(2026, 8, 1),
                    created=D(2026, 9, 10, 10, 0, 1) if name == 'new' else D(2026, 8, 1, 9, 0),
                    file_path=f'src/mod{n % 37}/File{n}.java', tags=[f'OWASP-A{n % 10 + 1:02d}:2025'],
                    description=description, mitigation=mitigation)
                s.add(row)
                made[name].append(row)
        s.flush()

        def observe(run, rows, outcome='seen_unchanged'):
            for f in rows:
                s.add(NativeFindingObservation(
                    test_import_id=run.id, finding_id=f.id, test_id=test.id, environment_id=env.id,
                    scan_tool_id=self.fortify.id, outcome=outcome, scan_date=run.created.date()))
        for name in ('ongoing', 'fixed', 'changed', 'unseen_open'):
            observe(run_a, made[name])
        observe(run_b, made['ongoing'] + made['changed'])
        observe(run_b, made['fixed'], 'closed')
        observe(run_b, made['new'], 'new')
        ra = NativeRiskAcceptance(name='RA big', status='approved', origin='human', approved_at=D(2026, 9, 7, 9, 0),
                                  expiration_date=dt.date(2027, 3, 1))
        s.add(ra)
        s.flush()
        for f in made['changed']:
            s.add(NativeRiskAcceptanceFinding(risk_acceptance_id=ra.id, finding_id=f.id))
        s.commit()
        return env, run_a, run_b, size

    def test_a_large_comparison_draws_within_the_bound(self):
        from pypdf import PdfReader

        from services import scan_report_delta as delta
        from services import scan_report_service as svc
        env, run_a, run_b, size = self.build()
        scope = delta.resolve_delta_scope(env, run_a, run_b, {'min_severity': 'Low'})
        started = time.perf_counter()
        data = delta.collect_delta(scope)
        collected = time.perf_counter() - started
        data['document']['generated_at'] = '2026-10-07T14:05:12'
        self.assertEqual({name: data['counts'][name]['total'] for name in delta.BUCKETS},
                         {'new': size['new'], 'fixed': size['fixed'], 'changed': size['changed'],
                          'ongoing': size['ongoing'], 'unseen_open': size['unseen_open']})
        before = _hwm_mb()
        started = time.perf_counter()
        pdf = svc.render_pdf(data, 'en')
        rendered = time.perf_counter() - started
        peak = _hwm_mb()
        pages = len(PdfReader(io.BytesIO(pdf)).pages)
        print(f'\nRPT06 delta size: {data["counts"]["total_b0"]} baseline + {data["counts"]["total_b1"]} target '
              f'findings ({data["counts"]["total"]} rows); collect {collected:.1f} s; render {rendered:.1f} s; '
              f'pdf {len(pdf) / 1024:.0f} KiB, {pages} pages; peak RSS {peak:.0f} MB (before the render '
              f'{before:.0f} MB)', flush=True)
        self.assertLess(rendered, 60)
        if self.ROWS >= 1000:
            self.assertLess(peak - before, 500)       # what drawing added to the process (the process itself is ~200 MB)
        self.assertGreater(pages, 5)


if __name__ == '__main__':
    unittest.main()
