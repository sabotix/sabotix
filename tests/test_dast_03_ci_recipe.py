"""DAST-03 part 4: the ZAP CI recipe sends the URLs the scan visited, and still works when there are none.

The generated scripts run under dash with a fake ZAP (it writes the report and, when asked, the list a scan hook
would write) and a fake curl that records what was uploaded:

- shell, GitLab and GitHub: a list is uploaded as `visited_urls` beside the report;
- no list (an older image, a hook that failed): the upload goes without it and succeeds, exactly as before;
- a list left over from an earlier run is removed before the scan, so it is never uploaded as this run's;
- the hook the script writes is valid Python and is passed to zap-baseline.py;
- the one-command curl target names the list in a comment, since curl fails on a missing file.
"""
import os
import py_compile
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_SECRET_KEY", "test-secret")

from services import ci_generator as gen
from services import ci_recipes
from tests import test_cigen_01_generator as cigen01
from tests import test_cigen_02_github as github
from tests import test_cigen_02_pipelines as pipelines
from tests.cigen_support import DASH, Sandbox

ZAP = ci_recipes.RECIPES['ZAP Scan']
URLS = 'https://app.example.com/\nhttps://app.example.com/api/billing\n'


@unittest.skipUnless(DASH, 'dash is not installed')
class ZapVisitedUrlsTest(unittest.TestCase):

    def _box(self):
        box = Sandbox(scanners=('zap-baseline.py',))
        self.addCleanup(box.cleanup)
        self.zapwrk = os.path.join(box.root, 'zapwrk')
        os.makedirs(self.zapwrk)
        self.fixture = os.path.join(box.root, 'fixture')
        with open(self.fixture, 'w') as handle:
            handle.write('<OWASPZAPReport/>\n')
        return box

    def _local(self, text):
        """The script with ZAP's /zap/wrk played by a sandbox directory."""
        return text.replace('/zap/wrk/', self.zapwrk + '/')

    def _upload(self, box):
        (call,) = [c for c in box.curl_calls() if c['argv'][-1].endswith('/api/v3/import-scan/')]
        return call

    # -- shell: run the scanner, then upload -----------------------------------------------------------------------

    def _shell(self, box, *, visited, stale=False):
        if stale:
            with open(os.path.join(self.zapwrk, 'zap-urls.txt'), 'w') as handle:
                handle.write('https://old.example.com/\n')
        env = {'SECOPS_API_TOKEN': 'tok', 'FAKE_REPORT': self.fixture,
               'FAKE_OUT': os.path.join(self.zapwrk, 'zap.xml')}
        if visited:
            env.update(FAKE_VISITED=URLS, FAKE_VISITED_OUT=os.path.join(self.zapwrk, 'zap-urls.txt'))
        return box.run(self._local(cigen01.render(ZAP, gen.SHELL, 'full').text), env)

    def test_the_shell_script_uploads_the_list_beside_the_report(self):
        box = self._box()
        result = self._shell(box, visited=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        upload = self._upload(box)
        self.assertEqual(upload['visited_urls'], URLS)
        self.assertEqual(upload['file'], '<OWASPZAPReport/>\n')
        preflight = [c for c in box.curl_calls() if c['argv'][-1].endswith('/preflight/')]
        self.assertTrue(all('visited_urls_path' not in c for c in preflight), 'the list goes with the upload only')
        (scan,) = box.scanner_calls()
        hook = os.path.join(self.zapwrk, 'secops-zap-hook.py')
        self.assertIn(f'--hook={hook}', scan)
        py_compile.compile(hook, doraise=True)
        with open(hook) as handle:
            self.assertIn('def zap_pre_shutdown(zap):', handle.read())

    def test_without_a_list_the_upload_goes_as_before(self):
        box = self._box()
        result = self._shell(box, visited=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        upload = self._upload(box)
        self.assertNotIn('visited_urls', upload)
        self.assertFalse([arg for arg in upload['argv'] if arg.startswith('visited_urls=')])

    def test_the_script_makes_the_directory_the_image_lacks(self):
        """The ZAP image has no /zap/wrk and zap-baseline.py exits 3 without it; the script creates it."""
        box = self._box()
        os.rmdir(self.zapwrk)
        result = self._shell(box, visited=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.isdir(self.zapwrk))
        self.assertEqual(self._upload(box)['visited_urls'], URLS)

    def test_a_list_from_an_earlier_run_is_not_uploaded(self):
        box = self._box()
        result = self._shell(box, visited=False, stale=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('visited_urls', self._upload(box))
        self.assertFalse(os.path.exists(os.path.join(self.zapwrk, 'zap-urls.txt')))

    def test_the_upload_only_script_sends_a_list_that_is_there(self):
        box = self._box()
        with open(os.path.join(self.zapwrk, 'zap.xml'), 'w') as handle:
            handle.write('<OWASPZAPReport/>\n')
        script = self._local(cigen01.render(ZAP, gen.SHELL, 'upload').text)
        env = {'SECOPS_API_TOKEN': 'tok'}
        self.assertEqual(box.run(script, env).returncode, 0)
        self.assertNotIn('visited_urls', self._upload(box))
        with open(os.path.join(self.zapwrk, 'zap-urls.txt'), 'w') as handle:
            handle.write(URLS)
        self.assertEqual(box.run(script, env).returncode, 0)
        self.assertEqual(box.curl_calls()[-1]['visited_urls'], URLS)

    # -- GitLab: scan job, artifacts, upload job -------------------------------------------------------------------

    def _gitlab(self, *, visited):
        box = self._box()
        doc = pipelines.jobs(pipelines.render(ZAP, 'full').text)
        env = {'FAKE_REPORT': self.fixture, 'FAKE_OUT': os.path.join(self.zapwrk, 'zap.xml')}
        if visited:
            env.update(FAKE_VISITED=URLS, FAKE_VISITED_OUT=os.path.join(self.zapwrk, 'zap-urls.txt'))
        scanned = box.run(self._local(pipelines.script(doc['secops-zap-scan-scan'])), env)
        self.assertEqual(scanned.returncode, 0, scanned.stderr)
        self.assertEqual(doc['secops-zap-scan-scan']['artifacts']['paths'], ['zap.xml', 'zap-urls.txt'])
        upload_job = doc['secops-zap-scan-upload']
        upload_env = {**pipelines.CI_ENV, 'CI_PROJECT_DIR': box.work, 'SECOPS_API_TOKEN': 'tok'}
        uploaded = box.run(pipelines.script(upload_job), upload_env)
        self.assertEqual(uploaded.returncode, 0, uploaded.stderr)
        return box

    def test_gitlab_carries_the_list_to_the_upload_job(self):
        box = self._gitlab(visited=True)
        self.assertEqual(self._upload(box)['visited_urls'], URLS)

    def test_gitlab_without_a_list_uploads_as_before(self):
        box = self._gitlab(visited=False)
        self.assertNotIn('visited_urls', self._upload(box))
        self.assertFalse(os.path.exists(os.path.join(box.work, 'zap-urls.txt')))

    # -- GitHub: docker run on the runner --------------------------------------------------------------------------

    def test_github_writes_the_hook_into_the_mounted_checkout_and_uploads_the_list(self):
        for visited in (True, False):
            with self.subTest(visited=visited):
                box = self._box()
                github._add_fake_docker(box)
                by_name = github.steps(github.render(ZAP, 'full').text)
                env = {**github.GITHUB_ENV, 'RUNNER_TEMP': os.path.join(box.root, 'runner-temp'),
                       'GITHUB_WORKSPACE': box.work, 'FAKE_DOCKER_LOG': box.docker_log,
                       'FAKE_REPORT': self.fixture, 'FAKE_OUT': os.path.join(box.work, 'zap.xml')}
                if visited:
                    env.update(FAKE_VISITED=URLS, FAKE_VISITED_OUT=os.path.join(box.work, 'zap-urls.txt'))
                scanned = box.run(by_name['Scan']['run'], env)
                self.assertEqual(scanned.returncode, 0, scanned.stderr)
                # The checkout is mounted at /zap/wrk: the hook the runner wrote is the one ZAP is given.
                self.assertTrue(os.path.exists(os.path.join(box.work, 'secops-zap-hook.py')))
                self.assertIn('--hook=/zap/wrk/secops-zap-hook.py', github._docker_calls(box)[0])
                upload_env = {**env, **github._step_env(by_name['Upload'])}
                self.assertEqual(box.run(by_name['Upload']['run'], upload_env).returncode, 0)
                upload = self._upload(box)
                self.assertEqual(upload.get('visited_urls'), URLS if visited else None)

    # -- curl: one command ------------------------------------------------------------------------------------------

    def test_the_curl_command_names_the_list_in_a_comment_only(self):
        text = cigen01.render(ZAP, gen.CURL, 'upload').text
        code = [line for line in text.splitlines() if not line.startswith('#')]
        self.assertEqual(re.findall(r'-F (\S+)', '\n'.join(code)), ["'file=@/zap/wrk/zap.xml'"])
        self.assertIn("# When the scan wrote /zap/wrk/zap-urls.txt (the URLs it visited), add -F "
                      "'visited_urls=@/zap/wrk/zap-urls.txt'", text)


class OtherRecipesTest(unittest.TestCase):

    def test_only_zap_writes_a_list(self):
        self.assertEqual([name for name, recipe in ci_recipes.RECIPES.items() if recipe.visits_file], ['ZAP Scan'])
        self.assertEqual(ZAP.visits_for('/zap/wrk/zap.xml'), '/zap/wrk/zap-urls.txt')
        self.assertEqual(ZAP.visits_for('zap.xml'), 'zap-urls.txt')
        self.assertEqual(ZAP.visits_for('out/zap.xml'), 'out/zap-urls.txt')
        self.assertIsNone(ci_recipes.RECIPES['Trivy Scan'].visits_for('trivy.json'))


if __name__ == '__main__':
    unittest.main()
