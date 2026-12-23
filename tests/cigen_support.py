"""CIGEN-01 test helpers: fake `curl` and fake scanners on PATH, and running a generated script.

The fake curl writes what it received (argv, stdin, the uploaded file) as one JSON line per call and answers with a
canned body, so a test can check byte for byte what a generated script would have sent without any server.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

BASH = shutil.which('bash') or '/bin/bash'
#: The generated scripts are POSIX sh; they run under dash, the strictest common /bin/sh (CIGEN-02 D1), so a
#: bash-only construct fails here instead of on a customer's runner.
DASH = shutil.which('dash')
HAS_JQ = shutil.which('jq') is not None
HAS_CURL = shutil.which('curl') is not None

_FAKE_CURL = r'''#!{python}
import json, os, sys
argv = sys.argv[1:]
record = {{'argv': argv, 'stdin': sys.stdin.read()}}
for i, arg in enumerate(argv):
    if arg == '-F' and i + 1 < len(argv) and argv[i + 1].startswith('file=@'):
        path = argv[i + 1][len('file=@'):]
        record['file_path'] = path
        with open(path, 'rb') as f:
            record['file'] = f.read().decode('utf-8', 'replace')
    if arg == '-F' and i + 1 < len(argv) and argv[i + 1].startswith('visited_urls=@'):   # DAST-03
        path = argv[i + 1][len('visited_urls=@'):]
        record['visited_urls_path'] = path
        with open(path, 'rb') as f:
            record['visited_urls'] = f.read().decode('utf-8', 'replace')
with open(os.environ['FAKE_CURL_LOG'], 'a') as f:
    f.write(json.dumps(record) + '\n')
url = argv[-1] if argv else ''
if url.endswith('/preflight/'):
    sys.stdout.write(os.environ.get('FAKE_PREFLIGHT', '{{"would_create": {{"stream": false}}}}'))
else:
    sys.stdout.write(os.environ.get('FAKE_IMPORT', '{{"scanner": "fake", "idempotent_replay": false}}'))
sys.exit(int(os.environ.get('FAKE_CURL_RC', '0')))
'''

# Writes FAKE_REPORT to the path after a known output flag (or to stdout when the command redirects), then exits
# with FAKE_RC. FAKE_REPORT empty: writes nothing at all.
_FAKE_SCANNER = r'''#!{python}
import json, os, sys
args = sys.argv[1:]
src = os.environ.get('FAKE_REPORT', '')
out = os.environ.get('FAKE_OUT') or None   # an explicit path wins (KICS names its file, ZAP writes under /zap/wrk)
for i, arg in enumerate(args):
    if os.environ.get('FAKE_OUT') or os.environ.get('FAKE_STDOUT'):   # FAKE_STDOUT: the command redirects (checkov)
        break
    if arg in ('--output', '-o', '-output', '--file', '--out', '--report-path', '--output-file') and i + 1 < len(args):
        out = args[i + 1]
    for prefix in ('-out=', '--json-file-output='):
        if arg.startswith(prefix):
            out = arg[len(prefix):]
if src:
    data = open(src, 'rb').read()
    if out:
        open(out, 'wb').write(data)
    else:
        sys.stdout.buffer.write(data)
# FAKE_VISITED / FAKE_VISITED_OUT: what a scan hook would have written (DAST-03, ZAP's visited-URL list).
if os.environ.get('FAKE_VISITED_OUT'):
    open(os.environ['FAKE_VISITED_OUT'], 'w').write(os.environ.get('FAKE_VISITED', ''))
with open(os.environ['FAKE_SCANNER_LOG'], 'a') as f:
    f.write(json.dumps(args) + '\n')
sys.exit(int(os.environ.get('FAKE_RC', '0')))
'''


class Sandbox:
    """A working directory and a bin directory with the fakes, first on PATH."""

    def __init__(self, scanners=(), noops=()):
        self.root = tempfile.mkdtemp(prefix='cigen-')
        self.bin = os.path.join(self.root, 'bin')
        self.work = os.path.join(self.root, 'work')
        os.makedirs(self.bin)
        os.makedirs(self.work)
        self.curl_log = os.path.join(self.root, 'curl.jsonl')
        self.scanner_log = os.path.join(self.root, 'scanner.jsonl')
        self._write(os.path.join(self.bin, 'curl'), _FAKE_CURL.format(python=sys.executable))
        for name in scanners:
            self._write(os.path.join(self.bin, name), _FAKE_SCANNER.format(python=sys.executable))
        for name in noops:   # an install step (pip) that must succeed and do nothing
            self._write(os.path.join(self.bin, name), '#!/bin/sh\nexit 0\n')

    @staticmethod
    def _write(path, text):
        with open(path, 'w') as f:
            f.write(text)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run(self, script, env=None, fake_path=True, shell=None):
        path = os.path.join(self.root, 'script.sh')
        with open(path, 'w') as f:
            f.write(script)
        base = {'PATH': (self.bin + os.pathsep if fake_path else '') + os.environ.get('PATH', ''),
                'HOME': self.root, 'FAKE_CURL_LOG': self.curl_log, 'FAKE_SCANNER_LOG': self.scanner_log}
        base.update(env or {})
        shell = shell or DASH
        if shell is None:
            raise RuntimeError('dash is not installed; the generated scripts are checked under dash')
        return subprocess.run([shell, path], cwd=self.work, env=base, capture_output=True, text=True, timeout=120)

    def curl_calls(self):
        if not os.path.exists(self.curl_log):
            return []
        with open(self.curl_log) as f:
            return [json.loads(line) for line in f if line.strip()]

    def scanner_calls(self):
        if not os.path.exists(self.scanner_log):
            return []
        with open(self.scanner_log) as f:
            return [json.loads(line) for line in f if line.strip()]


def form_strings(argv) -> list:
    """The values sent with --form-string, in order."""
    return [argv[i + 1] for i, arg in enumerate(argv) if arg == '--form-string' and i + 1 < len(argv)]
