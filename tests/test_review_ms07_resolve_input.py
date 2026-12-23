"""Review of manual scan 07 (branch review/ms07, commit 215eb8d): `/build/resolve.json` as input the runner cannot trust.

The file is written on a volume the repository's build code also has (the sandbox writes it last, but a process the build
left behind is still running until the init container ends). The runner checks its shape and passes the bytes on; the
application stores them as received and parses them again for the scan page. Each test fails on the reviewed commit and
passes once its finding is fixed.

- MS07-09 a JSON string with a lone surrogate (`"\\ud800"`) passes every check of `build_resolution`; the text the runner builds
     from it cannot be encoded, and `run_scanner` calls `.encode()` on it: the scanner container dies with a traceback
     and no exit file. In a file that also resolved a module the bytes go to the uploader as they are, and the application
     stores them (`tests/test_review_ms07_app_side.py` shows what the scan page then does).
"""
import json

import pytest

from tests.test_manual_scan_07_depcheck_reader import runner


def _write(tmp_path, modules):
    path = tmp_path / 'resolve.json'
    path.write_text(json.dumps({'schema': 1, 'modules': modules}), encoding='ascii')      # ensure_ascii keeps \ud800 escaped
    return str(path)


def _module(path, status='failed', reason=None, hosts=()):
    return {'path': path, 'tool': 'maven', 'status': status, 'artifacts': 0, 'duration_s': 1.0, 'reason': reason,
            'foreign_hosts': list(hosts)}


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


@pytest.mark.parametrize('where', ['path', 'reason', 'host'])
def test_a_resolution_with_text_that_cannot_be_encoded_is_not_used_as_it_is(tmp_path, where):
    """Whatever the runner makes of the file, it must be text that `run_scanner` can `.encode()` and the uploader can send,
    and bytes the application can show: either the file is refused as invalid or the text is made safe."""
    bad = 'x\ud800y'
    failing = _module(bad if where == 'path' else 'app', 'failed', bad if where == 'reason' else 'exit_code',
                      [bad] if where == 'host' else [])
    for modules in ([failing], [failing, _module('ok', 'resolved')]):
        build = runner.build_resolution(_write(tmp_path, modules))
        if build['refusal']:
            build['refusal'].encode()                       # run_scanner: rc, stderr_tail = BUILD_UNRESOLVED, ....encode()
        if build.get('raw') is not None:
            for text in _strings(json.loads(build['raw'].decode('utf-8'))):
                text.encode('utf-8')                        # what the application stores, shows and lets people download
