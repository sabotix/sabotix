"""RUNNER-01 part 2.1: the runner agent's configuration, HTTP client and trace sender, against a fake dashboard on
127.0.0.1 (tests/runner_01_agent_support.py). No database, no app.

Locked here: registration writes a 0600 configuration and never prints the token; the token travels in a body or a
header, never in a URL, a log record or an exception; a redirect to another host is refused without following it;
trace chunks carry `Content-Range`, whole lines and masked secrets; the agent package imports without runner.py.
"""
import logging
import os
import stat
import subprocess
import sys

import pytest

from tests.runner_01_agent_support import (AGENT, CLONE_SECRET, JOB_TOKEN, ROOT, RUNNER_TOKEN, SCAN_RUNNER,
                                           FakeDashboard, Response, job_answer, make_client)

protocol = AGENT['protocol']
config = AGENT['config']
client_module = AGENT['client']
trace_module = AGENT['trace']
cli = AGENT['cli']


@pytest.fixture
def dashboard():
    fake = FakeDashboard()
    try:
        yield fake
    finally:
        fake.close()


def _info():
    return {'name': 'compose-1', 'version': 'test', 'contract': protocol.CONTRACT, 'features': {}}


def _quiet(exc):
    """No urllib exception (which holds the URL and the headers) is chained to it."""
    return exc.__cause__ is None and (exc.__context__ is None or exc.__suppress_context__)


def _texts(caplog):
    out = []
    for record in caplog.records:
        out.append(record.getMessage())
        if record.exc_info and record.exc_info[1] is not None:
            out.append(str(record.exc_info[1]))
    return out


# -- configuration ------------------------------------------------------------------------------------------------------

def test_url_rules():
    assert config.validate_url('https://dash.example/') == 'https://dash.example'
    assert config.validate_url('http://app:5000', allow_insecure_url=True) == 'http://app:5000'
    assert config.validate_url('http://localhost:8080', allow_insecure_url=True) == 'http://localhost:8080'
    for url, insecure in (('http://localhost:8080', False), ('http://dash.example', True), ('ftp://dash.example', True),
                          ('https://user:pw@dash.example', False), ('https://dash.example/?a=1', False), ('', False)):
        with pytest.raises(config.ConfigError):
            config.validate_url(url, insecure)


def test_token_errors_never_quote_the_token(tmp_path):
    bad = 'not-a-runner-token-' + 'x' * 20
    with pytest.raises(config.ConfigError) as caught:
        config.validate_token(bad)
    assert bad not in str(caught.value)
    path = tmp_path / 'cfg.toml'
    path.write_text(f'concurrent = 1\n[[runners]]\n  url = "https://d.example"\n  token = "{RUNNER_TOKEN}\n')
    with pytest.raises(config.ConfigError) as caught:
        config.load_file(str(path))
    assert RUNNER_TOKEN not in str(caught.value) and caught.value.__cause__ is None


def test_config_file_round_trip_and_bounds(tmp_path):
    path = str(tmp_path / 'etc' / 'config.toml')
    cfg = config.RunnerConfig(url='https://dash.example', token=RUNNER_TOKEN, name='a "quoted" \\ name',
                              executor='in-process', check_interval=5, executor_options={'scanner_data': 'none',
                                                                                         'allow_private_targets': False})
    config.write_config(cfg, path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = config.load(path, environ={})
    assert (loaded.url, loaded.token, loaded.name, loaded.check_interval) == \
        ('https://dash.example', RUNNER_TOKEN, 'a "quoted" \\ name', 5)
    assert loaded.executor_options == {'scanner_data': 'none', 'allow_private_targets': False}
    assert loaded.warnings == []
    assert RUNNER_TOKEN not in repr(loaded)
    for text in ('concurrent = 2\n', 'check_interval = 0.1\n', 'check_interval = 600\n'):
        bad = tmp_path / 'bad.toml'
        bad.write_text(text + f'[[runners]]\n  url = "https://d.example"\n  token = "{RUNNER_TOKEN}"\n')
        with pytest.raises(config.ConfigError):
            config.load_file(str(bad))


def test_environment_shortcut_reads_the_token_from_a_file(tmp_path):
    token_file = tmp_path / 'runner-token'
    token_file.write_text(RUNNER_TOKEN + '\n')
    environ = {config.ENV_URL: 'http://app:5000', config.ENV_TOKEN_FILE: str(token_file),
               config.ENV_ALLOW_INSECURE_URL: 'true', 'SCAN_RUNNER_TOKEN': 'srt_ignored_token_value'}
    cfg = config.load(str(tmp_path / 'missing.toml'), environ)
    assert (cfg.source, cfg.token, cfg.url, cfg.executor) == ('environment', RUNNER_TOKEN, 'http://app:5000',
                                                              'in-process')
    fresh = 'srt_' + 'N' * 20
    token_file.write_text(fresh)
    assert cfg.reload_token() is True and cfg.token == fresh
    with pytest.raises(config.ConfigError):
        config.load(str(tmp_path / 'missing.toml'), {config.ENV_URL: 'https://d.example'})


def test_the_system_id_file_comes_from_the_environment_or_the_configuration_file_and_defaults_next_to_the_config(tmp_path):
    token_file = tmp_path / 'runner-token'
    token_file.write_text(RUNNER_TOKEN)
    missing = str(tmp_path / 'etc' / 'config.toml')
    base = {config.ENV_URL: 'http://app:5000', config.ENV_TOKEN_FILE: str(token_file),
            config.ENV_ALLOW_INSECURE_URL: 'true'}
    # Default, unchanged: next to the configuration file.
    assert config.load(missing, dict(base)).system_id_path == str(tmp_path / 'etc' / config.SYSTEM_ID_FILE_NAME)
    # The environment names a file elsewhere (a Compose runner's data volume).
    chosen = str(tmp_path / 'data' / '.runner_system_id')
    environ = dict(base, **{config.ENV_SYSTEM_ID_FILE: chosen})
    assert config.load(missing, environ).system_id_path == chosen
    # In a configuration file the table's key wins over the environment, as tls_ca_file does.
    path = tmp_path / 'file.toml'
    path.write_text(f'[[runners]]\n  url = "https://d.example"\n  token = "{RUNNER_TOKEN}"\n  name = "n"\n'
                    f'  system_id_file = "{tmp_path / "table-id"}"\n')
    os.chmod(path, 0o600)
    assert config.load(str(path), {config.ENV_SYSTEM_ID_FILE: chosen}).system_id_path == str(tmp_path / 'table-id')
    assert config.load(str(path), {}).system_id_path == str(tmp_path / 'table-id')
    path.write_text(f'[[runners]]\n  url = "https://d.example"\n  token = "{RUNNER_TOKEN}"\n  name = "n"\n')
    os.chmod(path, 0o600)
    assert config.load(str(path), {config.ENV_SYSTEM_ID_FILE: chosen}).system_id_path == chosen
    assert config.load(str(path), {}).system_id_path == str(tmp_path / config.SYSTEM_ID_FILE_NAME)


@pytest.mark.parametrize('bad', ['relative/id', 'id', '/data/', '/data/\0id', '   '])
def test_a_system_id_file_that_is_not_an_absolute_file_path_is_refused(tmp_path, bad):
    token_file = tmp_path / 'runner-token'
    token_file.write_text(RUNNER_TOKEN)
    environ = {config.ENV_URL: 'http://app:5000', config.ENV_TOKEN_FILE: str(token_file),
               config.ENV_ALLOW_INSECURE_URL: 'true', config.ENV_SYSTEM_ID_FILE: bad}
    with pytest.raises(config.ConfigError):
        config.load(str(tmp_path / 'missing.toml'), environ)


def test_the_system_id_survives_a_restart_when_its_file_is_writable_and_is_new_when_it_is_not(tmp_path):
    path = tmp_path / 'data' / '.runner_system_id'
    path.parent.mkdir()
    first, stored = config.load_or_create_system_id(str(path))
    assert stored is True and first.startswith('s_')
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert config.load_or_create_system_id(str(path)) == (first, True), 'a restarted process sends the same id'
    # A place that cannot be written (what a read-only mount does; here a file stands where the directory should be):
    # a new id for this process, and it says so.
    (tmp_path / 'afile').write_text('x')
    new, stored = config.load_or_create_system_id(str(tmp_path / 'afile' / '.runner_system_id'))
    assert stored is False and new.startswith('s_') and new != first


# -- the client ---------------------------------------------------------------------------------------------------------

def test_verify_sends_the_token_in_the_body(dashboard):
    result = make_client(dashboard.url).verify(RUNNER_TOKEN, 's_abc', _info())
    assert (result.runner_id, result.name, result.contract_min, result.contract_max) == (7, 'compose-1', 1, 2)
    assert result.feed_mode is False and result.accepts_contract()
    [call] = dashboard.calls('POST', protocol.PATH_VERIFY)
    body = call.json()
    assert body['token'] == RUNNER_TOKEN and body['system_id'] == 's_abc' and body['info']['contract'] == 2
    assert RUNNER_TOKEN not in call.target
    assert call.headers['user-agent'].startswith('scan-runner/test (')


def test_register_writes_a_private_configuration(dashboard, tmp_path, capsys):
    token_file = tmp_path / 'token'
    token_file.write_text(RUNNER_TOKEN)
    path = tmp_path / 'etc' / 'config.toml'
    code = cli.main('register', ['--url', dashboard.url, '--allow-insecure-url', '--token-file', str(token_file),
                                 '--config', str(path)], environ={})
    out = capsys.readouterr()
    assert code == 0
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = config.load_file(str(path), environ={})
    assert (loaded.token, loaded.name, loaded.url) == (RUNNER_TOKEN, 'compose-1', dashboard.url)
    system_id = (tmp_path / 'etc' / config.SYSTEM_ID_FILE_NAME).read_text().strip()
    assert system_id.startswith('s_')
    assert dashboard.calls('POST', protocol.PATH_VERIFY)[0].json()['system_id'] == system_id
    assert RUNNER_TOKEN not in out.out + out.err


def test_register_with_a_refused_token_writes_nothing(dashboard, tmp_path, capsys):
    dashboard.queue('POST', protocol.PATH_VERIFY, Response(403))
    path = tmp_path / 'config.toml'
    code = cli.main('register', ['--url', dashboard.url, '--allow-insecure-url', '--token', RUNNER_TOKEN,
                                 '--config', str(path)], environ={})
    out = capsys.readouterr()
    assert code == 3 and not path.exists()
    assert RUNNER_TOKEN not in out.out + out.err


def test_reset_token_stores_the_new_token(dashboard, tmp_path, capsys):
    token_file = tmp_path / 'token'
    token_file.write_text(RUNNER_TOKEN)
    fresh = 'srt_' + 'F' * 24
    dashboard.queue('POST', protocol.PATH_RESET_TOKEN, Response(200, {'token': fresh}))
    environ = {config.ENV_URL: dashboard.url, config.ENV_TOKEN_FILE: str(token_file),
               config.ENV_ALLOW_INSECURE_URL: '1'}
    code = cli.main('reset-token', ['--config', str(tmp_path / 'none.toml')], environ=environ)
    out = capsys.readouterr()
    assert code == 0 and token_file.read_text().strip() == fresh
    assert stat.S_IMODE(os.stat(token_file).st_mode) == 0o600
    assert dashboard.calls('POST', protocol.PATH_RESET_TOKEN)[0].json() == {'token': RUNNER_TOKEN}
    assert fresh not in out.out + out.err and RUNNER_TOKEN not in out.out + out.err


def test_job_request_answers(dashboard):
    client = make_client(dashboard.url)
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(201, job_answer(), {protocol.HEADER_FEED_MODE: '1'}))
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(204, None, {protocol.HEADER_CONTRACT_RANGE: '3-4'}))
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(409))
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(403))
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(503))
    dashboard.queue('POST', protocol.PATH_REQUEST_JOB, Response(418))
    job = client.request_job(RUNNER_TOKEN, 's_abc', _info())
    assert (job.kind, job.job['id'], job.feed_mode) == ('job', 4812, True)
    assert JOB_TOKEN not in repr(job)
    none = client.request_job(RUNNER_TOKEN, 's_abc', _info())
    assert (none.kind, none.contract_range) == ('none', (3, 4))
    assert client.request_job(RUNNER_TOKEN, 's_abc', _info()).kind == 'conflict'
    with pytest.raises(client_module.Forbidden):
        client.request_job(RUNNER_TOKEN, 's_abc', _info())
    with pytest.raises(client_module.Unavailable):
        client.request_job(RUNNER_TOKEN, 's_abc', _info())
    with pytest.raises(client_module.ProtocolError):
        client.request_job(RUNNER_TOKEN, 's_abc', _info())


def test_trace_call_carries_the_job_token_in_a_header(dashboard):
    client = make_client(dashboard.url)
    answer = client.patch_trace(4812, JOB_TOKEN, 'scanner-trivy', b'2026-12-20T10:00:00Z one\n', 0)
    assert (answer.outcome, answer.received, answer.job_status, answer.trace_interval) == ('accepted', 25, 'running', 3)
    [call] = dashboard.calls('PATCH', '/jobs/4812/trace')
    assert call.headers['job-token'] == JOB_TOKEN
    assert call.headers['content-range'] == '0-24'
    assert call.query == {'stage': 'scanner-trivy'}
    assert JOB_TOKEN not in call.target
    answer = client.patch_trace(4812, JOB_TOKEN, 'scanner-trivy', b'2026-12-20T10:00:01Z two\n', 99)
    assert (answer.outcome, answer.received) == ('range', 25)


def test_a_redirect_to_another_host_is_not_followed(dashboard):
    elsewhere = f'http://localhost:{dashboard.port}{protocol.API_PREFIX}{protocol.PATH_VERIFY}'
    dashboard.queue('POST', protocol.PATH_VERIFY, Response(307, None, {'Location': elsewhere}))
    with pytest.raises(client_module.RedirectRefused) as caught:
        make_client(dashboard.url).verify(RUNNER_TOKEN, 's_abc', _info())
    assert _quiet(caught.value)
    assert len(dashboard.requests) == 1
    assert RUNNER_TOKEN not in str(caught.value) and 'localhost' not in str(caught.value)


def test_a_same_origin_307_keeps_the_body_and_a_302_is_refused(dashboard):
    moved = '/runners/verify-moved'
    dashboard.queue('POST', protocol.PATH_VERIFY,
                    Response(307, None, {'Location': f'{dashboard.url}{protocol.API_PREFIX}{moved}'}))
    dashboard.queue('POST', moved, Response(200, dashboard.verify_body))
    assert make_client(dashboard.url).verify(RUNNER_TOKEN, 's_abc', _info()).runner_id == 7
    assert dashboard.calls('POST', moved)[0].json()['token'] == RUNNER_TOKEN
    dashboard.queue('POST', protocol.PATH_VERIFY,
                    Response(302, None, {'Location': f'{dashboard.url}{protocol.API_PREFIX}{moved}'}))
    with pytest.raises(client_module.RedirectRefused):
        make_client(dashboard.url).verify(RUNNER_TOKEN, 's_abc', _info())
    assert len(dashboard.calls('POST', moved)) == 1


def test_a_403_is_a_refused_token_unless_it_names_the_licence(dashboard):
    client = make_client(dashboard.url)
    licence = {'error': 'licence_not_valid', 'reason': 'expired', 'message': 'x'}
    for path, call in ((protocol.PATH_VERIFY, lambda: client.verify(RUNNER_TOKEN, 's_abc', _info())),
                       (protocol.PATH_REQUEST_JOB, lambda: client.request_job(RUNNER_TOKEN, 's_abc', _info()))):
        dashboard.queue('POST', path, Response(403, licence))
        with pytest.raises(client_module.LicenceLocked):
            call()
        dashboard.queue('POST', path, Response(403, {'error': 'forbidden'}))
        with pytest.raises(client_module.Forbidden):
            call()
    assert not issubclass(client_module.LicenceLocked, client_module.Forbidden)
    for method, path, call in (
            ('PUT', '/jobs/4812', lambda: client.update_job(4812, JOB_TOKEN, 'running')),
            ('PATCH', '/jobs/4812/trace', lambda: client.patch_trace(4812, JOB_TOKEN, 'checkout', b'x\n', 0))):
        dashboard.queue(method, path, Response(403, licence))
        with pytest.raises(client_module.LicenceLocked):
            call()


def test_a_state_report_the_dashboard_cannot_take_is_a_refused_body(dashboard):
    client = make_client(dashboard.url)
    for status, code in ((400, 'invalid_stage'), (413, 'too_large')):
        dashboard.queue('PUT', '/jobs/4812', Response(status, {'error': code}))
        with pytest.raises(client_module.BodyRefused):
            client.update_job(4812, JOB_TOKEN, 'running', stages={'checkout': {'started_at': '2026-12-20T10:00:00Z'}})
    dashboard.queue('PATCH', '/jobs/4812/trace', Response(400, {'error': 'invalid_stage'}))
    assert client.patch_trace(4812, JOB_TOKEN, 'checkout', b'x\n', 0).outcome == 'refused'


def test_the_token_is_in_no_log_record_exception_or_url(dashboard, caplog):
    caplog.set_level(logging.DEBUG)
    client = make_client(dashboard.url)
    errors = []
    for status in (403, 500, 404):
        dashboard.queue('POST', protocol.PATH_VERIFY, Response(status))
        try:
            client.verify(RUNNER_TOKEN, 's_abc', _info())
        except client_module.ClientError as exc:
            errors.append(exc)
    dashboard.queue('PATCH', '/jobs/4812/trace', Response(403))
    try:
        client.patch_trace(4812, JOB_TOKEN, 'checkout', b'x\n', 0)
    except client_module.ClientError as exc:
        errors.append(exc)
    dead = client_module.RunnerClient('http://127.0.0.1:9', timeout=2, use_env_proxy=False)
    try:
        dead.verify(RUNNER_TOKEN, 's_abc', _info())
    except client_module.ClientError as exc:
        errors.append(exc)
    assert [type(e).__name__ for e in errors] == ['Forbidden', 'Unavailable', 'ProtocolError', 'Forbidden',
                                                  'Unavailable']
    texts = _texts(caplog) + [str(e) for e in errors] + [repr(e) for e in errors] + [r.target for r in dashboard.requests]
    for secret in (RUNNER_TOKEN, JOB_TOKEN):
        assert not any(secret in text for text in texts)
    assert all(_quiet(e) for e in errors)


# -- the trace sender ---------------------------------------------------------------------------------------------------

def test_trace_lines_are_stamped_masked_and_sent_as_whole_lines(dashboard):
    secrets = trace_module.job_secrets(job_answer())
    sender = trace_module.TraceSender(make_client(dashboard.url), 4812, JOB_TOKEN, secrets=secrets,
                                      redact=lambda text: text.replace('password=hunter2', 'password=[REDACTED]'))
    sender.add('checkout', ['2026-12-20T10:00:00.5Z already stamped', 'token ' + CLONE_SECRET,
                            'callback ' + JOB_TOKEN, 'password=hunter2'])
    sender.add('checkout', 'two\nlines')
    assert sender.flush().outcome == 'accepted'
    held = bytes(dashboard.trace[(4812, 'checkout')]).decode()
    lines = held.splitlines()
    assert lines[0] == '2026-12-20T10:00:00.5Z already stamped'
    assert all(trace_module._STAMPED.match(line) for line in lines)
    assert CLONE_SECRET not in held and JOB_TOKEN not in held and 'hunter2' not in held
    assert held.count('[REDACTED]') == 3 and held.endswith('lines\n') and len(lines) == 6
    assert sender.stage_offsets() == {'checkout': (len(held.encode()), len(held.encode()))}


def test_trace_chunks_stay_under_the_patch_limit_and_the_stage_limit(dashboard):
    sender = trace_module.TraceSender(make_client(dashboard.url), 4812, JOB_TOKEN, stage_limit=200 * 1024)
    line = 'x' * 1000
    sender.add('scanner-trivy', [line] * 300)
    sender.add('scanner-trivy', ['after the limit'])
    sender.add('checkout', ['y' * (protocol.TRACE_PATCH_MAX_BYTES * 2)])
    sender.flush()
    patches = dashboard.calls('PATCH', '/jobs/4812/trace')
    assert all(len(p.body) <= protocol.TRACE_PATCH_MAX_BYTES and p.body.endswith(b'\n') for p in patches)
    held = bytes(dashboard.trace[(4812, 'scanner-trivy')])
    assert len(held) <= 200 * 1024
    assert held.decode().count(trace_module.LIMIT_NOTICE) == 1 and b'after the limit' not in held
    long_line = bytes(dashboard.trace[(4812, 'checkout')])
    assert len(long_line) <= protocol.TRACE_PATCH_MAX_BYTES and long_line.endswith(b' [line cut]\n')


def test_trace_resumes_from_the_offset_a_416_names(dashboard):
    sender = trace_module.TraceSender(make_client(dashboard.url), 4812, JOB_TOKEN)
    sender.add('checkout', ['2026-12-20T10:00:00Z first'])
    sender.flush()
    first = len(dashboard.trace[(4812, 'checkout')])
    dashboard.rewind_trace(4812, 'checkout', 0)
    sender.add('checkout', ['2026-12-20T10:00:01Z second'])
    sender.flush()
    ranges = [p.headers['content-range'] for p in dashboard.calls('PATCH', '/jobs/4812/trace')]
    total = len(dashboard.trace[(4812, 'checkout')])
    assert ranges == [f'0-{first - 1}', f'{first}-{total - 1}', f'0-{total - 1}']
    assert bytes(dashboard.trace[(4812, 'checkout')]) == \
        b'2026-12-20T10:00:00Z first\n2026-12-20T10:00:01Z second\n'
    assert not sender.pending()


# -- packaging ----------------------------------------------------------------------------------------------------------

def test_the_agent_imports_without_runner_py():
    code = ('import sys; sys.path.insert(0, sys.argv[1]); import runner_agent.cli, runner_agent.loop; '
            'assert "runner" not in sys.modules; print("ok")')
    done = subprocess.run([sys.executable, '-c', code, SCAN_RUNNER], capture_output=True, text=True, timeout=60,
                          cwd=ROOT)
    assert done.returncode == 0 and done.stdout.strip() == 'ok', done.stderr


def test_runner_py_hands_the_three_commands_to_the_agent():
    source = open(os.path.join(SCAN_RUNNER, 'runner.py'), encoding='utf-8').read()
    head = source.split('\ndef main():', 1)[1]
    assert "if command in ('register', 'run', 'reset-token'):" in head
    assert 'from runner_agent' not in source.split('\ndef runner_agent_command', 1)[0]
