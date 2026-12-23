"""The three subcommands of design 6.1: `register`, `run` and `reset-token`.

Exit codes: 0 done; 1 the dashboard could not be reached or answered unexpectedly; 2 the configuration or the
arguments are wrong (argparse uses 2 as well); 3 the dashboard refused the runner token.
No output of these commands carries a token.
"""
import argparse
import logging
import os
import platform
import sys
import time

from . import client as client_module
from . import config as config_module
from . import executors
from . import protocol
from .loop import EXIT_FORBIDDEN, Agent

#: The image sets these (4.10); a runner started elsewhere says `unknown`.
ENV_VERSION = 'SCAN_RUNNER_VERSION'
ENV_REVISION = 'SCAN_RUNNER_REVISION'

EXIT_OK = 0
EXIT_UNAVAILABLE = 1
EXIT_CONFIG = 2

COMMANDS = ('register', 'run', 'reset-token')


def _say(command, message):
    print(f'{command}: {message}', file=sys.stderr, flush=True)


def _version(environ):
    return environ.get(ENV_VERSION) or 'unknown', environ.get(ENV_REVISION) or 'unknown'


def _client(cfg, environ):
    version, _revision = _version(environ)
    return client_module.RunnerClient(cfg.url, ca_file=cfg.tls_ca_file, version=version)


def _setup_logging():
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        formatter = logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s', '%Y-%m-%dT%H:%M:%SZ')
        formatter.converter = time.gmtime
        handler.setFormatter(formatter)
        root.addHandler(handler)
    root.setLevel(logging.INFO)


def register(argv, environ):
    parser = argparse.ArgumentParser(prog='register', description='Verify a runner token with the dashboard and '
                                                                  'write the configuration file (mode 0600).')
    parser.add_argument('--url', default=environ.get(config_module.ENV_URL), help='the dashboard URL')
    token = parser.add_mutually_exclusive_group()
    token.add_argument('--token-file', default=environ.get(config_module.ENV_TOKEN_FILE),
                       help='a file holding the runner token (preferred)')
    token.add_argument('--token', help='the runner token (visible in the process list; prefer --token-file)')
    parser.add_argument('--executor', default=config_module.DEFAULT_EXECUTOR, choices=config_module.EXECUTORS)
    parser.add_argument('--name', default='', help='the name in the configuration file (default: the dashboard\'s)')
    parser.add_argument('--config', default=config_module.DEFAULT_CONFIG_PATH)
    parser.add_argument('--tls-ca-file', default=None)
    parser.add_argument('--allow-insecure-url', action='store_true',
                        help='allow http:// for localhost or a Compose service name')
    parser.add_argument('--check-interval', default=config_module.DEFAULT_CHECK_INTERVAL_SECONDS, type=float)
    args = parser.parse_args(argv)
    try:
        if args.token:
            secret = config_module.validate_token(args.token)
        else:
            secret = config_module.read_token_file(args.token_file)
        cfg = config_module.RunnerConfig(
            url=config_module.validate_url(args.url, args.allow_insecure_url), token=secret,
            executor=config_module.validate_executor(args.executor), name=config_module.validate_name(args.name),
            check_interval=config_module.validate_check_interval(args.check_interval),
            tls_ca_file=config_module.validate_ca_file(args.tls_ca_file or environ.get(config_module.ENV_CA_FILE)),
            allow_insecure_url=args.allow_insecure_url, source='file', config_path=args.config)
        config_module.check_writable(args.config)
    except config_module.ConfigError as exc:
        _say('register', str(exc))
        return EXIT_CONFIG
    system_id_path = os.path.join(os.path.dirname(os.path.abspath(args.config)), config_module.SYSTEM_ID_FILE_NAME)
    system_id, _stored = config_module.load_or_create_system_id(system_id_path)
    version, revision = _version(environ)
    info = {protocol.INFO_NAME: cfg.name, protocol.INFO_VERSION: version, protocol.INFO_REVISION: revision,
            protocol.INFO_PLATFORM: sys.platform, protocol.INFO_ARCHITECTURE: platform.machine() or 'unknown',
            protocol.INFO_EXECUTOR: cfg.executor, protocol.INFO_CONTRACT: protocol.CONTRACT,
            protocol.INFO_FEATURES: {}}
    try:
        result = _client(cfg, environ).verify(cfg.token, system_id, info)
    except client_module.Forbidden:
        _say('register', 'The dashboard refused this runner token (403). Ask an admin for a new one.')
        return EXIT_FORBIDDEN
    except client_module.ClientError as exc:
        _say('register', str(exc))
        return EXIT_UNAVAILABLE
    if not cfg.name and _name_ok(result.name):
        cfg.name = (result.name or '')[:config_module.NAME_MAX_CHARS]
    try:
        config_module.write_config(cfg, args.config)
    except OSError:
        _say('register', f'The configuration could not be written to {args.config}.')
        return EXIT_CONFIG
    print(f'register: runner {result.runner_id} verified; configuration written to {args.config}.', flush=True)
    if not result.accepts_contract():
        _say('register', f'The dashboard serves runner contracts {result.contract_min} to {result.contract_max}; '
                         f'this runner speaks contract {protocol.CONTRACT} and takes no jobs until one of them is '
                         'updated.')
    return EXIT_OK


def _name_ok(name):
    try:
        config_module.validate_name((name or '')[:config_module.NAME_MAX_CHARS])
        return True
    except config_module.ConfigError:
        return False


def run(argv, environ, redact=None):
    parser = argparse.ArgumentParser(prog='run', description='Ask the dashboard for scan jobs and run them.')
    parser.add_argument('--config', default=None)
    args = parser.parse_args(argv)
    _setup_logging()
    log = logging.getLogger('runner_agent')
    try:
        cfg = config_module.load(args.config, environ)
        executor = executors.load(cfg.executor, cfg.executor_options, runner=cfg)
    except (config_module.ConfigError, executors.ExecutorUnavailable) as exc:
        _say('run', str(exc))
        return EXIT_CONFIG
    for warning in cfg.warnings:
        log.warning('%s', warning)
    system_id, stored = config_module.load_or_create_system_id(cfg.system_id_path)
    if not stored:
        log.warning('The runner system id could not be stored; this process uses a new one.')
    version, revision = _version(environ)
    agent = Agent(cfg, _client(cfg, environ), executor, system_id=system_id, version=version, revision=revision,
                  redact=redact)
    agent.install_signal_handlers()
    return agent.run()


def reset_token(argv, environ):
    parser = argparse.ArgumentParser(prog='reset-token', description='Ask the dashboard for a new runner token and '
                                                                     'store it where the current one is.')
    parser.add_argument('--config', default=None)
    args = parser.parse_args(argv)
    try:
        cfg = config_module.load(args.config, environ)
        target = cfg.token_file if cfg.source == 'environment' else cfg.config_path
        config_module.check_writable(target)
    except config_module.ConfigError as exc:
        _say('reset-token', str(exc))
        return EXIT_CONFIG
    try:
        fresh = _client(cfg, environ).reset_token(cfg.token)
    except client_module.Forbidden:
        _say('reset-token', 'The dashboard refused this runner token (403); it cannot be reset with it.')
        return EXIT_FORBIDDEN
    except client_module.ClientError as exc:
        _say('reset-token', str(exc))
        return EXIT_UNAVAILABLE
    try:
        config_module.replace_token(cfg, fresh)
    except (OSError, config_module.ConfigError):
        _say('reset-token', f'The dashboard issued a new token, but it could not be written to {target}; the old '
                            'token no longer works. An admin must reset the token again.')
        return EXIT_UNAVAILABLE
    print(f'reset-token: the runner token was reset and written to {target}.', flush=True)
    return EXIT_OK


def main(command, argv, redact=None, environ=None):
    environ = os.environ if environ is None else environ
    if command == 'register':
        return register(argv, environ)
    if command == 'run':
        return run(argv, environ, redact=redact)
    if command == 'reset-token':
        return reset_token(argv, environ)
    raise ValueError('unknown runner agent command')
