"""The runner's configuration (design 6.1): `config.toml`, or the environment when that file does not exist.

Order: a configuration file is used when it exists; only when it does not, and SCAN_RUNNER_URL and
SCAN_RUNNER_TOKEN_FILE are both set, does the runner run from the environment (the Compose shortcut). The runner token is
read from a file in both cases (`config.toml`, written 0600 by `register`, or the token file); no environment variable
carries the token itself. SCAN_RUNNER_TOKEN is deliberately not read: `checkout` already uses that name for the clone
credential it hands to git.

Every error is a `ConfigError` with a fixed sentence. A sentence may name a path or a setting; it never carries the
token or any part of it.
"""
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import protocol

#: Where `register` writes and `run` reads (6.1).
DEFAULT_CONFIG_PATH = '/etc/scan-runner/config.toml'
#: Written next to the configuration file by `register` (6.1); the process identity sent as `system_id`.
SYSTEM_ID_FILE_NAME = '.runner_system_id'

#: The Compose shortcut (6.1).
ENV_URL = 'SCAN_RUNNER_URL'
ENV_TOKEN_FILE = 'SCAN_RUNNER_TOKEN_FILE'
#: Where the process keeps its `system_id` (`system_id_file` in the runner's table of the configuration file takes
#: precedence, as `tls_ca_file` does over `REQUESTS_CA_BUNDLE`). Unset: `.runner_system_id` next to the configuration
#: file. A Compose runner mounts its token read-only and has no writable `/etc`, so it names a file on its data volume;
#: without a file it can write, every start would use a new id.
ENV_SYSTEM_ID_FILE = 'SCAN_RUNNER_SYSTEM_ID_FILE'
#: The Compose shortcut's two optional settings: the executor (default `in-process`) and the plain-HTTP permission of
#: 9.5 (`true`, only for localhost or a Compose service name).
ENV_EXECUTOR = 'SCAN_RUNNER_EXECUTOR'
ENV_ALLOW_INSECURE_URL = 'SCAN_RUNNER_ALLOW_INSECURE_URL'
#: The Compose shortcut's two settings of the `in-process` executor's scanner data (design 7.1, part 2.4): the mode
#: (`none`, `cache` or `volume`) and the directory that holds it (`[runners.in_process] scanner_data` and `data_dir`).
ENV_SCANNER_DATA = 'SCAN_RUNNER_SCANNER_DATA'
ENV_DATA_DIR = 'SCAN_RUNNER_DATA_DIR'
#: Optional, `cache` mode only (`[runners.in_process] data_scanners`): the scanners whose data the runner downloads and keeps,
#: a comma-separated list in the application's spelling (`Trivy,Semgrep,Gitleaks`). Unset or empty: the data of every
#: scanner. The in-process executor checks the names when it starts (it knows the scanners).
ENV_DATA_SCANNERS = 'SCAN_RUNNER_DATA_SCANNERS'
#: The Compose shortcut's two settings of the DAST target guard (design 9.6, part 3.1; `[runners.in_process]
#: allow_private_targets` and `allowed_target_cidrs`): `true` lets a DAST scan reach every address; a list of networks
#: separated by commas or spaces (`10.20.0.0/16,192.168.5.0/24`) lets it reach those.
ENV_ALLOW_PRIVATE_TARGETS = 'SCAN_RUNNER_ALLOW_PRIVATE_TARGETS'
ENV_ALLOWED_TARGET_CIDRS = 'SCAN_RUNNER_ALLOWED_TARGET_CIDRS'
#: The CA bundle the existing runner already honours (scanner_data_update.py); `tls_ca_file` in config.toml wins.
ENV_CA_FILE = 'REQUESTS_CA_BUNDLE'
#: Part 4.2b: the Compose shortcut's settings of the `kubernetes` executor (a runner Deployment runs from the
#: environment), each the environment's name of one `[runners.kubernetes]` key (executors/kubernetes/cluster.py). The
#: proxy of the scan Job's checkout step is the runner's own HTTPS_PROXY, HTTP_PROXY and NO_PROXY.
ENV_KUBERNETES_OPTIONS = {
    'SCAN_RUNNER_NAMESPACE': 'namespace',
    'SCAN_RUNNER_SERVICE_ACCOUNT': 'service_account',
    'SCAN_RUNNER_IMAGE': 'image',
    'SCAN_RUNNER_CALLBACK_URL': 'callback_url',
    'SCAN_RUNNER_WORKSPACE_SIZE_LIMIT': 'workspace_size_limit',
    'SCAN_RUNNER_TMP_SIZE_LIMIT': 'tmp_size_limit',
    'SCAN_RUNNER_SCANNER_DB_VOLUME': 'scanner_db_volume',
    'SCAN_RUNNER_SEMGREP_RULES_VOLUME': 'semgrep_rules_volume',
    'SCAN_RUNNER_FEED_CREDENTIAL_SECRET': 'feed_credential_secret',
    'SCAN_RUNNER_SCANNER_DATA_STATUS_DIR': 'scanner_data_status_dir',
}

#: Seconds between job requests when the dashboard has no job (6.1 example `check_interval = 3`).
DEFAULT_CHECK_INTERVAL_SECONDS = 3
#: Lower bound: the dashboard allows 120 job requests a minute per runner (4.11), one every 0.5 s; one a second
#: leaves room for the immediate retries after a lost lease race (409).
MIN_CHECK_INTERVAL_SECONDS = 1
#: Upper bound: the back-off ceiling (4.9). A slower poll than the slowest back-off would make no sense.
MAX_CHECK_INTERVAL_SECONDS = protocol.BACKOFF_MAX_SECONDS
#: One job at a time (part 2.1); `concurrent` must be 1.
SUPPORTED_CONCURRENT = 1
#: `output_limit` is in KiB, like GitLab Runner's; it may lower, never raise, the dashboard's per-stage limit (4.5).
DEFAULT_OUTPUT_LIMIT_KIB = protocol.TRACE_STAGE_MAX_BYTES // 1024
MIN_OUTPUT_LIMIT_KIB = protocol.TRACE_PATCH_MAX_BYTES // 1024
MAX_OUTPUT_LIMIT_KIB = protocol.TRACE_STAGE_MAX_BYTES // 1024
#: The executors the design names (6.2).
EXECUTORS = ('in-process', 'kubernetes')
DEFAULT_EXECUTOR = 'in-process'
#: `scan_runner.name` is varchar(100) (3.1).
NAME_MAX_CHARS = 100
#: A token file is small; anything larger is not a token file.
TOKEN_FILE_MAX_BYTES = 4096
_TOKEN_SHAPE = re.compile(r'^' + re.escape(protocol.RUNNER_TOKEN_PREFIX) + r'[A-Za-z0-9_-]{8,250}$')
_SYSTEM_ID_SHAPE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')
_NAME_SHAPE = re.compile(r'^[^\x00-\x1f\x7f]{1,100}$')
_TRUE = ('1', 'true', 'yes', 'on')
_FALSE = ('0', 'false', 'no', 'off')


class ConfigError(Exception):
    """The configuration cannot be used; the message is a fixed sentence without any secret."""


@dataclass
class RunnerConfig:
    url: str
    token: str = field(repr=False)
    executor: str = DEFAULT_EXECUTOR
    name: str = ''
    check_interval: float = DEFAULT_CHECK_INTERVAL_SECONDS
    output_limit_bytes: int = protocol.TRACE_STAGE_MAX_BYTES
    tls_ca_file: str = None
    allow_insecure_url: bool = False
    executor_options: dict = field(default_factory=dict)
    #: `file` (config.toml) or `environment` (the Compose shortcut).
    source: str = 'file'
    config_path: str = None
    token_file: str = None
    system_id_path: str = None
    warnings: list = field(default_factory=list)

    def reload_token(self):
        """Read the token again from where it came from (after a 403: an operator may have written a new one).
        Returns True when it changed. Never raises: a token that cannot be read now leaves the old one in place."""
        if not (self.token_file if self.source == 'environment' else self.config_path):
            return False
        try:
            if self.source == 'environment':
                fresh = read_token_file(self.token_file)
            else:
                fresh = _runner_table(_load_toml(self.config_path), self.config_path).get('token')
                fresh = validate_token(fresh)
        except ConfigError:
            return False
        if fresh != self.token:
            self.token = fresh
            return True
        return False


def validate_token(token):
    if not isinstance(token, str) or not _TOKEN_SHAPE.match(token.strip()):
        raise ConfigError('The runner token is missing or not a runner token (it starts with '
                          f'"{protocol.RUNNER_TOKEN_PREFIX}").')
    return token.strip()


def validate_url(url, allow_insecure_url=False):
    """The dashboard's base URL: https, or http only for localhost or a Compose service name with
    `allow_insecure_url` (9.5). No user, password, query or fragment. Returns it without a trailing slash."""
    if not isinstance(url, str) or not url.strip():
        raise ConfigError('The dashboard URL is missing.')
    url = url.strip()
    try:
        parts = urlsplit(url)
        parts.port  # raises ValueError on a port that is not a number
    except ValueError:
        raise ConfigError('The dashboard URL is not a valid URL.') from None
    if parts.scheme not in ('https', 'http') or not parts.hostname:
        raise ConfigError('The dashboard URL must start with https:// and name a host.')
    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        raise ConfigError('The dashboard URL must not contain a user name or password.')
    if parts.query or parts.fragment:
        raise ConfigError('The dashboard URL must not contain a query or a fragment.')
    if parts.scheme == 'http':
        host = parts.hostname.lower()
        local = host in ('localhost', '127.0.0.1', '::1') or ('.' not in host and ':' not in host)
        if not (allow_insecure_url and local):
            raise ConfigError('The dashboard URL must use https://; http:// is allowed only for localhost or a '
                              'Compose service name, with allow_insecure_url = true.')
    return url.rstrip('/')


def validate_check_interval(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ConfigError('check_interval must be a number of seconds.') from None
    if not MIN_CHECK_INTERVAL_SECONDS <= number <= MAX_CHECK_INTERVAL_SECONDS:
        raise ConfigError(f'check_interval must be between {MIN_CHECK_INTERVAL_SECONDS} and '
                          f'{MAX_CHECK_INTERVAL_SECONDS} seconds.')
    return number


def validate_executor(value):
    if value not in EXECUTORS:
        raise ConfigError('executor must be one of: ' + ', '.join(EXECUTORS) + '.')
    return value


def validate_name(value):
    if value in (None, ''):
        return ''
    if not isinstance(value, str) or not _NAME_SHAPE.match(value):
        raise ConfigError(f'name must be text of at most {NAME_MAX_CHARS} characters without control characters.')
    return value


def validate_output_limit(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError('output_limit must be a whole number of KiB.')
    if not MIN_OUTPUT_LIMIT_KIB <= value <= MAX_OUTPUT_LIMIT_KIB:
        raise ConfigError(f'output_limit must be between {MIN_OUTPUT_LIMIT_KIB} and {MAX_OUTPUT_LIMIT_KIB} KiB.')
    return value * 1024


def validate_ca_file(path):
    if path in (None, ''):
        return None
    if not isinstance(path, str) or not os.path.isfile(path):
        raise ConfigError('tls_ca_file does not name a readable file.')
    return path


def validate_system_id_file(path):
    """The configured path of the system id file, or None when there is none (the default place is then used)."""
    if path in (None, ''):
        return None
    if not isinstance(path, str) or '\0' in path or not os.path.isabs(path) or path.endswith('/'):
        raise ConfigError('system_id_file must be the absolute path of a file.')
    return os.path.normpath(path)


def default_system_id_path(config_path):
    return os.path.join(os.path.dirname(os.path.abspath(config_path)), SYSTEM_ID_FILE_NAME)


def read_token_file(path):
    if not path:
        raise ConfigError('No runner token file is configured.')
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(TOKEN_FILE_MAX_BYTES + 1)
    except OSError:
        raise ConfigError('The runner token file cannot be read.') from None
    if len(raw) > TOKEN_FILE_MAX_BYTES:
        raise ConfigError('The runner token file is too large to be a token file.')
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise ConfigError('The runner token is missing or not a runner token (it starts with '
                          f'"{protocol.RUNNER_TOKEN_PREFIX}").') from None
    return validate_token(text)


def _load_toml(path):
    try:
        import tomllib
    except ImportError:  # Python before 3.11
        raise ConfigError(f'Reading {os.path.basename(path)} needs Python 3.11 or later; use {ENV_URL} and '
                          f'{ENV_TOKEN_FILE} instead.') from None
    try:
        with open(path, 'rb') as handle:
            return tomllib.load(handle)
    except OSError:
        raise ConfigError('The configuration file cannot be read.') from None
    except tomllib.TOMLDecodeError:
        # The decoder's message quotes the line, which may be the token's line: not shown.
        raise ConfigError('The configuration file is not valid TOML.') from None


def _runner_table(document, path):
    runners = document.get('runners')
    if not isinstance(runners, list) or len(runners) != 1 or not isinstance(runners[0], dict):
        raise ConfigError(f'{os.path.basename(path)} must hold exactly one [[runners]] table.')
    return runners[0]


def _check_permissions(path, warnings):
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return
    if mode & 0o077:
        warnings.append(f'{os.path.basename(path)} can be read by other users; it holds the runner token and '
                        'should be mode 0600.')


def load(config_path=None, environ=None):
    """The configuration: the file when it exists, else the environment (Compose shortcut), else a ConfigError."""
    environ = os.environ if environ is None else environ
    path = config_path or DEFAULT_CONFIG_PATH
    if os.path.exists(path):
        return load_file(path, environ)
    if environ.get(ENV_URL) and environ.get(ENV_TOKEN_FILE):
        return load_environment(environ, config_path=path)
    raise ConfigError(f'No configuration: {path} does not exist, and {ENV_URL} and {ENV_TOKEN_FILE} are not both set. '
                      'Run "register" first.')


def load_file(path, environ=None):
    environ = os.environ if environ is None else environ
    document = _load_toml(path)
    warnings = []
    _check_permissions(path, warnings)
    concurrent = document.get('concurrent', SUPPORTED_CONCURRENT)
    if concurrent != SUPPORTED_CONCURRENT:
        raise ConfigError(f'concurrent must be {SUPPORTED_CONCURRENT}: this runner runs one job at a time.')
    check_interval = validate_check_interval(document.get('check_interval', DEFAULT_CHECK_INTERVAL_SECONDS))
    table = _runner_table(document, path)
    allow_insecure = table.get('allow_insecure_url', False)
    if not isinstance(allow_insecure, bool):
        raise ConfigError('allow_insecure_url must be true or false.')
    executor = validate_executor(table.get('executor', DEFAULT_EXECUTOR))
    options = table.get(executor.replace('-', '_'), {})
    if not isinstance(options, dict):
        raise ConfigError(f'[runners.{executor.replace("-", "_")}] must be a table.')
    return RunnerConfig(
        url=validate_url(table.get('url'), allow_insecure),
        token=validate_token(table.get('token')),
        executor=executor,
        name=validate_name(table.get('name')),
        check_interval=check_interval,
        output_limit_bytes=validate_output_limit(table.get('output_limit', DEFAULT_OUTPUT_LIMIT_KIB)),
        tls_ca_file=validate_ca_file(table.get('tls_ca_file') or environ.get(ENV_CA_FILE)),
        allow_insecure_url=allow_insecure,
        executor_options=dict(options),
        source='file',
        config_path=path,
        system_id_path=(validate_system_id_file(table.get('system_id_file') or environ.get(ENV_SYSTEM_ID_FILE))
                        or default_system_id_path(path)),
        warnings=warnings)


def load_environment(environ, config_path=None):
    token_file = environ.get(ENV_TOKEN_FILE)
    allow_insecure = (environ.get(ENV_ALLOW_INSECURE_URL) or '').strip().lower() in _TRUE
    path = config_path or DEFAULT_CONFIG_PATH
    executor = validate_executor(environ.get(ENV_EXECUTOR) or DEFAULT_EXECUTOR)
    options = {}
    if executor == 'in-process':
        scanner_data = (environ.get(ENV_SCANNER_DATA) or '').strip()
        if scanner_data:
            if scanner_data not in protocol.SCANNER_DATA_MODES:
                raise ConfigError(f'{ENV_SCANNER_DATA} must be one of: ' + ', '.join(protocol.SCANNER_DATA_MODES) + '.')
            options['scanner_data'] = scanner_data
        if (environ.get(ENV_DATA_DIR) or '').strip():
            options['data_dir'] = environ[ENV_DATA_DIR].strip()
        if (environ.get(ENV_DATA_SCANNERS) or '').strip():
            options['data_scanners'] = environ[ENV_DATA_SCANNERS].strip()
        allow_private = (environ.get(ENV_ALLOW_PRIVATE_TARGETS) or '').strip().lower()
        if allow_private:
            if allow_private not in _TRUE + _FALSE:
                raise ConfigError(f'{ENV_ALLOW_PRIVATE_TARGETS} must be true or false.')
            options['allow_private_targets'] = allow_private in _TRUE
        if (environ.get(ENV_ALLOWED_TARGET_CIDRS) or '').strip():
            options['allowed_target_cidrs'] = environ[ENV_ALLOWED_TARGET_CIDRS].strip()
    if executor == 'kubernetes':
        options.update({key: environ[name].strip() for name, key in ENV_KUBERNETES_OPTIONS.items()
                        if (environ.get(name) or '').strip()})
    return RunnerConfig(
        url=validate_url(environ.get(ENV_URL), allow_insecure),
        token=read_token_file(token_file),
        executor=executor,
        executor_options=options,
        check_interval=DEFAULT_CHECK_INTERVAL_SECONDS,
        tls_ca_file=validate_ca_file(environ.get(ENV_CA_FILE)),
        allow_insecure_url=allow_insecure,
        source='environment',
        token_file=token_file,
        system_id_path=validate_system_id_file(environ.get(ENV_SYSTEM_ID_FILE)) or default_system_id_path(path))


# -- system_id ----------------------------------------------------------------------------------------------------------

def new_system_id():
    """`s_` and 12 random hex characters: one per runner process installation, like GitLab Runner's system_id."""
    return 's_' + secrets.token_hex(6)


def load_or_create_system_id(path):
    """The system_id stored at `path`, created there when missing. When the file cannot be read or written, a new id
    for this process only (returned with False)."""
    if path:
        try:
            with open(path, encoding='ascii') as handle:
                value = handle.read(128).strip()
            if _SYSTEM_ID_SHAPE.match(value):
                return value, True
        except (OSError, UnicodeDecodeError):
            pass
        value = new_system_id()
        try:
            write_private_file(path, value + '\n')
            return value, True
        except OSError:
            return value, False
    return new_system_id(), False


# -- writing ------------------------------------------------------------------------------------------------------------

def write_private_file(path, text):
    """Write `text` to `path` atomically with mode 0600 (a temporary file in the same directory, then a rename)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.tmp-', dir=directory)
    try:
        os.fchmod(handle, 0o600)
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            handle = None
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        if handle is not None:
            os.close(handle)
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def check_writable(path):
    """Raise ConfigError unless a file can be created next to `path` (checked before the dashboard issues a token that
    would otherwise be lost)."""
    directory = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        handle, temporary = tempfile.mkstemp(prefix='.tmp-', dir=directory)
        os.close(handle)
        os.unlink(temporary)
    except OSError:
        raise ConfigError(f'Cannot write to {directory}.') from None


def _toml_string(value):
    out = ['"']
    for char in str(value):
        if char == '"':
            out.append('\\"')
        elif char == '\\':
            out.append('\\\\')
        elif ord(char) < 0x20 or ord(char) == 0x7f:
            out.append('\\u%04x' % ord(char))
        else:
            out.append(char)
    out.append('"')
    return ''.join(out)


def render_config(cfg):
    """config.toml for one runner (the layout of 6.1)."""
    lines = [f'concurrent = {SUPPORTED_CONCURRENT}',
             f'check_interval = {_toml_number(cfg.check_interval)}',
             '',
             '[[runners]]',
             f'  name = {_toml_string(cfg.name)}',
             f'  url = {_toml_string(cfg.url)}',
             f'  token = {_toml_string(cfg.token)}',
             f'  executor = {_toml_string(cfg.executor)}',
             f'  output_limit = {cfg.output_limit_bytes // 1024}']
    if cfg.tls_ca_file:
        lines.append(f'  tls_ca_file = {_toml_string(cfg.tls_ca_file)}')
    if cfg.allow_insecure_url:
        lines.append('  allow_insecure_url = true')
    if cfg.executor_options:
        lines.append(f'  [runners.{cfg.executor.replace("-", "_")}]')
        for key, value in sorted(cfg.executor_options.items()):
            if isinstance(value, bool):
                rendered = 'true' if value else 'false'
            elif isinstance(value, (int, float)):
                rendered = _toml_number(value)
            else:
                rendered = _toml_string(value)
            lines.append(f'    {key} = {rendered}')
    return '\n'.join(lines) + '\n'


def _toml_number(value):
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def write_config(cfg, path):
    write_private_file(path, render_config(cfg))


def replace_token(cfg, new_token):
    """Store a new token where the current one came from (`reset-token`)."""
    new_token = validate_token(new_token)
    if cfg.source == 'environment':
        write_private_file(cfg.token_file, new_token + '\n')
    else:
        cfg.token = new_token
        write_config(cfg, cfg.config_path)
    cfg.token = new_token
