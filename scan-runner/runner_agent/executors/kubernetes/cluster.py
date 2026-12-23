"""The Kubernetes executor's configuration (RUNNER-01 part 4.2b, design 6.4): what describes the cluster the runner sits
in, from `[runners.kubernetes]` or the environment (`runner_agent.config`), checked once when the runner starts.

What an administrator tunes on the dashboard, or what differs per job, comes in the job answer (`pod`); what describes
this cluster is here: the namespace, the scan Job's service account, the runner image the Job runs, the dashboard
address the uploader reports to, the sizes of the `workspace` and `tmp` scratch volumes, the proxy of the checkout
step (the runner's own environment), and the names of the volumes and the Secret that already exist in the cluster
(the scanner database claim, the local Semgrep rules, the feed registry login). A job answer that names another one
is refused (`admission.py`).

Every error is a `ConfigError` with a fixed sentence; a sentence may name a setting, never a secret.
"""
import os
import re
from urllib.parse import urlsplit

from ... import protocol
from ...config import ConfigError
from . import render

#: `[runners.kubernetes]` keys (the environment's names are in runner_agent.config).
OPTION_NAMESPACE = 'namespace'
OPTION_SERVICE_ACCOUNT = 'service_account'
OPTION_IMAGE = 'image'
OPTION_CALLBACK_URL = 'callback_url'
OPTION_WORKSPACE_SIZE_LIMIT = 'workspace_size_limit'
OPTION_TMP_SIZE_LIMIT = 'tmp_size_limit'
OPTION_SCANNER_DB_VOLUME = 'scanner_db_volume'
OPTION_SEMGREP_RULES_VOLUME = 'semgrep_rules_volume'
OPTION_FEED_CREDENTIAL_SECRET = 'feed_credential_secret'
#: Part 4.3: where the scanner database volume's `.state` directory is mounted read-only in the runner's own pod, so the
#: runner can announce what the scanner data updater recorded (`features.scanner_data_updated`). Optional; it needs
#: `scanner_db_volume`. Without it the runner announces no age (it asks the cluster nothing about the updater).
OPTION_SCANNER_DATA_STATUS_DIR = 'scanner_data_status_dir'
OPTION_NAMES = frozenset((OPTION_NAMESPACE, OPTION_SERVICE_ACCOUNT, OPTION_IMAGE, OPTION_CALLBACK_URL,
                          OPTION_WORKSPACE_SIZE_LIMIT, OPTION_TMP_SIZE_LIMIT, OPTION_SCANNER_DB_VOLUME,
                          OPTION_SEMGREP_RULES_VOLUME, OPTION_FEED_CREDENTIAL_SECRET,
                          OPTION_SCANNER_DATA_STATUS_DIR))

#: The dashboard's defaults for the same values (MANUAL_SCAN_SERVICE_ACCOUNT, MANUAL_SCAN_WORKSPACE_SIZE_LIMIT,
#: MANUAL_SCAN_TMP_SIZE_LIMIT in services/setting_registry.py), so a runner configured with nothing else renders the
#: Job the direct path renders with its defaults.
DEFAULT_SERVICE_ACCOUNT = 'scan-runner'
DEFAULT_WORKSPACE_SIZE_LIMIT = '2Gi'
DEFAULT_TMP_SIZE_LIMIT = '2Gi'

#: The runner's own label on everything it creates (the Job, its pod, the attempt's Secrets and ConfigMap): the runner
#: id the dashboard gave it at `verify`. The key has the form of the manifest's other labels (`secops.io/...`). The
#: orphan clean-up at start selects on it, with the two base labels, and nothing else: another runner's Jobs, the
#: dashboard's direct Jobs and the scanner data updater's CronJob and Jobs do not carry it.
LABEL_RUNNER = 'secops.io/runner'

#: The proxy variables copied from the runner's own environment to the checkout step, both spellings, in the direct
#: path's order (`k8s_scan_job_service.PROXY_VARIABLES`). A proxy address with a login in it is not copied: a Job spec
#: is not a Secret.
PROXY_VARIABLES = ('HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'no_proxy')
_NO_PROXY_VARIABLES = ('NO_PROXY', 'no_proxy')

#: A DNS-1123 label (namespace, service account) and subdomain (claim, ConfigMap, Secret), as Kubernetes checks them.
_DNS_LABEL = re.compile(r'^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$')
_DNS_SUBDOMAIN = re.compile(r'^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$')
#: `configmap/<name>` or `pvc/<name>`, the dashboard's MANUAL_SCAN_SEMGREP_RULES_VOLUME and
#: MANUAL_SCAN_SCANNER_DB_VOLUME forms (services/setting_registry.K8S_VOLUME_REF, K8S_PVC_REF).
_VOLUME_REF = re.compile(r'^(configmap|pvc)/([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)$')
#: A Kubernetes quantity as a size (`2Gi`, `512Mi`, `10G`).
_QUANTITY = re.compile(r'^[0-9]+(\.[0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei|k|M|G|T|P|E)?$')


def _has_login(address):
    """Whether a proxy address names a user or password (`http://user:pass@proxy:3128`, also without a scheme)."""
    authority = address.split('//', 1)[-1].split('/', 1)[0]
    return '@' in authority


def proxy_environment(environ, warn=None):
    """The checkout step's proxy variables from `environ`, as `[{name, value}]`, in PROXY_VARIABLES order. A variable whose
    address carries a login is left out, and `warn(name)` is called with the variable's name (never its value)."""
    entries = []
    for name in PROXY_VARIABLES:
        value = str(environ.get(name) or '').strip()
        if not value:
            continue
        if name not in _NO_PROXY_VARIABLES and _has_login(value):
            if warn is not None:
                warn(name)
            continue
        entries.append({'name': name, 'value': value})
    return entries


def _text(options, key, default=None):
    value = options.get(key, default)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f'{key} must be text.')
    return value.strip() or None


def _dns_label(options, key, default=None):
    value = _text(options, key, default)
    if value is None:
        raise ConfigError(f'The kubernetes executor needs {key}.')
    if not _DNS_LABEL.match(value):
        raise ConfigError(f'{key} must be a Kubernetes name (lower case letters, digits and "-", at most 63).')
    return value


def _size(options, key, default):
    value = _text(options, key, default)
    if value is None or not _QUANTITY.match(value):
        raise ConfigError(f'{key} must be a Kubernetes size such as 2Gi.')
    return value


def _callback_url(value):
    """The dashboard address the scan pod's uploader reports to. http or https, as the direct path's
    MANUAL_SCAN_CALLBACK_BASE_URL (the pod may reach the dashboard through a cluster-internal address); a host, and no
    user name, password, query or fragment. Returned without a trailing slash."""
    if not isinstance(value, str) or not value.strip():
        raise ConfigError('The kubernetes executor needs callback_url (or the runner url).')
    value = value.strip()
    try:
        parts = urlsplit(value)
        parts.port  # raises ValueError on a port that is not a number
    except ValueError:
        raise ConfigError('callback_url is not a valid URL.') from None
    if parts.scheme not in ('https', 'http') or not parts.hostname:
        raise ConfigError('callback_url must start with https:// or http:// and name a host.')
    if parts.username is not None or parts.password is not None or '@' in parts.netloc:
        raise ConfigError('callback_url must not contain a user name or password.')
    if parts.query or parts.fragment:
        raise ConfigError('callback_url must not contain a query or a fragment.')
    return value.rstrip('/')


def _volume_ref(options, key, kinds):
    value = _text(options, key)
    if value is None:
        return None
    match = _VOLUME_REF.match(value)
    if not match or match.group(1) not in kinds:
        forms = ' or '.join(f'{kind}/<name>' for kind in kinds)
        raise ConfigError(f'{key} must be {forms}.')
    return match.group(1), match.group(2)


class ClusterSettings:
    """The checked `[runners.kubernetes]` values. `cluster_value(runner_id)` is the renderer's cluster value without the
    attempt's Secret and ConfigMap names (`render.attempt_object_names` adds them per job)."""

    def __init__(self, options, *, runner_url=None, environ=None, warn=None):
        options = dict(options or {})
        unknown = sorted(set(options) - OPTION_NAMES)
        if unknown:
            raise ConfigError('[runners.kubernetes] has unknown settings: ' + ', '.join(unknown) + '.')
        environ = os.environ if environ is None else environ
        self.namespace = _dns_label(options, OPTION_NAMESPACE)
        self.service_account = _dns_label(options, OPTION_SERVICE_ACCOUNT, DEFAULT_SERVICE_ACCOUNT)
        image = _text(options, OPTION_IMAGE)
        if image is None or not render.build_image_pinned(image):
            # Design 6.4: the runner does not start with an image that is not pinned by its digest.
            raise ConfigError('image must be pinned by its digest: <image>@sha256:<64 hex digits>.')
        self.image = image
        self.callback_url = _callback_url(_text(options, OPTION_CALLBACK_URL) or runner_url)
        self.workspace_size_limit = _size(options, OPTION_WORKSPACE_SIZE_LIMIT, DEFAULT_WORKSPACE_SIZE_LIMIT)
        self.tmp_size_limit = _size(options, OPTION_TMP_SIZE_LIMIT, DEFAULT_TMP_SIZE_LIMIT)
        db = _volume_ref(options, OPTION_SCANNER_DB_VOLUME, ('pvc',))
        self.scanner_db_claim = db[1] if db else None
        self.semgrep_rules = _volume_ref(options, OPTION_SEMGREP_RULES_VOLUME, ('configmap', 'pvc'))
        secret = _text(options, OPTION_FEED_CREDENTIAL_SECRET)
        if secret is not None and not _DNS_SUBDOMAIN.match(secret):
            raise ConfigError(f'{OPTION_FEED_CREDENTIAL_SECRET} must be a Kubernetes Secret name.')
        self.feed_credential_secret = secret
        status_dir = _text(options, OPTION_SCANNER_DATA_STATUS_DIR)
        if status_dir is not None:
            if not os.path.isabs(status_dir):
                raise ConfigError(f'{OPTION_SCANNER_DATA_STATUS_DIR} must be an absolute path.')
            if not self.scanner_db_claim:
                raise ConfigError(f'{OPTION_SCANNER_DATA_STATUS_DIR} needs {OPTION_SCANNER_DB_VOLUME}.')
        self.scanner_data_status_dir = status_dir
        self.proxy_env = proxy_environment(environ, warn)

    @property
    def scanner_data(self):
        """`volume` with a scanner database claim, else `none`; never `cache` (a scan pod downloads nothing into a
        runner-kept directory: it has none)."""
        return protocol.SCANNER_DATA_VOLUME if self.scanner_db_claim else protocol.SCANNER_DATA_NONE

    def provided_sources(self):
        """`{volume name: (source kind, source name)}` of the volumes this runner supplies from its configuration: what a
        job answer's `provided` volume must name exactly."""
        out = {}
        if self.scanner_db_claim:
            out[render.SCANNER_DB_VOLUME_NAME] = (render.SOURCE_PVC, self.scanner_db_claim)
        if self.semgrep_rules:
            out[render.SEMGREP_RULES_VOLUME_NAME] = self.semgrep_rules
        if self.feed_credential_secret:
            out[render.FEED_REGISTRY_VOLUME_NAME] = (render.SOURCE_SECRET, self.feed_credential_secret)
        return out

    def announced_volumes(self):
        """`features.volumes`: the provided volumes other than the scanner database (that one is `scanner_data`)."""
        return sorted(name for name in self.provided_sources() if name != render.SCANNER_DB_VOLUME_NAME)

    def cluster_value(self, runner_id):
        """The renderer's cluster value for this runner (`render.render_job_manifest`), without the attempt's names."""
        return {
            'namespace': self.namespace,
            'service_account': self.service_account,
            'runner_image': self.image,
            'callback_base_url': self.callback_url,
            'workspace_size_limit': self.workspace_size_limit,
            'tmp_size_limit': self.tmp_size_limit,
            # A constant, as on the direct path: the runner deletes nothing a finished Job leaves but its Secrets, so a
            # finished Job stays readable for this long, then Kubernetes removes it.
            'ttl_seconds_after_finished': render.POD_TTL_SECONDS_AFTER_FINISHED,
            'extra_labels': {LABEL_RUNNER: str(int(runner_id))},
            'proxy_env': [dict(entry) for entry in self.proxy_env],
        }
