"""The runner protocol's wire details, and nothing else.

Every path, header name, status code, JSON field name and fixed word the agent sends or expects is defined here, so a
correction to the contract is a change to this one file. The other modules name these constants; none of them types a
path, a header or a field name of its own.

The dashboard's copy is `services/runner_protocol.py`. Every name the two modules share has the same value
(`tests/test_runner_01_contract.py` compares them name by name, and lists the names only one side has, with the
reason); `docs/runner-protocol.md` describes the protocol for a reader of either side.

Source: the runner design, section 4 (4.1 endpoints, 4.3 job answer, 4.4 state report, 4.5 trace, 4.6 lease and
liveness, 4.8 cancel, 4.9 retries, 4.10 versioning, 4.11 limits).
"""

#: The contract this agent speaks (4.10): the shape of the job answer. The dashboard supports C and C - 1 and says so in
#: `contract_min`/`contract_max` (verify) and in HEADER_CONTRACT_RANGE (a 204 to a runner it cannot serve).
CONTRACT = 2

# -- paths (4.1) --------------------------------------------------------------------------------------------------------

API_PREFIX = '/api/runner/v1'
PATH_VERIFY = '/runners/verify'
PATH_RESET_TOKEN = '/runners/reset_authentication_token'
PATH_REQUEST_JOB = '/jobs/request'
PATH_JOB = '/jobs/{job_id}'
PATH_TRACE = '/jobs/{job_id}/trace'
#: The trace's query parameter that names the stage (the step name).
TRACE_STAGE_PARAM = 'stage'

# -- methods ------------------------------------------------------------------------------------------------------------

METHOD_VERIFY = 'POST'
METHOD_RESET_TOKEN = 'POST'
METHOD_REQUEST_JOB = 'POST'
METHOD_UPDATE_JOB = 'PUT'
METHOD_TRACE = 'PATCH'

# -- status codes (4.1, 4.5, 4.9) ---------------------------------------------------------------------------------------

STATUS_OK = 200
STATUS_JOB = 201
STATUS_ACCEPTED = 202
STATUS_NO_JOB = 204
#: A state report or trace call whose body, stage name or range the dashboard does not accept.
STATUS_BAD_REQUEST = 400
STATUS_FORBIDDEN = 403
STATUS_LEASE_RACE = 409
STATUS_TOO_LARGE = 413
STATUS_RANGE_MISMATCH = 416
#: Too many calls (the job request limit, or too many refused tokens from one address).
STATUS_TOO_MANY = 429
#: Redirects the client may follow, and only to the same scheme, host and port: these two keep the method and body.
FOLLOWED_REDIRECTS = (307, 308)

# -- headers (4.1, 4.5) -------------------------------------------------------------------------------------------------

#: The job token on the trace call (4.1 row 5). The state report carries it in the body instead.
HEADER_JOB_TOKEN = 'JOB-TOKEN'
#: `<first>-<last>`, both inclusive byte offsets of the stage's trace (GitLab Runner's form).
HEADER_CONTENT_RANGE = 'Content-Range'
#: `0-<bytes received>` on 202 and 416 of the trace call: the next chunk starts at <bytes received>.
HEADER_RANGE = 'Range'
#: `running` or `canceling` on every answer of the state report and the trace call.
HEADER_JOB_STATUS = 'Job-Status'
#: Seconds between trace sends, on every answer of the state report and the trace call.
HEADER_TRACE_INTERVAL = 'X-Runner-Trace-Update-Interval'
#: `1` or `0`: whether the installation runs in intel feed mode (verify and every job request answer).
HEADER_FEED_MODE = 'X-Runner-Feed-Mode'
#: `<min>-<max>` on a 204 to a runner whose contract the dashboard does not support.
HEADER_CONTRACT_RANGE = 'X-Runner-Contract'
#: Ordinary HTTP headers the agent sets on every call.
HEADER_CONTENT_TYPE = 'Content-Type'
HEADER_ACCEPT = 'Accept'
HEADER_USER_AGENT = 'User-Agent'

CONTENT_TYPE_JSON = 'application/json'
CONTENT_TYPE_TRACE = 'text/plain; charset=utf-8'

JOB_STATUS_RUNNING = 'running'
JOB_STATUS_CANCELING = 'canceling'

# -- request bodies (4.1, 4.4) ------------------------------------------------------------------------------------------

FIELD_TOKEN = 'token'
FIELD_SYSTEM_ID = 'system_id'
FIELD_INFO = 'info'
FIELD_STATE = 'state'
FIELD_FAILURE_REASON = 'failure_reason'
FIELD_STAGES = 'stages'
FIELD_IMAGES = 'images'

#: `info` keys (4.1).
INFO_NAME = 'name'
INFO_VERSION = 'version'
INFO_REVISION = 'revision'
INFO_PLATFORM = 'platform'
INFO_ARCHITECTURE = 'architecture'
INFO_EXECUTOR = 'executor'
INFO_CONTRACT = 'contract'
INFO_FEATURES = 'features'
#: The dashboard refuses a larger `info` (4.1, 4.11).
INFO_MAX_BYTES = 16 * 1024

#: `info.executor` words.
EXECUTOR_IN_PROCESS = 'in-process'
EXECUTOR_KUBERNETES = 'kubernetes'
EXECUTORS = (EXECUTOR_IN_PROCESS, EXECUTOR_KUBERNETES)

#: `info.features` keys (4.1, 6.2). `scanners` maps a scanner the runner can run *as it is configured now* to its
#: version: routing gives a runner no job with a scanner it does not list. `tags_supported` names the job tags its
#: executor can serve: routing reads the runner's tags through it. `scanner_data` is its scanner database mode (7.1).
#: `volumes` names the volumes it supplies from its own configuration (a job that needs another one is not leased to
#: it; the scanner database volume is `scanner_data: volume`'s). `isolation` is shown on the Runners page.
FEATURE_SCANNERS = 'scanners'
FEATURE_TAGS_SUPPORTED = 'tags_supported'
FEATURE_SCANNER_DATA = 'scanner_data'
FEATURE_VOLUMES = 'volumes'
FEATURE_ISOLATION = 'isolation'
SCANNER_DATA_NONE = 'none'
SCANNER_DATA_CACHE = 'cache'
SCANNER_DATA_VOLUME = 'volume'
SCANNER_DATA_MODES = (SCANNER_DATA_NONE, SCANNER_DATA_CACHE, SCANNER_DATA_VOLUME)
ISOLATION_UID = 'uid'
ISOLATION_NONE = 'none'
ISOLATION_POD = 'pod'
ISOLATION_MODES = (ISOLATION_UID, ISOLATION_NONE, ISOLATION_POD)
#: `info.features.scanner_data_updated` (part 4.3): `{component: time}`, when the scanner data a runner keeps was last
#: known current, per component. Only a `cache` or `volume` runner announces it, and only components it holds; the keys
#: are `DATA_COMPONENTS`, the times UTC to the second in `DATA_TIME_FORMAT`. An additive feature: a runner that does not
#: announce it is "unknown", and a dashboard that does not know it drops it (contract unchanged). Routing (F9) reads
#: which components are announced, never their times: see `SCANNER_DATA_COMPONENTS`.
FEATURE_SCANNER_DATA_UPDATED = 'scanner_data_updated'
DATA_COMPONENTS = ('osv', 'trivy-db', 'trivy-java-db', 'grype', 'depcheck', 'maven')
#: Which data components a scanner reads when it reads data its runner keeps (RUNNER-01 F9): a `cache` runner's own
#: generations, or the scanner database volume a `volume` runner mounts. The one table of both sides: the runner's
#: cache keeps the components of the scanners it is meant to run from it (`datacache.SCANNER_COMPONENTS`), and the
#: dashboard gives a runner that announces its components (`scanner_data_updated`) a job only when it announces every
#: component the job's scanners read there. A scanner that keeps no database is not here. `maven` is in no entry: a
#: filesystem Trivy scan in feed mode mounts it, but the updater always keeps its link (an empty generation when Maven
#: is switched off), so it never stops a scan.
SCANNER_DATA_COMPONENTS = {'Trivy': ('trivy-db', 'trivy-java-db'), 'Trivy Image': ('trivy-db', 'trivy-java-db'),
                           'OSV-Scanner': ('osv',), 'Grype': ('grype',), 'Dependency-Check': ('depcheck',)}
DATA_TIME_FORMAT = '%Y-%m-%dT%H:%M:%SZ'

#: The dashboard refuses a larger state report body (4.11).
UPDATE_BODY_MAX_BYTES = 64 * 1024

#: A stage record's keys (4.4): `{<step name>: {started_at, finished_at, exit_code, reason}}`.
STAGE_KEYS = ('started_at', 'finished_at', 'exit_code', 'reason')
#: The dashboard keeps a stage's `reason` up to this many characters, and a time up to this many (RFC 3339).
STAGE_REASON_MAX_CHARS = 200
STAGE_TIME_MAX_CHARS = 40
#: An `images` value: `<reference>@sha256:<digest>`, at most this long.
IMAGE_REF_MAX_CHARS = 512

# -- states and failure reasons (4.4) -----------------------------------------------------------------------------------

STATE_RUNNING = 'running'
STATE_SUCCESS = 'success'
STATE_FAILED = 'failed'
STATE_CANCELLED = 'cancelled'
STATES = (STATE_RUNNING, STATE_SUCCESS, STATE_FAILED, STATE_CANCELLED)

REASON_RUNNER_REFUSED = 'runner_refused'
REASON_EXECUTOR_ERROR = 'executor_error'
REASON_STEP_FAILED = 'step_failed'
REASON_TIMEOUT = 'timeout'
REASON_DESTINATION_REFUSED = 'destination_refused'
REASON_RUNNER_SHUTDOWN = 'runner_shutdown'
FAILURE_REASONS = (REASON_RUNNER_REFUSED, REASON_EXECUTOR_ERROR, REASON_STEP_FAILED, REASON_TIMEOUT,
                   REASON_DESTINATION_REFUSED, REASON_RUNNER_SHUTDOWN)

#: The prefix of a runner token (9.5); a job token has another one, and the two are never mixed.
RUNNER_TOKEN_PREFIX = 'srt_'

# -- refusal bodies -----------------------------------------------------------------------------------------------------

#: A refusal's JSON body is `{"error": <code>}` (the licence gate's adds `reason` and `message`).
FIELD_ERROR = 'error'
#: The one refusal code that changes what the agent does: a 403 with it is a locked installation (no valid licence),
#: not a refused token. The agent then takes no job and keeps its token; a running job keeps running.
ERROR_LICENCE_NOT_VALID = 'licence_not_valid'

# -- answer bodies (4.1, 4.3) -------------------------------------------------------------------------------------------

VERIFY_ID = 'id'
VERIFY_NAME = 'name'
VERIFY_TAG_LIST = 'tag_list'
VERIFY_RUN_UNTAGGED = 'run_untagged'
VERIFY_CONTRACT_MIN = 'contract_min'
VERIFY_CONTRACT_MAX = 'contract_max'
VERIFY_FEED_MODE = 'feed_mode'
RESET_TOKEN = 'token'

#: The job answer's keys (4.3).
JOB_ID = 'id'
JOB_TOKEN = 'token'
JOB_ATTEMPT = 'attempt'
JOB_CONTRACT = 'contract'
JOB_INFO = 'job_info'
JOB_RUNNER_INFO = 'runner_info'
JOB_STEPS = 'steps'
JOB_CREDENTIALS = 'credentials'
JOB_VOLUMES = 'volumes'
JOB_FILES = 'files'
JOB_IMAGES = 'images'
JOB_INFO_KIND = 'kind'
JOB_INFO_PROJECT_ID = 'project_id'
JOB_INFO_ENVIRONMENT_ID = 'environment_id'
#: `job_info.kind`: a repository scan, or a DAST scan (part 3.1).
JOB_KIND_REPOSITORY = 'repository'
JOB_KIND_DAST = 'dast'
RUNNER_INFO_TIMEOUT = 'timeout'
RUNNER_INFO_TRACE_INTERVAL = 'trace_update_interval'
RUNNER_INFO_KEEPALIVE = 'keepalive'
#: `images` keys: the ZAP image and the build sandbox image, each `<ref>@sha256:<digest>` or null.
IMAGE_ZAP = 'zap'
IMAGE_BUILD = 'build'

STEP_NAME = 'name'
STEP_COMMAND = 'command'
STEP_IMAGE = 'image'
STEP_ARGS = 'args'
STEP_ENV = 'env'
STEP_WORKING_DIR = 'working_dir'
STEP_USER = 'user'
STEP_CREDENTIALS = 'credentials'
STEP_MOUNTS = 'mounts'
#: `steps[].image`: the runner's own image, or one of `images`.
STEP_IMAGE_RUNNER = 'runner'
STEP_IMAGES = (STEP_IMAGE_RUNNER, IMAGE_ZAP, IMAGE_BUILD)

COMMAND_CHECKOUT = 'checkout'
COMMAND_RUN_SCANNER = 'run-scanner'
COMMAND_UPLOAD_REPORT = 'upload-report'
COMMAND_RUNNER_TOOLS = 'runner-tools'
COMMAND_ZAP_HOME_SEED = 'zap-home-seed'
COMMAND_BUILD_SANDBOX = 'build-sandbox'
#: The closed vocabulary of `steps[].command` (4.3); an executor refuses any other word (`runner_refused`).
STEP_COMMANDS = (COMMAND_CHECKOUT, COMMAND_RUN_SCANNER, COMMAND_UPLOAD_REPORT, COMMAND_RUNNER_TOOLS,
                 COMMAND_ZAP_HOME_SEED, COMMAND_BUILD_SANDBOX)

CREDENTIAL_NAME = 'name'
CREDENTIAL_FILES = 'files'
#: The directory the step reads the credential's files from (the paths its arguments and variables name).
CREDENTIAL_PATH = 'path'
#: The files' mode, `0` and three octal digits (`0400`).
CREDENTIAL_MODE = 'mode'
#: Credential names (4.3). `clone` belongs to the checkout step and `callback` to the upload step, nothing else.
CREDENTIAL_CLONE = 'clone'
CREDENTIAL_CALLBACK = 'callback'
CREDENTIAL_IMAGE_REGISTRY = 'image-registry'
CREDENTIAL_REGISTRY_CA = 'registry-ca'
CREDENTIAL_BUILD_REGISTRY = 'build-registry'
CREDENTIAL_DAST_LOGIN = 'dast-login'
#: The file of the `clone` and `callback` credentials that holds the token itself.
CREDENTIAL_TOKEN_FILE = 'token'
#: `files` entries (4.3; non-secret job files, a DAST job's API document): `{name, files, path, mode}`, keys as for a
#: credential. The in-process executor in the ZAP image writes them (part 3.1).
FILE_NAME = 'name'
FILE_FILES = 'files'
FILE_PATH = 'path'
FILE_MODE = 'mode'

#: `steps[].mounts` (4.3): a word for the two work directories, or an object that names a volume of `volumes` (or a
#: job file of `files`).
MOUNT_WORKSPACE = 'workspace'
MOUNT_TMP = 'tmp'
MOUNT_VOLUME = 'volume'
MOUNT_SUB_PATH = 'sub_path'
MOUNT_PATH = 'path'
MOUNT_READ_ONLY = 'read_only'

#: `volumes` entries: `{name, type, ...}`. A `scratch` volume is the job's own empty directory (`size_limit`); a
#: `provided` volume is supplied by the runner from its own configuration (`source`: `{kind, name}`, `read_only`).
VOLUME_NAME = 'name'
VOLUME_TYPE = 'type'
VOLUME_SIZE_LIMIT = 'size_limit'
VOLUME_READ_ONLY = 'read_only'
VOLUME_SOURCE = 'source'
VOLUME_TYPE_SCRATCH = 'scratch'
VOLUME_TYPE_PROVIDED = 'provided'
SOURCE_KIND = 'kind'
SOURCE_NAME = 'name'
SOURCE_KIND_PVC = 'pvc'
SOURCE_KIND_SECRET = 'secret'
SOURCE_KIND_CONFIGMAP = 'configmap'
#: The scanner database volume (7.1): a `provided` volume a runner reporting `scanner_data: volume` supplies.
VOLUME_SCANNER_DB = 'scanner-db'
#: The five sub-paths of the scanner database a step may read (6.3; the Job path's five `subPath`s).
SCANNER_DB_SUB_PATHS = ('osv', 'trivy/db', 'trivy/java-db', 'depcheck', 'maven')
#: The sub-path of the runner-kept data (`scanner_data: cache`, 7.1) that the Job path has no `subPath` for: Grype's
#: database. The other sub-paths a `cache` job names are the five above.
SCANNER_DB_SUB_PATH_GRYPE = 'grype'

#: The upload step's flag that names the dashboard. The job answer never carries it: the runner puts its own address
#: there (9.6), and refuses an upload step whose arguments name one.
UPLOAD_CALLBACK_FLAG = '--callback-base'

#: Part 4.2a: the job answer's `pod`, sent only to a runner whose executor is `kubernetes` (and that did not announce
#: `scanner_data: cache`): `{labels, annotations, volumes, steps: [{name, mounts, env?, resources?}],
#: feed_credential_secret}`, what that executor needs to render the scan Job. `volumes` and `steps[].mounts` are in the
#: Kubernetes renderer's own words. An in-process executor never gets it.
JOB_POD = 'pod'
POD_LABELS = 'labels'
POD_ANNOTATIONS = 'annotations'
POD_VOLUMES = 'volumes'
POD_STEPS = 'steps'
POD_FEED_CREDENTIAL_SECRET = 'feed_credential_secret'
POD_STEP_NAME = 'name'
POD_STEP_MOUNTS = 'mounts'
POD_STEP_ENV = 'env'
POD_STEP_RESOURCES = 'resources'

# -- limits and timings (4.5, 4.6, 4.9) ---------------------------------------------------------------------------------

#: One trace chunk at most (4.5 `TRACE_PATCH_MAX_BYTES`); the dashboard answers 413 above it.
TRACE_PATCH_MAX_BYTES = 64 * 1024
#: One stage's trace at most (4.5 `TRACE_STAGE_MAX_BYTES`, GitLab's `output_limit` default of 4096 KiB).
TRACE_STAGE_MAX_BYTES = 4 * 1024 * 1024
#: `runner_info.trace_update_interval` and `runner_info.keepalive` as the dashboard sends them (4.3, 4.6); the agent
#: uses these when the job answer leaves them out.
TRACE_UPDATE_INTERVAL_SECONDS = 3
KEEPALIVE_SECONDS = 30
#: A lease that is not acknowledged within this many seconds is taken back (4.6 `RUNNER_ACK_SECONDS`).
RUNNER_ACK_SECONDS = 60
#: Every valid job call moves the lease this far ahead (4.6 `RUNNER_LEASE_SECONDS`).
RUNNER_LEASE_SECONDS = 120
#: Exponential back-off on 5xx and connection errors stops growing here (4.9: at most 60 seconds).
BACKOFF_MAX_SECONDS = 60
#: The dashboard limits `jobs/request` to this many calls a minute per runner (4.11).
REQUEST_RATE_PER_MINUTE = 120


def job_path(job_id):
    return PATH_JOB.format(job_id=int(job_id))


def trace_path(job_id):
    return PATH_TRACE.format(job_id=int(job_id))


def content_range(first, length):
    """`Content-Range` of a chunk of `length` bytes that starts at byte `first` of the stage (inclusive last byte)."""
    return f'{int(first)}-{int(first) + int(length) - 1}'


def parse_range(value):
    """The number of bytes the dashboard holds, from `Range: 0-<n>`; None when the header is missing or malformed."""
    if not value:
        return None
    text = value.strip()
    if text.lower().startswith('bytes='):
        text = text[6:]
    start, sep, end = text.partition('-')
    if not sep or not start.strip().isdigit() or not end.strip().isdigit() or int(start) != 0:
        return None
    return int(end)


def parse_contract_range(value):
    """`(min, max)` from `<min>-<max>`; None when the header is missing or malformed."""
    if not value:
        return None
    low, sep, high = value.strip().partition('-')
    if not sep or not low.strip().isdigit() or not high.strip().isdigit():
        return None
    low, high = int(low), int(high)
    return (low, high) if low <= high else None


def parse_feed_mode(value):
    """True for `1`, False for `0`, None otherwise."""
    if value is None:
        return None
    value = value.strip()
    return True if value == '1' else False if value == '0' else None
