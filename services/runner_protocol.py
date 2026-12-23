"""RUNNER-01: the dashboard side of the pull runner protocol's wire details, and nothing else.

Every path, header name, status code, request and answer field, and refusal code the runner endpoints use is defined
here, so a correction to the contract is a change to this one file. The runner's own copy is
`scan-runner/runner_agent/protocol.py`: every name the two modules share has the same value
(`tests/test_runner_01_contract.py` compares them name by name and lists the names only one side has, with the reason),
and `docs/runner-protocol.md` describes the protocol. Source: the runner design, section 4. Header names carry no
product name (organizer decision for part 1.3b).
"""
import re

#: The contract this dashboard speaks (plan 4.10): the shape of the job answer. It answers runners of this contract and
#: the one before (`runner_lease_service.contract_range`). `manual_scan_service.RUNNER_CONTRACT_VERSION` is the same
#: number as text (the snapshot key); the contract test holds the two equal.
CONTRACT = 2

# -- paths (4.1) --------------------------------------------------------------------------------------------------------

API_PREFIX = '/api/runner/v1'
PATH_VERIFY = '/runners/verify'
PATH_RESET_TOKEN = '/runners/reset_authentication_token'
PATH_REQUEST_JOB = '/jobs/request'
#: Part 1.4: the state report (PUT) and the trace (PATCH, `?stage=<step name>`), plan 4.4 and 4.5. Written as the runner
#: writes them; the blueprint's rule is `flask_rule(PATH_JOB)`.
PATH_JOB = '/jobs/{job_id}'
PATH_TRACE = '/jobs/{job_id}/trace'
TRACE_STAGE_PARAM = 'stage'

METHOD_VERIFY = 'POST'
METHOD_RESET_TOKEN = 'POST'
METHOD_REQUEST_JOB = 'POST'
METHOD_UPDATE_JOB = 'PUT'
METHOD_TRACE = 'PATCH'

# -- status codes (4.1, 4.9) --------------------------------------------------------------------------------------------

STATUS_OK = 200
STATUS_JOB = 201
STATUS_ACCEPTED = 202
STATUS_NO_JOB = 204
STATUS_BAD_REQUEST = 400
STATUS_FORBIDDEN = 403
STATUS_LEASE_RACE = 409
STATUS_TOO_LARGE = 413
STATUS_RANGE_MISMATCH = 416
STATUS_TOO_MANY = 429

# -- headers (4.1, 4.5) -------------------------------------------------------------------------------------------------

#: `1` or `0`: whether the installation runs in intel feed mode (verify and every job request answer: 201, 204, 409).
HEADER_FEED_MODE = 'X-Runner-Feed-Mode'
#: `<min>-<max>` on a 204 to a runner whose contract the dashboard does not support.
HEADER_CONTRACT_RANGE = 'X-Runner-Contract'
#: Seconds between trace sends (part 1.4: the state report and trace answers).
HEADER_TRACE_INTERVAL = 'X-Runner-Trace-Update-Interval'
#: Part 1.4: the job token on the trace call, the trace offsets and the job's status.
HEADER_JOB_TOKEN = 'JOB-TOKEN'
HEADER_CONTENT_RANGE = 'Content-Range'
HEADER_RANGE = 'Range'
HEADER_JOB_STATUS = 'Job-Status'

#: `Job-Status` values (plan 4.1, 4.8): the runner keeps working, or stops the job and reports `cancelled`.
JOB_STATUS_RUNNING = 'running'
JOB_STATUS_CANCELING = 'canceling'

# -- request bodies (4.1) -----------------------------------------------------------------------------------------------

#: The runner token travels in the JSON body of endpoints 1 to 3 (never in a URL), as GitLab Runner's does.
FIELD_TOKEN = 'token'
FIELD_SYSTEM_ID = 'system_id'
FIELD_INFO = 'info'

#: A request body of endpoints 1 to 3 at most (4.11: `info` alone at most INFO_MAX_BYTES, checked by `sanitize_info`).
REQUEST_BODY_MAX_BYTES = 32 * 1024
#: Job requests per runner (4.11; a constant, not a setting).
REQUEST_RATE_PER_MINUTE = 120
REQUEST_JOB_LIMIT = f'{REQUEST_RATE_PER_MINUTE} per minute'

#: `info` keys (4.1); any other key is dropped (`scan_runner_registry.sanitize_info`).
INFO_NAME = 'name'
INFO_VERSION = 'version'
INFO_REVISION = 'revision'
INFO_PLATFORM = 'platform'
INFO_ARCHITECTURE = 'architecture'
INFO_EXECUTOR = 'executor'
INFO_CONTRACT = 'contract'
INFO_FEATURES = 'features'
INFO_MAX_BYTES = 16 * 1024

EXECUTOR_IN_PROCESS = 'in-process'
EXECUTOR_KUBERNETES = 'kubernetes'
EXECUTORS = (EXECUTOR_IN_PROCESS, EXECUTOR_KUBERNETES)

#: `info.features` keys (4.1, 6.2) and their words. Routing (plan 5.2, `runner_lease_service.runner_can_take`) reads
#: `scanners` (the scanners the runner can run as it is configured), `tags_supported` (the tags its executor serves),
#: `scanner_data`, `volumes` (the volumes it supplies from its own configuration) and which components
#: `scanner_data_updated` names (F9); `isolation` is shown.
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

#: The prefix of a runner token (9.5): never a job token's (`mscan_`) nor an API token's.
RUNNER_TOKEN_PREFIX = 'srt_'

# -- the state report, `PUT /jobs/<id>` (4.4) ---------------------------------------------------------------------------

#: The job token travels in the JSON body of the state report (the same field name as the runner token of 1 to 3).
FIELD_STATE = 'state'
FIELD_FAILURE_REASON = 'failure_reason'
FIELD_STAGES = 'stages'
FIELD_IMAGES = 'images'

STATE_RUNNING = 'running'
STATE_SUCCESS = 'success'
STATE_FAILED = 'failed'
STATE_CANCELLED = 'cancelled'
STATES = (STATE_RUNNING, STATE_SUCCESS, STATE_FAILED, STATE_CANCELLED)
#: A state after which no other is accepted (4.9: the same one again is 200 without effect, another one 403).
FINAL_STATES = (STATE_SUCCESS, STATE_FAILED, STATE_CANCELLED)
#: `manual_scan_job.runner_state` before the first job call (written by the lease, plan 3.2). Not a wire word.
STATE_LEASED = 'leased'

#: The fixed failure words (4.4); the dashboard's sentence for each is `runner_lease_service.RUNNER_FAILURE_SENTENCES`.
REASON_RUNNER_REFUSED = 'runner_refused'
REASON_EXECUTOR_ERROR = 'executor_error'
REASON_STEP_FAILED = 'step_failed'
REASON_TIMEOUT = 'timeout'
REASON_DESTINATION_REFUSED = 'destination_refused'
REASON_RUNNER_SHUTDOWN = 'runner_shutdown'
FAILURE_REASONS = (REASON_RUNNER_REFUSED, REASON_EXECUTOR_ERROR, REASON_STEP_FAILED, REASON_TIMEOUT,
                   REASON_DESTINATION_REFUSED, REASON_RUNNER_SHUTDOWN)

#: A stage record's keys (4.4): `{<step name>: {started_at, finished_at, exit_code, reason}}`.
STAGE_KEYS = ('started_at', 'finished_at', 'exit_code', 'reason')
#: A stage's `reason` is masked and cut to this many characters before it is stored (4.4).
STAGE_REASON_MAX_CHARS = 200
#: A stage time longer than this is not a time (the runner sends RFC 3339, at most 40 characters).
STAGE_TIME_MAX_CHARS = 40
#: An `images` value: `<reference>@sha256:<digest>`, at most this long (the runner's own bound).
IMAGE_REF_MAX_CHARS = 512

#: The state report body at most (4.11).
UPDATE_BODY_MAX_BYTES = 64 * 1024

# -- the trace, `PATCH /jobs/<id>/trace` (4.5) --------------------------------------------------------------------------

#: One trace chunk at most (`TRACE_PATCH_MAX_BYTES`, the size of one log answer); a larger one is 413.
TRACE_PATCH_MAX_BYTES = 64 * 1024
#: One stage's trace at most (`TRACE_STAGE_MAX_BYTES`, GitLab's `output_limit` default). Past it the dashboard answers
#: 202 and stores nothing; the offset keeps counting.
TRACE_STAGE_MAX_BYTES = 4 * 1024 * 1024

# -- the lease and liveness (4.6) ---------------------------------------------------------------------------------------

#: A lease nobody acknowledged (the 201 was lost) expires this long after it was given.
RUNNER_ACK_SECONDS = 60
#: Every accepted job call (state report, trace, report upload) moves the lease this far ahead.
RUNNER_LEASE_SECONDS = 120
#: `runner_info.trace_update_interval` and `runner_info.keepalive` (4.3), and the trace interval header's value.
TRACE_UPDATE_INTERVAL_SECONDS = 3
KEEPALIVE_SECONDS = 30

# -- verify and reset answers (4.1) -------------------------------------------------------------------------------------

VERIFY_ID = 'id'
VERIFY_NAME = 'name'
VERIFY_TAG_LIST = 'tag_list'
VERIFY_RUN_UNTAGGED = 'run_untagged'
VERIFY_CONTRACT_MIN = 'contract_min'
VERIFY_CONTRACT_MAX = 'contract_max'
VERIFY_FEED_MODE = 'feed_mode'
RESET_TOKEN = 'token'

# -- the job answer (4.3), built by `scan_job_plan.build_plan` ----------------------------------------------------------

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
JOB_KIND_REPOSITORY = 'repository'
JOB_KIND_DAST = 'dast'
RUNNER_INFO_TIMEOUT = 'timeout'
RUNNER_INFO_TRACE_INTERVAL = 'trace_update_interval'
RUNNER_INFO_KEEPALIVE = 'keepalive'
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
STEP_IMAGE_RUNNER = 'runner'
STEP_IMAGES = (STEP_IMAGE_RUNNER, IMAGE_ZAP, IMAGE_BUILD)

COMMAND_CHECKOUT = 'checkout'
COMMAND_RUN_SCANNER = 'run-scanner'
COMMAND_UPLOAD_REPORT = 'upload-report'
COMMAND_RUNNER_TOOLS = 'runner-tools'
COMMAND_ZAP_HOME_SEED = 'zap-home-seed'
COMMAND_BUILD_SANDBOX = 'build-sandbox'
#: The closed vocabulary of `steps[].command` (plan 4.3); a runner refuses any other word.
STEP_COMMANDS = (COMMAND_CHECKOUT, COMMAND_RUN_SCANNER, COMMAND_UPLOAD_REPORT, COMMAND_RUNNER_TOOLS,
                 COMMAND_ZAP_HOME_SEED, COMMAND_BUILD_SANDBOX)

CREDENTIAL_NAME = 'name'
CREDENTIAL_FILES = 'files'
CREDENTIAL_PATH = 'path'
CREDENTIAL_MODE = 'mode'
CREDENTIAL_CLONE = 'clone'
CREDENTIAL_CALLBACK = 'callback'
CREDENTIAL_IMAGE_REGISTRY = 'image-registry'
CREDENTIAL_REGISTRY_CA = 'registry-ca'
CREDENTIAL_BUILD_REGISTRY = 'build-registry'
CREDENTIAL_DAST_LOGIN = 'dast-login'
CREDENTIAL_TOKEN_FILE = 'token'

MOUNT_WORKSPACE = 'workspace'
MOUNT_TMP = 'tmp'
MOUNT_VOLUME = 'volume'
MOUNT_SUB_PATH = 'sub_path'
MOUNT_PATH = 'path'
MOUNT_READ_ONLY = 'read_only'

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
VOLUME_SCANNER_DB = 'scanner-db'
#: The sub-path of the runner-kept data (`scanner_data: cache`, plan 7.1) that the Job path has no `subPath` for: Grype's
#: database. The other sub-paths a `cache` job names are the Job path's own (`osv`, `trivy/db`, `trivy/java-db`).
SCANNER_DB_SUB_PATH_GRYPE = 'grype'

#: `files` entries (non-secret job files, DAST's API document): `{name, files, path, mode}`, `path` taken from the
#: step's mount. Only DAST jobs carry one; the in-process executor in the ZAP image writes them (part 3.1), any other
#: in-process runner refuses an entry.
FILE_NAME = 'name'
FILE_FILES = 'files'
FILE_PATH = 'path'
FILE_MODE = 'mode'

#: The uploader's flag that names the dashboard. The answer never carries it (plan 9.6): the runner writes its own.
UPLOAD_CALLBACK_FLAG = '--callback-base'

# -- the job answer's `pod` (part 4.2a): what a Kubernetes executor needs to render the scan Job ----------------------

#: Sent only to a runner whose `info.executor` is `kubernetes` (and that did not announce `scanner_data: cache`):
#: `{labels, annotations, volumes, steps: [{name, mounts, env?, resources?}], feed_credential_secret}`.
#: `scan_job_plan.kubernetes_pod` builds it with `k8s_job_render.pod_from_plan`, and `k8s_job_render.plan_from_answer`
#: reads it back; `volumes` and `steps[].mounts` are in that module's plan words. An additive field: contract 2.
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

# -- refusal bodies: `{"error": <code>}`, fixed words, never an exception's text ---------------------------------------

FIELD_ERROR = 'error'
ERROR_INVALID_REQUEST = 'invalid_request'
ERROR_INVALID_SYSTEM_ID = 'invalid_system_id'
ERROR_INVALID_INFO = 'invalid_info'
ERROR_FORBIDDEN = 'forbidden'
ERROR_TOO_LARGE = 'too_large'
ERROR_TOO_MANY_FAILURES = 'too_many_failures'
ERROR_LEASE_RACE = 'lease_race_lost'
ERROR_INVALID_STATE = 'invalid_state'
ERROR_INVALID_STAGE = 'invalid_stage'
ERROR_INVALID_RANGE = 'invalid_range'
ERROR_RANGE_MISMATCH = 'range_mismatch'
#: The licence gate's code (`licence_gate.machine_body`): every runner endpoint answers 403 with it while the
#: installation is locked. The runner tells it apart from a refused token.
ERROR_LICENCE_NOT_VALID = 'licence_not_valid'

_CONTENT_RANGE = re.compile(r'^(?:bytes[ =])?\s*([0-9]{1,15})\s*-\s*([0-9]{1,15})$', re.IGNORECASE | re.ASCII)


def flask_rule(path):
    """The blueprint rule of a job path: `{job_id}` as an integer converter."""
    return path.replace('{job_id}', '<int:job_id>')


def content_range_value(first, last):
    """`Content-Range` as the runner sends it: `<first>-<last>`, both inclusive byte offsets of the stage's trace."""
    return f'{int(first)}-{int(last)}'


def parse_content_range(value):
    """`(first, last)` from `<first>-<last>` (an optional `bytes ` or `bytes=` before it); None when malformed."""
    if not value or not isinstance(value, str) or len(value) > 64:
        return None
    found = _CONTENT_RANGE.match(value.strip())
    if not found:
        return None
    first, last = int(found.group(1)), int(found.group(2))
    return (first, last) if first <= last else None


def range_value(received):
    """`Range: 0-<n>`: the dashboard holds `n` bytes of the stage; the next chunk starts at byte `n` (4.5)."""
    return f'0-{int(received)}'
