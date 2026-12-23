#!/usr/bin/env python3
"""resolve-deps: resolve a Maven, Gradle or .NET project's dependencies inside the manual scan build sandbox.

Manual scan 07 (plan internal plan MANUAL-SCAN-07, sections 1.1 to 1.7). Standard library only: it runs in
the `scan-build-sandbox` image, which has no pip. It is the entry point of the `build-sandbox` init container, and the only
thing in that container that is ours. Everything else it starts is the repository's code, as far as Gradle and Maven
extensions are concerned: what bounds that code is the pod around it (README, "What cannot be prevented"), not this file.

What it does, in order:
 1. Reads its arguments and refuses what the sandbox does not accept (a mirror over http, `--verify-tls false`, a
    credential it cannot use, a scope outside the source, a source that does not fit). Such a refusal concerns the whole
    workspace: resolve.json then has top-level `status: "refused"` and a `reason`, and no module (plan section 1.7,
    "Schema contract"). It is never an exit code.
 2. Works on its own copy of the source (`--copy-from` to `--source`, without `.git`), so the tree the scanners read does
    not change when Gradle writes `.gradle/` or Maven writes `target/`.
 3. Finds the modules in `--scope`: every pom.xml that no other pom.xml lists as a module is a Maven reactor root, every
    settings.gradle(.kts) is a Gradle build.
 3b. Before it writes a stub for a module of the source tree (so that modules that depend on one another resolve without a
    build), asks the registry whether it already serves that coordinate; if it does, no stub is written, so the real
    artifact is resolved and scanned (MS-07-F1, `plan_sibling_stubs`).
 4. Writes settings.xml and init.gradle from the mounted credential files (0600, in a 0700 directory), and removes them
    when it is done.
 5. Runs, per module and from a clean environment, `mvn ... maven-dependency-plugin:3.8.1:copy-dependencies` (no
    lifecycle phase) or the init script's `secopsResolveDependencies` task. It never runs mvnw or gradlew.
 6. Writes /build/resolve.json (schema 1, the contract that scan-runner/runner.py `build_resolution()` and the
    application's `build_resolution_summary` read) and exits 0 whatever happened: a failed resolution must not stop
    Dependency-Check and the other scanners, and the result is in the file.

REG-CA-01 part 3 (plan internal plan REG-CA-01): `--ca-file` names a PEM file with the certificates
of an organisation's own certificate authority (the Job mounts it read-only). The sandbox trusts them besides the public
ones, and only for the tools it starts: Maven and Gradle get a copy of the JDK's `cacerts` with each certificate imported
(`keytool -importcert`, `.sandbox/truststore`, `-Djavax.net.ssl.trustStore` in MAVEN_OPTS and in Gradle's jvmargs); `dotnet`
gets `SSL_CERT_FILE` pointing at a bundle of the system's CA file and the given certificates (`.sandbox/ca-bundle.pem`),
which the sandbox's own HTTPS probe uses too. Both files are in the sandbox's own directory (the image stays read-only) and
are removed when the run ends. A file that cannot be read or holds no certificate refuses the workspace. The PEM is in no
log line, reason or resolve.json (which only gets `ca_file: true`). Without `--ca-file` nothing here runs.

The credential is in no argument, no environment variable, no log line and no resolve.json. It is in the two generated
files, because that is how Maven and Gradle read it, and in the mounted directory the Job gives this container.

MS-07N (plan internal plan MS-07N, sections 2, 3 and 5) adds the `dotnet` tool: `dotnet restore` with a
lock file and no build, per solution and then per project outside them. The repository's NuGet.Config files are read as
data and removed from the copy; the sources come from the registry profiles the arguments name (`--nuget-source`,
`--nuget-public`, `--nuget-mirror`), and a source without one refuses the projects it serves (`unknown_feed`). Each
project's packages.lock.json is copied to /build/deps/<project directory>/ for Trivy, and resolve.json is also written to
--meta-copy (/build/deps/resolve.json, the one file of /build the Trivy container sees). See the section ".NET" below.
"""
import argparse
import base64
import datetime
import errno
import hashlib
import http.client
import json
import os
import posixpath
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import zipfile
from urllib.parse import quote, urlsplit
from xml.parsers import expat
from xml.sax.saxutils import escape as xml_escape

SCHEMA = 1

#: The only Maven goal that runs (plan 1.5): called directly, so no lifecycle phase and no plugin bound to one.
DEPENDENCY_GOAL = 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy-dependencies'
#: What the goal copies, in passes. Plan decision S8 (1) says `excludeScope=test`, and plugin 3.8.1 rejects exactly that
#: ("Excluding every artifact inside 'test' resolution scope means excluding everything"). `runtime` is the runtime and
#: compile dependencies, `provided` the provided ones; test dependencies are in neither. `system` dependencies are files
#: the repository names by path, which the scanners read from the source tree themselves.
MAVEN_SCOPE_PASSES = ('runtime', 'provided')
#: Both build tools get a share of the container's memory limit, as the runner gives Dependency-Check (MaxRAMPercentage).
JVM_MEMORY_OPTION = '-XX:MaxRAMPercentage=70.0'

#: REG-CA-01 part 3. The system's CA file (Debian's `ca-certificates`, the image's base): OpenSSL, which `dotnet` and this
#: file's HTTPS probe use, reads one file from SSL_CERT_FILE instead of this one, so the sandbox writes a bundle of both.
SYSTEM_CA_BUNDLE = '/etc/ssl/certs/ca-certificates.crt'
#: The JDK's `cacerts` password (a public default, not a secret): the copy the sandbox makes keeps it.
TRUSTSTORE_PASSWORD = 'changeit'
#: A --ca-file holds the certificates of every profile that needs one, each profile's PEM being at most 64 KiB (the
#: application's limit); the sandbox accepts a little more than that and no more than MAX_CA_CERTIFICATES of them.
MAX_CA_FILE_BYTES = 1024 * 1024
MAX_CA_CERTIFICATES = 100
MAX_SYSTEM_CA_BYTES = 8 * 1024 * 1024
_PEM_CERTIFICATE = re.compile(r'-----BEGIN CERTIFICATE-----([^-]*)-----END CERTIFICATE-----')

MAVEN_CENTRAL = 'https://repo.maven.apache.org/maven2'
GRADLE_PLUGIN_PORTAL = 'https://plugins.gradle.org/m2'
#: Without a registry profile (decision S3: feed off, no profile) the sandbox reaches these two and nothing else.
PUBLIC_HOSTS = ('repo.maven.apache.org', 'plugins.gradle.org')
#: Hosts that appear in the tools' own help text and in POM namespaces: not a request, not a foreign host.
DOCUMENTATION_HOSTS = frozenset({'cwiki.apache.org', 'maven.apache.org', 'help.gradle.org', 'docs.gradle.org',
                                 'gradle.org', 'www.gradle.org', 'www.w3.org'})
LOOPBACK_HOSTS = frozenset({'127.0.0.1', '::1', 'localhost'})

MIRROR_ID = 'secops-mirror'
GRADLE_TASK = 'secopsResolveDependencies'
ROOT_DIRECTORY = '_root'
DEFAULT_COPY_FROM = '/workspace/src'

MAX_MODULES = 100
#: Modules beyond MAX_MODULES that are written down as refused (one entry each, so the file never reads as complete).
MAX_REFUSED_EXTRAS = 100
MAX_SCOPE_ENTRIES = 200
MAX_MANIFESTS = 500
MAX_DEPTH = 12
#: MS-07-F1: how many requests the sandbox sends the registry about sibling stubs (a code constant, not a setting). A
#: coordinate the registry does not serve costs two: the HEAD and, because some proxies answer a HEAD with 404 for what they
#: serve, one confirming GET (MS-07-F1-F, R4); a served one costs one. A stub the requests no longer reach is not written and is
#: recorded as `stub_probe_limit` (fail closed: an unresolved sibling is visible, a silently shadowed one is not).
MAX_STUB_PROBES = 200
#: One request's time, and all requests' together; a registry that is slower than that is "not answering". The total was
#: 120 s for 100 single requests; since MS-07-F1-F an absent sibling costs two (the HEAD and its confirming GET) and
#: MAX_STUB_PROBES is 200, so it is 240 s to keep the same time per request (rush review). The run's own deadline
#: still caps it.
STUB_PROBE_SECONDS = 10
STUB_PROBE_TOTAL_SECONDS = 240
#: What resolve.json's `stub_notes` may say about a sibling (the application shows a fixed sentence for each; it never
#: shows text from the registry's answer, and the sandbox writes none).
STUB_NOTE_CODES = ('shadowed_by_registry', 'stub_probe_limit', 'stub_probe_failed')
#: `probe_stub`'s answer when the time for the requests (or the run's own) is what ran out, not a request: the stub is then
#: left out like one beyond MAX_STUB_PROBES (`stub_probe_limit`), because the repository chooses which coordinates are asked
#: first and could otherwise spend the time on decoys (MS-07-F1 review R2).
PROBE_BUDGET_SPENT = 'budget_spent'
#: `registry_serves`' answer when the registry's HEAD said 404: not final, because a proxy may answer a HEAD with 404 for an
#: artifact it serves. `plan_sibling_stubs` confirms it with one GET (`confirm`) before it writes the stub (MS-07-F1-F, R4).
HEAD_ABSENT = 'head_absent'
MAX_STUB_NOTES = 200
MAX_COORDINATE_CHARS = 300
MAX_FOREIGN_HOSTS = 20
MAX_LOG_BYTES = 5 * 1024 * 1024
MAX_CREDENTIAL_BYTES = 64 * 1024
#: The readers' limits (scan-runner/runner.py BUILD_RESOLVE_*): a module path of at most 512 characters, host names of at
#: most 255 (the page keeps 100), at most 100 hosts, a reason of at most 1000, a file of at most 1 MiB. The sandbox stays
#: well inside them so that a file it writes is never one the runner refuses.
MAX_PATH_CHARS = 512
MAX_HOST_CHARS = 100
MAX_RESULT_BYTES = 900 * 1024
REASON_DETAIL_CHARS = 200
VERSION_PROBE_SECONDS = 60
#: How long the output of a tool that has ended is still read when something it started keeps the pipe open.
OUTPUT_DRAIN_SECONDS = 2.0
#: Directories no module lives in: caches, version control, installed packages, build output of Maven.
SKIP_DIRECTORIES = frozenset({'.git', '.hg', '.svn', 'node_modules', 'target', '.gradle', '.idea'})

#: resolve.json `status` values and the codes a `reason` starts with. A reason is `<code>` or `<code>: <detail>`; the detail
#: is a line of the tool's own output, redacted and cut.
STATUSES = ('resolved', 'failed', 'timed_out', 'refused')
REASONS = (
    'exit_code', 'foreign_host', 'tool_missing', 'timeout', 'budget_exhausted', 'no_output',
    'invalid_arguments', 'tls_verification_disabled', 'insecure_mirror', 'invalid_mirror', 'credential_missing',
    'credential_invalid', 'scope_invalid', 'scope_not_found', 'source_missing', 'workspace_too_large',
    'mvn_dir_isolation_unverified', 'too_many_modules', 'invalid_path', 'result_too_large', 'internal_error',
    # MS-07N, the dotnet tool (plan section 5): failed, refused.
    'source_unreachable', 'package_not_found', 'sdk_incompatible', 'msbuild_sdk_unresolved', 'workload_missing',
    'lock_file_missing', 'unknown_feed', 'restore_hooks_refused',
    # REG-CA-01 part 3: --ca-file is not a readable file; it holds no certificate (or something else), or keytool refused one.
    'ca_file_missing', 'ca_file_invalid',
)
#: The tools a module record may name (the `--tool auto` of the arguments is never a module's tool). `dotnet` is MS-07N.
MODULE_TOOLS = ('maven', 'gradle', 'dotnet')

# The runner's redaction table (scan-runner/runner.py _REDACTIONS), entry for entry: tests/test_manual_scan_07_sandbox_
# entrypoint.py compares the two. The tool's output goes through it before it reaches the log or a reason.
_SECRET_NAME = (r'(?:token|secret|password|passwd|passphrase|credential|authorization|api[_-]?key|private[_-]?key'
                r'|(?:\b|_)auth\b)')
_REDACTIONS = (
    (re.compile(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)'), ''),
    (re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]'), ''),
    (re.compile(r'[\x00-\x08\x0b-\x1f\x7f]'), ''),
    (re.compile(r'(?i)(https?://)[^\s/@:]+:[^\s/@]+@'), r'\1[REDACTED]@'),
    (re.compile(r'(?i)(\b(?:bearer|basic|token)\s+)[\w.\-/+=]{8,}'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?' + _SECRET_NAME + r')([\w.-]+["\x27]?\s*[:=]\s*)[^\s,;]+'),
     r'\1[REDACTED]'),
    (re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?(?:password|passwd|passphrase|api[_-]?key))([\w.-]+[ \t]+)'
                r'["\x27][^\s"\x27]+["\x27]'), r'\1[REDACTED]'),
    (re.compile(r'\b(?:glpat-|gldt-|glcbt-|glrt-|glptt-|glft-|gloas-|gh[pousr]_|github_pat_|dckr_pat_|sec_live_)'
                r'[A-Za-z0-9_-]+'), '[REDACTED]'),
    (re.compile(r'\b(?:npm_[A-Za-z0-9]{30,}|sgp_[A-Za-z0-9]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}\b|ya29\.[\w-]{20,})'),
     '[REDACTED]'),
)

_URL_HOST = re.compile(r'(?i)\bhttps?://(?:[^\s/@]*@)?(\[[0-9a-f:.]+\]|[a-z0-9][a-z0-9._-]*)')
_HEADER_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,63}$')
_WRAPPER_VERSION = re.compile(r'(?:gradle|apache-maven)-([0-9][0-9A-Za-z.+-]{0,39}?)-(?:bin|all)\.(?:zip|tar\.gz)')
_JAVA_VERSION = re.compile(r'version "([0-9][0-9A-Za-z._+-]{0,39})"')
_TOOL_VERSION = re.compile(r'(?:Apache Maven|Gradle) ([0-9][0-9A-Za-z._+-]{0,39})')


def redact(text):
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class Refusal(Exception):
    """The sandbox does not accept this run. `reason` is one of REASONS; the text is ours, never the tool's."""

    def __init__(self, reason, detail=''):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


class UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def build_parser():
    # No abbreviations: `--allow-loop` would otherwise be read as `--allow-loopback-http` and slip past the Job's admission
    # check, which looks for the full flag name.
    parser = _Parser(prog='resolve-deps', description=__doc__.split('\n')[0], add_help=True, allow_abbrev=False)
    # MS-07N (the application's contract, 07N-2): `--tool dotnet` is .NET only (a Trivy-only scan), `--tool auto
    # --with-dotnet` is Maven, Gradle and .NET; `--tool auto` alone is what it always was.
    parser.add_argument('--tool', choices=('auto', 'maven', 'gradle', 'dotnet'), default='auto')
    parser.add_argument('--with-dotnet', action='store_true', help='restore .NET projects too (MS-07N)')
    parser.add_argument('--meta-copy', help='a second place resolve.json is written, byte for byte '
                                            '(/build/deps/resolve.json: the Trivy container sees only /build/deps)')
    parser.add_argument('--source', required=True,
                        help='the tree the modules are resolved in: this container\'s own copy (/build/src)')
    parser.add_argument('--copy-from', default=DEFAULT_COPY_FROM,
                        help='the read-only checkout copied to --source first, without .git (default %(default)s)')
    parser.add_argument('--out', required=True, help='where the resolved jars go, one directory per module (/build/deps)')
    parser.add_argument('--build-dir', help='working directory (m2, gradle-home, log, .sandbox); default: parent of --out')
    parser.add_argument('--mirror', help='the registry profile\'s address; without it the public Maven Central and '
                                         'Gradle plugin portal (decision S3)')
    parser.add_argument('--registry-profile', help='the profile\'s name, recorded in resolve.json')
    parser.add_argument('--auth-type', choices=('none', 'basic', 'bearer', 'header'), default='none')
    parser.add_argument('--auth-header', help='the header name for --auth-type header')
    parser.add_argument('--credential-dir', help='the mounted directory with `secret` (and `username` for basic)')
    parser.add_argument('--verify-tls', choices=('true', 'false'), default='true',
                        help='the profile\'s verify_tls; false is refused')
    parser.add_argument('--ca-file', help='REG-CA-01: a PEM file with the certificates of the organisation\'s own authority '
                                          '(/var/run/secrets/secops-registry-ca/ca.pem); trusted besides the public ones')
    parser.add_argument('--allow-loopback-http', action='store_true',
                        help='accept an http mirror on 127.0.0.1, ::1 or localhost (the tests\' server); the '
                             'application never passes it')
    parser.add_argument('--scope', nargs='+', action='extend', default=[],
                        help='directories (relative to --source) to resolve; default: the whole tree')
    parser.add_argument('--timeout', type=int, required=True, help='seconds for the whole run, copy included')
    parser.add_argument('--meta', required=True, help='where resolve.json is written (/build/resolve.json)')
    parser.add_argument('--size-limit', help='the build volume\'s limit (bytes, or a Kubernetes quantity such as 4Gi); '
                                             'a copy that cannot fit is refused')
    parser.add_argument('--maven-bin', default='mvn')
    parser.add_argument('--gradle-bin', default='gradle')
    parser.add_argument('--java-home', help='default: $JAVA_HOME')
    # MS-07N: the NuGet registry profiles (plan section 3.2). `<id>` is the profile's database id, `<url>` its V3 service
    # index; the credential, when the profile has one, is `nuget-<id>-username` and `nuget-<id>-secret` in --credential-dir.
    parser.add_argument('--nuget-source', action='append', default=[], metavar='ID=URL',
                        help='a NuGet registry profile a repository source may be mapped to (repeatable)')
    parser.add_argument('--nuget-public', action='store_true',
                        help='nuget.org may be used without a profile (feed mode off, decision S3)')
    parser.add_argument('--nuget-mirror', metavar='ID=URL',
                        help='feed mode (decision K4): this one profile replaces every repository source')
    parser.add_argument('--dotnet-bin', default='dotnet')
    return parser


# ---------------------------------------------------------------------------------------------------------------------
# Arguments that are refused

def parse_quantity(text):
    match = re.fullmatch(r'(\d+)(Ki|Mi|Gi|Ti|k|K|M|G|T)?', (text or '').strip())
    if not match:
        raise Refusal('invalid_arguments', '--size-limit is not a number of bytes or a Kubernetes quantity')
    factor = {None: 1, 'Ki': 1024, 'Mi': 1024 ** 2, 'Gi': 1024 ** 3, 'Ti': 1024 ** 4,
              'k': 1000, 'K': 1000, 'M': 1000 ** 2, 'G': 1000 ** 3, 'T': 1000 ** 4}[match.group(2)]
    return int(match.group(1)) * factor


def validate_mirror(url, allow_loopback_http):
    """The mirror's address, normalised, or a Refusal. https only (decision S4); http only on loopback and only for tests."""
    if re.search(r'[\s\x00-\x1f\x7f"\'<>\\`]', url):
        raise Refusal('invalid_mirror', 'the mirror address contains a character that is not allowed')
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 (raises ValueError on a bad port)
    except ValueError:
        raise Refusal('invalid_mirror', 'the mirror address is not a valid URL') from None
    if parts.scheme not in ('https', 'http') or not host:
        raise Refusal('invalid_mirror', 'the mirror address is not an http(s) URL with a host')
    if '@' in parts.netloc or parts.query or parts.fragment:
        raise Refusal('invalid_mirror', 'the mirror address has a user, query or fragment')
    if parts.scheme == 'http' and not (allow_loopback_http and host.lower() in LOOPBACK_HOSTS):
        raise Refusal('insecure_mirror', 'the mirror address is not https')
    return url.rstrip('/')


def read_credential_file(directory, name, required=True):
    path = os.path.join(directory, name)
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(MAX_CREDENTIAL_BYTES + 1)
    except OSError:
        if required:
            raise Refusal('credential_missing', f'the credential directory has no readable `{name}`') from None
        return None
    if len(raw) > MAX_CREDENTIAL_BYTES:
        raise Refusal('credential_invalid', f'`{name}` is too large')
    try:
        value = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise Refusal('credential_invalid', f'`{name}` is not UTF-8') from None
    value = value[:-2] if value.endswith('\r\n') else value[:-1] if value.endswith('\n') else value
    if not value:
        raise Refusal('credential_missing', f'`{name}` is empty')
    if re.search(r'[\x00-\x1f\x7f]', value):
        raise Refusal('credential_invalid', f'`{name}` has a line break or control character')
    return value


def read_ca_certificates(path):
    """The certificates of --ca-file, as normalised PEM blocks (no duplicates, in file order), or a Refusal. Whatever else
    the file holds is dropped; a private key in it refuses the file. No detail carries a byte of the file."""
    try:
        with open(path, 'rb') as handle:
            raw = handle.read(MAX_CA_FILE_BYTES + 1)
    except OSError:
        raise Refusal('ca_file_missing', '--ca-file is not a readable file') from None
    if len(raw) > MAX_CA_FILE_BYTES:
        raise Refusal('ca_file_invalid', 'the CA file is too large')
    try:
        text = raw.decode('ascii')
    except UnicodeDecodeError:
        raise Refusal('ca_file_invalid', 'the CA file is not PEM text') from None
    if 'PRIVATE KEY' in text:
        raise Refusal('ca_file_invalid', 'the CA file holds a private key')
    found = []
    for match in _PEM_CERTIFICATE.finditer(text):
        body = ''.join(match.group(1).split())
        try:
            decoded = base64.b64decode(body, validate=True)
        except ValueError:
            decoded = b''
        if not decoded:
            raise Refusal('ca_file_invalid', 'a certificate of the CA file is not valid PEM')
        block = ('-----BEGIN CERTIFICATE-----\n' + '\n'.join(body[i:i + 64] for i in range(0, len(body), 64))
                 + '\n-----END CERTIFICATE-----\n')
        if block not in found:
            found.append(block)
    if not found:
        raise Refusal('ca_file_invalid', 'the CA file holds no certificate')
    if len(found) > MAX_CA_CERTIFICATES:
        raise Refusal('ca_file_invalid', f'the CA file holds more than {MAX_CA_CERTIFICATES} certificates')
    return found


def truststore_options(store):
    """The JVM options that make a Java tool trust `store` (a copy of the JDK's cacerts with the CA's certificates added)."""
    return f'-Djavax.net.ssl.trustStore={store} -Djavax.net.ssl.trustStorePassword={TRUSTSTORE_PASSWORD}'


class Credential:
    """What the profile's secret file(s) hold. Never printed: `variants()` is what the log is scrubbed of."""

    def __init__(self, auth_type, header_name, username, secret):
        self.auth_type, self.header_name, self.username, self.secret = auth_type, header_name, username, secret

    @property
    def header_value(self):
        return f'Bearer {self.secret}' if self.auth_type == 'bearer' else self.secret

    def request_headers(self):
        """The header the credential travels in when this process asks the registry something itself (the sibling stub
        check): the one Maven sends from settings.xml. Never printed."""
        if self.auth_type == 'basic':
            pair = f'{self.username}:{self.secret}'.encode()
            return {'Authorization': 'Basic ' + base64.b64encode(pair).decode()}
        return {self.header_name: self.header_value}

    def variants(self):
        """Every form of the secret that could reach a log line, longest first so a longer form is replaced whole."""
        secret = self.secret
        found = {secret, quote(secret, safe=''), base64.b64encode(secret.encode()).decode()}
        if self.auth_type == 'basic':
            pair = f'{self.username}:{secret}'.encode()
            found |= {base64.b64encode(pair).decode(), quote(secret, safe='-_.~')}
        if self.auth_type in ('bearer', 'header'):
            found.add(self.header_value)
        return sorted((v for v in found if v), key=len, reverse=True)


def load_credential(args):
    if args.auth_type == 'none':
        return None
    if not args.mirror:
        raise Refusal('invalid_arguments', 'a credential needs a mirror address')
    if not args.credential_dir:
        raise Refusal('credential_missing', '--credential-dir is required for this --auth-type')
    header = None
    if args.auth_type == 'header':
        if not args.auth_header or not _HEADER_NAME.match(args.auth_header):
            raise Refusal('invalid_arguments', '--auth-type header needs --auth-header with a plain header name')
        header = args.auth_header
    elif args.auth_type == 'bearer':
        header = 'Authorization'
    username = None
    if args.auth_type == 'basic':
        username = read_credential_file(args.credential_dir, 'username')
        if ':' in username:
            raise Refusal('credential_invalid', '`username` has a colon, which Basic authentication cannot carry')
    return Credential(args.auth_type, header, username, read_credential_file(args.credential_dir, 'secret'))


def normalise_scope(scope):
    """Scope paths relative to the source: [(clean path, error or None)]. An empty scope is the whole tree."""
    result = []
    for raw in scope or ['.']:
        clean = posixpath.normpath(raw.replace('\\', '/')) if raw and '\\' not in raw else None
        if clean is None or clean.startswith('/') or clean == '..' or clean.startswith('../') or '\x00' in raw:
            result.append((raw[:80], 'scope_invalid'))
        else:
            result.append((clean, None))
    return result


# ---------------------------------------------------------------------------------------------------------------------
# Generated tool configuration

def maven_settings_xml(mirror_url, credential):
    """settings.xml: every repository and plugin repository of every pom is replaced by the one mirror (`mirrorOf *`)."""
    servers = ''
    if credential is not None:
        if credential.auth_type == 'basic':
            body = (f'<username>{xml_escape(credential.username)}</username>'
                    f'<password>{xml_escape(credential.secret)}</password>')
        else:
            body = ('<configuration><httpHeaders><property>'
                    f'<name>{xml_escape(credential.header_name)}</name>'
                    f'<value>{xml_escape(credential.header_value)}</value>'
                    '</property></httpHeaders></configuration>')
        servers = f'<servers><server><id>{MIRROR_ID}</id>{body}</server></servers>'
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0">\n'
            '  <interactiveMode>false</interactiveMode>\n'
            f'  <mirrors><mirror><id>{MIRROR_ID}</id><name>SecOps build registry</name>'
            f'<url>{xml_escape(mirror_url)}</url><mirrorOf>*</mirrorOf></mirror></mirrors>\n'
            f'  {servers}\n'
            '</settings>\n')


def groovy_string(value):
    """A Groovy single-quoted string (no interpolation): only the backslash and the quote need escaping."""
    return "'" + value.replace('\\', '\\\\').replace("'", "\\'") + "'"


def gradle_init_script(mirror_url, public, allow_insecure, credential, deps_dir, source_root, count_file):
    """init.gradle: every repository of every build (settings, plugins, buildscript, projects, buildSrc) is the mirror, and
    each project gets a `secopsResolveDependencies` task that copies the resolved compile and runtime jars."""
    if credential is None:
        auth = ''
    elif credential.auth_type == 'basic':
        auth = (f"        repo.credentials {{ username = {groovy_string(credential.username)}; "
                f"password = {groovy_string(credential.secret)} }}\n")
    else:
        auth = ("        repo.credentials(HttpHeaderCredentials) {\n"
                f"            name = {groovy_string(credential.header_name)}\n"
                f"            value = {groovy_string(credential.header_value)}\n"
                "        }\n"
                "        repo.authentication { header(HttpHeaderAuthentication) }\n")
    keep_hosts = ', '.join(groovy_string(h) for h in PUBLIC_HOSTS) if public else ''
    return f'''// Generated by resolve-deps. Do not edit. Replaces every repository with the one registry the sandbox may reach.
import org.gradle.api.artifacts.dsl.RepositoryHandler
import org.gradle.api.artifacts.repositories.MavenArtifactRepository
import org.gradle.authentication.http.HttpHeaderAuthentication
import org.gradle.api.credentials.HttpHeaderCredentials
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import java.nio.file.Files
import java.nio.file.StandardCopyOption

def secopsMirror = {groovy_string(mirror_url)}
def secopsPublic = {'true' if public else 'false'}
def secopsKeepHosts = [{keep_hosts}]
def secopsDepsDir = new File({groovy_string(deps_dir)})
def secopsSourceRoot = new File({groovy_string(source_root)}).toPath()
def secopsCountFile = new File({groovy_string(count_file)})
def secopsCopied = Collections.synchronizedSet(new HashSet<String>())

def secopsConfigure = {{ MavenArtifactRepository repo ->
    def host = repo.url == null ? null : repo.url.host
    if (!(secopsPublic && host != null && secopsKeepHosts.contains(host))) {{
        repo.url = secopsMirror
    }}
    {'repo.allowInsecureProtocol = true' if allow_insecure else ''}
    if (!(secopsPublic && host != null && secopsKeepHosts.contains(host))) {{
{auth}    }}
}}

def secopsGuard = {{ RepositoryHandler handler ->
    handler.all {{ repo ->
        if (repo instanceof MavenArtifactRepository) {{
            secopsConfigure(repo)
        }} else {{
            handler.remove(repo)
        }}
    }}
}}

def secopsAddMirror = {{ RepositoryHandler handler ->
    handler.clear()
    handler.maven {{ repo ->
        repo.name = 'secopsMirror'
        repo.url = secopsMirror
        {'repo.allowInsecureProtocol = true' if allow_insecure else ''}
{auth}    }}
    if (secopsPublic) {{
        handler.maven {{ repo ->
            repo.name = 'secopsPluginPortal'
            repo.url = {groovy_string(GRADLE_PLUGIN_PORTAL)}
        }}
    }}
}}

gradle.settingsEvaluated {{ settings ->
    secopsAddMirror(settings.pluginManagement.repositories)
    settings.dependencyResolutionManagement {{
        repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
        secopsAddMirror(repositories)
    }}
}}

gradle.allprojects {{ project ->
    secopsGuard(project.buildscript.repositories)
    secopsGuard(project.repositories)
    project.tasks.register({groovy_string(GRADLE_TASK)}) {{
        doLast {{
            def relative = secopsSourceRoot.relativize(project.projectDir.toPath()).toString()
            def target = new File(secopsDepsDir, relative.isEmpty() ? {groovy_string(ROOT_DIRECTORY)} : relative)
            project.configurations.matching {{ c ->
                c.canBeResolved && c.name ==~ /(?i).*(runtimeClasspath|compileClasspath)/ && !(c.name ==~ /(?i).*test.*/)
            }}.each {{ configuration ->
                configuration.resolvedConfiguration.resolvedArtifacts.each {{ artifact ->
                    def id = artifact.id.componentIdentifier
                    if (id instanceof ModuleComponentIdentifier) {{
                        def directory = new File(target, id.group.replace('.', '/') + '/' + id.module + '/' + id.version)
                        directory.mkdirs()
                        def file = new File(directory, artifact.file.name)
                        Files.copy(artifact.file.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
                        if (artifact.file.name.endsWith('.jar')) {{ secopsCopied.add(file.path) }}
                    }}
                }}
            }}
        }}
    }}
}}

gradle.buildFinished {{
    if (gradle.parent == null) {{
        secopsCountFile.text = secopsCopied.size().toString()
    }}
}}
'''


# ---------------------------------------------------------------------------------------------------------------------
# The source copy and the modules in it

def tree_size(root):
    total = 0
    for current, directories, files in os.walk(root, followlinks=False):
        directories[:] = [d for d in directories if d != '.git']
        for name in files:
            try:
                total += os.lstat(os.path.join(current, name)).st_size
            except OSError:
                continue
    return total


def copy_source(origin, destination, size_limit):
    if not os.path.isdir(origin):
        raise Refusal('source_missing', 'the checkout to copy does not exist')
    if os.path.realpath(origin) == os.path.realpath(destination):
        raise Refusal('invalid_arguments', '--copy-from and --source are the same directory')
    if size_limit is not None and tree_size(origin) > size_limit:
        raise Refusal('workspace_too_large', 'the source does not fit the build volume')
    if os.path.lexists(destination) and (not os.path.isdir(destination) or os.listdir(destination)):
        raise Refusal('invalid_arguments', '--source exists and is not empty')
    try:
        shutil.copytree(origin, destination, symlinks=True, ignore=shutil.ignore_patterns('.git'),
                        copy_function=shutil.copy2, dirs_exist_ok=True)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise Refusal('workspace_too_large', 'the build volume ran out of space while copying') from None
        raise
    except shutil.Error as errors:
        if any('No space left' in str(e) for e in errors.args[0]):
            raise Refusal('workspace_too_large', 'the build volume ran out of space while copying') from None
        raise


POM_READ_LIMIT = 2 * 1024 * 1024
_POM_PATHS = {
    ('project', 'groupId'): 'group', ('project', 'artifactId'): 'artifact', ('project', 'version'): 'version',
    ('project', 'packaging'): 'packaging', ('project', 'parent', 'groupId'): 'parent_group',
    ('project', 'parent', 'version'): 'parent_version',
}
_POM_MODULE = ('project', 'modules', 'module')


def read_pom(pom_path):
    """What the sandbox needs from a pom: its coordinates, its parent's, and the `<module>` entries of its top-level
    `<modules>` (not those inside `<profiles>`, so a module only a profile lists is a root of its own and is not missed).
    Read with the standard library's event parser (linear time; any entity declaration is refused, an external entity
    is never fetched), never with a regular expression over the whole file. None for a pom that cannot be read."""
    found = {'modules': []}
    stack, text = [], []

    def start(name, attributes):
        stack.append(name)
        text.clear()

    def data(chunk):
        if len(text) < 64:
            text.append(chunk)

    def end(name):
        path = tuple(stack)
        value = ''.join(text).strip()
        key = _POM_PATHS.get(path)
        if key and value and key not in found:
            found[key] = value
        elif path == _POM_MODULE and value:
            found['modules'].append(value)
        stack.pop()
        text.clear()

    def refuse_entity(*_):
        raise expat.ExpatError('entity declaration')
    parser = expat.ParserCreate()
    parser.StartElementHandler, parser.EndElementHandler, parser.CharacterDataHandler = start, end, data
    parser.EntityDeclHandler = refuse_entity
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        with open(pom_path, 'rb') as handle:
            raw = handle.read(POM_READ_LIMIT + 1)
        if len(raw) > POM_READ_LIMIT:
            return None
        parser.Parse(raw, True)
    except (OSError, expat.ExpatError):
        return None
    return found


def pom_child_modules(pom_path):
    pom = read_pom(pom_path)
    return pom['modules'] if pom else []


def discover(source, scope_dir, tool, skipped=None):
    """([(tool, module path relative to source)], [directories with a pom.xml]) under one scope directory, sorted.

    Below MAX_DEPTH directories, or after MAX_MANIFESTS manifests, a directory with a pom.xml or settings.gradle is not
    resolved, but it is not lost either: unless some listed module reaches it, it is appended to `skipped` as
    `(tool, path, detail)` and the caller writes it down as refused (MS07-11)."""
    maven, gradle, manifests = {}, set(), 0
    over_maven, over_gradle = {}, {}
    base = os.path.join(source, scope_dir)
    for current, directories, files in os.walk(base, followlinks=False):
        relative = os.path.relpath(current, source)
        relative = '.' if relative == '.' else relative.replace(os.sep, '/')
        directories[:] = sorted(d for d in directories if d not in SKIP_DIRECTORIES)
        names = set(files)
        has_pom = 'pom.xml' in names
        has_settings = bool({'settings.gradle', 'settings.gradle.kts'} & names)
        if has_pom or has_settings:
            directories[:] = [d for d in directories if d not in ('src', 'buildSrc')]
        if relative.count('/') > MAX_DEPTH:
            detail = f'deeper than {MAX_DEPTH} directories'
        elif (has_pom or has_settings) and manifests >= MAX_MANIFESTS:
            detail = f'more than {MAX_MANIFESTS} manifests'
        else:
            detail = None
        if has_pom or has_settings:
            manifests += 1
        if detail:
            # Walked on to be written down, not resolved.
            if has_pom and tool in ('auto', 'maven'):
                over_maven[relative] = (pom_child_modules(os.path.join(current, 'pom.xml')), detail)
            if has_settings and tool in ('auto', 'gradle'):
                over_gradle[relative] = detail
            continue
        if has_pom and tool in ('auto', 'maven'):
            maven[relative] = pom_child_modules(os.path.join(current, 'pom.xml'))
        if has_settings and tool in ('auto', 'gradle'):
            gradle.add(relative)

    def children_of(listed_by):
        found = set()
        for path, listed in listed_by.items():
            for entry in listed:
                entry = posixpath.normpath(posixpath.join(path, entry.replace('\\', '/')))
                found.add(posixpath.dirname(entry) if entry.endswith('.xml') else entry)
        return found
    children = children_of(maven) | children_of({p: v[0] for p, v in over_maven.items()})
    roots = [('maven', p) for p in maven if posixpath.normpath(p) not in children]
    if skipped is not None:
        skipped.extend(('maven', p, detail) for p, (_, detail) in sorted(over_maven.items())
                       if posixpath.normpath(p) not in children)
        skipped.extend(('gradle', p, detail) for p, detail in sorted(over_gradle.items()))
    return sorted(roots + [('gradle', p) for p in gradle], key=lambda m: (m[1], m[0])), sorted(maven)


def pom_coordinates(pom_path):
    """(groupId, artifactId, version, packaging) of a pom, or None when a value is missing or is a property
    (`${revision}`): such a module gets no stub."""
    pom = read_pom(pom_path)
    if not pom:
        return None
    values = (pom.get('group') or pom.get('parent_group'), pom.get('artifact'),
              pom.get('version') or pom.get('parent_version'), pom.get('packaging') or 'jar')
    # A coordinate starts with a letter, digit or underscore: `.` and `..` would make the stub path leave the local
    # repository (MS07-03).
    if not all(values) or any(not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.+-]*', v) for v in values):
        return None
    # A group with an empty segment (`org.apache.logging.log4j.`, `org..apache`) names the real group's directory in the
    # local repository but a `//` path on the registry, which Maven Central answers with 404: the stub would shadow the
    # real library unseen (MS-07-F1 review R1). Such a module gets no stub.
    if '' in values[0].split('.'):
        return None
    return values


def sibling_stubs(source, pom_directories):
    """[(group, artifact, version, packaging, pom path)] for every module of the source tree whose coordinates are known."""
    found = {}
    for directory in pom_directories:
        pom = os.path.join(source, directory, 'pom.xml')
        coordinates = pom_coordinates(pom)
        if coordinates:
            found[coordinates[:3]] = (*coordinates, pom)
    return sorted(found.values())


def stub_path(root, group, artifact, version):
    """The directory of one stub under `root`, or None when the coordinates (or a symlink the build left in `root`) would
    put it anywhere but under `root` (MS07-03: `pom_coordinates` already refuses such coordinates; this checks the result).
    A group with an empty segment has no stub either (MS-07-F1 review R1: it is the real group's directory)."""
    if '' in group.split('.'):
        return None
    path = os.path.join(root, *group.split('.'), artifact, version)
    real_root = os.path.realpath(root)
    if os.path.realpath(path).startswith(real_root + os.sep):
        return path
    return None


def registry_serves(mirror_url, credential, group, artifact, version, timeout, method='HEAD', cafile=None):
    """Does the registry serve this coordinate? 'served' (200), 'absent' (404 or 410), HEAD_ABSENT or 'unknown' (anything
    else: a timeout, a refused or reset connection, a TLS error, a 3xx, 401, 403, 5xx). One HEAD for the coordinate's pom (a
    SNAPSHOT's version metadata), and one GET when the registry does not do HEAD (405, 501).

    A HEAD that answers 404 is HEAD_ABSENT, not 'absent' (MS-07-F1-F, R4): some proxies answer a HEAD with 404 for an artifact
    they serve, so the caller confirms it with `method='GET'`, which sends one GET and nothing else; its 404 (or 410) is
    'absent'. The GET reads the status line and the headers and is closed at once: no body is read.

    MS-07-F1. The request goes to the registry's own address and nowhere else, over the TLS the profile asked for (https;
    http only for the loopback address of the tests), with no proxy and no redirect followed: a credential never goes to a
    second address. The answer is read for its status line only. Nothing of it (body, header, error text) is returned,
    logged or written to resolve.json.

    `timeout` bounds the whole answer (name lookup, connect, both requests, every header line), not one socket operation
    (MS-07-F1 review R3): the requests run in a worker thread, and one still running when the time is up is 'unknown' and
    its socket is shut. A coordinate with an empty path segment (a group spelled `a..b` or `a.`) is never asked about: the
    registry would read a different path than Maven reads from the same local directory (review R1).

    `cafile` (REG-CA-01): the sandbox's own bundle (the system's CA file and the registry CA's certificates) for a registry
    signed by the organisation's authority; without it the system's certificates alone are trusted, as before."""
    assert method in ('HEAD', 'GET'), method
    segments = [*group.split('.'), artifact, version]
    if '' in segments:
        return 'unknown'
    parts = urlsplit(mirror_url)
    name = 'maven-metadata.xml' if version.endswith('-SNAPSHOT') else f'{artifact}-{version}.pom'
    path = '/'.join([parts.path.rstrip('/'), *segments, name])
    headers = {'User-Agent': 'secops-resolve-deps', 'Accept': '*/*', 'Connection': 'close'}
    if credential is not None:
        headers.update(credential.request_headers())
    outcome = {'status': None, 'failed': False, 'connection': None, 'first': None}

    def ask():
        for index, verb in enumerate(('GET',) if method == 'GET' else ('HEAD', 'GET')):
            try:
                if parts.scheme == 'https':
                    connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout,
                                                             context=ssl.create_default_context(cafile=cafile))
                else:
                    connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
                outcome['connection'] = connection
                try:
                    connection.request(verb, path, headers=headers)
                    outcome['status'] = connection.getresponse().status
                finally:
                    connection.close()
            except (OSError, http.client.HTTPException, ValueError):
                outcome['failed'] = True
                return
            if index == 0:
                outcome['first'] = outcome['status']
            if outcome['status'] not in (405, 501):
                return

    worker = threading.Thread(target=ask, name='stub-probe', daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        sock = getattr(outcome['connection'], 'sock', None)
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        return 'unknown'
    if outcome['failed']:
        return 'unknown'
    status = outcome['status']
    if status == 200:
        return 'served'
    if method == 'HEAD' and status == 404 and outcome['first'] == 404:
        return HEAD_ABSENT
    if status in (404, 410):
        return 'absent'
    return 'unknown'


def plan_sibling_stubs(local_repository, source, stubs, probe, limit=MAX_STUB_PROBES, confirm=None):
    """(stubs to write, notes) for the source tree's modules, after asking the registry about each (MS-07-F1).

    A stub is an empty jar under a coordinate, and Maven prefers what is in the local repository to what the registry has,
    so a repository that declares one of its own modules under a real library's coordinates (`log4j-core:2.14.1`) would
    keep the real jar out of the scan and the scan would read as clean. Per stub, in order:
      1. `stub_path` first (MS07-03): a coordinate that would leave the local repository is skipped without a request.
      2. at most `limit` requests are sent, one for a coordinate, a second for one whose HEAD said 404 (see 3); a stub the
         requests no longer reach is not written (`stub_probe_limit`).
      3. `probe(group, artifact, version)` says 'served': no stub (`shadowed_by_registry`), the real artifact resolves
         and is scanned; 'absent': the stub is written as before; HEAD_ABSENT (the HEAD said 404, which a proxy also says
         for what it serves, MS-07-F1-F R4): `confirm(group, artifact, version)` sends one GET, which counts against `limit`
         and the same time, and its answer is read like `probe`'s; without a request left for it, or without a `confirm`
         that can be called, the 404 is not confirmed: the former writes no stub (`stub_probe_limit`), the latter reads
         HEAD_ABSENT as 'absent'. PROBE_BUDGET_SPENT (the time for the requests ran out, not a request): no stub
         (`stub_probe_limit`), like one beyond `limit`; anything else: the stub is written as before (`stub_probe_failed`),
         so a registry that does not answer does not break scans that work today.
    A note is {'path': the module's directory, relative to the source, 'coordinate', 'code'}; the code is one of
    STUB_NOTE_CODES and the application shows a fixed sentence for it."""
    write, notes, asked = [], [], 0
    for stub in stubs:
        group, artifact, version, _, pom = stub
        if stub_path(local_repository, group, artifact, version) is None:
            continue
        note = {'path': record_path(os.path.relpath(os.path.dirname(pom), source) or '.'),
                'coordinate': f'{group}:{artifact}:{version}'[:MAX_COORDINATE_CHARS]}
        if asked >= limit:
            notes.append({**note, 'code': 'stub_probe_limit'})
            continue
        asked += 1
        answer = probe(group, artifact, version)
        if answer == HEAD_ABSENT:
            if confirm is None:
                answer = 'absent'
            elif asked >= limit:
                notes.append({**note, 'code': 'stub_probe_limit'})
                continue
            else:
                asked += 1
                answer = confirm(group, artifact, version)
        if answer == 'served':
            notes.append({**note, 'code': 'shadowed_by_registry'})
            continue
        if answer == PROBE_BUDGET_SPENT:
            notes.append({**note, 'code': 'stub_probe_limit'})
            continue
        write.append(stub)
        if answer != 'absent':
            notes.append({**note, 'code': 'stub_probe_failed'})
    # What the file may carry is bounded; the notes that matter most (a shadowed coordinate, a stub left out) go first.
    notes.sort(key=lambda n: (STUB_NOTE_CODES.index(n['code']), n['coordinate'], n['path']))
    return write, notes[:MAX_STUB_NOTES]


def install_sibling_stubs(local_repository, stubs):
    """Put each module of the source tree into the run's own local repository as its real pom and an empty jar. Maven
    resolves a dependency between two modules of one repository from the reactor, and the reactor has nothing to give
    for a module that was never built (no lifecycle phase runs here), so without this a module that depends on a
    sibling fails whole, its third-party dependencies with it. The sibling's own dependencies still come from its pom, and
    from the registry. The empty jars are removed from the output afterwards (`remove_sibling_stubs`)."""
    for group, artifact, version, packaging, pom in stubs:
        directory = stub_path(local_repository, group, artifact, version)
        if directory is None:
            continue
        os.makedirs(directory, exist_ok=True)
        shutil.copyfile(pom, os.path.join(directory, f'{artifact}-{version}.pom'))
        if packaging != 'pom':
            with zipfile.ZipFile(os.path.join(directory, f'{artifact}-{version}.jar'), 'w') as archive:
                archive.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')


def remove_sibling_stubs(deps_directory, stubs):
    """Take the stubs back out of a module's output, with the metadata file Maven wrote next to them and any directory that
    is left empty."""
    for group, artifact, version, _, _ in stubs:
        directory = stub_path(deps_directory, group, artifact, version)
        if directory is None:
            continue
        shutil.rmtree(directory, ignore_errors=True)
        try:
            os.unlink(os.path.join(os.path.dirname(directory), 'maven-metadata-local.xml'))
        except OSError:
            pass
        parent = os.path.dirname(directory)
        while os.path.abspath(parent) != os.path.abspath(deps_directory):
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)


def has_maven_config(source, module_path):
    """True when a `.mvn` directory sits in the module's directory or one above it, up to the source root."""
    path = module_path
    while True:
        if os.path.isdir(os.path.join(source, path, '.mvn')):
            return True
        if path in ('.', ''):
            return False
        path = posixpath.dirname(path) or '.'


def wrapper_versions(source, modules):
    """{tool: version} the repository's own wrapper asks for. Read as text, only logged and recorded: the wrapper never runs."""
    found = {}
    for tool, path, relative in (('gradle', 'gradle/wrapper/gradle-wrapper.properties', 'gradle'),
                                 ('maven', '.mvn/wrapper/maven-wrapper.properties', 'maven')):
        for module_tool, module_path in modules:
            if module_tool != relative or tool in found:
                continue
            try:
                with open(os.path.join(source, module_path, path), encoding='utf-8', errors='replace') as handle:
                    text = handle.read(64 * 1024)
            except OSError:
                continue
            match = re.search(r'(?m)^\s*distributionUrl\s*[=:]\s*(.+)$', text)
            version = _WRAPPER_VERSION.search(match.group(1)) if match else None
            if version:
                found[tool] = version.group(1)
    return found


# ---------------------------------------------------------------------------------------------------------------------
# Running a tool

class Run:
    def __init__(self, code, timed_out, foreign, detail, log_path):
        self.code, self.timed_out, self.foreign, self.detail, self.log_path = code, timed_out, foreign, detail, log_path


def clean_environment(args, build_dir, sandbox_dir, java_home, trust_store=None):
    """The child's whole environment, built from nothing: no JAVA_TOOL_OPTIONS, MAVEN_OPTS, MAVEN_ARGS, GRADLE_OPTS,
    HTTP(S)_PROXY or ALL_PROXY of the pod reaches a build tool, and no credential is in it. `trust_store` (REG-CA-01) is the
    truststore Maven is pointed at; without it MAVEN_OPTS is the memory option alone."""
    basedir = os.path.join(sandbox_dir, 'basedir')
    env = {'PATH': os.environ.get('PATH') or '/usr/bin:/bin', 'HOME': sandbox_dir, 'LANG': 'C.UTF-8',
           'JAVA_HOME': java_home,
           'MAVEN_OPTS': JVM_MEMORY_OPTION if not trust_store else f'{JVM_MEMORY_OPTION} {truststore_options(trust_store)}',
           # Maven 3.9's mvn script reads $MAVEN_BASEDIR (not MAVEN_PROJECTBASEDIR, which it overwrites) as the directory
           # it looks for `.mvn/` in, and passes it on as maven.multiModuleProjectDirectory.
           'MAVEN_BASEDIR': basedir, 'MAVEN_PROJECTBASEDIR': basedir,
           'GRADLE_USER_HOME': os.path.join(build_dir, 'gradle-home')}
    return {k: v for k, v in env.items() if v}


#: The first three entries of _REDACTIONS: escape sequences and control characters.
_CONTROL_REDACTIONS = _REDACTIONS[:3]


def strip_control(text):
    for pattern, replacement in _CONTROL_REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def scrubber(credential, more=()):
    """`more`: further credentials (the NuGet profiles'), scrubbed the same way."""
    variants = credential.variants() if credential else []
    for other in more:
        variants += [v for v in other.variants() if v not in variants]
        variants += [v for v in (xml_attribute(other.secret), xml_attribute(other.username or '')) if v and v not in variants]
    variants.sort(key=len, reverse=True)

    def scrub(line):
        # Control characters and escape sequences go first: the credential with one inside it (`tok-AB<ESC>[0mCD...`) does
        # not contain the credential until they are gone, and `redact` would remove them after the variants were looked for
        # (MS07-02). The credential itself holds none (read_credential_file refuses it).
        line = strip_control(line)
        for variant in variants:
            line = line.replace(variant, '[REDACTED]')
        return redact(line)
    return scrub


def foreign_hosts_in(line, allowed):
    hosts = []
    for match in _URL_HOST.finditer(line):
        host = match.group(1).strip('[]').lower().rstrip('.')
        if host not in allowed and host not in DOCUMENTATION_HOSTS:
            hosts.append(host)
    return hosts


def error_line(lines):
    """The line that says why a tool failed, from its own (already redacted) output: Maven's first [ERROR] line, Gradle's
    first line after `What went wrong`, else the last line."""
    for i, line in enumerate(lines):
        if line.startswith('* What went wrong'):
            for follower in lines[i + 1:i + 6]:
                if follower.strip():
                    return follower.strip()
    for line in lines:
        if line.startswith('[ERROR]') and len(line.strip()) > len('[ERROR]'):
            return line[len('[ERROR]'):].strip()
    return lines[-1].strip() if lines else ''


def run_tool(argv, env, cwd, log_path, deadline, scrub, allowed_hosts, on_line=None):
    """Run one command in its own process group, its output (stdout and stderr) going line by line, scrubbed, to this
    container's stderr and to `log_path`. Killed with its whole group when `deadline` (a monotonic time) passes.
    `on_line(line)` sees every scrubbed line (the dotnet tool reads its error lines from it)."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return Run(None, True, [], '', log_path)
    try:
        process = subprocess.Popen(argv, env=env, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, start_new_session=True, text=True, errors='replace')
    except OSError:
        return Run(None, False, [], '', log_path)
    expired = threading.Event()

    def kill():
        expired.set()
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            pass
    timer = threading.Timer(remaining, kill)
    timer.start()
    foreign, tail, state = [], [], {'written': 0, 'stop': False}

    def read_output():
        with open(log_path, 'a', encoding='utf-8') as log:
            for raw in process.stdout:
                if state['stop']:
                    return
                line = scrub(raw.rstrip('\n'))
                print(line, file=sys.stderr, flush=True)
                if state['written'] < MAX_LOG_BYTES:
                    state['written'] += log.write(line + '\n')
                tail.append(line)
                del tail[:-200]
                if on_line is not None:
                    on_line(line)
                for host in foreign_hosts_in(line, allowed_hosts):
                    if host not in foreign and len(foreign) < MAX_FOREIGN_HOSTS:
                        foreign.append(host)
    # The output is read on a thread of its own: a descendant of the build that left the process group (setsid) keeps the
    # pipe open after the tool is dead, and a loop over the pipe would then outlive the run's own deadline (MS07-04).
    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    try:
        code = process.wait()
        reader.join(OUTPUT_DRAIN_SECONDS)
    finally:
        timer.cancel()
        state['stop'] = True
        try:
            os.killpg(process.pid, signal.SIGKILL)  # a daemon the build left behind
        except OSError:
            pass
    if not reader.is_alive():
        process.stdout.close()
    else:
        print('resolve-deps: the build left a process holding its output; the output is no longer read', file=sys.stderr,
              flush=True)
    return Run(code, expired.is_set(), list(foreign), error_line(list(tail)), log_path)


def probe_version(argv, env, pattern, scrub):
    try:
        done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors='replace',
                              timeout=VERSION_PROBE_SECONDS, start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return None
    match = pattern.search(done.stdout + '\n' + done.stderr)
    return scrub(match.group(1)) if match else None


# ---------------------------------------------------------------------------------------------------------------------
# resolve.json

def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def record_path(path):
    """A module's path as resolve.json may carry it: the readers refuse (and then do not start Dependency-Check for) an
    empty path, one over 512 characters, a control character, a backslash or text that is not valid UTF-8. A path the
    repository made unrepresentable is written with `?` in place of each such character and cut; the module is refused
    (`invalid_path`) by the caller, so the file stays readable and the module still counts as not resolved."""
    cleaned = ''.join('?' if (ord(c) < 32 or ord(c) == 127 or c == '\\' or 0xD800 <= ord(c) <= 0xDFFF) else c
                      for c in path)[:MAX_PATH_CHARS]
    return cleaned or '?'


def path_representable(path):
    return bool(path) and record_path(path) == path


def module_record(path, tool, status, reason=None, artifacts=0, duration=0.0, foreign=(), hooks=None, frameworks=None):
    """A module of resolve.json. A `dotnet` module also has `restore_hooks` and `target_frameworks` (MS-07N, plan section
    5); a Maven or Gradle module has neither, so its record is what it always was."""
    assert status in STATUSES and tool in MODULE_TOOLS and path_representable(path), (path, tool, status)
    record = {'path': path, 'tool': tool, 'status': status, 'artifacts': artifacts, 'duration_s': round(duration, 1),
              'reason': reason, 'foreign_hosts': [h[:MAX_HOST_CHARS] for h in list(foreign)[:MAX_FOREIGN_HOSTS]]}
    if tool == 'dotnet':
        record['restore_hooks'] = list(hooks or [])
        record['target_frameworks'] = list(frameworks or [])
    return record


def reason_text(code, detail=''):
    assert code in REASONS, code
    detail = ' '.join(detail.split())[:REASON_DETAIL_CHARS]
    return f'{code}: {detail}' if detail else code


def write_meta(path, document):
    """Write resolve.json in one step. A document over MAX_RESULT_BYTES (the runner reads at most 1 MiB and refuses a larger
    file whole) is replaced by a refusal of the whole workspace with the same host and versions, never cut."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    text = json.dumps(document, indent=1, sort_keys=False) + '\n'
    if len(text.encode('utf-8')) > MAX_RESULT_BYTES:
        dropped = ('stub_notes', 'sdk', 'nuget_sources', 'restore_roots', 'removed_response_files',
                   'removed_nuget_configs')
        document = {**{k: v for k, v in document.items() if k not in dropped}, 'status': 'refused',
                    'reason': reason_text('result_too_large'), 'modules': [], 'wrapper_versions': {}}
        text = json.dumps(document, indent=1, sort_keys=False) + '\n'
    temporary = path + '.tmp'
    with open(temporary, 'w', encoding='utf-8') as handle:
        handle.write(text)
    os.replace(temporary, path)


def meta_document(started, mirror_host, profile, versions, modules, wrappers, refusal=None, stub_notes=(), extra=None):
    """resolve.json. `refusal` is a text `<code>[: <detail>]` when the whole workspace was refused: the document then has
    top-level `status: "refused"` and `reason`, and `modules` is empty (the readers treat a refused document that lists
    modules as a schema error). Otherwise there is no top-level `status`."""
    document = {'schema': SCHEMA}
    if refusal is not None:
        document.update({'status': 'refused', 'reason': refusal})
        modules = []
    document.update({'tool_versions': versions, 'mirror_host': mirror_host, 'registry_profile': profile,
                     'modules': modules, 'started_at': started, 'finished_at': now(), 'wrapper_versions': wrappers})
    if stub_notes and refusal is None:
        # MS-07-F1: only a run that had something to say carries the key, so a file without it reads as "nothing to say".
        document['stub_notes'] = list(stub_notes)
    if extra and refusal is None:
        # MS-07N: a run with the dotnet tool adds sdk, nuget_sources, restore_roots, removed_response_files and
        # removed_nuget_configs (plan section 5); a Maven or Gradle run has none of them.
        document.update(extra)
    return document


def count_jars(directory):
    total = 0
    for _, _, files in os.walk(directory):
        total += sum(1 for name in files if name.endswith('.jar'))
    return total


# ---------------------------------------------------------------------------------------------------------------------
# .NET (MS-07N, plan internal plan MS-07N): `dotnet restore` with a lock file, never a build.
#
# A module is a project file (.csproj, .fsproj, .vbproj); a solution (.sln, .slnx) is a restore root, not a module. The
# first pass restores each solution in the scope, the second each project no solution gave a lock file. A project is
# `resolved` when its restore ended with exit code 0 (or, inside a solution whose restore failed, wrote its lock file and
# named no error of its own), its packages.lock.json exists and could be read. The lock file is copied to
# /build/deps/<project directory>/ (`_root` for the source root; `<directory>/<project file>/` when two projects share a
# directory), where Trivy reads it.
#
# What the sandbox does before `dotnet` starts (plan section 2): it removes every Directory.Build.rsp and MSBuild.rsp of
# the copy (V3) and passes -noAutoResponse as well; reads every NuGet.Config of the copy as data and removes it (V7, V8,
# section 3.2); writes the one NuGet.Config the restore uses, from the profiles; drops a global.json `sdk` section the
# image cannot satisfy, and always its `paths` (V5); and lists, per project, the targets hooked to the restore (V1, V6;
# decision K1 (a): they run, inside the sandbox, and are listed). The environment is built from nothing (V4, V9, V12).

DOTNET_PROJECT_SUFFIXES = ('.csproj', '.fsproj', '.vbproj')
DOTNET_SOLUTION_SUFFIXES = ('.sln', '.slnx')
#: Plan section 2, V9 (organizer decision): at most this many projects are restored; the rest are written down as refused.
MAX_DOTNET_PROJECTS = 500
MAX_DOTNET_SOLUTIONS = 50
MAX_NUGET_CONFIGS = 50
MAX_NUGET_CONFIG_ENTRIES = 2000
MAX_NUGET_PROFILES = 50
MAX_NUGET_SOURCE_RECORDS = 50
MAX_GLOBAL_JSON = 20
MAX_REMOVED_RECORDS = 100
MAX_RESTORE_HOOKS_PER_MODULE = 10
MAX_RESTORE_HOOKS_TOTAL = 1000
MAX_MSBUILD_FILES = 2000
MAX_IMPORT_DEPTH = 5
MAX_TARGET_FRAMEWORKS = 20
MAX_DOTNET_ERROR_LINES = 5000
MAX_HOOK_TEXT = 120
SOLUTION_READ_LIMIT = 4 * 1024 * 1024
LOCK_FILE_READ_LIMIT = 16 * 1024 * 1024
GLOBAL_JSON_READ_LIMIT = 64 * 1024
NUGET_PUBLIC_URL = 'https://api.nuget.org/v3/index.json'
NUGET_PUBLIC_HOSTS = frozenset({'api.nuget.org', 'www.nuget.org', 'nuget.org'})
NUGET_PUBLIC_KEY = 'secops-nuget-org'
#: Hosts in the SDK's and NuGet's own messages ("see https://aka.ms/..."): not a request, not a foreign host.
DOTNET_DOCUMENTATION_HOSTS = frozenset({'aka.ms', 'go.microsoft.com', 'learn.microsoft.com', 'docs.microsoft.com',
                                        'dotnet.microsoft.com', 'dot.net', 'docs.nuget.org', 'schemas.microsoft.com'})
DOTNET_SKIP_DIRECTORIES = frozenset({'.git', '.hg', '.svn', 'node_modules', 'bin', 'obj', '.vs', '.idea'})
RESPONSE_FILE_NAMES = frozenset({'directory.build.rsp', 'msbuild.rsp'})
#: MSBuild and NuGet look for these in every directory above a project; above /build/src they are ours and must not exist.
BUILD_FILES_ABOVE_SOURCE = frozenset({'directory.build.props', 'directory.build.targets', 'directory.build.rsp',
                                      'msbuild.rsp', 'nuget.config', 'global.json', 'directory.packages.props',
                                      'directory.solution.props', 'directory.solution.targets'})
#: Decision K1 (a): restore-hooked targets run inside the sandbox and are listed. (b), refusing such a project
#: (`restore_hooks_refused`), would be this constant; it is not implemented while K1 is (a).
DOTNET_REFUSE_RESTORE_HOOKS = False
LOCK_FILE_NAME = 'packages.lock.json'
#: Written as `packages.<project>.lock.json` for each project of a directory that holds more than one, before the restore:
#: NuGet then writes that file instead of the shared packages.lock.json (an out-of-date lock file is rewritten outside
#: locked mode). Checked in the image at acceptance (07N-5).
EMPTY_LOCK_FILE = '{\n  "version": 1,\n  "dependencies": {}\n}\n'
#: DOTNET_GCHeapHardLimitPercent is read as hexadecimal: 0x46 is 70 %, the share the JVMs get (JVM_MEMORY_OPTION).
DOTNET_GC_HEAP_LIMIT_PERCENT = '0x46'
#: The MSBuild properties every restore passes (plan sections 2 and 5). A global property overrides what a project file
#: sets, so a repository cannot turn these back on: no ignored failing source (V8), no interactive credential prompt
#: (V4), no audit request or audit warning (a TreatWarningsAsErrors repository would fail on one), no HTTP cache (V9;
#: `RestoreNoHttpCache` is what SDK 10's --no-http-cache forwards, and SDK 8's CLI has no such flag, so the property is
#: the one spelling all three SDKs read), the packages in /build, no locked mode, and no `RestoreSources` of the
#: repository's own: empty, NuGet takes the sources from the generated NuGet.Config. `RestoreAdditionalProjectSources`
#: and the fallback folders are left alone, because the SDK itself adds its library-packs folder through them; a
#: repository that sets one is listed (`restore_source_property`), its address has no credential (NuGet sends one only
#: to the source of that name) and the pod's network reaches only the profiles' hosts. Static graph evaluation stays off.
DOTNET_RESTORE_PROPERTIES = (
    'RestorePackagesWithLockFile=true', 'RestoreUseStaticGraphEvaluation=false', 'RestoreNoHttpCache=true',
    'RestoreIgnoreFailedSources=false', 'NuGetInteractive=false', 'NuGetAudit=false', 'RestoreLockedMode=false',
    'RestoreSources=',
)
#: Properties a project file can use to change where packages come from or go: listed as `restore_source_property`.
RESTORE_SOURCE_PROPERTIES = frozenset({'restoresources', 'restoreadditionalprojectsources', 'restorefallbackfolders',
                                       'restoreadditionalprojectfallbackfolders', 'restoreconfigfile',
                                       'restorepackagespath', 'restoreignorefailedsources', 'nugetlockfilepath'})
#: NuGet error codes and the reason they give a project (plan section 5). Any other error is `exit_code`.
DOTNET_ERROR_REASONS = {
    'NU1301': 'source_unreachable', 'NU1100': 'package_not_found', 'NU1101': 'package_not_found',
    'NU1102': 'package_not_found', 'NU1103': 'package_not_found', 'NETSDK1045': 'sdk_incompatible',
    'MSB4236': 'msbuild_sdk_unresolved', 'MSB4276': 'msbuild_sdk_unresolved', 'NETSDK1147': 'workload_missing',
}
_DOTNET_ERROR = re.compile(r'\berror\s+(NU\d{4}|NETSDK\d{4}|MSB\d{4})\b', re.I)
_DOTNET_SDK_MISSING = re.compile(r'compatible \.NET SDK was not found|Requested SDK version', re.I)
_SLN_PROJECT = re.compile(r'^\s*Project\("\{[^}]*\}"\)\s*=\s*"[^"]*"\s*,\s*"([^"]+)"', re.M)
_SDK_VERSION = re.compile(r'^(\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,40})\s+\[', re.M)
_PROFILE_ID = re.compile(r'^[0-9]{1,12}$')
_MAPPING_PATTERN = re.compile(r'^[A-Za-z0-9_.*-]{1,200}$')
#: The targets of the restore graph: a target hooked to one of these (BeforeTargets/AfterTargets), one that redefines one,
#: or a `<Name>DependsOn` property of one, runs during `dotnet restore` (plan V1). Compared lower case, by prefix.
RESTORE_TARGET_PREFIXES = ('restore', '_generaterestore', '_generateprojectrestore', '_generatedotnetclitoolreference',
                           'collectpackage', 'collectcentralpackage', 'collectframeworkreference', 'collectnugetaudit',
                           '_getrestore', '_loadrestoregraphentrypoints', 'generaterestoregraphfile',
                           '_isprojectrestoresupported', '_restoregraph', '_collectrestore', '_getprojectjsonpath',
                           '_getrestoreprojectstyle', '_filterrestoregraphprojectinputitems')


def xml_attribute(value):
    """Text for an XML attribute in double quotes."""
    return xml_escape(value, {'"': '&quot;', '\n': '&#10;', '\r': '&#13;', '\t': '&#9;'})


def is_restore_target(name):
    lowered = (name or '').strip().lower()
    return bool(lowered) and lowered.startswith(RESTORE_TARGET_PREFIXES)


def read_regular_file(path, limit):
    """The bytes of `path` when it is a regular file (a symlink is not followed) of at most `limit` bytes, else None."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            return None
        chunks, size = [], 0
        while size <= limit:
            chunk = os.read(descriptor, limit + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    data = b''.join(chunks)
    return None if len(data) > limit else data


def parse_xml(path, start, end=None, limit=POM_READ_LIMIT):
    """Read an XML file with the standard library's event parser: a document type declaration (and so any DTD or
    entity) is refused, nothing is ever fetched, the file is at most `limit` bytes and not a symlink. True when read."""
    def refuse(*_):
        raise expat.ExpatError('a document type or entity declaration')
    raw = read_regular_file(path, limit)
    if raw is None:
        return False
    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    if end is not None:
        parser.EndElementHandler = end
    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(raw, True)
    except expat.ExpatError:
        return False
    return True


class NugetProfile:
    """A registry profile the arguments name: its id, V3 address, host, path prefix and credential (None: auth `none`)."""

    def __init__(self, profile_id, url, credential):
        self.id, self.url, self.credential = profile_id, url, credential
        parts = urlsplit(url)
        self.host = parts.hostname.lower()
        self.port = parts.port or (443 if parts.scheme == 'https' else 80)
        path = parts.path.rstrip('/')
        if path.lower().endswith('/index.json'):
            path = path[:-len('/index.json')]
        self.prefix = path.rstrip('/').lower()

    @property
    def key(self):
        return f'secops-nuget-{self.id}'


def parse_nuget_profile(value, args):
    """`<id>=<url>` of --nuget-source or --nuget-mirror, as a NugetProfile, or a Refusal. The credential is read here."""
    profile_id, separator, url = (value or '').partition('=')
    if not separator or not _PROFILE_ID.match(profile_id):
        raise Refusal('invalid_arguments', 'a --nuget-source or --nuget-mirror value is not <profile id>=<url>')
    url = validate_mirror(url, args.allow_loopback_http)
    credential = None
    directory = args.credential_dir
    secret_name, user_name = f'nuget-{profile_id}-secret', f'nuget-{profile_id}-username'
    if bool(directory) and os.path.lexists(os.path.join(directory, secret_name)):
        # Plan section 3.1 and the 07N-2 contract: a profile with `nuget-<id>-secret` is `basic` (the application writes
        # `nuget-<id>-username` with it, and its absence is refused); one without is `none`.
        username = read_credential_file(directory, user_name)
        if ':' in username:
            raise Refusal('credential_invalid', f'`{user_name}` has a colon, which Basic authentication cannot carry')
        credential = Credential('basic', None, username, read_credential_file(directory, secret_name))
    return NugetProfile(profile_id, url, credential)


def strip_json_comments(text):
    """global.json may hold // and /* */ comments (the .NET host accepts them); JSON does not."""
    out, i, quoted = [], 0, False
    while i < len(text):
        char = text[i]
        if quoted:
            out.append(char)
            if char == '\\' and i + 1 < len(text):
                out.append(text[i + 1])
                i += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
            out.append(char)
        elif text.startswith('//', i):
            end = text.find('\n', i)
            i = len(text) if end < 0 else end
            continue
        elif text.startswith('/*', i):
            end = text.find('*/', i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        else:
            out.append(char)
        i += 1
    return ''.join(out)


def read_nuget_config(path):
    """What a NuGet.Config says about sources, as data (plan section 3.2): {'sources': ops, 'disabled': ops, 'mapping':
    ops}, each op a tuple ('clear',), ('add', key, value), ('remove', key), ('set', key, bool) or ('map', key, pattern).
    None when the file cannot be read or holds more than MAX_NUGET_CONFIG_ENTRIES entries (the caller fails closed)."""
    found = {'sources': [], 'disabled': [], 'mapping': []}
    stack, state = [], {'mapping_key': None, 'entries': 0}

    def start(name, attributes):
        stack.append(name)
        where = tuple(stack)
        key, value = attributes.get('key'), attributes.get('value')
        state['entries'] += 1
        if state['entries'] > MAX_NUGET_CONFIG_ENTRIES:
            raise expat.ExpatError('too many entries')
        if where == ('configuration', 'packageSources', 'clear'):
            found['sources'].append(('clear',))
        elif where == ('configuration', 'packageSources', 'add') and key is not None and value is not None:
            found['sources'].append(('add', key, value))
        elif where == ('configuration', 'packageSources', 'remove') and key is not None:
            found['sources'].append(('remove', key))
        elif where == ('configuration', 'disabledPackageSources', 'clear'):
            found['disabled'].append(('clear',))
        elif where == ('configuration', 'disabledPackageSources', 'add') and key is not None:
            found['disabled'].append(('set', key, (value or '').strip().lower() == 'true'))
        elif where == ('configuration', 'packageSourceMapping', 'clear'):
            found['mapping'].append(('clear',))
        elif where == ('configuration', 'packageSourceMapping', 'packageSource'):
            state['mapping_key'] = key
        elif (where == ('configuration', 'packageSourceMapping', 'packageSource', 'package')
              and state['mapping_key'] is not None and attributes.get('pattern') is not None):
            found['mapping'].append(('map', state['mapping_key'], attributes['pattern']))

    def end(name):
        if tuple(stack) == ('configuration', 'packageSourceMapping', 'packageSource'):
            state['mapping_key'] = None
        stack.pop()
    return found if parse_xml(path, start, end) else None


def effective_nuget(chain):
    """(active sources {key: value}, disabled sources {key: value}, mapping {key: [patterns]}) for a directory, from its
    configs, farthest first, as NuGet merges them. The start is NuGet's own user-level default: nuget.org."""
    sources, disabled, mapping = {'nuget.org': NUGET_PUBLIC_URL}, {}, {}
    for config in chain:
        for op in config['sources']:
            if op[0] == 'clear':
                sources = {}
            elif op[0] == 'add':
                sources[op[1].lower()] = op[2]
            else:
                sources.pop(op[1].lower(), None)
        for op in config['disabled']:
            if op[0] == 'clear':
                disabled = {}
            else:
                disabled[op[1].lower()] = op[2]
        for op in config['mapping']:
            if op[0] == 'clear':
                mapping = {}
            else:
                mapping.setdefault(op[1].lower(), []).append(op[2])
    active = {k: v for k, v in sources.items() if not disabled.get(k)}
    off = {k: v for k, v in sources.items() if disabled.get(k)}
    return active, off, mapping


class SourceMatch:
    """What one repository source becomes: `kind` 'profile' (a registry profile), 'public' (nuget.org), 'local' (a folder
    inside the copy) or 'unknown'; `key` and `value` are its entry in the generated NuGet.Config."""

    def __init__(self, kind, host=None, profile=None, key=None, value=None, path=None):
        self.kind, self.host, self.profile, self.key, self.value, self.path = kind, host, profile, key, value, path

    def record(self, status=None):
        status = status or ('unknown' if self.kind == 'unknown' else 'mapped')
        profile_id = {'profile': int(self.profile.id) if self.profile else None, 'public': 'public',
                      }.get(self.kind)              # a local folder: null, like an unknown one, but `mapped`
        entry = {'host': (self.host or None) and self.host[:MAX_HOST_CHARS], 'profile_id': profile_id, 'status': status}
        if self.path is not None:
            entry['path'] = record_path(self.path)[:200]
        return entry

    @property
    def label(self):
        return self.host or (f'local path {self.path}' if self.path else 'a source that is not a URL')


def solution_projects(source, solution):
    """The project files a solution names, relative to the source: existing regular files inside it."""
    absolute = os.path.join(source, solution)
    found = []
    if solution.lower().endswith('.slnx'):
        def start(name, attributes):
            if name == 'Project' and attributes.get('Path'):
                found.append(attributes['Path'])
        if not parse_xml(absolute, start, limit=SOLUTION_READ_LIMIT):
            return None
    else:
        raw = read_regular_file(absolute, SOLUTION_READ_LIMIT)
        if raw is None:
            return None
        found = _SLN_PROJECT.findall(raw.decode('utf-8', errors='replace'))
    base = posixpath.dirname(solution)
    real_source = os.path.realpath(source)
    projects = []
    for entry in found:
        relative = posixpath.normpath(posixpath.join(base, entry.replace('\\', '/')))
        if relative.startswith('../') or relative == '..' or relative.startswith('/') \
                or not relative.lower().endswith(DOTNET_PROJECT_SUFFIXES):
            continue
        path = os.path.join(source, relative)
        real = os.path.realpath(path)
        if not real.startswith(real_source + os.sep) or not os.path.isfile(path) or os.path.islink(path):
            continue
        if relative not in projects:
            projects.append(relative)
    return projects


def discover_dotnet(source, scope_dir, skipped):
    """([project paths], [solution paths]) under one scope directory, relative to the source, sorted. A project below
    MAX_DEPTH is appended to `skipped` as ('dotnet', path, detail) and written down as refused (MS07-11 rule)."""
    projects, solutions = [], []
    base = os.path.join(source, scope_dir)
    for current, directories, files in os.walk(base, followlinks=False):
        relative = os.path.relpath(current, source)
        relative = '.' if relative == '.' else relative.replace(os.sep, '/')
        directories[:] = sorted(d for d in directories if d not in DOTNET_SKIP_DIRECTORIES)
        too_deep = relative.count('/') > MAX_DEPTH
        for name in sorted(files):
            lowered = name.lower()
            if not lowered.endswith(DOTNET_PROJECT_SUFFIXES + DOTNET_SOLUTION_SUFFIXES):
                continue
            path = name if relative == '.' else f'{relative}/{name}'
            if os.path.islink(os.path.join(current, name)):
                continue
            if lowered.endswith(DOTNET_SOLUTION_SUFFIXES):
                if not too_deep:
                    solutions.append(path)
            elif too_deep:
                skipped.append(('dotnet', path, f'deeper than {MAX_DEPTH} directories'))
            else:
                projects.append(path)
    return sorted(projects), sorted(solutions)


def cpu_limit():
    """The CPUs the container may use (cgroup v2 `cpu.max`), at least 1: MSBuild's -maxCpuCount (plan V9)."""
    count = os.cpu_count() or 1
    try:
        with open('/sys/fs/cgroup/cpu.max', encoding='ascii') as handle:
            quota, period = handle.read().split()[:2]
        if quota != 'max':
            count = min(count, max(1, -(-int(quota) // int(period))))
    except (OSError, ValueError):
        pass
    return max(1, count)


def read_lock_file(path):
    """(raw bytes, distinct package@version count, target frameworks) of a packages.lock.json, or None when it is missing,
    not a regular file, too large or not the lock file NuGet writes. `Project` entries (sibling projects) do not count."""
    raw = read_regular_file(path, LOCK_FILE_READ_LIMIT)
    if raw is None:
        return None
    try:
        document = json.loads(raw.decode('utf-8-sig'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not isinstance(document.get('dependencies'), dict):
        return None
    packages, frameworks = set(), []
    for framework, entries in document['dependencies'].items():
        if not isinstance(entries, dict):
            return None
        if len(frameworks) < MAX_TARGET_FRAMEWORKS:
            frameworks.append(record_path(str(framework))[:100])
        for name, entry in entries.items():
            if isinstance(entry, dict) and entry.get('type') != 'Project' and isinstance(entry.get('resolved'), str):
                packages.add((name.lower(), entry['resolved']))
    return raw, len(packages), sorted(frameworks)


def lock_state(path):
    try:
        info = os.lstat(path)
    except OSError:
        return None
    return (info.st_mtime_ns, info.st_size, info.st_ino)


class DotnetRun:
    """The dotnet tool's part of one sandbox run. `sandbox` gives the directories, the deadline, the log scrubbing and the
    profiles; this class adds the NuGet configuration, the restores and the resolve.json keys of plan section 5."""

    def __init__(self, sandbox):
        self.sandbox = sandbox
        self.source = sandbox.source
        self.out = sandbox.out
        self.build_dir = sandbox.build_dir
        self.sandbox_dir = sandbox.sandbox_dir
        self.packages_dir = os.path.join(self.build_dir, 'nuget')
        self.config_path = os.path.join(self.sandbox_dir, 'nuget', 'NuGet.Config')
        self.user_config_path = os.path.join(self.sandbox_dir, '.nuget', 'NuGet', 'NuGet.Config')
        self.no_plugins = os.path.join(self.sandbox_dir, 'no-plugins')
        self.removed_response_files, self.removed_nuget_configs = [], []
        self.configs = {}                  # directory (relative, '.' for the root) -> [parsed config or None]
        self.effective_cache = {}
        self.sources = {}                  # (host, profile id, status, path) -> record
        self.overlay_sources = {}          # key -> value
        self.overlay_mapping = {}          # key -> [patterns]
        self.overlay_credentials = {}      # key -> Credential
        self.sdk = {'used': None, 'pinned': None, 'pin_honoured': True}
        self.pins = []
        self.restore_roots = []
        self.hook_cache = {}
        self.hooks_written = 0
        self.versions = None

    # -- environment ----------------------------------------------------------------------------------------------------
    def environment(self):
        """The child's whole environment, from nothing (plan V4, V9, V12): no proxy, no credential, no variable of the pod;
        HOME is the sandbox's own directory, the packages and NuGet's caches are in /build, plugins and credential
        providers point at an empty directory, and the SDK does nothing on first use."""
        sandbox_dir = self.sandbox_dir
        env = {
            'PATH': os.environ.get('PATH') or '/usr/bin:/bin', 'HOME': sandbox_dir, 'DOTNET_CLI_HOME': sandbox_dir,
            'LANG': 'C.UTF-8', 'DOTNET_ROOT': os.environ.get('DOTNET_ROOT', ''),
            'DOTNET_CLI_TELEMETRY_OPTOUT': '1', 'DOTNET_NOLOGO': '1', 'DOTNET_SKIP_FIRST_TIME_EXPERIENCE': '1',
            'DOTNET_GENERATE_ASPNET_CERTIFICATE': '0', 'DOTNET_ADD_GLOBAL_TOOLS_TO_PATH': '0',
            'DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE': '1', 'DOTNET_SKIP_WORKLOAD_INTEGRITY_CHECK': '1',
            'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT': '1', 'DOTNET_CLI_UI_LANGUAGE': 'en',
            'DOTNET_CLI_USE_MSBUILD_SERVER': '0', 'MSBUILDDISABLENODEREUSE': '1', 'MSBUILDTERMINALLOGGER': 'off',
            'MSBuildEnableWorkloadResolver': 'false', 'DOTNET_GCHeapHardLimitPercent': DOTNET_GC_HEAP_LIMIT_PERCENT,
            'NUGET_PACKAGES': self.packages_dir, 'NUGET_HTTP_CACHE_PATH': os.path.join(self.build_dir, 'nuget-http'),
            'NUGET_PLUGINS_CACHE_PATH': os.path.join(self.build_dir, 'nuget-plugins'),
            'NUGET_PLUGIN_PATHS': self.no_plugins, 'NUGET_NETCORE_PLUGIN_PATHS': self.no_plugins,
            'NUGET_CREDENTIALPROVIDERS_PATH': self.no_plugins, 'NUGET_CERT_REVOCATION_MODE': 'offline',
        }
        if self.sandbox.ca_bundle:
            # REG-CA-01: OpenSSL reads one file; this one holds the system's CAs and the registry CA's certificates.
            env['SSL_CERT_FILE'] = self.sandbox.ca_bundle
        return {k: v for k, v in env.items() if v}

    def binary(self):
        return self.sandbox.args.dotnet_bin

    def probe(self, argv, cwd):
        """(exit code or None, stdout) of a short `dotnet` command that evaluates no project (--version, --list-sdks)."""
        try:
            done = subprocess.run([self.binary(), *argv], env=self.environment(), cwd=cwd, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, errors='replace', timeout=VERSION_PROBE_SECONDS,
                                  start_new_session=True)
        except (OSError, subprocess.SubprocessError):
            return None, ''
        return done.returncode, done.stdout

    # -- preparation ----------------------------------------------------------------------------------------------------
    def check_above_source(self):
        """Plan V3: MSBuild and NuGet read Directory.Build.*, *.rsp, NuGet.Config and global.json from every directory
        above a project. Above the copy they are ours: one there is a broken image or volume, and the run stops."""
        current = os.path.dirname(os.path.realpath(self.source))
        while True:
            try:
                names = {name.lower() for name in os.listdir(current)}
            except OSError:
                names = set()
            found = names & BUILD_FILES_ABOVE_SOURCE
            if found:
                raise Refusal('internal_error', f'{sorted(found)[0]} sits above the source copy')
            parent = os.path.dirname(current)
            if parent == current:
                return
            current = parent

    def walk_copy(self):
        """(relative directory, file names) for every directory of the copy, .git and the like left out, not deeper than
        MAX_DEPTH + 2 (one level more than a project may sit, for the files next to it)."""
        for current, directories, files in os.walk(self.source, followlinks=False):
            relative = os.path.relpath(current, self.source)
            relative = '.' if relative == '.' else relative.replace(os.sep, '/')
            directories[:] = sorted(d for d in directories if d not in ('.git', '.hg', '.svn', 'node_modules'))
            if relative.count('/') > MAX_DEPTH + 2:
                directories[:] = []
            yield relative, files

    def prepare(self):
        """Everything before the first `dotnet restore` that reads or changes the copy (plan sections 2 and 3.2)."""
        self.check_above_source()
        configs_seen = 0
        for relative, files in self.walk_copy():
            for name in sorted(files):
                lowered = name.lower()
                path = os.path.join(self.source, relative, name)
                shown = name if relative == '.' else f'{relative}/{name}'
                if lowered in RESPONSE_FILE_NAMES:
                    # V3: a response file adds to MSBuild's command line (a source, IgnoreFailedSources, a target).
                    os.unlink(path)
                    if len(self.removed_response_files) < MAX_REMOVED_RECORDS:
                        self.removed_response_files.append(record_path(shown))
                elif lowered == 'nuget.config':
                    configs_seen += 1
                    parsed = read_nuget_config(path) if configs_seen <= MAX_NUGET_CONFIGS else None
                    self.configs.setdefault(relative, []).append(parsed)
                    os.unlink(path)
                    if len(self.removed_nuget_configs) < MAX_REMOVED_RECORDS:
                        self.removed_nuget_configs.append(record_path(shown))
        self.global_json()

    def global_json(self):
        """Plan V5 and decision K2: a global.json whose `sdk` section an SDK of the image satisfies stays as it is; one no SDK
        satisfies loses that section (its `msbuild-sdks` stays: the versions of the MSBuild SDKs), and the deviation is
        recorded. `sdk.paths` (SDK 10: more directories to look for an SDK in, which could be the repository's own) is
        always removed. The SDK is asked (`dotnet --version` in the file's directory), not imitated."""
        found = []
        for relative, files in self.walk_copy():
            if 'global.json' in files and len(found) < MAX_GLOBAL_JSON:
                found.append(relative)
        for relative in found:
            path = os.path.join(self.source, relative, 'global.json')
            raw = read_regular_file(path, GLOBAL_JSON_READ_LIMIT)
            document = None
            if raw is not None:
                try:
                    document = json.loads(strip_json_comments(raw.decode('utf-8-sig')))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    document = None
            sdk = document.get('sdk') if isinstance(document, dict) else None
            if document is not None and not isinstance(sdk, dict):
                continue                                      # no pin: the newest SDK of the image is used
            pin = {'path': record_path(relative), 'version': None, 'roll_forward': None, 'honoured': False,
                   'rewritten': False}
            if isinstance(sdk, dict):
                pin['version'] = str(sdk.get('version'))[:40] if sdk.get('version') is not None else None
                pin['roll_forward'] = str(sdk.get('rollForward'))[:40] if sdk.get('rollForward') is not None else None
                if 'paths' in sdk:
                    del sdk['paths']
                    self.rewrite_global_json(path, document)
                    pin['rewritten'] = True
            code, _ = self.probe(['--version'], os.path.join(self.source, relative))
            if code == 0:
                pin['honoured'] = True
            elif isinstance(sdk, dict):
                del document['sdk']
                self.rewrite_global_json(path, document)
                pin['rewritten'] = True
            self.pins.append(pin)
        if self.pins:
            self.sdk['pinned'] = self.pins[0]['version']
            self.sdk['pin_honoured'] = all(pin['honoured'] for pin in self.pins)

    @staticmethod
    def rewrite_global_json(path, document):
        os.unlink(path)
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(json.dumps(document, indent=2) + '\n')

    # -- sources ----------------------------------------------------------------------------------------------------------
    def match_source(self, value, config_directory):
        """What a repository source becomes (plan V8, decision K6). A URL is a profile's when its host and port are the
        profile's and its path starts with the profile's (its index.json left out), the longest such prefix winning;
        nuget.org's when --nuget-public allows it; in feed mode (--nuget-mirror) every URL is the mirror's. A folder
        inside the copy stays a folder. Anything else is unknown."""
        sandbox = self.sandbox
        value = (value or '').strip()
        if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*://', value):
            try:
                parts = urlsplit(value)
                host = (parts.hostname or '').lower().rstrip('.')
                port = parts.port or (443 if parts.scheme.lower() == 'https' else 80)
            except ValueError:
                return SourceMatch('unknown', host=None, path=value[:100])
            if parts.scheme.lower() not in ('http', 'https') or not host:
                return SourceMatch('unknown', host=host or None)
            if sandbox.nuget_mirror is not None:
                profile = sandbox.nuget_mirror
                return SourceMatch('profile', host=host, profile=profile, key=profile.key, value=profile.url)
            path = parts.path.rstrip('/').lower()
            best = None
            for profile in sandbox.nuget_profiles:
                if profile.host != host or (profile.port != port and parts.scheme.lower() == 'https'):
                    continue
                if profile.prefix and not (path == profile.prefix or path.startswith(profile.prefix + '/')):
                    continue
                if best is None or len(profile.prefix) > len(best.prefix):
                    best = profile
            if best is not None:
                return SourceMatch('profile', host=host, profile=best, key=best.key, value=best.url)
            if host in NUGET_PUBLIC_HOSTS and sandbox.nuget_public:
                return SourceMatch('public', host=host, key=NUGET_PUBLIC_KEY, value=NUGET_PUBLIC_URL)
            return SourceMatch('unknown', host=host)
        # A folder: relative to the config's directory; only one inside the copy is used.
        if not value or '%' in value or re.match(r'^[A-Za-z]:', value) or value.startswith('\\\\'):
            return SourceMatch('unknown', path=value[:100] or '?')
        relative = posixpath.normpath(posixpath.join(config_directory, value.replace('\\', '/')))
        absolute = os.path.realpath(os.path.join(self.source, relative))
        real_source = os.path.realpath(self.source)
        if value.startswith('/') or not (absolute == real_source or absolute.startswith(real_source + os.sep)) \
                or not os.path.isdir(absolute):
            return SourceMatch('unknown', path=value[:100])
        shown = os.path.relpath(absolute, real_source).replace(os.sep, '/')
        key = 'secops-local-' + re.sub(r'[^A-Za-z0-9]+', '-', shown).strip('-')[:60]
        return SourceMatch('local', key=key or 'secops-local-root', value=absolute, path=shown)

    def chain(self, directory):
        """The parsed configs that apply to `directory`, farthest first; None when one of them could not be read."""
        parts = [] if directory == '.' else directory.split('/')
        chain = []
        for depth in range(len(parts) + 1):
            current = '/'.join(parts[:depth]) or '.'
            for parsed in self.configs.get(current, []):
                if parsed is None:
                    return None, current
                chain.append((current, parsed))
        return chain, None

    def effective(self, directory):
        """(matches {key: SourceMatch}, disabled records, mapping, refusal text or None) for the projects of `directory`."""
        if directory in self.effective_cache:
            return self.effective_cache[directory]
        chain, broken = self.chain(directory)
        if chain is None:
            result = ({}, [], {}, reason_text('unknown_feed', f'the NuGet.Config in {broken} could not be read'))
        else:
            active, off, mapping = effective_nuget([parsed for _, parsed in chain])
            defined_in = {}
            for where, parsed in chain:
                for op in parsed['sources']:
                    if op[0] == 'add':
                        defined_in[op[1].lower()] = where
            matches, unknown = {}, None
            for key, value in sorted(active.items()):
                match = self.match_source(value, defined_in.get(key, '.'))
                matches[key] = match
                self.note_source(match)
                if match.kind == 'unknown' and unknown is None:
                    unknown = match
            disabled = []
            for key, value in sorted(off.items()):
                match = self.match_source(value, defined_in.get(key, '.'))
                disabled.append(match)
                self.note_source(match, 'disabled')
            refusal = None
            if unknown is not None:
                refusal = reason_text('unknown_feed', unknown.label)
            elif not matches:
                refusal = reason_text('unknown_feed', 'the NuGet configuration leaves no package source')
            result = (matches, disabled, mapping, refusal)
        self.effective_cache[directory] = result
        return result

    def note_source(self, match, status=None):
        record = match.record(status)
        key = (record['host'], record['profile_id'], record['status'], record.get('path'))
        if key not in self.sources and len(self.sources) < MAX_NUGET_SOURCE_RECORDS:
            self.sources[key] = record

    def add_to_overlay(self, directory):
        matches, _, mapping, _ = self.effective(directory)
        for match in matches.values():
            self.overlay_sources.setdefault(match.key, match.value)
            if match.kind == 'profile' and match.profile.credential is not None:
                self.overlay_credentials[match.key] = match.profile.credential
        for repository_key, patterns in mapping.items():
            match = matches.get(repository_key)
            if match is None:
                print(self.sandbox.scrub(f'resolve-deps: packageSourceMapping names the source {repository_key[:60]!r}, '
                                         'which no NuGet.Config defines; its patterns are left out'),
                      file=sys.stderr, flush=True)
                continue
            known = self.overlay_mapping.setdefault(match.key, [])
            for pattern in patterns:
                if _MAPPING_PATTERN.match(pattern) and pattern not in known:
                    known.append(pattern)

    def nuget_config_xml(self):
        """The one NuGet.Config the restore reads (plan section 3.2): only the mapped sources, their credentials (Basic,
        cleartext: NuGet's only form on Linux) by source name, the carried-over packageSourceMapping, the packages in
        /build, and nothing inherited (`<clear/>` everywhere)."""
        lines = ['<?xml version="1.0" encoding="utf-8"?>', '<configuration>', '  <config>',
                 f'    <add key="globalPackagesFolder" value="{xml_attribute(self.packages_dir)}" />',
                 '    <add key="signatureValidationMode" value="accept" />', '  </config>',
                 '  <packageSources>', '    <clear />']
        for key, value in sorted(self.overlay_sources.items()):
            lines.append(f'    <add key="{xml_attribute(key)}" value="{xml_attribute(value)}" />')
        lines += ['  </packageSources>', '  <disabledPackageSources><clear /></disabledPackageSources>',
                  '  <auditSources><clear /></auditSources>', '  <fallbackPackageFolders><clear /></fallbackPackageFolders>']
        if self.overlay_credentials:
            lines.append('  <packageSourceCredentials>')
            for key, credential in sorted(self.overlay_credentials.items()):
                lines += [f'    <{key}>', f'      <add key="Username" value="{xml_attribute(credential.username)}" />',
                          f'      <add key="ClearTextPassword" value="{xml_attribute(credential.secret)}" />',
                          f'    </{key}>']
            lines.append('  </packageSourceCredentials>')
        if self.overlay_mapping:
            lines += ['  <packageSourceMapping>', '    <clear />']
            for key, patterns in sorted(self.overlay_mapping.items()):
                lines.append(f'    <packageSource key="{xml_attribute(key)}">')
                lines += [f'      <package pattern="{xml_attribute(pattern)}" />' for pattern in patterns]
                lines.append('    </packageSource>')
            lines.append('  </packageSourceMapping>')
        lines.append('</configuration>')
        return '\n'.join(lines) + '\n'

    def write_configs(self):
        """The generated NuGet.Config, for --configfile and as the user-level file (HOME is the sandbox's directory): the
        MSBuild SDK resolver reads the configuration hierarchy, not --configfile (plan V2). Both 0600 in 0700 directories,
        removed when the run ends (`cleanup`)."""
        text = self.nuget_config_xml()
        for path in (self.config_path, self.user_config_path):
            directory = os.path.dirname(path)
            os.makedirs(directory, mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
                handle.write(text)
            os.chmod(path, 0o600)
        os.makedirs(self.no_plugins, mode=0o700, exist_ok=True)

    def cleanup(self):
        for path in (self.config_path, self.user_config_path):
            try:
                os.unlink(path)
            except OSError:
                pass

    def allowed_hosts(self):
        hosts = {profile.host for profile in self.sandbox.nuget_profiles}
        if self.sandbox.nuget_mirror is not None:
            hosts.add(self.sandbox.nuget_mirror.host)
        if self.sandbox.nuget_public:
            hosts |= NUGET_PUBLIC_HOSTS
        return hosts | DOTNET_DOCUMENTATION_HOSTS

    # -- restore hooks (plan V1, V6) --------------------------------------------------------------------------------------
    def shown_path(self, path):
        real = os.path.realpath(path)
        for root, prefix in ((os.path.realpath(self.source), ''), (os.path.realpath(self.packages_dir), 'nuget:')):
            if real == root or real.startswith(root + os.sep):
                return prefix + record_path(os.path.relpath(real, root).replace(os.sep, '/'))[:MAX_HOOK_TEXT]
        return record_path(os.path.basename(path))[:MAX_HOOK_TEXT]

    def inside_allowed(self, path):
        real = os.path.realpath(path)
        return any(real == root or real.startswith(root + os.sep)
                   for root in (os.path.realpath(self.source), os.path.realpath(self.packages_dir)))

    def file_hooks(self, path):
        """([(target, kind)], [imported paths]) of one MSBuild file, read as data (cached)."""
        real = os.path.realpath(path)
        if real in self.hook_cache:
            return self.hook_cache[real]
        if len(self.hook_cache) >= MAX_MSBUILD_FILES:
            return [], []
        hooks, imports = [], []
        state = {'target': None, 'hooked': False, 'exec_noted': False, 'stack': [], 'properties': []}
        directory = os.path.dirname(path)

        def add(target, kind):
            entry = (None if target is None else target[:MAX_HOOK_TEXT], kind)
            if entry not in hooks:
                hooks.append(entry)

        def note_property(name):
            # Not a hook (the application's five kinds have no place for it): a line in the log.
            if name not in state['properties']:
                state['properties'].append(name)
                print(self.sandbox.scrub(f'resolve-deps: {self.shown_path(path)} sets {name[:60]} (the restore\'s '
                                         'own value wins only where it is a global property)'),
                      file=sys.stderr, flush=True)

        def start(name, attributes):
            state['stack'].append(name)
            depth = len(state['stack'])
            if depth == 1 and name == 'Project':
                local = attributes.get('TreatAsLocalProperty') or ''
                if any(part.strip().lower().startswith(('restore', 'nuget')) for part in local.split(';')):
                    note_property('TreatAsLocalProperty')
            if name == 'Target':
                target = attributes.get('Name') or ''
                hooked = False
                if is_restore_target(target):
                    add(target, 'target')
                    hooked = True
                for attribute in ('BeforeTargets', 'AfterTargets'):
                    value = attributes.get(attribute) or ''
                    if '$(' in value or '@(' in value or '%(' in value:
                        add(target, 'unknown')
                        hooked = True
                    elif any(is_restore_target(part) for part in value.split(';')):
                        add(target, 'target')
                        hooked = True
                state.update(target=target, hooked=hooked, exec_noted=False)
            elif name == 'Exec' and state['hooked'] and not state['exec_noted']:
                add(state['target'], 'exec')
                state['exec_noted'] = True
            elif name == 'UsingTask':
                add(attributes.get('TaskName') or None, 'using_task')
            elif name == 'Import' and attributes.get('Project'):
                project = attributes['Project'].replace('$(NuGetPackageRoot)', self.packages_dir.rstrip('/') + '/')
                if '$(' in project or '@(' in project or '*' in project:
                    return
                target_path = os.path.normpath(os.path.join(directory, project.replace('\\', '/')))
                if self.inside_allowed(target_path):
                    imports.append(target_path)
                else:
                    add(record_path(project)[:MAX_HOOK_TEXT], 'import')
            elif depth >= 2 and state['stack'][-2] == 'PropertyGroup' and name.lower().endswith('dependson') \
                    and is_restore_target(name[:-len('DependsOn')]):
                add(name, 'target')
            elif depth >= 2 and state['stack'][-2] == 'PropertyGroup' and name.lower() in RESTORE_SOURCE_PROPERTIES:
                note_property(name)

        def end(name):
            if name == 'Target':
                state.update(target=None, hooked=False)
            state['stack'].pop()
        parse_xml(path, start, end)
        self.hook_cache[real] = (hooks, imports)
        return hooks, imports

    def project_hooks(self, project):
        """The restore hooks that reach one project: its own file, every Directory.Build.props/targets and
        Directory.Packages.props above it, what they import with a path the sandbox can read without evaluating MSBuild,
        and the package build files NuGet's generated obj/*.nuget.g.props/targets import (read after the restore)."""
        directory = posixpath.dirname(project)
        files = [os.path.join(self.source, project)]
        parts = [] if directory in ('', '.') else directory.split('/')
        for depth in range(len(parts), -1, -1):
            current = os.path.join(self.source, *parts[:depth])
            for name in ('Directory.Build.props', 'Directory.Build.targets', 'Directory.Packages.props'):
                if os.path.isfile(os.path.join(current, name)):
                    files.append(os.path.join(current, name))
        obj = os.path.join(self.source, directory, 'obj')
        try:
            files += sorted(os.path.join(obj, name) for name in os.listdir(obj)
                            if name.endswith(('.nuget.g.props', '.nuget.g.targets')))
        except OSError:
            pass
        found, seen, queue = [], set(), [(path, 0) for path in files]
        while queue:
            path, depth = queue.pop(0)
            real = os.path.realpath(path)
            if real in seen:
                continue
            seen.add(real)
            hooks, imports = self.file_hooks(path)
            shown = self.shown_path(path)
            for target, kind in hooks:
                entry = {'file': shown, 'target': target, 'kind': kind}
                if entry not in found:
                    found.append(entry)
            if depth < MAX_IMPORT_DEPTH:
                queue += [(imported, depth + 1) for imported in imports]
        room = max(0, min(MAX_RESTORE_HOOKS_PER_MODULE, MAX_RESTORE_HOOKS_TOTAL - self.hooks_written))
        self.hooks_written += min(room, len(found))
        return found[:room]

    # -- restores ---------------------------------------------------------------------------------------------------------
    def restore_argv(self, target):
        return [self.binary(), 'restore', os.path.join(self.source, target), '--configfile', self.config_path,
                '--disable-build-servers', '--verbosity', 'minimal', '-nologo', '-noAutoResponse', '-nodeReuse:false',
                f'-maxCpuCount:{cpu_limit()}', f'-p:RestorePackagesPath={self.packages_dir}',
                *(f'-p:{prop}' for prop in DOTNET_RESTORE_PROPERTIES)]

    def lock_path(self, project):
        """Where NuGet writes the project's lock file: packages.<project>.lock.json when that file exists, else
        packages.lock.json, both next to the project file (NuGet's own rule)."""
        directory = os.path.join(self.source, posixpath.dirname(project))
        name = os.path.splitext(posixpath.basename(project))[0].replace(' ', '_')
        named = os.path.join(directory, f'packages.{name}.lock.json')
        return named if os.path.lexists(named) else os.path.join(directory, LOCK_FILE_NAME)

    def run_restore(self, index, target, projects):
        """One `dotnet restore` of a solution or a project; (Run, {project: [error lines]}, [unattributed error lines])."""
        absolute = {os.path.join(self.source, project): project for project in projects}
        errors, loose = {}, []

        def on_line(line):
            if len(loose) + sum(map(len, errors.values())) >= MAX_DOTNET_ERROR_LINES:
                return
            if not (_DOTNET_ERROR.search(line) or _DOTNET_SDK_MISSING.search(line)):
                return
            owners = [project for path, project in absolute.items() if path in line]
            for project in owners:
                errors.setdefault(project, []).append(line)
            if not owners:
                loose.append(line)
        log_path = self.sandbox.log_path(index, 'dotnet', target)
        cwd = os.path.join(self.source, posixpath.dirname(target))
        run = run_tool(self.restore_argv(target), self.environment(), cwd, log_path, self.sandbox.deadline,
                       self.sandbox.scrub, self.allowed_hosts(), on_line=on_line)
        return run, errors, loose

    @staticmethod
    def reason_from(lines, fallback):
        for line in lines:
            if _DOTNET_SDK_MISSING.search(line):
                return reason_text('sdk_incompatible', line)
            match = _DOTNET_ERROR.search(line)
            if match:
                return reason_text(DOTNET_ERROR_REASONS.get(match.group(1).upper(), 'exit_code'), line)
        return fallback

    def run(self, projects, solutions):
        """Module records for `projects` (in scope, already within MAX_DOTNET_PROJECTS and representable)."""
        records, pending = {}, []
        for project in projects:
            refusal = self.effective(posixpath.dirname(project) or '.')[3]
            if refusal:
                records[project] = module_record(project, 'dotnet', 'refused', refusal,
                                                 hooks=self.project_hooks(project))
            else:
                pending.append(project)
        for project in pending:
            self.add_to_overlay(posixpath.dirname(project) or '.')
        if not pending:
            return records
        self.write_configs()
        by_directory = {}
        for project in pending:
            by_directory.setdefault(posixpath.dirname(project), []).append(project)
        # A lock file the repository already has: the restore reads it (its versions hold), and it is scanned where it is.
        from_repository = {project for project in pending if lock_state(self.lock_path(project)) is not None}
        for siblings in by_directory.values():
            if len(siblings) > 1:
                for project in siblings:
                    named = os.path.join(self.source, posixpath.dirname(project), 'packages.{}.lock.json'.format(
                        os.path.splitext(posixpath.basename(project))[0].replace(' ', '_')))
                    if not os.path.lexists(named):
                        with open(named, 'w', encoding='utf-8') as handle:
                            handle.write(EMPTY_LOCK_FILE)
        shared = {project for siblings in by_directory.values() if len(siblings) > 1 for project in siblings}
        before = {project: lock_state(self.lock_path(project)) for project in pending}
        index = 500
        pending_set = set(pending)
        # Pass 1: each solution in the scope that names a project still to resolve.
        for solution in solutions:
            members = solution_projects(self.source, solution)
            if members is None:
                continue
            mine = [project for project in members if project in pending_set and project not in records]
            if not mine:
                continue
            index += 1
            began = time.monotonic()
            run, errors, loose = self.run_restore(index, solution, mine)
            self.restore_roots.append({'path': record_path(solution), 'projects': len(mine), 'exit_code': run.code})
            for project in mine:
                record = self.classify(project, run, errors.get(project, []), loose, before, began, from_repository,
                                       shared, whole_root=False)
                if record is not None:
                    records[project] = record
        # Pass 2: every project no solution resolved, on its own (dataskopex: the two outside Dataskope.sln).
        for project in pending:
            if project in records:
                continue
            index += 1
            began = time.monotonic()
            run, errors, loose = self.run_restore(index, project, [project])
            self.restore_roots.append({'path': record_path(project), 'projects': 1, 'exit_code': run.code})
            records[project] = self.classify(project, run, errors.get(project, []), loose, before, began,
                                             from_repository, shared, whole_root=True)
        return records

    def classify(self, project, run, errors, loose, before, began, from_repository, shared, whole_root):
        """The module record of one project after one restore, or None (pass 1 only) when pass 2 should try it alone."""
        duration = time.monotonic() - began
        foreign = list(run.foreign)

        def record(status, reason=None, artifacts=0, frameworks=None):
            return module_record(project, 'dotnet', status, reason, artifacts, duration, foreign,
                                 self.project_hooks(project), frameworks)
        if run.timed_out:
            return record('timed_out', reason_text('timeout', 'dotnet restore was still running when the time was up'))
        if run.code is None:
            return record('failed', reason_text('tool_missing', 'dotnet could not be started'))
        if errors:
            return record('failed', self.reason_from(errors, reason_text('exit_code', errors[0])))
        if whole_root and run.code != 0:
            # Restored on its own, a failing restore is this project's failure whatever lock file it left (plan section 5).
            return record('failed', self.reason_from(
                loose, reason_text('exit_code', f'dotnet exited with {run.code}: {run.detail}')))
        lock = self.lock_path(project)
        written = lock_state(lock) is not None and (run.code == 0 or lock_state(lock) != before.get(project))
        if not written:
            if not whole_root and run.code != 0:
                return None
            fallback = reason_text('lock_file_missing', 'the restore ended without writing packages.lock.json') \
                if run.code == 0 else reason_text('exit_code', f'dotnet exited with {run.code}: {run.detail}')
            return record('failed', self.reason_from(loose, fallback) if run.code != 0 else fallback)
        if foreign:
            return record('failed', reason_text('foreign_host', 'the restore named an address that is not a package '
                                                               'source'))
        read = read_lock_file(lock)
        if read is None:
            return record('failed', reason_text('lock_file_missing', 'packages.lock.json could not be read'))
        raw, artifacts, frameworks = read
        if raw == EMPTY_LOCK_FILE.encode():
            # The placeholder this run wrote for a directory with two projects, untouched: NuGet wrote no lock file for
            # this project, and an empty one must not read as a project without dependencies.
            return record('failed', reason_text('lock_file_missing', 'NuGet did not write the project\'s own lock file'))
        if project not in from_repository:
            # A lock file the repository had is scanned where it is (/workspace/src); a copy would report it twice.
            self.copy_lock(project, raw, project in shared)
        return record('resolved', None, artifacts, frameworks)

    def copy_lock(self, project, raw, shared):
        directory = posixpath.dirname(project)
        target = os.path.join(self.out, ROOT_DIRECTORY if directory in ('', '.') else directory)
        if shared:
            target = os.path.join(target, posixpath.basename(project))
        os.makedirs(target, exist_ok=True)
        real_out = os.path.realpath(self.out)
        if not os.path.realpath(target).startswith(real_out + os.sep):
            raise Refusal('internal_error', 'a lock file copy would leave the output directory')
        destination = os.path.join(target, LOCK_FILE_NAME)
        try:
            os.unlink(destination)
        except OSError:
            pass
        descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(raw)

    # -- resolve.json -----------------------------------------------------------------------------------------------------
    def probe_versions(self):
        code, output = self.probe(['--list-sdks'], self.source)
        self.versions = ', '.join(_SDK_VERSION.findall(output))[:200] or None if code == 0 else None
        code, output = self.probe(['--version'], self.source)
        self.sdk['used'] = output.strip()[:40] or None if code == 0 else None

    def document_keys(self):
        """The top-level keys a run with the dotnet tool adds to resolve.json (plan section 5)."""
        return {'sdk': {**self.sdk, 'pins': self.pins[:MAX_GLOBAL_JSON]},
                'nuget_sources': list(self.sources.values()),
                'restore_roots': self.restore_roots[:MAX_DOTNET_SOLUTIONS + MAX_DOTNET_PROJECTS],
                'removed_response_files': self.removed_response_files,
                'removed_nuget_configs': self.removed_nuget_configs}


# ---------------------------------------------------------------------------------------------------------------------
# The run

class Sandbox:
    def __init__(self, args):
        self.args = args
        self.started = now()
        self.begin = time.monotonic()
        self.deadline = self.begin + max(args.timeout, 1)
        self.source = os.path.abspath(args.source)
        self.out = os.path.abspath(args.out)
        self.build_dir = os.path.abspath(args.build_dir or os.path.dirname(self.out))
        self.sandbox_dir = os.path.join(self.build_dir, '.sandbox')
        self.log_dir = os.path.join(self.build_dir, 'log')
        self.java_home = args.java_home or os.environ.get('JAVA_HOME') or ''
        self.modules = []
        self.versions = {'maven': None, 'gradle': None, 'java': None}
        self.wrappers = {}
        self.profile = args.registry_profile
        self.mirror_url = None
        self.mirror_host = None
        self.credential = None
        self.public = False
        self.scrub = scrubber(None)
        self.gradle_count_file = os.path.join(self.sandbox_dir, 'gradle-artifacts.count')
        # REG-CA-01 part 3: the certificates of --ca-file, the Java truststore and the OpenSSL bundle built from them.
        self.ca_certificates = []
        self.truststore = None
        self.ca_bundle = None
        self.stubs = []
        self.stub_notes = []
        self.probe_spent = 0.0
        # MS-07N
        self.nuget_profiles = []
        self.nuget_mirror = None
        self.nuget_public = bool(getattr(args, 'nuget_public', False))
        self.dotnet = None
        if self.dotnet_enabled():
            self.versions['dotnet'] = None

    def dotnet_enabled(self):
        """The dotnet tool runs with `--tool dotnet` or `--with-dotnet` (MS-07N, the 07N-2 contract): a Job written before
        MS-07N passes neither, and its run is what it was."""
        args = self.args
        return args.tool == 'dotnet' or bool(getattr(args, 'with_dotnet', False))

    # -- configuration ------------------------------------------------------------------------------------------------
    def validate(self):
        args = self.args
        if args.verify_tls != 'true':
            raise Refusal('tls_verification_disabled', 'a registry profile without TLS verification is not accepted')
        if args.ca_file is not None:
            self.ca_certificates = read_ca_certificates(args.ca_file)
        if args.mirror:
            self.mirror_url = validate_mirror(args.mirror, args.allow_loopback_http)
        else:
            self.public, self.mirror_url = True, MAVEN_CENTRAL
        self.mirror_host = urlsplit(self.mirror_url).hostname.lower()
        self.credential = load_credential(args)
        self.scrub = scrubber(self.credential)
        if self.dotnet_enabled():
            self.validate_nuget()
        size_limit = parse_quantity(args.size_limit) if args.size_limit else None
        return size_limit

    def validate_nuget(self):
        """MS-07N, plan section 3: the profiles of --nuget-source and --nuget-mirror, each https (decision S4) with its
        credential read from --credential-dir. Feed mode (--nuget-mirror, decision K4 (a)) is one profile and nothing
        else: a mirror together with sources or nuget.org is refused."""
        args = self.args
        if args.nuget_mirror and (args.nuget_source or args.nuget_public):
            raise Refusal('invalid_arguments', '--nuget-mirror replaces every source: it is not combined with '
                                               '--nuget-source or --nuget-public')
        if len(args.nuget_source) > MAX_NUGET_PROFILES:
            raise Refusal('invalid_arguments', f'more than {MAX_NUGET_PROFILES} --nuget-source profiles')
        seen = set()
        for value in args.nuget_source:
            profile = parse_nuget_profile(value, args)
            if profile.id in seen:
                raise Refusal('invalid_arguments', 'a NuGet profile id is given twice')
            seen.add(profile.id)
            self.nuget_profiles.append(profile)
        if args.nuget_mirror:
            self.nuget_mirror = parse_nuget_profile(args.nuget_mirror, args)
        profiles = self.nuget_profiles + ([self.nuget_mirror] if self.nuget_mirror else [])
        self.scrub = scrubber(self.credential, [p.credential for p in profiles if p.credential is not None])

    def allowed_hosts(self):
        return {self.mirror_host, *PUBLIC_HOSTS} if self.public else {self.mirror_host}

    def prepare_directories(self):
        for directory in (self.build_dir, self.out, self.log_dir, os.path.join(self.build_dir, 'm2'),
                          os.path.join(self.build_dir, 'gradle-home'), os.path.join(self.build_dir, 'gradle-project-cache')):
            os.makedirs(directory, exist_ok=True)
        os.makedirs(self.sandbox_dir, mode=0o700, exist_ok=True)
        os.chmod(self.sandbox_dir, 0o700)
        # An empty directory the Maven script is told is the project's base: it looks for `.mvn/` there.
        os.makedirs(os.path.join(self.sandbox_dir, 'basedir'), mode=0o700, exist_ok=True)

    def write_private(self, name, text):
        path = os.path.join(self.sandbox_dir, name)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        return path

    def environment(self):
        if self.truststore is None:
            return clean_environment(self.args, self.build_dir, self.sandbox_dir, self.java_home)
        return clean_environment(self.args, self.build_dir, self.sandbox_dir, self.java_home, self.truststore)

    # -- the registry CA (REG-CA-01 part 3) ---------------------------------------------------------------------------
    def install_ca(self):
        """Build what makes the tools trust --ca-file's certificates, in the sandbox's own directory: `ca-bundle.pem` (the
        system's CA file and the certificates: `dotnet` through SSL_CERT_FILE, and `probe_stub`) and, unless the run is
        .NET only, `truststore` (a copy of the JDK's cacerts, each certificate imported by keytool under an alias of its
        own). Nothing is written to the image. A Refusal when the system's bundle, the JDK's cacerts or keytool is missing
        or keytool refuses a certificate; nothing in it says what the file held."""
        if not self.ca_certificates:
            return
        try:
            with open(SYSTEM_CA_BUNDLE, 'rb') as handle:
                system = handle.read(MAX_SYSTEM_CA_BYTES + 1)
            system = system.decode('ascii')
        except (OSError, UnicodeDecodeError):
            raise Refusal('tool_missing', 'the system CA bundle is not readable') from None
        if len(system) > MAX_SYSTEM_CA_BYTES:
            raise Refusal('tool_missing', 'the system CA bundle is not readable')
        if system and not system.endswith('\n'):
            system += '\n'
        self.ca_bundle = self.write_private('ca-bundle.pem', system + ''.join(self.ca_certificates))
        if self.args.tool != 'dotnet':
            self.build_truststore()

    def build_truststore(self):
        cacerts = os.path.join(self.java_home, 'lib', 'security', 'cacerts')
        keytool = os.path.join(self.java_home, 'bin', 'keytool')
        store = os.path.join(self.sandbox_dir, 'truststore')
        if re.search(r'[\s"\'\\$`]', store):
            # MAVEN_OPTS and Gradle's jvmargs are split on blanks: such a path cannot be given to them.
            raise Refusal('invalid_arguments', 'the build directory path cannot be given to a JVM option')
        if not self.java_home or not os.path.isfile(cacerts):
            raise Refusal('tool_missing', 'the JDK has no cacerts file')
        shutil.copyfile(cacerts, store)
        os.chmod(store, 0o600)
        certificates = os.path.join(self.sandbox_dir, 'ca-certificates')
        os.makedirs(certificates, mode=0o700, exist_ok=True)
        env = {'PATH': os.environ.get('PATH') or '/usr/bin:/bin', 'HOME': self.sandbox_dir, 'LANG': 'C.UTF-8',
               'JAVA_HOME': self.java_home}
        try:
            for number, pem in enumerate(self.ca_certificates, start=1):
                alias = f'secops-registry-ca-{number:02d}-{hashlib.sha256(pem.encode()).hexdigest()[:16]}'
                path = os.path.join(certificates, f'{alias}.pem')
                with open(path, 'w', encoding='ascii') as handle:
                    handle.write(pem)
                argv = [keytool, '-importcert', '-noprompt', '-trustcacerts', '-alias', alias, '-file', path,
                        '-keystore', store, '-storepass', TRUSTSTORE_PASSWORD]
                try:
                    done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                          timeout=VERSION_PROBE_SECONDS, start_new_session=True)
                except OSError:
                    raise Refusal('tool_missing', 'keytool could not be started') from None
                except subprocess.SubprocessError:
                    raise Refusal('ca_file_invalid', 'keytool did not finish') from None
                if done.returncode != 0:
                    raise Refusal('ca_file_invalid', f'keytool did not accept certificate {number}')
        finally:
            shutil.rmtree(certificates, ignore_errors=True)
        self.truststore = store

    def cleanup_ca(self):
        """The bundle and the truststore are not secret, but they are copies of the system's and the JDK's trust: they do
        not stay in /build for the scanners that read it."""
        shutil.rmtree(os.path.join(self.sandbox_dir, 'ca-certificates'), ignore_errors=True)
        for name in ('truststore', 'ca-bundle.pem'):
            try:
                os.unlink(os.path.join(self.sandbox_dir, name))
            except OSError:
                pass

    # -- modules ------------------------------------------------------------------------------------------------------
    def log_path(self, index, tool, module_path):
        slug = re.sub(r'[^A-Za-z0-9._-]+', '_', module_path).strip('_') or 'root'
        return os.path.join(self.log_dir, f'{index:03d}-{tool}-{slug}.log')

    def deps_dir(self, module_path):
        return os.path.join(self.out, ROOT_DIRECTORY if module_path == '.' else module_path)

    def maven_isolation_verified(self):
        """The mechanism the plan relies on, checked against the Maven in this image: a `.mvn/jvm.config` with a JVM option
        that does not exist makes `mvn --version` fail when Maven reads it, and must not when MAVEN_BASEDIR points elsewhere."""
        probe = os.path.join(self.sandbox_dir, 'probe')
        os.makedirs(os.path.join(probe, '.mvn'), exist_ok=True)
        with open(os.path.join(probe, '.mvn', 'jvm.config'), 'w', encoding='utf-8') as handle:
            handle.write('-XX:+SecopsProbeOptionThatDoesNotExist\n')
        with open(os.path.join(probe, 'pom.xml'), 'w', encoding='utf-8') as handle:
            handle.write('<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
                         '<groupId>secops</groupId><artifactId>probe</artifactId><version>1</version></project>\n')
        try:
            done = subprocess.run([self.args.maven_bin, '--version', '-f', os.path.join(probe, 'pom.xml')],
                                  env=self.environment(), cwd=probe, stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=VERSION_PROBE_SECONDS, start_new_session=True)
        except (OSError, subprocess.SubprocessError):
            return False
        return done.returncode == 0

    def maven_argv(self, module_path, scope):
        pom = os.path.join(self.source, module_path, 'pom.xml')
        return [self.args.maven_bin, '--batch-mode', '--no-transfer-progress', '--fail-at-end', '--errors',
                '-s', os.path.join(self.sandbox_dir, 'settings.xml'),
                f'-Dmaven.repo.local={os.path.join(self.build_dir, "m2")}',
                '-f', pom, DEPENDENCY_GOAL,
                f'-DoutputDirectory={self.deps_dir(module_path)}',
                '-Dmdep.useRepositoryLayout=true', '-Dmdep.copyPom=true', f'-DincludeScope={scope}',
                '-Dmdep.failOnMissingClassifierArtifact=false', '-Dmaven.artifact.threads=4']

    def jvm_args(self):
        """Gradle's daemon JVM (`--no-daemon` still starts one for these arguments): the memory option, and with a registry
        CA the truststore of `install_ca`."""
        if self.truststore is None:
            return JVM_MEMORY_OPTION
        return f'{JVM_MEMORY_OPTION} {truststore_options(self.truststore)}'

    def gradle_argv(self, module_path):
        return [self.args.gradle_bin, '--no-daemon', '--console=plain', '--no-build-cache', '--no-configuration-cache',
                '--no-scan', '--init-script', os.path.join(self.sandbox_dir, 'init.gradle'),
                '-g', os.path.join(self.build_dir, 'gradle-home'),
                '--project-cache-dir', os.path.join(self.build_dir, 'gradle-project-cache'),
                '-Dorg.gradle.java.installations.auto-download=false', f'-Dorg.gradle.java.home={self.java_home}',
                '-Dhttp.proxyHost=', '-Dhttps.proxyHost=', '-Dhttp.nonProxyHosts=',
                f'-Dorg.gradle.jvmargs={self.jvm_args()}',
                '-p', os.path.join(self.source, module_path), GRADLE_TASK]

    def resolve_module(self, index, tool, module_path, isolation_ok):
        began = time.monotonic()

        def record(status, reason=None, artifacts=0, foreign=()):
            return module_record(module_path, tool, status, reason, artifacts, time.monotonic() - began, foreign)

        if self.deadline - began <= 0:
            return record('timed_out', reason_text('budget_exhausted', 'no time was left for this module'))
        if tool == 'maven' and not isolation_ok and has_maven_config(self.source, module_path):
            return record('refused', reason_text('mvn_dir_isolation_unverified',
                                                 'a .mvn directory is present and this Maven\'s isolation is unverified'))
        env = self.environment()
        log_path = self.log_path(index, tool, module_path)
        cwd = os.path.join(self.source, module_path)
        if tool == 'maven':
            passes = [self.maven_argv(module_path, scope) for scope in MAVEN_SCOPE_PASSES]
        else:
            passes = [self.gradle_argv(module_path)]
        foreign = []
        if tool == 'gradle':
            try:
                os.unlink(self.gradle_count_file)
            except OSError:
                pass
        for argv in passes:
            run = run_tool(argv, env, cwd, log_path, self.deadline, self.scrub, self.allowed_hosts())
            foreign.extend(h for h in run.foreign if h not in foreign)
            if run.timed_out:
                return record('timed_out', reason_text('timeout', f'{tool} was still running when the time was up'),
                              foreign=foreign)
            if run.code is None:
                return record('failed', reason_text('tool_missing', f'{os.path.basename(argv[0])} could not be started'))
            if foreign:
                return record('failed', reason_text('foreign_host', 'the build named an address that is not the registry'),
                              foreign=foreign)
            if run.code != 0:
                return record('failed', reason_text('exit_code', f'{tool} exited with {run.code}: {run.detail}'),
                              foreign=foreign)
        if tool == 'maven':
            remove_sibling_stubs(self.deps_dir(module_path), self.stubs)
            artifacts = count_jars(self.deps_dir(module_path))
        else:
            artifacts = read_count(self.gradle_count_file)
        return record('resolved', None, artifacts, foreign)

    def probe_versions(self, tools):
        env = self.environment()
        self.versions['java'] = probe_version([os.path.join(self.java_home, 'bin', 'java') if self.java_home else 'java',
                                               '-version'], env, _JAVA_VERSION, self.scrub)
        if 'maven' in tools:
            self.versions['maven'] = probe_version([self.args.maven_bin, '--version'], env, _TOOL_VERSION, self.scrub)
        if 'gradle' in tools:
            self.versions['gradle'] = probe_version([self.args.gradle_bin, '--version', '--no-daemon', '-g',
                                                     os.path.join(self.build_dir, 'gradle-home')], env, _TOOL_VERSION,
                                                    self.scrub)

    def cleanup_private_files(self):
        for name in ('settings.xml', 'init.gradle'):
            try:
                os.unlink(os.path.join(self.sandbox_dir, name))
            except OSError:
                pass
        if self.dotnet is not None:
            self.dotnet.cleanup()

    def document(self):
        extra = None
        if self.dotnet_enabled():
            dotnet = self.dotnet or DotnetRun(self)
            self.versions['dotnet'] = dotnet.versions
            extra = dotnet.document_keys()
        if self.ca_bundle:
            extra = {**(extra or {}), 'ca_file': True}          # REG-CA-01: that a CA was given, never what it was
        return meta_document(self.started, self.mirror_host, self.profile, self.versions, self.modules, self.wrappers,
                             stub_notes=self.stub_notes, extra=extra)

    def probe_stub(self, group, artifact, version, method='HEAD'):
        """The registry's answer for one sibling coordinate (`registry_serves`), within the run's own time. Only the
        registry's address is asked (`allowed_hosts()`: no new address, 'unknown' without a request). When the time for
        these requests is spent, or the run's own deadline is near, the answer is PROBE_BUDGET_SPENT without a request; a
        request that the remaining time cut short and that did not answer counts as the time running out too (MS-07-F1
        review R2: the repository orders the coordinates and could spend the time on decoys). `method='GET'` is the one
        confirming GET after a HEAD that said 404 (`confirm_stub`); it draws on the same time and goes to the same address
        with the same credential header."""
        if (urlsplit(self.mirror_url).hostname or '').lower() not in self.allowed_hosts():
            return 'unknown'
        remaining = min(STUB_PROBE_TOTAL_SECONDS - self.probe_spent, self.deadline - time.monotonic())
        if remaining <= 0:
            return PROBE_BUDGET_SPENT
        timeout = min(STUB_PROBE_SECONDS, remaining)
        began = time.monotonic()
        try:
            extra = {'cafile': self.ca_bundle} if self.ca_bundle else {}
            answer = registry_serves(self.mirror_url, self.credential, group, artifact, version, timeout, method, **extra)
        finally:
            self.probe_spent += time.monotonic() - began
        if answer == 'unknown' and timeout < STUB_PROBE_SECONDS and time.monotonic() - began >= timeout:
            return PROBE_BUDGET_SPENT
        return answer

    def confirm_stub(self, group, artifact, version):
        """The one GET that confirms a HEAD's 404 (MS-07-F1-F, R4): `probe_stub` with the GET method."""
        return self.probe_stub(group, artifact, version, method='GET')

    def refuse_all(self, refusal):
        if self.mirror_host is None:
            try:
                self.mirror_host = (urlsplit(self.args.mirror).hostname or '').lower() or None if self.args.mirror \
                    else urlsplit(MAVEN_CENTRAL).hostname
            except ValueError:
                self.mirror_host = None
        return meta_document(self.started, self.mirror_host, self.profile, self.versions, [], self.wrappers,
                             refusal=reason_text(refusal.reason, refusal.detail))

    # -- the whole run ------------------------------------------------------------------------------------------------
    def run(self):
        try:
            size_limit = self.validate()
        except Refusal as refusal:
            return self.refuse_all(refusal)
        self.prepare_directories()
        try:
            self.install_ca()
            copy_source(self.args.copy_from, self.source, size_limit)
        except Refusal as refusal:
            return self.refuse_all(refusal)

        # A scope that is not a directory inside the source is a refusal of the whole workspace: resolve.json has no
        # module record for "not a module", and the application only names scopes it found in this checkout, so this is
        # a bug or an attack, never a normal run. Nothing is resolved then (fail closed).
        scope = normalise_scope(self.args.scope)
        if len(scope) > MAX_SCOPE_ENTRIES:
            return self.refuse_all(Refusal('scope_invalid', f'more than {MAX_SCOPE_ENTRIES} scope paths'))
        planned, refused, pom_directories, skipped = [], [], set(), []
        dotnet_projects, dotnet_solutions = [], []
        real_source = os.path.realpath(self.source)
        for path, error in scope:
            if error:
                return self.refuse_all(Refusal(error, 'a scope is not a path inside the source'))
            real = os.path.realpath(os.path.join(self.source, path))
            if not os.path.isdir(os.path.join(self.source, path)) or not (real == real_source or
                                                                         real.startswith(real_source + os.sep)):
                return self.refuse_all(Refusal('scope_not_found', 'a scope is not a directory in the source'))
            found, poms = discover(self.source, path, self.args.tool, skipped)
            planned.extend(m for m in found if m not in planned)
            pom_directories.update(poms)
            if self.dotnet_enabled():
                projects, solutions = discover_dotnet(self.source, path, skipped)
                dotnet_projects.extend(p for p in projects if p not in dotnet_projects)
                dotnet_solutions.extend(s for s in solutions if s not in dotnet_solutions)
        # A manifest the discovery limits left out is written down as refused, so the file never reads as complete (MS07-11).
        left_out = {}
        for tool, path, detail in skipped:
            if (tool, path) not in planned:
                left_out.setdefault((tool, path), detail)
        refused.extend(module_record(record_path(path), tool, 'refused', reason_text('too_many_modules', detail))
                       for (tool, path), detail in list(left_out.items())[:MAX_REFUSED_EXTRAS])
        planned.sort(key=lambda m: (m[1], m[0]))
        extra = planned[MAX_MODULES:]
        planned = planned[:MAX_MODULES]
        refused.extend(module_record(record_path(path), tool, 'refused', reason_text(
            'too_many_modules', f'only {MAX_MODULES} modules are resolved')) for tool, path in extra[:MAX_REFUSED_EXTRAS])
        # A module whose directory name the file cannot carry is not resolved either, and is written down.
        unrepresentable = [(tool, path) for tool, path in planned if not path_representable(path)]
        planned = [m for m in planned if m not in unrepresentable]
        refused.extend(module_record(record_path(path), tool, 'refused', reason_text(
            'invalid_path', 'the directory name cannot be written to resolve.json')) for tool, path in unrepresentable)
        # MS-07N: the same limits for the dotnet tool's modules (project files), with its own count (plan V9).
        dotnet_projects.sort()
        dotnet_extra = dotnet_projects[MAX_DOTNET_PROJECTS:]
        dotnet_projects = dotnet_projects[:MAX_DOTNET_PROJECTS]
        refused.extend(module_record(record_path(path), 'dotnet', 'refused', reason_text(
            'too_many_modules', f'only {MAX_DOTNET_PROJECTS} projects are restored'))
            for path in dotnet_extra[:MAX_REFUSED_EXTRAS])
        dotnet_bad = [path for path in dotnet_projects if not path_representable(path)]
        dotnet_projects = [path for path in dotnet_projects if path not in dotnet_bad]
        refused.extend(module_record(record_path(path), 'dotnet', 'refused', reason_text(
            'invalid_path', 'the file name cannot be written to resolve.json')) for path in dotnet_bad)
        dotnet_solutions = sorted(dotnet_solutions)[:MAX_DOTNET_SOLUTIONS]
        if not planned and not refused and not dotnet_projects:
            # A scope without a pom.xml or settings.gradle: `modules` is empty and the file is not "refused as a whole".
            # The runner then does not start Dependency-Check (exit 79) and the page says no module was found.
            print('resolve-deps: no pom.xml or settings.gradle in the scope', file=sys.stderr, flush=True)
        self.wrappers = wrapper_versions(self.source, planned)
        for tool, version in self.wrappers.items():
            print(f'resolve-deps: the repository asks for {tool} {version} through its wrapper; the image\'s {tool} is '
                  f'used and the wrapper is not run', file=sys.stderr, flush=True)

        self.stubs = sibling_stubs(self.source, sorted(pom_directories))
        tools = {tool for tool, _ in planned}
        self.probe_versions(tools)
        results = []
        if planned:
            isolation_ok = True
            if 'maven' in tools:
                local_repository = os.path.join(self.build_dir, 'm2')
                self.stubs, self.stub_notes = plan_sibling_stubs(local_repository, self.source, self.stubs,
                                                                 self.probe_stub, confirm=self.confirm_stub)
                for note in self.stub_notes:
                    print(self.scrub(f'resolve-deps: sibling {note["coordinate"]} ({note["path"]}): {note["code"]}'),
                          file=sys.stderr, flush=True)
                install_sibling_stubs(local_repository, self.stubs)
                self.write_private('settings.xml', maven_settings_xml(self.mirror_url, self.credential))
                if any(has_maven_config(self.source, path) for tool, path in planned if tool == 'maven'):
                    isolation_ok = self.maven_isolation_verified()
            if 'gradle' in tools:
                self.write_private('init.gradle', gradle_init_script(
                    self.mirror_url, self.public, self.mirror_url.startswith('http://'), self.credential, self.out,
                    self.source, self.gradle_count_file))
            try:
                for index, (tool, path) in enumerate(planned, start=1):
                    results.append(self.resolve_module(index, tool, path, isolation_ok))
            finally:
                self.cleanup_private_files()
        if dotnet_projects:
            # MS-07N: after Maven and Gradle, which never read the files the dotnet tool removes from the copy.
            self.dotnet = DotnetRun(self)
            try:
                self.dotnet.prepare()
                self.dotnet.probe_versions()
                records = self.dotnet.run(dotnet_projects, dotnet_solutions)
            except Refusal as refusal:
                return self.refuse_all(refusal)
            finally:
                self.dotnet.cleanup()
            results.extend(records[path] for path in dotnet_projects)
        self.modules = sorted(results + refused, key=lambda m: (m['path'], m['tool']))
        return self.document()


def read_count(count_file):
    """The jars the Gradle task copied (the init script writes the number when the build ends)."""
    try:
        with open(count_file, encoding='utf-8') as handle:
            return int(handle.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def find_meta_path(argv):
    for i, token in enumerate(argv):
        if token == '--meta' and i + 1 < len(argv):
            return argv[i + 1]
        if token.startswith('--meta='):
            return token.partition('=')[2]
    return None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        args = build_parser().parse_args(argv)
    except UsageError as exc:
        meta = find_meta_path(argv)
        print(f'resolve-deps: invalid arguments: {redact(str(exc))[:200]}', file=sys.stderr, flush=True)
        if not meta:
            return 2
        document = meta_document(now(), None, None, {'maven': None, 'gradle': None, 'java': None}, [], {},
                                 refusal=reason_text('invalid_arguments'))
        write_meta(meta, document)
        return 0
    sandbox = Sandbox(args)
    try:
        document = sandbox.run()
    except Exception as exc:  # noqa: BLE001 (nothing the run does may stop the pod: the result is the file)
        print(f'resolve-deps: internal error: {type(exc).__name__}', file=sys.stderr, flush=True)
        sandbox.cleanup_private_files()
        document = sandbox.refuse_all(Refusal('internal_error', type(exc).__name__))
    sandbox.cleanup_ca()
    write_meta(args.meta, document)
    if args.meta_copy:
        # MS-07N: the Trivy container sees only /build/deps (plan V11), so the result is there too, byte for byte.
        try:
            write_meta(args.meta_copy, document)
        except OSError as exc:
            print(f'resolve-deps: resolve.json could not be written next to the lock files: {type(exc).__name__}',
                  file=sys.stderr, flush=True)
    summary = ', '.join(f"{m['path']}={m['status']}" for m in document['modules'])
    print(f'resolve-deps: {len(document["modules"])} module(s): {summary}', file=sys.stderr, flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
