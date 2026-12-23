"""SEC-02 and SEC-02b: everything the scan-runner image pulls in from outside the repository is pinned by content, and
checked before use.

Static and offline: the test reads scan-runner/Dockerfile and the lock file it installs from; it builds and downloads
nothing.
SEC-02, the tools the build downloads:
- Every version ARG (`<TOOL>_VERSION`) is followed directly by its `<TOOL>_SHA256` ARG, a SHA-256 in lower-case hex,
  and every digest ARG is used by a check.
- Every download (curl, wget, `pip download`) writes to a named file or directory: never a pipe into tar or a shell,
  never a name taken from the URL. The very next command checks that file with `sha256sum --check` against the digest
  ARG of the one version the download names, so nothing unpacks, moves or installs it before the check.
- No `ADD <url>` without `--checksum`, and no build stage or `COPY --from` that takes content from another image by
  tag instead of by digest.
- The architecture guard comes before the first download. The scan runner's (RUNNER-ARM64-01) is a `case "$arch"` with an
  `amd64)` arm, an `arm64)` arm and a `*)` arm that exits 1, so any other architecture stops the build; every tool but
  the architecture-neutral Dependency-Check has a second digest ARG, `<TOOL>_SHA256_ARM64`, right after `<TOOL>_SHA256`
  (a SHA-256 of its own, not the amd64 one), and the `arm64)` arm assigns it to `<TOOL>_SHA256`, so the one check
  after each download reads the digest of the file the architecture downloads. The build sandbox keeps the older
  guard, `if [ "$arch" != amd64 ]; then ... exit 1; fi`, and carries no `_ARM64` digest.
The same rules read scan-build-sandbox/Dockerfile (manual scan 07, part 07-1), the build sandbox image: Temurin, Maven,
Gradle and (MS-07N, part 07N-1) the .NET SDKs 8, 9 and 10, each pinned by version and SHA-256 and checked before it is
unpacked (see the sandbox section at the end).
SEC-02b, the rest:
- Every `FROM`, the final stage's base image included, carries `@sha256:<64 hex digits>`; no `# syntax=` directive
  names a BuildKit frontend by tag (the Dockerfile has none: it uses nothing the frontend built into BuildKit lacks).
- Every `pip install` uses `--no-deps` and installs either a checked file or `-r FILE` with `--require-hashes` and
  `--only-binary=:all:`, FILE being a file the Dockerfile copies from the repository
  (scan-runner/semgrep-requirements.txt). In FILE every requirement is `name==version` with at least one
  `--hash=sha256:`; there is no index, link list or included file and no semgrep (its wheel is the checked one); and
  it is made for the SEMGREP_VERSION the Dockerfile installs. A `pip check` follows the last install in the same RUN,
  so a Semgrep bump without a new lock fails the build.
apt-get is left to apt, which checks the Debian archive's signatures itself.

The checker also runs on broken copies of the Dockerfile and of the lock (a removed check, the old pipe into tar,
another tool's digest, a base image by tag, a missing --require-hashes, a requirement without a hash, ...), so a rule
that silently matches nothing fails here instead of passing. Where each digest came from and how it was verified: the
SEC-02 plan (sec-02-scan-runner-checksums.md) and scan-runner/README.md, "Bumping a scanner version" and "Bumping the
base image".
"""
import re
import shlex
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / 'scan-runner'
DOCKERFILE = RUNNER / 'Dockerfile'
README = RUNNER / 'README.md'
LOCK_SCRIPT = RUNNER / 'update-semgrep-requirements.sh'
LOCK_CONSTRAINTS = RUNNER / 'semgrep-constraints.txt'

SHA256_HEX = re.compile(r'[0-9a-f]{64}')
#: Tools whose one download is the same file on every architecture (a Java archive): no `_SHA256_ARM64` digest.
ARCH_NEUTRAL = {'DEPENDENCY_CHECK'}
#: An image reference pinned by digest: the multi-arch index's or one manifest's.
DIGEST_PINNED = re.compile(r'@sha256:[0-9a-f]{64}$')
#: A BuildKit parser directive naming the Dockerfile frontend. Directive names are case-insensitive.
SYNTAX_DIRECTIVE = re.compile(r'^\s*#\s*syntax\s*=\s*(\S*)', re.I | re.M)
#: A line of the lock: `name==version` and one or more sha256 hashes, nothing else.
LOCK_REQUIREMENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9][A-Za-z0-9._+!-]*'
                              r'(?: --hash=sha256:[0-9a-f]{64})+')
LOCK_PIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*==\S+')
VERSION_REF = re.compile(r'\$\{?([A-Z][A-Z0-9_]*_VERSION)\b')
CHECK = re.compile(r'^echo "\$\{(?P<arg>[A-Z][A-Z0-9_]*)\}  (?P<path>[^"]+)" \| sha256sum (?:--strict )?(?:-c|--check)'
                   r'(?: -)?$')
#: pip options that take a value as the next word.
PIP_VALUE_OPTIONS = {'-c', '--constraint', '-d', '--dest', '-i', '--index-url', '--extra-index-url', '-f',
                     '--find-links', '-t', '--target', '--prefix', '--root', '--platform', '--python-version',
                     '--only-binary', '--no-binary'}
#: Words after which the next word is run as a command (so `apt-get install curl` does not read as a download).
COMMAND_BEFORE = {'|', '||', ';', '&', '(', 'if', 'then', 'else', 'do', 'while', 'until', '!', 'exec', 'env',
                  'command', 'sudo', 'xargs', 'time'}


def instructions(text):
    """The Dockerfile's instructions as (KEYWORD, argument): comment lines dropped, continued lines joined.

    Docker removes comment lines before it joins continued lines, so a comment inside a RUN is dropped here too.
    """
    result, current = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.endswith('\\'):
            current.append(line[:-1].strip())
            continue
        current.append(line)
        keyword, _, argument = ' '.join(current).partition(' ')
        result.append((keyword.upper(), argument.strip()))
        current = []
    return result


def run_steps(argument):
    """The commands of a RUN, split at `&&`."""
    return [step.strip() for step in re.split(r'\s&&\s', argument) if step.strip()]


def words(step):
    lexer = shlex.shlex(step, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def _command(tokens, *names):
    """Index of the first word that runs one of `names` as a command (`python3 -m pip` counts as pip), else None."""
    for i, token in enumerate(tokens):
        runs = (i == 0 or tokens[i - 1] in COMMAND_BEFORE
                or (i >= 2 and tokens[i - 1] == '-m' and re.fullmatch(r'python[0-9.]*', tokens[i - 2])))
        if runs and token in names:
            return i
    return None


def _option_value(tokens, *names):
    """The value of the first of `names` in tokens (`-o x`, `--output x`, `--output=x`, `-fsSLo x`), else None."""
    for i, token in enumerate(tokens):
        for name in names:
            if token == name and i + 1 < len(tokens):
                return tokens[i + 1]
            if name.startswith('--') and token.startswith(name + '='):
                return token[len(name) + 1:]
            if (len(name) == 2 and re.fullmatch(r'-[A-Za-z]+', token) and token.endswith(name[1])
                    and i + 1 < len(tokens)):
                return tokens[i + 1]
    return None


def _download(step, problems):
    """(target, is_directory) when the step downloads something, else None. Adds what is wrong with it to problems."""
    tokens = words(step)
    fetch = _command(tokens, 'curl', 'wget')
    if fetch is not None:
        tool, rest = tokens[fetch], tokens[fetch + 1:]
        if any(t in ('|', '||', ';', '&', '>', '>>') for t in rest):
            problems.append(f'{tool} does not write to its own file, or does more in the same command: {step}')
            return None
        if tool == 'curl':
            if any(t in ('-O', '--remote-name', '--remote-name-all') for t in rest):
                problems.append(f'curl takes the file name from the URL; name the file with -o: {step}')
                return None
            target = _option_value(rest, '-o', '--output')
        else:
            target = _option_value(rest, '-O', '--output-document')
        if not target or target == '-':
            problems.append(f'{tool} writes to stdout instead of a file: {step}')
            return None
        return target, False
    pip = _command(tokens, 'pip', 'pip3')
    if pip is not None and tokens[pip + 1:pip + 2] == ['download']:
        rest = tokens[pip + 2:]
        target = _option_value(rest, '-d', '--dest')
        if not target:
            problems.append(f'pip download without --dest: {step}')
            return None
        for needed in ('--no-deps', '--only-binary=:all:'):
            if needed not in rest:
                problems.append(f'pip download without {needed}: every file it fetches must be one the check sees: '
                                f'{step}')
        return target.rstrip('/'), True
    return None


def _pip(step, verb):
    """The words after `pip <verb>` when the step runs that pip command, else None."""
    tokens = words(step)
    pip = _command(tokens, 'pip', 'pip3')
    if pip is None or tokens[pip + 1:pip + 2] != [verb]:
        return None
    return tokens[pip + 2:]


def _only_binary_all(rest):
    return any(token == '--only-binary=:all:' or (token == '--only-binary' and rest[i + 1:i + 2] == [':all:'])
               for i, token in enumerate(rest))


def read_from_repository(relative):
    """The text of a file in the build context (scan-runner/), or None when it is not there."""
    path = RUNNER / relative
    return path.read_text() if path.is_file() else None


def copied_files(instructions_):
    """{path in the image: path in the build context} for every `COPY <source> <dest>` of repository files."""
    copies = {}
    for keyword, argument in instructions_:
        if keyword != 'COPY' or '--from=' in argument:
            continue
        *sources, dest = [w for w in argument.split() if not w.startswith('--')]
        for source in sources:
            copies[(dest + source.rsplit('/', 1)[-1]) if dest.endswith('/') else dest] = source
    return copies


def requirement_lines(text):
    """The logical lines of a pip requirements file: a trailing `\\` joins the next line, comments and blanks go."""
    lines, current = [], []
    for raw in text.splitlines():
        if not current and raw.lstrip().startswith('#'):
            continue
        current.append(raw.strip().removesuffix('\\'))
        if not raw.rstrip().endswith('\\'):
            line = re.sub(r'(^|\s+)#.*$', '', ' '.join(part.strip() for part in current)).strip()
            if line:
                lines.append(line)
            current = []
    return lines


def canonical(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def lock_pins(text):
    """{canonical name: version} for the `name==version` lines of a requirements or constraints file."""
    pins = {}
    for line in requirement_lines(text):
        if LOCK_PIN.match(line):
            name, _, version = line.split()[0].partition('==')
            pins[canonical(name)] = version
    return pins


def constraint_problems(lock_text, constraints_text):
    """Where the lock disagrees with the constraints it was made under (a package the lock does not need is fine)."""
    locked = lock_pins(lock_text)
    return [f'{name}=={version} is a constraint but the lock has {name}=={locked[name]}: run '
            f'scan-runner/update-semgrep-requirements.sh'
            for name, version in lock_pins(constraints_text).items() if name in locked and locked[name] != version]


def lock_problems(text, semgrep_version):
    """What is wrong with `text` as the hash lock `pip install --require-hashes -r` reads; [] when nothing is."""
    problems, seen = [], set()
    for line in requirement_lines(text):
        name = line.split()[0]
        if line in ('--only-binary :all:', '--only-binary=:all:'):
            continue  # the one option pip-compile writes: it only narrows what pip may pick
        if line.startswith('-'):
            problems.append(f'the lock has the option line {line[:60]!r}; an index, a link list or an included file '
                            f'would let pip fetch what the hashes do not cover')
        elif LOCK_REQUIREMENT.fullmatch(line):
            package = canonical(name.split('==')[0])
            if package in seen:
                problems.append(f'{name} is listed twice')
            if package == 'semgrep':
                problems.append('the lock lists semgrep itself; its wheel is the one the Dockerfile checks and '
                                'installs')
            seen.add(package)
        elif not LOCK_PIN.match(line):
            problems.append(f'the lock has a line that is not `name==version` with hashes: {line[:60]!r}')
        elif '--hash=' not in line:
            problems.append(f'{name} has no hash')
        else:
            problems.append(f'{name} is not `name==version` followed only by sha256:<64 lower-case hex digits> hashes: '
                            f'{line[:60]!r}')
    if not seen:
        problems.append('the lock lists no requirement')
    made_for = re.search(r'^# semgrep==(\S+)\s*$', text, re.M)
    if not made_for:
        problems.append('the lock does not say which Semgrep it is for (a `# semgrep==<version>` line)')
    elif made_for.group(1) != semgrep_version:
        problems.append(f'the lock is for semgrep {made_for.group(1)} but the Dockerfile installs {semgrep_version}: '
                        f'run scan-runner/update-semgrep-requirements.sh')
    return problems


def _pip_install_problems(step, checked_dirs, copies, read_source, semgrep_version):
    rest = _pip(step, 'install')
    if rest is None:
        return []
    problems, requirement_files, skip = [], [], False
    if '--no-deps' not in rest:
        problems.append(f'pip install without --no-deps resolves dependencies from the index, where nothing checks '
                        f'them: {step}')
    for i, token in enumerate(rest):
        if skip:
            skip = False
        elif token in ('-r', '--requirement'):
            requirement_files.extend(rest[i + 1:i + 2])
            skip = True
        elif token.startswith('--requirement='):
            requirement_files.append(token.partition('=')[2])
        elif token in PIP_VALUE_OPTIONS:
            skip = True
        elif token.startswith('-'):
            continue
        elif not any(token.startswith(d + '/') for d in checked_dirs):
            problems.append(f'pip installs {token!r} from the index instead of a checked file: {step}')
    if requirement_files:
        if '--require-hashes' not in rest:
            problems.append(f'pip installs from a requirements file without --require-hashes, so nothing makes it '
                            f'hash what it fetches: {step}')
        if not _only_binary_all(rest):
            problems.append(f'pip installs from a requirements file without --only-binary=:all:, so it could build a '
                            f'source archive and fetch its build requirements unchecked: {step}')
    for path in requirement_files:
        source = copies.get(path)
        text = read_source(source) if source else None
        if text is None:
            problems.append(f'pip installs from {path}, which is not a file the Dockerfile copies from the repository')
        else:
            problems.extend(f'{source}: {problem}' for problem in lock_problems(text, semgrep_version))
    return problems


def case_guard(before):
    """{arm pattern: arm body} of the `case "$arch" in ... esac` in `before` (the steps before the first download).

    None when there is no such case. The arms are split at `;;`.
    """
    found = re.search(r'case "\$arch" in (?P<arms>.*?)\s*esac\b', before, re.S)
    if not found:
        return None
    arms = {}
    for arm in found.group('arms').split(';;'):
        pattern, closing, body = arm.strip().partition(')')
        if closing and pattern.strip():
            arms[pattern.strip()] = body.strip()
    return arms


def architecture_problems(before, names, values):
    """What is wrong with the architecture guard in `before` and with the `_SHA256_ARM64` ARGs `names`/`values` hold."""
    if 'dpkg --print-architecture' not in before:
        return ['no architecture guard before the first download: the build must read `dpkg --print-architecture` and '
                'stop on an architecture it has no pinned digest for']
    problems = []
    arm_digests = [name for name in names if name.endswith('_SHA256_ARM64')]
    arms = case_guard(before)
    if arms is None:
        if not re.search(r'!= amd64\b.*\bexit 1\b', before):
            problems.append('no architecture guard before the first download: the digests are those of the amd64 files')
        if arm_digests:
            problems.append(f'{arm_digests[0]} is pinned but the guard before the first download stops every '
                            f'architecture but amd64')
        return problems
    if set(arms) != {'amd64', 'arm64', '*'}:
        return [f'the architecture guard must have exactly an amd64), an arm64) and a *) arm, it has {sorted(arms)}']
    if not re.search(r'\bexit 1\b', arms['*']):
        problems.append('the *) arm of the architecture guard does not stop the build (exit 1): another architecture '
                        'would download files no digest is pinned for')
    for name in names:
        if not name.endswith('_SHA256'):
            continue
        tool = name[:-len('_SHA256')]
        assign = f'{name}="${name}_ARM64"'
        if tool in ARCH_NEUTRAL:
            if f'{name}_ARM64' in names:
                problems.append(f'ARG {name}_ARM64: {tool} is listed as the same file on every architecture')
        elif f'{name}_ARM64' not in names:
            problems.append(f'ARG {name} has no ARG {name}_ARM64 for the arm64 file (a tool that is the same file on '
                            f'every architecture belongs in ARCH_NEUTRAL)')
        elif assign not in arms['arm64']:
            problems.append(f'{name}_ARM64 is not assigned to {name} in the arm64) arm, so the arm64 download would '
                            f'be checked with the amd64 digest of {tool}')
        elif assign in arms['amd64']:
            problems.append(f'{name}_ARM64 is assigned to {name} in the amd64) arm')
    for name in arm_digests:
        base = name[:-len('_ARM64')]
        if names[names.index(name) - 1:names.index(name)] != [base]:
            problems.append(f'ARG {name} does not follow ARG {base}')
        if not SHA256_HEX.fullmatch(values[name]):
            problems.append(f'ARG {name} is not a SHA-256 in lower-case hex: {values[name]!r}')
        elif values[name] == values.get(base):
            problems.append(f'ARG {name} is the same digest as {base}: the arm64 file is not the amd64 one')
    return problems


def violations(text, read_source=read_from_repository):
    """Everything in `text` (a Dockerfile) that breaks the SEC-02 and SEC-02b rules, as sentences; [] when it keeps all.

    `read_source(path)` gives the text of a file in the build context, or None: the lock `pip install -r` reads.
    """
    problems = []
    parsed = instructions(text)
    froms = [i for i, (keyword, _) in enumerate(parsed) if keyword == 'FROM']
    stage = parsed[froms[-1] + 1:] if froms else parsed

    # A `# syntax=` directive makes the build fetch a frontend image from Docker Hub before it reads the first line.
    for directive in SYNTAX_DIRECTIVE.finditer(text):
        if not DIGEST_PINNED.search(directive.group(1)):
            problems.append(f'the `# syntax={directive.group(1)}` directive pulls a BuildKit frontend by tag at build '
                            f'time: remove it, or pin it by digest (@sha256:<64 hex digits>)')

    # Content taken from another image is a download too, the final stage's base image included.
    stages = set()
    for index in froms:
        image, *rest = [w for w in parsed[index][1].split() if not w.startswith('--')]
        if image not in stages and image != 'scratch' and not DIGEST_PINNED.search(image):
            what = 'the base image is' if index == froms[-1] else 'a build stage from another image is'
            problems.append(f'FROM {image}: {what} pinned by digest (@sha256:<64 hex digits>)')
        if len(rest) == 2 and rest[0].upper() == 'AS':
            stages.add(rest[1])
    for keyword, argument in parsed:
        source = re.search(r'--from=(\S+)', argument) if keyword == 'COPY' else None
        image = source.group(1) if source else None
        if image and not (image in stages or image.isdigit() or DIGEST_PINNED.search(image)):
            problems.append(f'COPY --from={image}: files from another image are pinned by digest (@sha256:)')

    args = [argument.partition('=') for keyword, argument in stage if keyword == 'ARG']
    names = [name.strip() for name, _, _ in args]
    values = {name.strip(): value.strip() for name, _, value in args}
    for i, name in enumerate(names):
        if name.endswith('_VERSION'):
            digest = name[:-len('_VERSION')] + '_SHA256'
            if names[i + 1:i + 2] != [digest]:
                problems.append(f'ARG {name} is not followed by ARG {digest}')
        elif name.endswith('_SHA256'):
            if names[i - 1:i] != [name[:-len('_SHA256')] + '_VERSION']:
                problems.append(f'ARG {name} does not follow its version ARG')
            if not SHA256_HEX.fullmatch(values[name]):
                problems.append(f'ARG {name} is not a SHA-256 in lower-case hex: {values[name]!r}')

    copies, semgrep_version = copied_files(stage), values.get('SEMGREP_VERSION')
    used_digests = set()
    for keyword, argument in stage:
        if keyword == 'ADD' and re.search(r'https?://', argument) and '--checksum=sha256:' not in argument:
            problems.append(f'ADD of a URL without --checksum: {argument}')
        if keyword != 'RUN':
            continue
        steps = run_steps(argument)
        checked_dirs, first_download = [], None
        for n, step in enumerate(steps):
            problems.extend(_pip_install_problems(step, checked_dirs, copies, read_source, semgrep_version))
            download = _download(step, problems)
            if download is None:
                continue
            target, is_directory = download
            first_download = n if first_download is None else first_download
            versions = sorted(set(VERSION_REF.findall(step)))
            if len(versions) != 1:
                problems.append(f'the download names {len(versions)} version ARGs, so no one digest applies: {step}')
                continue
            expected = versions[0][:-len('_VERSION')] + '_SHA256'
            check = CHECK.match(steps[n + 1]) if n + 1 < len(steps) else None
            if not check:
                problems.append(f'the download of {target} is not followed by a sha256sum check of it: {step}')
                continue
            path = check.group('path')
            if check.group('arg') != expected:
                problems.append(f'{target} is checked with {check.group("arg")}, not {expected}')
            elif is_directory and not (path.startswith(f'$(ls {target}/') and path.endswith(')')):
                problems.append(f'the check after downloading into {target}/ checks {path}, not a file from it')
            elif not is_directory and path != target:
                problems.append(f'the check after downloading {target} checks {path} instead')
            else:
                used_digests.add(expected)
                if is_directory:
                    checked_dirs.append(target)
        installs = [n for n, step in enumerate(steps) if _pip(step, 'install') is not None]
        if installs and not any(_pip(step, 'check') is not None for step in steps[installs[-1] + 1:]):
            problems.append('pip install --no-deps leaves the dependencies unchecked: a `pip check` has to follow the '
                            'last pip install in the same RUN')
        if first_download is not None:
            problems.extend(architecture_problems(' && '.join(steps[:first_download]), names, values))

    for name in names:
        if name.endswith('_SHA256') and name not in used_digests:
            problems.append(f'ARG {name} is not used by any sha256sum check')
    return problems


DOCKERFILE_TEXT = DOCKERFILE.read_text()
LOCK_TEXT = read_from_repository('semgrep-requirements.txt') or ''
SEMGREP_VERSION = re.search(r'^ARG SEMGREP_VERSION=(\S+)$', DOCKERFILE_TEXT, re.M).group(1)


def test_the_scan_runner_dockerfile_keeps_every_rule():
    assert violations(DOCKERFILE_TEXT) == []


def test_semgrep_dependencies_install_from_the_copied_hash_lock():
    """The rules above pass a Dockerfile that installs no dependencies at all; this says that it does."""
    parsed = instructions(DOCKERFILE_TEXT)
    from_lock = [step for keyword, argument in parsed if keyword == 'RUN' for step in run_steps(argument)
                 if '-r /tmp/semgrep-requirements.txt' in step and _pip(step, 'install') is not None]
    assert len(from_lock) == 1
    assert {'--require-hashes', '--no-deps', '--only-binary=:all:'} <= set(words(from_lock[0]))
    assert copied_files(parsed)['/tmp/semgrep-requirements.txt'] == 'semgrep-requirements.txt'


def test_the_lock_pins_every_dependency_by_hash_for_this_semgrep():
    assert lock_problems(LOCK_TEXT, SEMGREP_VERSION) == []


def test_the_lock_keeps_to_the_constraints_it_was_made_under():
    pins = lock_pins(LOCK_CONSTRAINTS.read_text())
    assert pins and set(pins) & set(lock_pins(LOCK_TEXT)), 'the constraints would pin nothing the lock contains'
    assert constraint_problems(LOCK_TEXT, LOCK_CONSTRAINTS.read_text()) == []


def test_a_lock_that_breaks_a_constraint_is_caught():
    constraints, locked = LOCK_CONSTRAINTS.read_text(), lock_pins(LOCK_TEXT)
    name, version = next((name, version) for name, version in lock_pins(constraints).items() if name in locked)
    broken = LOCK_TEXT.replace(f'{name}=={version}', f'{name}==0.0.1', 1)
    assert broken != LOCK_TEXT
    assert constraint_problems(broken, constraints) == [
        f'{name}=={version} is a constraint but the lock has {name}==0.0.1: run '
        f'scan-runner/update-semgrep-requirements.sh']


def test_a_syntax_frontend_pinned_by_digest_is_accepted():
    assert violations('# syntax=docker/dockerfile:1.7@sha256:' + 'a' * 64 + '\n' + DOCKERFILE_TEXT) == []


def test_a_later_stage_may_build_on_an_earlier_one():
    base = re.search(r'^FROM \S+\n', DOCKERFILE_TEXT, re.M).group(0)
    assert violations(DOCKERFILE_TEXT.replace(base, base.rstrip('\n') + ' AS base\nFROM base\n', 1)) == []


def test_the_readme_says_how_to_bump_each_pinned_tool():
    readme = README.read_text()
    assert '## Bumping a scanner version' in readme
    for keyword, argument in instructions(DOCKERFILE_TEXT):
        name = argument.partition('=')[0]
        if keyword == 'ARG' and name.endswith(('_SHA256', '_SHA256_ARM64')):
            assert f'`{name}`' in readme, name


def test_the_readme_says_how_to_regenerate_the_lock_and_to_move_the_base_image():
    readme = README.read_text()
    assert LOCK_SCRIPT.is_file() and LOCK_CONSTRAINTS.is_file()
    assert 'scan-runner/update-semgrep-requirements.sh' in readme
    assert '## Bumping the base image' in readme
    assert 'docker buildx imagetools inspect' in readme


def _replace(old, new):
    def edit(text):
        assert old in text, f'the Dockerfile no longer contains {old!r}; update this broken example'
        return text.replace(old, new, 1)
    return edit


TRIVY_DOWNLOAD = (
    ' && curl -fsSL -o /tmp/downloads/trivy.tar.gz \\\n'
    '      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/'
    'trivy_${TRIVY_VERSION}_${trivy_file}.tar.gz" \\\n')
TRIVY_CHECK = ' && echo "${TRIVY_SHA256}  /tmp/downloads/trivy.tar.gz" | sha256sum --strict --check - \\\n'
TRIVY_UNPACK = ' && tar -xzf /tmp/downloads/trivy.tar.gz -C /opt/tools trivy \\\n'
SYFT_CHECK = '${SYFT_SHA256}  /tmp/downloads/syft.tar.gz'
SYFT_DIGEST = re.search(r'ARG SYFT_SHA256=\w+\n', DOCKERFILE_TEXT).group(0)
SEMGREP_WHEEL = ' /tmp/downloads/semgrep/semgrep-${SEMGREP_VERSION}-*.whl \\\n'
GUARD = re.search(r'RUN arch=.*?esac \\\n && ', DOCKERFILE_TEXT, re.S).group(0)
OTHER_ARCH_ARM = re.search(r'      \*\) \\\n.*?exit 1 ;; \\\n', DOCKERFILE_TEXT, re.S).group(0)
SYFT_ARM64 = re.search(r'ARG SYFT_SHA256_ARM64=\w+\n', DOCKERFILE_TEXT).group(0)
TRIVY_ARM64 = re.search(r'ARG TRIVY_SHA256_ARM64=\w+\n', DOCKERFILE_TEXT).group(0)
TRIVY_AMD64 = re.search(r'ARG TRIVY_SHA256=(\w+)\n', DOCKERFILE_TEXT).group(1)
TRIVY_ASSIGN = 'TRIVY_SHA256="$TRIVY_SHA256_ARM64"; '


def _move_syft_arm64_after_trivy(text):
    assert SYFT_ARM64 in text and TRIVY_ARM64 in text
    return text.replace(SYFT_ARM64, '', 1).replace(TRIVY_ARM64, TRIVY_ARM64 + SYFT_ARM64, 1)
BASE_FROM = re.search(r'^FROM \S+\n', DOCKERFILE_TEXT, re.M).group(0)
LOCK_INSTALL = '--require-hashes --no-deps --only-binary=:all: -r /tmp/semgrep-requirements.txt'
WHEEL_INSTALL = '--disable-pip-version-check --no-deps \\\n      /tmp/downloads/semgrep/'

BROKEN = {
    'a check removed': (
        _replace(' && echo "' + SYFT_CHECK + '" | sha256sum --strict --check - \\\n', ''),
        'download of /tmp/downloads/syft.tar.gz is not followed by a sha256sum check'),
    'the old pipe into tar': (
        _replace(TRIVY_DOWNLOAD + TRIVY_CHECK + TRIVY_UNPACK,
                 ' && curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_'
                 '${TRIVY_VERSION}_Linux-64bit.tar.gz" | tar -xz -C /opt/tools trivy \\\n'),
        'curl does not write to its own file'),
    'wget into a pipe': (
        _replace(TRIVY_DOWNLOAD + TRIVY_CHECK + TRIVY_UNPACK,
                 ' && wget -qO- "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_'
                 '${TRIVY_VERSION}_Linux-64bit.tar.gz" | tar -xz -C /opt/tools trivy \\\n'),
        'wget does not write to its own file'),
    'the file unpacked before its check': (
        _replace(TRIVY_CHECK + TRIVY_UNPACK, TRIVY_UNPACK + TRIVY_CHECK),
        'download of /tmp/downloads/trivy.tar.gz is not followed by a sha256sum check'),
    "another tool's digest": (
        _replace(SYFT_CHECK, '${TRIVY_SHA256}  /tmp/downloads/syft.tar.gz'),
        '/tmp/downloads/syft.tar.gz is checked with TRIVY_SHA256, not SYFT_SHA256'),
    'another file checked': (
        _replace(SYFT_CHECK, '${SYFT_SHA256}  /tmp/downloads/trivy.tar.gz'),
        'checks /tmp/downloads/trivy.tar.gz instead'),
    'a version without its digest': (
        _replace(SYFT_DIGEST, ''),
        'ARG SYFT_VERSION is not followed by ARG SYFT_SHA256'),
    'a new tool without a digest': (
        _replace('ENV HOME=/tmp', 'ARG GRYPE_VERSION=0.99.0\n\nENV HOME=/tmp'),
        'ARG GRYPE_VERSION is not followed by ARG GRYPE_SHA256'),
    'a short digest': (
        _replace(SYFT_DIGEST, SYFT_DIGEST[:-2] + '\n'),
        'ARG SYFT_SHA256 is not a SHA-256'),
    'semgrep from the index': (
        _replace(SEMGREP_WHEEL, ' "semgrep==${SEMGREP_VERSION}" \\\n'),
        "pip installs 'semgrep==${SEMGREP_VERSION}' from the index"),
    'pip download of every dependency': (
        _replace('pip download --no-cache-dir --no-deps', 'pip download --no-cache-dir'),
        'pip download without --no-deps'),
    'a name taken from the URL': (
        _replace('curl -fsSL -o /tmp/downloads/trivy.tar.gz \\\n', 'curl -fsSL -O \\\n'),
        'curl takes the file name from the URL'),
    'ADD of a URL': (
        _replace('ENV HOME=/tmp', 'ADD https://example.invalid/tool.tar.gz /opt/tools/\nENV HOME=/tmp'),
        'ADD of a URL without --checksum'),
    'a tool copied from an image by tag': (
        _replace('COPY runner.py', 'COPY --from=aquasec/trivy:0.74.0 /usr/local/bin/trivy /opt/tools/trivy\n'
                                   'COPY runner.py'),
        'COPY --from=aquasec/trivy:0.74.0: files from another image are pinned by digest'),
    'a build stage from an image by tag': (
        _replace('FROM debian:bookworm-slim', 'FROM aquasec/trivy:0.74.0 AS trivy\nFROM debian:bookworm-slim'),
        'FROM aquasec/trivy:0.74.0: a build stage from another image is pinned by digest'),
    'no architecture guard': (
        _replace(GUARD, 'RUN '),
        'no architecture guard before the first download'),
    'a guard that lets another architecture through': (
        _replace(OTHER_ARCH_ARM, ''),
        'the architecture guard must have exactly an amd64), an arm64) and a *) arm'),
    'a guard whose other-architecture arm does not stop': (
        _replace('exit 1 ;; \\\n    esac', 'true ;; \\\n    esac'),
        'does not stop the build'),
    'an arm64 digest that is the amd64 one': (
        _replace(TRIVY_ARM64, f'ARG TRIVY_SHA256_ARM64={TRIVY_AMD64}\n'),
        'ARG TRIVY_SHA256_ARM64 is the same digest as TRIVY_SHA256'),
    'an arm64 digest that is not used': (
        _replace(TRIVY_ASSIGN, ''),
        'TRIVY_SHA256_ARM64 is not assigned to TRIVY_SHA256 in the arm64) arm'),
    'a tool without an arm64 digest': (
        _replace(SYFT_ARM64, ''),
        'ARG SYFT_SHA256 has no ARG SYFT_SHA256_ARM64'),
    'a short arm64 digest': (
        _replace(SYFT_ARM64, SYFT_ARM64[:-2] + '\n'),
        'ARG SYFT_SHA256_ARM64 is not a SHA-256'),
    'an arm64 digest away from its amd64 one': (
        _move_syft_arm64_after_trivy,
        'ARG SYFT_SHA256_ARM64 does not follow ARG SYFT_SHA256'),
    'an arm64 digest for the architecture-neutral tool': (
        _replace('ENV HOME=/tmp', 'ARG DEPENDENCY_CHECK_SHA256_ARM64=' + 'b' * 64 + '\n\nENV HOME=/tmp'),
        'DEPENDENCY_CHECK is listed as the same file on every architecture'),
    'an amd64-only guard with an arm64 digest': (
        lambda text: text.replace(GUARD, 'RUN arch="$(dpkg --print-architecture)" \\\n && if [ "$arch" != amd64 ]; then '
                                         'exit 1; fi \\\n && ', 1),
        'is pinned but the guard before the first download stops every architecture but amd64'),
    # SEC-02b
    'the base image by tag': (
        _replace(BASE_FROM, 'FROM debian:bookworm-slim\n'),
        'FROM debian:bookworm-slim: the base image is pinned by digest'),
    'a base image digest of the wrong length': (
        _replace(BASE_FROM, BASE_FROM[:-3] + '\n'),
        'the base image is pinned by digest'),
    'a syntax frontend by tag': (
        _replace('# Build context:', '# syntax=docker/dockerfile:1.7\n# Build context:'),
        'syntax=docker/dockerfile:1.7` directive pulls a BuildKit frontend by tag'),
    'a syntax frontend by tag, written loosely': (
        _replace('# Build context:', '#Syntax = docker/dockerfile:1\n# Build context:'),
        'directive pulls a BuildKit frontend by tag'),
    'dependencies installed without --require-hashes': (
        _replace(LOCK_INSTALL, '--no-deps --only-binary=:all: -r /tmp/semgrep-requirements.txt'),
        'without --require-hashes'),
    'dependencies installed with dependency resolution': (
        _replace(LOCK_INSTALL, '--require-hashes --only-binary=:all: -r /tmp/semgrep-requirements.txt'),
        'pip install without --no-deps'),
    'dependencies installed with source archives allowed': (
        _replace(LOCK_INSTALL, '--require-hashes --no-deps -r /tmp/semgrep-requirements.txt'),
        'without --only-binary=:all:'),
    'the semgrep wheel installed with its dependencies resolved': (
        _replace(WHEEL_INSTALL, '--disable-pip-version-check \\\n      /tmp/downloads/semgrep/'),
        'pip install without --no-deps'),
    'no pip check after the installs': (
        _replace(' && python3 -m pip check \\\n', ''),
        'a `pip check` has to follow'),
    'a requirements file that is not in the repository': (
        _replace('COPY semgrep-requirements.txt /tmp/semgrep-requirements.txt\n', ''),
        'which is not a file the Dockerfile copies from the repository'),
}


@pytest.mark.parametrize('case', sorted(BROKEN))
def test_the_checker_catches(case):
    edit, expected = BROKEN[case]
    broken = edit(DOCKERFILE_TEXT)
    assert broken != DOCKERFILE_TEXT
    found = violations(broken)
    assert any(expected in problem for problem in found), found


def _lock_edit(pattern, replacement):
    def edit(text):
        broken, count = re.subn(pattern, replacement, text, count=1, flags=re.M)
        assert count, f'the lock no longer contains {pattern!r}; update this broken example'
        return broken
    return edit


FIRST_REQUIREMENT = r'^[A-Za-z0-9][A-Za-z0-9._-]*==\S+ \\\n(?:    --hash=\S+(?: \\)?\n)+'
OTHER_HASH = 'a' * 64

BROKEN_LOCKS = {
    'a requirement without hashes': (
        _lock_edit(r'^(?P<pin>[A-Za-z0-9][A-Za-z0-9._-]*==\S+) \\\n(?:    --hash=\S+(?: \\)?\n)+', r'\g<pin>\n'),
        ' has no hash'),
    'a requirement that is not pinned': (
        _lock_edit(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==', r'\1>='),
        'not `name==version` with hashes'),
    'a hash of another kind': (
        _lock_edit(r'--hash=sha256:', '--hash=sha512:'),
        'followed only by sha256'),
    'a hash that is too short': (
        _lock_edit(r'(--hash=sha256:[0-9a-f]{62})[0-9a-f]{2}', r'\1'),
        'followed only by sha256'),
    'an extra index': (
        lambda text: '--extra-index-url https://example.invalid/simple\n' + text,
        'has the option line'),
    'a link list': (
        lambda text: '-f https://example.invalid/wheels\n' + text,
        'has the option line'),
    'an included file': (
        lambda text: '-r other-requirements.txt\n' + text,
        'has the option line'),
    'a requirement from a URL': (
        lambda text: text + f'foo @ https://example.invalid/foo-1.0-py3-none-any.whl --hash=sha256:{OTHER_HASH}\n',
        'not `name==version` with hashes'),
    'semgrep listed in the lock': (
        lambda text: text + f'semgrep=={SEMGREP_VERSION} \\\n    --hash=sha256:{OTHER_HASH}\n',
        'lists semgrep itself'),
    'a requirement listed twice': (
        lambda text: text + re.search(FIRST_REQUIREMENT, text, re.M).group(0),
        'is listed twice'),
    'a lock for another semgrep': (
        _lock_edit(r'^# semgrep==\S+$', '# semgrep==0.0.1'),
        'the lock is for semgrep 0.0.1'),
    'a lock that does not say which semgrep': (
        _lock_edit(r'^# semgrep==\S+\n', ''),
        'does not say which Semgrep'),
    'an empty lock': (
        lambda text: '',
        'lists no requirement'),
}


@pytest.mark.parametrize('case', sorted(BROKEN_LOCKS))
def test_the_checker_catches_a_broken_lock(case):
    edit, expected = BROKEN_LOCKS[case]
    broken = edit(LOCK_TEXT)
    assert broken != LOCK_TEXT
    found = violations(DOCKERFILE_TEXT, read_source=lambda relative: broken)
    assert any(expected in problem for problem in found), found


# ---------------------------------------------------------------------------------------------------------------------
# Manual scan 07, part 07-1: the build sandbox image (scan-build-sandbox/Dockerfile) keeps the same rules.

SANDBOX = ROOT / 'scan-build-sandbox'
SANDBOX_DOCKERFILE_TEXT = (SANDBOX / 'Dockerfile').read_text()
SANDBOX_README = (SANDBOX / 'README.md').read_text()
SANDBOX_TOOLS = ('TEMURIN', 'MAVEN', 'GRADLE', 'DOTNET_SDK_8', 'DOTNET_SDK_9', 'DOTNET_SDK_10')


def sandbox_violations(text):
    return violations(text, read_source=lambda relative: None)


def test_the_build_sandbox_dockerfile_keeps_every_rule():
    assert sandbox_violations(SANDBOX_DOCKERFILE_TEXT) == []


def test_the_build_sandbox_pins_exactly_its_tools_and_installs_nothing_from_an_index():
    args = [argument.partition('=')[0] for keyword, argument in instructions(SANDBOX_DOCKERFILE_TEXT) if keyword == 'ARG']
    assert sorted(a for a in args if a.endswith('_VERSION')) == sorted(f'{tool}_VERSION' for tool in SANDBOX_TOOLS)
    assert sorted(a for a in args if a.endswith('_SHA256')) == sorted(f'{tool}_SHA256' for tool in SANDBOX_TOOLS)
    downloads = [step for keyword, argument in instructions(SANDBOX_DOCKERFILE_TEXT) if keyword == 'RUN'
                 for step in run_steps(argument) if _download(step, [])]
    assert len(downloads) == len(SANDBOX_TOOLS)
    # No pip, npm or SDKMAN (`sdk install`). Since MS-07N the word "sdk" is in the .NET SDK's own file name.
    assert not re.search(r'\bpip\b|\bnpm\b|\bsdk (?:install|use)\b|sdkman', SANDBOX_DOCKERFILE_TEXT.replace('# ', ''),
                         re.I)


def test_the_dotnet_sdks_are_microsofts_files_unpacked_into_one_root_oldest_first():
    """MS-07N, 07N-1 (decision K2): the three SDKs share DOTNET_ROOT, the newest unpacked last so its `dotnet` host stays;
    each comes from builds.dotnet.microsoft.com under the version its own ARG names."""
    downloads = [step for keyword, argument in instructions(SANDBOX_DOCKERFILE_TEXT) if keyword == 'RUN'
                 for step in run_steps(argument) if 'dotnet-sdk-' in step and _download(step, [])]
    assert [VERSION_REF.findall(step)[0] for step in downloads] == [
        'DOTNET_SDK_8_VERSION', 'DOTNET_SDK_9_VERSION', 'DOTNET_SDK_10_VERSION']
    for step in downloads:
        assert '"https://builds.dotnet.microsoft.com/dotnet/Sdk/${' in step and '-linux-x64.tar.gz"' in step
    unpacks = re.findall(r'tar -xzf /tmp/downloads/(dotnet-sdk-\d+)\.tar\.gz -C /opt/dotnet\b', SANDBOX_DOCKERFILE_TEXT)
    assert unpacks == ['dotnet-sdk-8', 'dotnet-sdk-9', 'dotnet-sdk-10']
    for name in ('DOTNET_ROOT=/opt/dotnet', 'DOTNET_CLI_TELEMETRY_OPTOUT=1', 'DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1',
                 'DOTNET_GENERATE_ASPNET_CERTIFICATE=0', 'DOTNET_NOLOGO=1', 'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1',
                 'DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1', 'DOTNET_ADD_GLOBAL_TOOLS_TO_PATH=0'):
        assert name in SANDBOX_DOCKERFILE_TEXT, name


def test_the_build_sandbox_base_image_is_the_runners_base_image():
    pattern = re.compile(r'^FROM (debian:bookworm-slim@sha256:[0-9a-f]{64})$', re.M)
    assert pattern.search(SANDBOX_DOCKERFILE_TEXT).group(1) == pattern.search(DOCKERFILE_TEXT).group(1)


def test_the_build_sandbox_readme_says_how_to_bump_each_pinned_tool_and_the_base_image():
    assert '## Bumping a tool version' in SANDBOX_README and '## Bumping the base image' in SANDBOX_README
    for keyword, argument in instructions(SANDBOX_DOCKERFILE_TEXT):
        name = argument.partition('=')[0]
        if keyword == 'ARG' and name.endswith('_SHA256'):
            assert f'`{name}`' in SANDBOX_README, name


SANDBOX_BROKEN = {
    'a check removed': (
        _replace(' && echo "${MAVEN_SHA256}  /tmp/downloads/maven.tar.gz" | sha256sum --strict --check - \\\n', ''),
        'download of /tmp/downloads/maven.tar.gz is not followed by a sha256sum check'),
    "another tool's digest": (
        _replace('${GRADLE_SHA256}  /tmp/downloads/gradle.zip', '${MAVEN_SHA256}  /tmp/downloads/gradle.zip'),
        '/tmp/downloads/gradle.zip is checked with MAVEN_SHA256, not GRADLE_SHA256'),
    'the jdk unpacked before its check': (
        _replace(' && echo "${TEMURIN_SHA256}  /tmp/downloads/temurin.tar.gz" | sha256sum --strict --check - \\\n'
                 ' && tar -xzf /tmp/downloads/temurin.tar.gz -C /opt/java/openjdk --strip-components=1 \\\n',
                 ' && tar -xzf /tmp/downloads/temurin.tar.gz -C /opt/java/openjdk --strip-components=1 \\\n'
                 ' && echo "${TEMURIN_SHA256}  /tmp/downloads/temurin.tar.gz" | sha256sum --strict --check - \\\n'),
        'download of /tmp/downloads/temurin.tar.gz is not followed by a sha256sum check'),
    'a version without its digest': (
        _replace(re.search(r'ARG GRADLE_SHA256=\w+\n', SANDBOX_DOCKERFILE_TEXT).group(0), ''),
        'ARG GRADLE_VERSION is not followed by ARG GRADLE_SHA256'),
    'a short digest': (
        lambda text: re.sub(r'(ARG MAVEN_SHA256=\w+)\w\w\n', r'\1\n', text, count=1),
        'ARG MAVEN_SHA256 is not a SHA-256'),
    'a download piped into tar': (
        _replace(' && curl -fsSL -o /tmp/downloads/maven.tar.gz \\\n'
                 '      "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/'
                 'apache-maven-${MAVEN_VERSION}-bin.tar.gz" \\\n'
                 ' && echo "${MAVEN_SHA256}  /tmp/downloads/maven.tar.gz" | sha256sum --strict --check - \\\n'
                 ' && tar -xzf /tmp/downloads/maven.tar.gz -C /opt/maven --strip-components=1 \\\n',
                 ' && curl -fsSL "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/'
                 'apache-maven-${MAVEN_VERSION}-bin.tar.gz" | tar -xz -C /opt/maven --strip-components=1 \\\n'),
        'curl does not write to its own file'),
    'a name taken from the url': (
        _replace('curl -fsSL -o /tmp/downloads/gradle.zip \\\n', 'curl -fsSL -O \\\n'),
        'curl takes the file name from the URL'),
    'the base image by tag': (
        lambda text: re.sub(r'^FROM \S+\n', 'FROM debian:bookworm-slim\n', text, count=1, flags=re.M),
        'FROM debian:bookworm-slim: the base image is pinned by digest'),
    'a tool copied from an image by tag': (
        _replace('COPY sandbox.py', 'COPY --from=gradle:8.14-jdk17 /opt/gradle /opt/gradle\nCOPY sandbox.py'),
        'COPY --from=gradle:8.14-jdk17: files from another image are pinned by digest'),
    'no architecture guard': (
        lambda text: re.sub(r'RUN arch=.*?fi \\\n && ', 'RUN ', text, count=1, flags=re.S),
        'no architecture guard before the first download'),
    'a dotnet sdk unpacked before its check': (
        _replace(' && echo "${DOTNET_SDK_9_SHA256}  /tmp/downloads/dotnet-sdk-9.tar.gz" | sha256sum --strict --check - \\\n'
                 ' && tar -xzf /tmp/downloads/dotnet-sdk-9.tar.gz -C /opt/dotnet \\\n',
                 ' && tar -xzf /tmp/downloads/dotnet-sdk-9.tar.gz -C /opt/dotnet \\\n'
                 ' && echo "${DOTNET_SDK_9_SHA256}  /tmp/downloads/dotnet-sdk-9.tar.gz" | sha256sum --strict --check - \\\n'),
        'download of /tmp/downloads/dotnet-sdk-9.tar.gz is not followed by a sha256sum check'),
    "another sdk's digest": (
        _replace('${DOTNET_SDK_10_SHA256}  /tmp/downloads/dotnet-sdk-10.tar.gz',
                 '${DOTNET_SDK_8_SHA256}  /tmp/downloads/dotnet-sdk-10.tar.gz'),
        '/tmp/downloads/dotnet-sdk-10.tar.gz is checked with DOTNET_SDK_8_SHA256, not DOTNET_SDK_10_SHA256'),
}


@pytest.mark.parametrize('case', sorted(SANDBOX_BROKEN))
def test_the_checker_catches_in_the_build_sandbox_dockerfile(case):
    edit, expected = SANDBOX_BROKEN[case]
    broken = edit(SANDBOX_DOCKERFILE_TEXT)
    assert broken != SANDBOX_DOCKERFILE_TEXT
    found = sandbox_violations(broken)
    assert any(expected in problem for problem in found), found
