"""OSS-01 R-01: the application image builds from a base image that has no Poetry, and stays the same from one that has.

Static checks of `.docker/Dockerfile`, `.docker/install_poetry.sh`, `.docker/poetry-requirements.txt` and `.dockerignore`;
no image is built here (the build is proven on the acceptance machine). Pinned:
- every stage that calls `poetry` runs `.docker/install_poetry.sh` first, from the two files it copies by name;
- the script leaves a base image's own Poetry alone, and otherwise installs the hash lock, wheels only and nothing
  outside it, into `/opt/poetry`, with its one link outside `/usr/local/bin`;
- the final stage takes exactly two directories from the builder, neither of which can hold that Poetry, and the two
  Poetry files leave the application tree before it is copied;
- the lock: every requirement has a version and at least one SHA-256, Poetry itself is in it, and its version can read
  `poetry.lock`;
- the product's licence text and copyright notice reach the application image through the build context (`!LICENSE`,
  `!NOTICE`), and no instruction names either file, so a tree without them still builds; the scan runner and build
  sandbox images copy their whole `notices/` directory, which holds copies of both in the published tree;
- each of the three images is labelled with the product's licence, and with a source address only when the build
  gives one.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCKER = ROOT / '.docker'
DOCKERFILE = DOCKER / 'Dockerfile'
INSTALL = DOCKER / 'install_poetry.sh'
LOCK = DOCKER / 'poetry-requirements.txt'
UPDATE = DOCKER / 'update-poetry-requirements.sh'

COPY_POETRY_FILES = 'COPY .docker/install_poetry.sh .docker/poetry-requirements.txt /tmp/poetry/'
RUN_INSTALL = 'RUN sh /tmp/poetry/install_poetry.sh'
REQUIREMENT = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\]+)')


def stages():
    """[(name or '', text)] for each stage of the Dockerfile, in order; the last one is the final stage."""
    out = []
    for block in re.split(r'^FROM ', DOCKERFILE.read_text(encoding='utf-8'), flags=re.M)[1:]:
        head = block.split('\n', 1)[0].split()
        name = head[2] if len(head) >= 3 and head[1].lower() == 'as' else ''
        out.append((name, block))
    return out


def instructions(text):
    """The instructions of a stage, comments dropped and continuation lines joined."""
    lines = [line for line in text.split('\n')[1:] if not line.lstrip().startswith('#')]
    logical = re.sub(r'\\\n', ' ', '\n'.join(lines))
    return [line.strip() for line in logical.splitlines() if line.strip()]


def lock_requirements():
    """{name: (version, [sha256, ...])} of the hash lock."""
    out, current = {}, None
    for line in LOCK.read_text(encoding='utf-8').splitlines():
        match = REQUIREMENT.match(line)
        if match:
            current = match.group(1).lower()
            assert current not in out, f'{current} is listed twice'
            out[current] = (match.group(2), [])
        elif current and '--hash=' in line:
            out[current][1].extend(re.findall(r'--hash=sha256:([0-9a-f]{64})\b', line))
    return out


def version_tuple(text):
    return tuple(int(part) for part in text.split('.'))


def test_every_stage_that_calls_poetry_installs_it_first():
    callers = []
    for name, text in stages():
        steps = instructions(text)
        calls = [i for i, step in enumerate(steps) if re.match(r'RUN\b', step) and re.search(r'\bpoetry (config|install)\b', step)]
        if not calls:
            assert RUN_INSTALL not in steps, f'stage {name or "final"} installs Poetry and never calls it'
            continue
        callers.append(name)
        assert COPY_POETRY_FILES in steps and RUN_INSTALL in steps, name
        assert steps.index(COPY_POETRY_FILES) < steps.index(RUN_INSTALL) < calls[0], name
    assert callers == ['builder', 'userdocs']


def test_the_dockerfile_no_longer_says_the_base_image_has_poetry():
    text = DOCKERFILE.read_text(encoding='utf-8')
    assert 'already installed in the base image' not in text
    # No instruction installs Poetry in a way the script does not control.
    assert not re.search(r'pip3? install[^\n]*\bpoetry\b', text)


def test_the_final_stage_cannot_receive_the_build_stage_poetry():
    """The pinned Poetry lives in /opt/poetry with a link in /usr/local/sbin. The final stage copies two directories
    from the builder, and neither is one of those."""
    final = instructions(stages()[-1][1])
    from_builder = [step.split()[2] for step in final if step.startswith('COPY --from=builder ')]
    assert from_builder == ['/usr/local/lib/python3.13/site-packages', '/usr/local/bin']
    assert not [step for step in final if 'install_poetry' in step or '/opt/poetry' in step or 'poetry-requirements' in step]
    assert not [step for step in final if re.match(r'RUN\b', step) and re.search(r'\bpoetry\b', step)]
    script = INSTALL.read_text(encoding='utf-8')
    assert 'python -m venv /opt/poetry' in script
    assert 'ln -s /opt/poetry/bin/poetry /usr/local/sbin/poetry' in script
    code = '\n'.join(line for line in script.splitlines() if not line.lstrip().startswith('#'))
    assert '/usr/local/bin' not in code and 'site-packages' not in code


def test_the_poetry_files_leave_the_tree_before_the_final_stage_copies_it():
    tree = dict(stages())['tree']
    removal = next(step for step in instructions(tree) if step.startswith('RUN rm -rf '))
    removed = removal.split()[3:]
    assert '.docker/install_poetry.sh' in removed and '.docker/poetry-requirements.txt' in removed
    ignore = (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
    assert '!.docker/install_poetry.sh' in ignore and '!.docker/poetry-requirements.txt' in ignore
    # The script that regenerates the lock needs Docker; it is not a build input.
    assert not [line for line in ignore if 'update-poetry-requirements' in line]


def test_a_base_image_that_has_poetry_keeps_it():
    """Production builds from a base image that carries Poetry: the script must find it and stop before it creates,
    installs or links anything."""
    lines = [line.strip() for line in INSTALL.read_text(encoding='utf-8').splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    assert lines[0] == 'set -eu'
    guard = lines.index('if command -v poetry >/dev/null 2>&1; then')
    end = lines.index('fi', guard)
    assert lines[guard + 1:end][-1] == 'exit 0'
    assert not [line for line in lines[guard + 1:end] if re.search(r'\b(pip|venv|ln|rm|mv|cp)\b', line)]
    before = [line for line in lines[:guard] if re.search(r'\b(pip|venv|ln|rm|mv|cp)\b', line)]
    assert not before, before
    first_change = next(i for i, line in enumerate(lines) if 'python -m venv' in line)
    assert first_change > end


def test_the_install_takes_nothing_the_lock_does_not_name():
    script = re.sub(r'\\\n\s*', ' ', INSTALL.read_text(encoding='utf-8'))
    installs = [line for line in script.splitlines() if re.search(r'\bpip install\b', line) and not line.lstrip().startswith('#')]
    assert len(installs) == 1, installs
    step = installs[0]
    assert step.startswith('/opt/poetry/bin/python -m pip install ')
    for flag in ('--require-hashes', '--no-deps', '--only-binary=:all:', '--no-cache-dir'):
        assert flag in step.split(), flag
    assert '-r "$here/poetry-requirements.txt"' in step
    assert '/opt/poetry/bin/python -m pip check' in script
    assert INSTALL.read_bytes().startswith(b'#!/bin/sh\n') and b'\r' not in INSTALL.read_bytes()


def test_the_lock_pins_every_requirement_by_version_and_hash():
    requirements = lock_requirements()
    assert 'poetry' in requirements and 'poetry-core' in requirements
    for name, (version, hashes) in requirements.items():
        assert re.fullmatch(r'[0-9][0-9A-Za-z.!+_-]*', version), f'{name}=={version}'
        assert hashes, f'{name} has no sha256'
    body = [line for line in LOCK.read_text(encoding='utf-8').splitlines() if line.strip() and not line.lstrip().startswith('#')]
    assert body[0] == '--only-binary :all:'
    for line in body[1:]:
        assert REQUIREMENT.match(line) or line.strip().startswith('--hash=sha256:'), line
    assert b'\r' not in LOCK.read_bytes()


def test_the_pinned_poetry_can_read_the_lock_file():
    """poetry.lock names the Poetry that wrote it. The pinned one is of the same major version and not older."""
    first = (ROOT / 'poetry.lock').read_text(encoding='utf-8').split('\n', 1)[0]
    wrote = re.search(r'generated by Poetry (\d+\.\d+\.\d+)', first)
    assert wrote, first
    pinned = lock_requirements()['poetry'][0]
    assert version_tuple(pinned)[0] == version_tuple(wrote.group(1))[0], (pinned, wrote.group(1))
    assert version_tuple(pinned) >= version_tuple(wrote.group(1)), (pinned, wrote.group(1))


def test_the_script_that_writes_the_lock_resolves_in_a_digest_pinned_image():
    text = UPDATE.read_text(encoding='utf-8')
    image = re.search(r'^IMAGE="([^"]+)"$', text, re.M)
    assert image and re.fullmatch(r'python:3\.13\.\d+-slim-[a-z]+@sha256:[0-9a-f]{64}', image.group(1)), image
    assert re.search(r'^PIP_TOOLS_VERSION=\d+\.\d+\.\d+$', text, re.M)
    assert '--generate-hashes' in text and '--pip-args=--only-binary=:all:' in text
    # The lock says where it was resolved; the same image as the script names today.
    assert f'# Resolved inside {image.group(1)}' in LOCK.read_text(encoding='utf-8')
    # A public base image named in the Dockerfile is that image (the published file; the private one names another).
    for line in re.findall(r'^FROM (python:\S+)', DOCKERFILE.read_text(encoding='utf-8'), re.M):
        assert line == image.group(1)


def test_the_licence_and_the_notice_enter_the_application_image_with_the_build_context():
    """`/app/LICENSE` and `/app/NOTICE` come with the tree stage's `COPY . .`. No instruction names either file, so a
    tree that has none at its root builds the same image without them."""
    ignore = (ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines()
    for line in ('!LICENSE', '!NOTICE'):
        assert line in ignore and ignore.index('*') < ignore.index(line), line
    tree = instructions(dict(stages())['tree'])
    assert 'COPY . .' in tree
    removal = next(step for step in tree if step.startswith('RUN rm -rf '))
    assert 'LICENSE' not in removal and 'NOTICE' not in removal
    for name, text in stages():
        assert not [step for step in instructions(text) if re.search(r'(^|[\s/])(LICENSE|NOTICE)\b', step)], name


#: The two images that are built from a directory of their own: (directory, where the notices land in the image).
OWN_CONTEXT_IMAGES = (('scan-runner', '/opt/scan-runner/'), ('scan-build-sandbox', '/opt/scan-sandbox/'))


def test_the_runner_and_sandbox_images_copy_their_whole_notices_directory():
    """The root LICENSE and NOTICE are outside these two build contexts, so the published tree has a copy of each in
    `notices/`, and the Dockerfile copies the directory, not a list of names: a tree with only the two generated files
    there builds as before, and no step can fail on a file that is absent."""
    for directory, target in OWN_CONTEXT_IMAGES:
        text = (ROOT / directory / 'Dockerfile').read_text(encoding='utf-8')
        copies = [line for line in text.splitlines() if line.startswith('COPY notices')]
        assert copies == [f'COPY notices/ {target}'], (directory, copies)
        for name in ('THIRD_PARTY_NOTICES.txt', 'WRITTEN_OFFER.txt'):
            assert (ROOT / directory / 'notices' / name).is_file(), f'{directory}/notices/{name}'
        extra = sorted(p.name for p in (ROOT / directory / 'notices').iterdir()
                       if p.name not in ('THIRD_PARTY_NOTICES.txt', 'WRITTEN_OFFER.txt'))
        assert extra in ([], ['LICENSE', 'NOTICE']), f'{directory}/notices also holds {extra}; all of it enters the image'


def test_the_three_copies_of_the_licence_and_the_notice_are_one_text():
    """All or none: a tree has LICENSE and NOTICE at its root and in both notices/ directories (the published tree), or
    in none of the three places (a tree that is built without them). Where they exist they are the same bytes."""
    for name in ('LICENSE', 'NOTICE'):
        paths = [ROOT / name] + [ROOT / directory / 'notices' / name for directory, _ in OWN_CONTEXT_IMAGES]
        present = [path.is_file() for path in paths]
        assert all(present) or not any(present), dict(zip(map(str, paths), present))
        if all(present):
            assert len({path.read_bytes() for path in paths}) == 1, f'the copies of {name} differ'


def test_each_image_is_labelled_with_the_licence_and_names_a_source_only_when_the_build_gives_one():
    """`org.opencontainers.image.licenses` is fixed. `org.opencontainers.image.source` is the build argument
    IMAGE_SOURCE, empty by default: no address is written in a Dockerfile."""
    for path in (DOCKERFILE, ROOT / 'scan-runner' / 'Dockerfile', ROOT / 'scan-build-sandbox' / 'Dockerfile'):
        final = re.split(r'^FROM ', path.read_text(encoding='utf-8'), flags=re.M)[-1]
        steps = instructions(final)
        labels = [step for step in steps if step.startswith('LABEL ')]
        assert len(labels) == 1, path
        pairs = dict(re.findall(r'([a-z.]+)="([^"]*)"', labels[0]))
        assert pairs == {'org.opencontainers.image.licenses': 'AGPL-3.0-only',
                         'org.opencontainers.image.source': '${IMAGE_SOURCE}'}, path
        assert 'ARG IMAGE_SOURCE=""' in steps and steps.index('ARG IMAGE_SOURCE=""') < steps.index(labels[0]), path
        assert not re.search(r'image\.source="?(https?:|git@|\w+\.\w+/)', path.read_text(encoding='utf-8')), path
