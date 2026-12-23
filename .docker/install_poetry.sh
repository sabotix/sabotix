#!/bin/sh
# Poetry for the build stages of the application image (.docker/Dockerfile: `builder` and `userdocs`), OSS-01 R-01.
#
#   sh install_poetry.sh        (poetry-requirements.txt is read from this script's directory)
#
# A base image that already has `poetry` on PATH keeps it: nothing is installed and nothing is changed, so a build from
# such an image runs exactly the Poetry it ran before this script existed.
#
# Any other base image (the official Python image of the published Dockerfile) gets the Poetry of
# poetry-requirements.txt, the hash lock that .docker/update-poetry-requirements.sh writes: --require-hashes makes pip
# refuse any file the lock does not name by SHA-256, --no-deps keeps it from resolving anything else, and
# --only-binary=:all: keeps it from building a source archive, which would fetch build requirements nothing checks.
# `pip check` then fails the build when the lock lacks something Poetry needs.
#
# Poetry goes into a virtual environment of its own, /opt/poetry, never into the image's site-packages: the final stage
# copies the builder's /usr/local/lib/python3.13/site-packages and /usr/local/bin, and must not receive Poetry with
# them. The one name put on PATH is a link in /usr/local/sbin, which the final stage does not copy either. With
# `virtualenvs.create false` this Poetry installs the project's packages into the interpreter the virtual environment
# was made from, that is the image's own Python, as a Poetry in site-packages does.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"

if command -v poetry >/dev/null 2>&1; then
    echo "install_poetry: the base image has $(poetry --version) at $(command -v poetry); nothing installed"
    exit 0
fi

python -m venv /opt/poetry
/opt/poetry/bin/python -m pip install --no-cache-dir --disable-pip-version-check \
    --require-hashes --no-deps --only-binary=:all: -r "$here/poetry-requirements.txt"
/opt/poetry/bin/python -m pip check
ln -s /opt/poetry/bin/poetry /usr/local/sbin/poetry
echo "install_poetry: installed $(poetry --version) in /opt/poetry"
