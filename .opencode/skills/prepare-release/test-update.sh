#!/bin/bash
# Test the update from a previous release to the current commit, in a temporary clone.
#
# Usage (in the root of a worktree): test-update.sh PREVIOUS_VERSION
set -euo pipefail
unset VIRTUAL_ENV
export DJANGO_CA_SECRET_KEY=dummy

previous="$1"
source="$(git rev-parse --show-toplevel)"
current="$(git rev-parse HEAD)"
[ -z "$(git status --porcelain)" ] || echo "WARNING: Uncommitted changes are not tested."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone -q -c advice.detachedHead=false --branch "$previous" "$source" "$tmp/django-ca"
cd "$tmp/django-ca"

# Scripts need "uv run python": "uv run script.py" would use the project in devscripts/.
setup() {
    uv sync --all-extras -q
    uv run python -c 'import django_ca; print("*** django-ca", django_ca.__version__)'
    uv run python ca/manage.py migrate -v 0
}

setup
uv run python devscripts/standalone/create-testdata.py

git checkout -q "$current"
setup
uv run python ca/manage.py makemigrations --check
uv run python devscripts/standalone/validate-testdata.py

# Make sure that the scripts also work with the current version alone
rm -rf ca/db.sqlite3 ca/files
uv run python ca/manage.py migrate -v 0
uv run python devscripts/standalone/create-testdata.py
uv run python devscripts/standalone/validate-testdata.py
echo "UPDATE TEST PASSED"
