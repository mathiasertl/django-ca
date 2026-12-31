#!/bin/bash
# Create the demo and run every command from its output against a development server.
#
# Usage (in the root of a worktree): test-demo.sh
#
# Requires that ca/db.sqlite3 and ca/files/ do not exist. They are kept, to check the admin interface manually.
set -uo pipefail
unset VIRTUAL_ENV
export DJANGO_CA_SECRET_KEY=dummy DJANGO_CA_DEBUG=true

if [ -s ca/db.sqlite3 ] || [ -e ca/files ]; then
    echo "ca/db.sqlite3 or ca/files/ already exist. Remove them first if they are no longer needed."; exit 1
fi
if ss -ltn | grep -q ':8000 '; then echo "Port 8000 is already in use."; exit 1; fi

tmp="$(mktemp -d)"
server=
trap '[ -n "$server" ] && kill "$server"; rm -r "$tmp"' EXIT

if ! uv run python dev.py init-demo > "$tmp/demo.log" 2>&1; then
    tail -n 30 "$tmp/demo.log"; echo "init-demo failed."; exit 1
fi

.venv/bin/python ca/manage.py runserver --noreload > "$tmp/server.log" 2>&1 &
server=$!
up=
for _ in $(seq 40); do
    kill -0 "$server" 2>/dev/null || break
    if curl -s -m 2 -o /dev/null http://localhost:8000/admin/; then up=1; break; fi
    sleep 0.5
done
if [ -z "$up" ]; then tail "$tmp/server.log"; echo "Server did not start."; exit 1; fi

# Generated files (*.crl, child.bundle.pem) are written to the temporary directory.
sed -n 's/^  \* \(python\|openssl\) /\1 /p' "$tmp/demo.log" | grep -v runserver | sed -E \
    -e "s#> #> $tmp/#" -e "s#(-CRLfile|-CAfile|-issuer) ([a-z0-9]+\.(crl|bundle))#\1 $tmp/\2#g" \
    -e 's#^python#.venv/bin/python#' > "$tmp/commands"

# Commands run one at a time (SQLite locks the database) and with a timeout (openssl may retry forever).
total=0; failed=0
while read -r command; do
    total=$((total + 1))
    output="$(timeout 20 bash -c "$command" 2>&1 < /dev/null)"; code=$?
    # "openssl ocsp" also succeeds for revoked certificates
    if [[ $command == "openssl ocsp"* ]] && ! grep -q ': good' <<< "$output"; then code=1; fi
    if [ "$code" -ne 0 ]; then failed=$((failed + 1)); echo "FAILED: $command"; tail -n 5 <<< "$output"; fi
done < "$tmp/commands"

echo "$total commands, $failed failed."
[ "$total" -gt 0 ] && [ "$failed" -eq 0 ] && echo "DEMO TEST PASSED"
