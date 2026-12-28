---
name: liveserver
description: Start a local Django development server and make HTTP requests against it for interactive endpoint testing
---

## Overview

The live server uses `liveserver_settings.py` (located alongside this file in `.opencode/skills/liveserver/`)
and runs on `http://127.0.0.1:<port>`. All commands below must be run from the **root of the current git
worktree**. Each worktree has its own server, database and CA files.

The port is 8001 by default. As another worktree might already use it, the port of the running server is stored
in `.opencode/skills/liveserver/liveserver.port`. Replace 8001 in the URLs below if a different port is used.

The settings file is loaded by adding its directory to `PYTHONPATH` at invocation time:

```bash
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings
```
It provides a persistent SQLite database and real CA file storage — independent of the test suite.

`CA_USE_CELERY = False` so all tasks (CRL generation, OCSP key creation, etc.) run synchronously in-process —
no Celery worker is needed.

## Initial setup (first time only, or after deleting the database)

```bash
# Create the CA files directory
mkdir -p ca/liveserver_files

# Apply migrations to create the local SQLite database
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings \
    uv run python ca/manage.py migrate

# Create a superuser for admin access
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings \
    uv run python ca/manage.py createsuperuser
```

## Starting the server

First, check whether the server of this worktree is already running:

```bash
kill -0 "$(cat .opencode/skills/liveserver/liveserver.pid 2>/dev/null)" 2>/dev/null \
    && cat .opencode/skills/liveserver/liveserver.port
```

If that prints a port, the server is already up — skip starting it. Do not check only if the port responds: it
might be the server of a different worktree.

Otherwise, start it in the background, using the first free port:

```bash
PORT=8001
while curl -s -o /dev/null "http://127.0.0.1:$PORT/"; do PORT=$((PORT + 1)); done
echo "$PORT" | tee .opencode/skills/liveserver/liveserver.port
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings \
    uv run python ca/manage.py runserver "127.0.0.1:$PORT" \
    > .opencode/skills/liveserver/liveserver.log 2>&1 &
echo $! > .opencode/skills/liveserver/liveserver.pid
sleep 2  # wait for startup
```

Verify it started successfully:

```bash
curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$(cat .opencode/skills/liveserver/liveserver.port)/django_ca/"
```

Check logs if something looks wrong:

```bash
cat .opencode/skills/liveserver/liveserver.log
```

## Making HTTP requests

Use the **FetchMCP** tool for all requests. The base URL is `http://127.0.0.1:8001`.

### Key URLs

| Endpoint | URL |
|---|---|
| Admin interface | `http://127.0.0.1:8001/admin/` |
| REST API root | `http://127.0.0.1:8001/django_ca/api/` |
| ACME directory | `http://127.0.0.1:8001/django_ca/acme/directory/` |
| CRL (per CA) | `http://127.0.0.1:8001/django_ca/crl/<serial>/` |
| OCSP (per CA) | `http://127.0.0.1:8001/django_ca/ocsp/<serial>/` |

### Authentication

- **Admin / session-based views**: POST to `/admin/login/` with `username`, `password`, and `csrfmiddlewaretoken`. Retrieve the CSRF token first with a GET to the login page (look for `csrfmiddlewaretoken` in the HTML or `csrftoken` cookie).
- **REST API**: The API uses session auth by default. Log in via admin first and reuse the session cookie, or check `CA_ENABLE_REST_API` endpoints for token auth options.
- **OCSP / CRL**: No authentication needed — these are public endpoints.

### CSRF for POST requests

1. GET the target page (e.g. `/admin/login/`) and extract the `csrftoken` cookie value.
2. Include it as both the `X-CSRFToken` header and the `csrfmiddlewaretoken` form field on all POST/PUT/DELETE requests.

## Stopping the server

```bash
kill "$(cat .opencode/skills/liveserver/liveserver.pid)"
rm -f .opencode/skills/liveserver/liveserver.pid .opencode/skills/liveserver/liveserver.port
```

Do not use `pkill` to stop the server, as this would also stop servers of other worktrees.

## Resetting state

To start fresh (wipe DB and CA files):

```bash
rm -f ca/liveserver.sqlite3
rm -rf ca/liveserver_files/
mkdir -p ca/liveserver_files
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings \
    uv run python ca/manage.py migrate
PYTHONPATH=.opencode/skills/liveserver DJANGO_SETTINGS_MODULE=liveserver_settings \
    uv run python ca/manage.py createsuperuser
```
