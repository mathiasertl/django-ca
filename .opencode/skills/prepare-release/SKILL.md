---
name: prepare-release
description: Prepare a new django-ca release, up to a pull request that is ready to be tagged. Use only when the user asks to prepare or start a release. Never creates the tag.
---

The release process is documented in `docs/source/dev/release.rst`. **Read it first**: it says what has to be
done, this skill only adds how. If the two contradict each other, stop and ask.

Rules:

- **Never create or push a tag**, and never run `dev.py release`, not even with `--dry-run` (it creates a
  temporary signed tag). Pushing a tag publishes to PyPI, Docker Hub and GitHub. The user does this.
- Never pass `--docker-prune`: it removes unrelated images and containers of the user.
- Do not run all `tox` environments, as this takes too long. CI covers them for the pull request. Only run single
  environments where named below.
- Follow the Git conventions of the user for issues, branches, worktrees, commits and pull requests, including
  when to wait for approval.

Examples below release 3.3.0, with 3.2.0 as the previous release.

## 1. Check the starting point

The version is the one in the name of `docs/source/changelog/TBR_<version>.rst`. If the user named a different
one, ask. Show the user, before changing anything:

- open pull requests and issues that may block the release: security, regressions, and bugs that affect new
  features in the changelog
- the state of CI for the current `main`
- new versions of dependencies (step 2) that would require more than changing a version number

Ask what blocks the release. Known issues are often acceptable, that is for the user to decide.

Then create the issue, the branch (`feature/3.3.0-prepare-release`) and the worktree.

## 2. Update versions

Look up current versions, do not rely on memory:

| What | Where to look | Where to change |
|---|---|---|
| Python, Django | <https://endoflife.date/api/python.json>, `django.json` | `[django-ca.release]` in `pyproject.toml` |
| cryptography, pydantic, uv, ... | `https://pypi.org/pypi/<name>/json` | `[django-ca.release]` in `pyproject.toml` |
| Redis, PostgreSQL, NGINX | Docker Hub | `compose.yaml` |
| Everything else | | `uv sync --all-extras --upgrade` |

- A new minor or major version of Python, Django, cryptography or pydantic is a feature of its own, not part of
  this. Report it and ask.
- A new PostgreSQL major version requires users to migrate their database. Never change it without asking.
- `validate state` finds most places that have to match `[django-ca.release]`. It does not check the `josepy`
  key, `AGENTS.md`, or the tables in the documentation.

## 3. Set the new version

| File | Change |
|---|---|
| `docs/source/changelog/TBR_3.3.0.rst` | `git mv` to `<date>_3.3.0.rst`. The title is `3.3.0 (<date>)`, with 18 `#` above and below. |
| `compose.yaml` | `${DJANGO_CA_VERSION:-latest}` to `${DJANGO_CA_VERSION:-3.3.0}`, for all three services |
| `docs/source/quickstart/docker_compose.rst` | Add a row to the table of versions, mark changes in **bold**, keep at most ten rows |
| `docs/source/quickstart/as_app.rst` | Same for this table. The row may already exist, then compare it with `pyproject.toml`. |
| `.github/workflows/docker-maintenance.yml` | `NEWEST_DJANGO_CA: "3.3.0"`, and `version: [ "3.2.0", "3.3.0" ]` (the two newest releases) |

- The date is the current date in **UTC** (`date -u +%F`), and has to be the day the tag is created.
- `docker-maintenance.yml` runs every Monday and checks out `release/3.3.0`, so it fails until `finish-release`
  has created that branch.

## 4. Review the changelog and deprecations

- Compare the changelog with `git log --oneline 3.2.0..origin/main`. Report changes relevant to users that are
  missing, and unclear or misspelled entries. Suggest a wording, the user decides.
- Everything under "Deprecation notices" has to be in `docs/source/deprecation.rst`, and vice versa.

## 5. Check and commit

```bash
export DJANGO_CA_SECRET_KEY=dummy
uv run python dev.py code-quality
uv run python dev.py validate state
uv run mypy .
uv run tox -e docs
```

These can run in parallel. Load the `pytest` skill and run the test suite if `uv.lock` changed.

Once approved, **commit before continuing**: the tests below use the committed state, and the version of the
Docker image depends on the commit.

## 6. Run the release tests

These two can run in parallel:

```bash
.opencode/skills/prepare-release/test-demo.sh           # needs port 8000
.opencode/skills/prepare-release/test-update.sh 3.2.0   # update from the previous release
```

The tests using Docker all use ports 80 and 443, so run them **one after the other**, in the background:

```bash
uv run python dev.py --show-commands --show-output validate docker      # also builds the images
uv run python dev.py --show-commands --show-output validate docker-compose --no-rebuild
uv run structured-tutorial -n tutorials/compose-integration/tutorial.yaml
```

The source tutorial runs in a virtual machine (Vagrant), and can run at the same time as the above. It does not
work in a git worktree, as the VM can only access the worktree itself. Use a temporary clone of the branch:

```bash
git clone --branch feature/3.3.0-prepare-release . <temporary directory>
cd <temporary directory> && uv sync
uv run structured-tutorial -n -a postgres -a redis-broker -a redis-cache -a export_source tutorials/source/tutorial.yaml
```

- Unset `DJANGO_CA_SECRET_KEY` first (`env -u DJANGO_CA_SECRET_KEY ...`): Docker Compose passes it on to the
  containers, and the tutorial then fails with "Secret key seems to have an unusual length".
- The Docker tutorial requires a terminal. Without one, run each command with
  `script -qec "<command>" /dev/null > <logfile>`, otherwise it fails with "stdin is not a terminal".

Without `--show-output`, the output of Docker is discarded and there is no progress for several minutes, as
building the images also runs the test suite.

**Do not rely on the exit code** of the two `validate` commands, they ignore some errors. Write the output to a
file and check it:

- There must be no `[ERR]` lines and no tracebacks.
- `validate docker-compose` must print `Testdata still present after update.`, and for **every** distribution
  `Created certificate via a http-01 challenge.` and `Created certificate via a dns-01 challenge.`

If something fails, find the cause. Never skip a test without telling the user.

## 7. Create the pull request

Push the branch, create the pull request and watch CI. Then report:

- what changed, and the result of every test from step 6, including anything that was not tested
- what is left for the user: check the admin interface (see `release.rst`). The demo data from step 6 is still
  in the worktree: `DJANGO_CA_DEBUG=true DJANGO_CA_SECRET_KEY=dummy uv run python ca/manage.py runserver`, user
  `user`, password `nopass`.

Merge when the user says so.

## 8. Hand over

After merging, check that:

- `git rev-parse origin/main` is the commit that was tested, and CI for `main` has passed
- the date in the changelog is still the current date in UTC. If not, it needs another commit first.

Then give the user the commands to run in the main checkout, and stop:

```bash
git switch main && git pull --ff-only
./dev.py release 3.3.0
```

After that, the user can ask for the `finish-release` skill.
