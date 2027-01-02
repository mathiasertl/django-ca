---
name: finish-release
description: Finish a django-ca release after the user has created the tag - create the release branch, and a pull request that starts the next version. Use only when the user asks to finish a release, or to create a release branch.
---

The release process is documented in `docs/source/dev/release.rst`. **Read it first**, in particular "Create
release branch" and "After a release": it says what has to be done, this skill only adds how. If the two
contradict each other, stop and ask.

Follow the Git conventions of the user for issues, branches, worktrees, commits and pull requests, including when
to wait for approval. Never create, move or delete a tag.

Examples below assume that 3.3.0 was released and that the next version is 4.0.0.

## 1. Check that the release is complete

```bash
git fetch origin --tags
git tag -v 3.3.0                       # signed, and part of main
git merge-base --is-ancestor 3.3.0 origin/main
gh run list --branch 3.3.0             # all workflows for the tag
gh release view 3.3.0
curl -s https://pypi.org/pypi/django-ca/3.3.0/json | jq -r .info.version
curl -s https://hub.docker.com/v2/repositories/mathiasertl/django-ca/tags/3.3.0 | jq -r .last_updated
```

If anything is missing or failed, stop and report it. Do not re-run publishing workflows without asking.

If uploading Docker images failed, the images may still be complete. They are if the digests on Docker Hub and
ghcr.io are identical for `3.3.0` and `latest`:

```bash
for image in docker.io/mathiasertl/django-ca ghcr.io/mathiasertl/django-ca; do
    docker buildx imagetools inspect $image:3.3.0 --format '{{.Manifest.Digest}}'
done
```

The description on Docker Hub is updated by the `update-description` job in `docker.yml`. If it fails, the workflow
still succeeds, so check that the description lists the new release:

```bash
curl -s https://hub.docker.com/v2/repositories/mathiasertl/django-ca/ | jq -r .full_description | grep '`latest`'
```

If it does not, remind the user to update it manually, see "Check Docker Hub" in `docs/source/dev/release.rst`.

## 2. Create the release branch

The branch is only used by `docker-maintenance.yml` to update Docker images every Monday. Until it exists, that
workflow fails, so do this first. It needs no issue and no pull request.

1. Create it **from the tag**, not from `main`, in its own worktree, and run `uv sync --all-extras`:
   `git worktree add --no-track -b release/3.3.0 .claude/worktrees/3.3.0 3.3.0`
2. Pin linters, mypy and their dependencies to the current minor versions. The script is in the directory of this
   skill. Use the absolute path if the tag does not contain it:

   ```bash
   uv run --no-project python .opencode/skills/finish-release/pin-tools.py
   uv lock
   ```

   The pins must be in `pyproject.toml`: `docker-maintenance.yml` runs `uv lock --upgrade`, so `uv.lock` alone
   does not hold any version back. Runtime dependencies are deliberately not pinned, as images must receive
   (security) updates.
3. Reduce the matrices in `.github/workflows/` (`tests.yml`, `docker.yml`, `mariadb.yml` and `postgres.yml`) to
   one version each: the newest Python, cryptography and pydantic, but the **LTS** version of Django.
4. Check the result:

   ```bash
   export DJANGO_CA_SECRET_KEY=dummy
   uv run python dev.py validate state --release-branch
   uv run python dev.py code-quality
   uv run mypy .
   git diff 3.3.0 --stat      # only pyproject.toml, uv.lock and .github/workflows/
   ```

5. Show the changes and wait for approval. Then commit (`prepare release branch for 3.3.0`), push with
   `git push -u origin release/3.3.0` and watch CI for the branch.

## 3. Start the next version

Create an issue, the branch and a worktree from `origin/main` as usual. Ask for the version if it is not clear
from `docs/source/deprecation.rst`.

First, list everything that can be removed, and propose what is part of this pull request:

- `docs/source/deprecation.rst`, section of the next version
- "Deprecation notices" in the changelog of the release
- code using the `RemovedInDjangoCA...Warning` for the next version
- results of the `grep` commands in `release.rst`

Dropping a feature or a major dependency (e.g. a key type, or a variant of the Docker image) is a project of its
own: suggest an issue for each. Load the `upgrade-cryptography` skill to drop a version of cryptography. Never
drop a version that was not announced, see "Supported dependency versions" in `AGENTS.md`.

Changes that are always part of this pull request:

| File | Change |
|---|---|
| `docs/source/changelog/TBR_4.0.0.rst` | Copy `TBR_X.X.X.rst.template` and set the version. The number of `#` has to match the title. |
| `compose.yaml` | `${DJANGO_CA_VERSION:-3.3.0}` back to `${DJANGO_CA_VERSION:-latest}`, for all three services |
| `ca/django_ca/deprecation.py` | Remove the class for the next version once it is unused, add one for a later version, update `RemovedInNextVersionWarning` and `DeprecationWarningType`. Update `ca/django_ca/tests/test_deprecation.py` as well. |
| `docs/source/deprecation.rst` | Remove what is done |

Everything that is removed is also mentioned in the new changelog, marked with **BACKWARDS INCOMPATIBLE:** if it
affects users. The changelog of the released version is not changed any more.

Run the same checks as in step 5 of the `prepare-release` skill, then create the pull request.

## 4. Report

- the state of the release branch and its CI, and the link to the pull request
- deprecated features that are still to be removed, with their issues
- anything in this skill, `prepare-release` or `release.rst` that was wrong or missing, and suggest a fix
