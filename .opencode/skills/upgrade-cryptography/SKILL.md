---
name: upgrade-cryptography
description: Add support for a new major version of the cryptography library, or drop support for an old one. Use when asked to upgrade, update, bump or support a cryptography version, including when a Dependabot update of cryptography fails.
---

Examples below add version 51 to a project that supports version 50. Adding a version and dropping an old one are
separate tasks: only drop a version if asked to.

A minor or patch release (e.g. 50.0.1 to 50.0.2) only needs `uv lock --upgrade-package cryptography`, step 4
and step 5.

If anything is not straightforward, **stop and ask the developer how to proceed**, with the options you see. For
example: behavior visible to users changes, there are several reasonable fixes, a feature would have to be
removed or deprecated, or security is affected.

## 1. Read the release notes

Find the newest release on <https://pypi.org/pypi/cryptography/json> and read
<https://cryptography.io/en/latest/changelog/>. Do not rely on memory.

The top entry is usually the version still in development, marked `main`. **Ignore it.** Read the entries for the
version you are adding, including its patch releases (for 51: all of 51.x.x), and for any major version skipped
since the newest one in `[django-ca.release]` in `pyproject.toml`. Cross-check with the releases on PyPI.

This project runs certificate authorities, so look in particular for:

- new, deprecated or removed key types, elliptic curves, and signature or hash algorithms
- new or changed certificate, CSR and CRL extensions, and new OIDs
- changes to OCSP and CRL handling, and to building and signing certificates
- stricter parsing or validation, which may reject existing certificates or keys of users
- changes to loading, serializing or encrypting private keys

Also note removed or deprecated APIs, changed exceptions or type aliases, and dropped Python or OpenSSL versions.

Give the user a short summary of what is relevant here, and point out anything with security implications.

## 2. Add the version

| File | Change |
|---|---|
| `pyproject.toml`, `[django-ca.release]` | `cryptography = ["50", "51"]`. Everything else is checked against this list, oldest version first. |
| `pyproject.toml`, `[dependency-groups]` | `"cryptography51" = ["cryptography~=51.0"]` |
| `pyproject.toml`, `[tool.uv]` `conflicts` | List all `cryptographyXX` groups. The entry is commented out while there is only one version. |
| `tox.ini`, `envlist` | `cg{50,51}`, in **every** `py{...}` line |
| `tox.ini`, `dependency_groups` | `cg51: cryptography51` |
| `.github/workflows/tests.yml` | `cryptography-version` matrix and `NEWEST_CRYPTOGRAPHY` |
| `AGENTS.md` | Versions in the overview and in the tox matrix |

Then update the lock file and validate:

```bash
uv lock --upgrade-package cryptography
grep -A1 '^name = "cryptography"' uv.lock     # must list every supported version
uv run python dev.py validate state
```

`validate state` does **not** check `conflicts`, the `envlist` (it only prints `[DISABLED]`) or `AGENTS.md`.
Check these yourself. If `uv lock` reports that two `cryptographyXX` groups are incompatible, `conflicts` is
incomplete.

## 3. Update the changelog

In `docs/source/changelog/TBR_<version>.rst`:

- *Dependencies*: ``* Add support for ``cryptography~=51.0``.``, linking the issue as described in "Changelog" in
  `AGENTS.md`.
- *Deprecation notices*: ``* This is the last version to support ``cryptography~=50.0``.``, for every supported
  version except the newest one (see "Supported dependency versions" in `AGENTS.md`). Update an existing notice if there is one.

Also mention changes in behavior that users will notice.

In `docs/source/deprecation.rst`, add ``* Support for ``cryptography~=50.0`` will be dropped.`` to the section of
the next release, for the same versions as in *Deprecation notices*.

## 4. Make the code work

Load the `pytest` skill first. Run checks with the newest version, then the tests with each older version:

```bash
uv run python dev.py code-quality             # requires DJANGO_CA_SECRET_KEY to be set, e.g. to "dummy"
uv run mypy .
uv run pytest --no-selenium
COVERAGE_FILE="$(mktemp -d)/.coverage" \
    uv run --isolated --all-extras --group cryptography50 pytest --no-selenium
```

- The test header shows the cryptography version in use. Make sure it is the one you meant to test.
- Warnings raised in `cryptography` are errors in the test suite. Fix the cause, do not add an ignore to
  `filterwarnings` without asking.
- mypy often fails first, as new key types are added to the type unions of cryptography.
- `test_constants.py` compares our constants with those in cryptography, and fails for new OIDs and similar. Add
  them to `ca/django_ca/constants.py`.
- If a test fails because output changed, find the reason in the release notes before updating the expected value.
  Never weaken validation or skip a test just to make it pass.
- Do not regenerate fixtures unless the user agrees.
- New features of cryptography (e.g. new key types) are out of scope. Suggest them to the user instead.

Code that depends on the version needs a pragma, as 100% coverage is required with every version. For branches,
end the pragma with `branch`:

```python
if CRYPTOGRAPHY_VERSION >= (51, 0):  # pragma: cryptography>=51 branch
    ...

if CRYPTOGRAPHY_VERSION < (51, 0):  # pragma: cryptography<51 branch
    ...
```

For anything else (e.g. functions), start it with `only`:

```python
def only_used_with_new_versions() -> None:  # pragma: only cryptography>=51
    ...
```

Both forms support `<`, `<=`, `>` and `>=`. Only versions listed in `[django-ca.release]` work, always as major
version. See `exclude_versions()` in `ca/django_ca/tests/base/conftest_helpers.py`.

## 5. Report

Summarize what changed and why, which versions were tested with which result, security implications, and anything
that was skipped or is left to decide.

## Dropping a version

Only drop a version if the previous django-ca release supported a newer one (see "Supported dependency versions" in `AGENTS.md`) and
announced the removal under *Deprecation notices*. Otherwise, ask.

1. Reverse step 2 for the old version. Comment out the `conflicts` entry if only one version is left.
2. Raise the minimum version in `[project]` `dependencies` in `pyproject.toml` (`cryptography>=51`) and in the
   "Written in Python ..." line in `README.md` and `docs/source/intro.rst`.
3. Remove code for the old version: `git grep -nE 'CRYPTOGRAPHY_VERSION|pragma:.*cryptography|cryptography ?[<>=]'`.
4. Changelog, *Dependencies*: ``* **BACKWARDS INCOMPATIBLE:** Dropped support for ``cryptography~=50.0``.``
5. Continue with steps 4 and 5 above.
