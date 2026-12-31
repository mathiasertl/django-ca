# This file is part of django-ca (https://github.com/mathiasertl/django-ca).
#
# django-ca is free software: you can redistribute it and/or modify it under the terms of the GNU General
# Public License as published by the Free Software Foundation, either version 3 of the License, or (at your
# option) any later version.
#
# django-ca is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
# implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License
# for more details.
#
# You should have received a copy of the GNU General Public License along with django-ca. If not, see
# <http://www.gnu.org/licenses/>.

"""Pin linters, mypy and their dependencies to the minor versions in ``uv.lock``.

This is used in release branches, where ``uv lock --upgrade`` is run regularly, so pinning versions only in
the lock file is not enough. Run it in the root of the repository, then run ``uv lock``.
"""

import re
import sys
import tomllib
from pathlib import Path
from typing import Any

PYPROJECT = Path("pyproject.toml")

# Tools to pin. All packages in the "mypy" dependency group are pinned as well.
TOOLS = ("mypy", "pylint", "pylint-django", "ruff")


def normalize(requirement: str) -> str:
    """Get the normalized package name of a requirement."""
    match = re.match(r"[A-Za-z0-9._-]+", requirement)
    assert match is not None, f"{requirement}: Cannot parse requirement."
    return re.sub(r"[-_.]+", "-", match.group()).lower()


def get_dependencies(packages: dict[str, list[dict[str, Any]]], names: set[str]) -> set[str]:
    """Get all transitive dependencies of the given packages (including the packages themselves)."""
    found: set[str] = set()
    todo = set(names)
    while todo:
        name = todo.pop()
        found.add(name)
        for package in packages[name]:
            groups = [package.get("dependencies", []), *package.get("optional-dependencies", {}).values()]
            todo |= {dep["name"] for group in groups for dep in group} - found
    return found


def main() -> None:
    """Main function."""
    content = PYPROJECT.read_text(encoding="utf-8")
    pyproject = tomllib.loads(content)
    if "constraint-dependencies" in pyproject["tool"]["uv"]:
        sys.exit("constraint-dependencies is already set, versions are already pinned.")

    packages: dict[str, list[dict[str, Any]]] = {}
    for package in tomllib.loads(Path("uv.lock").read_text(encoding="utf-8"))["package"]:
        packages.setdefault(package["name"], []).append(package)

    def pin(name: str) -> str:
        """Get the requirement for the current minor version, e.g. ``mypy~=2.5.0``."""
        versions = {str(package["version"]) for package in packages[name]}
        if len(versions) != 1:
            sys.exit(f"{name}: Expected exactly one version in uv.lock, found {sorted(versions)}.")
        major, minor = versions.pop().split(".")[:2]
        return f"{name}~={major}.{minor}.0"

    groups = pyproject["dependency-groups"]
    direct = {normalize(req) for req in groups["mypy"]} | set(TOOLS)

    # Pin direct dependencies in place
    for name in sorted(direct):
        content, count = re.subn(
            rf'^    "{re.escape(name)}[<>=~][^"]*",$', f'    "{pin(name)}",', content, flags=re.MULTILINE
        )
        if count != 1:
            sys.exit(f"{name}: Expected exactly one requirement in {PYPROJECT}, found {count}.")

    # Pin transitive dependencies, except for anything that is also a dependency of django-ca itself: these
    # must still receive updates, as they are part of the Docker images.
    runtime = get_dependencies(packages, {"django-ca"})
    transitive = sorted(get_dependencies(packages, direct) - direct - runtime)
    comment = "# Dependencies of linters and mypy, pinned for the release branch"
    constraints = "".join(f'    "{pin(name)}",\n' for name in transitive)
    content, count = re.subn(
        r"^(required-version = .*\n)",
        rf"\1{comment}\nconstraint-dependencies = [\n{constraints}]\n",
        content,
        flags=re.MULTILINE,
    )
    if count != 1:
        sys.exit(f"Expected exactly one required-version in {PYPROJECT}, found {count}.")

    PYPROJECT.write_text(content, encoding="utf-8")
    print(f"Pinned {len(direct)} direct and {len(transitive)} transitive dependencies.")


if __name__ == "__main__":
    main()
