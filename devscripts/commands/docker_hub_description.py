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

"""Generate and upload the description for Docker Hub."""

import argparse
import os
import re
import subprocess
from collections.abc import Iterable

import requests
import yaml

from devscripts import config
from devscripts.commands import CommandError, DevCommand
from devscripts.out import ok

DOCKER_HUB_API = "https://hub.docker.com/v2"

# Maximum size of the description on Docker Hub.
MAX_BYTES = 25000

# Number of releases to list that are no longer updated.
OUTDATED_RELEASES = 5

RELEASE_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
GITHUB_URL = "https://github.com/mathiasertl/django-ca"
DOCKER_MAINTENANCE_PATH = ".github/workflows/docker-maintenance.yml"


def version_key(version: str) -> tuple[int, ...]:
    """Key function to sort versions."""
    return tuple(int(part) for part in version.split("."))


def newest_patch_releases(versions: Iterable[str], minors: set[tuple[int, ...]] | None = None) -> list[str]:
    """Get the newest patch release of each minor version (or only those in `minors`), newest first."""
    newest: dict[tuple[int, ...], str] = {}
    for version in sorted(versions, key=version_key):
        newest[version_key(version)[:2]] = version
    return [newest[minor] for minor in sorted(newest, reverse=True) if minors is None or minor in minors]


class Command(DevCommand):
    """Class implementing the ``dev.py docker-hub-description`` command."""

    help_text = "Generate or update the description for Docker Hub."
    description = (
        "Print the description for Docker Hub: README.md with an added chapter on available tags. Use "
        "--upload to update it on Docker Hub instead."
    )

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--ref",
            help="Git reference to read files from. By default, README.md is read from the tag of the newest "
            "release, and the list of updated releases from origin/main.",
        )
        parser.add_argument(
            "--upload",
            action="store_true",
            default=False,
            help="Update the description on Docker Hub. Requires the environment variables "
            "DOCKER_HUB_USERNAME and DOCKER_HUB_TOKEN. The token needs read, write and delete permissions.",
        )

    def git(self, *args: str) -> str:
        """Run git in the root directory of the repository and return its output."""
        stdout: str = self.run("git", "-C", config.ROOT_DIR, *args, stdout=subprocess.PIPE, text=True).stdout
        return stdout

    def get_releases(self) -> list[str]:
        """Get all releases (without pre-releases) based on git tags, newest release first."""
        tags = self.git("tag", "--list").splitlines()
        return sorted((tag for tag in tags if RELEASE_RE.fullmatch(tag)), key=version_key, reverse=True)

    def get_updated_releases(self, ref: str, releases: list[str]) -> list[str]:
        """Get releases that are still updated, newest release first.

        The workflow is only updated after a patch release, so always use the newest patch release.
        """
        workflow = yaml.safe_load(self.git("show", f"{ref}:{DOCKER_MAINTENANCE_PATH}"))
        versions = workflow["jobs"]["build"]["strategy"]["matrix"]["version"]
        return newest_patch_releases(
            [*versions, *releases], {version_key(version)[:2] for version in versions}
        )

    def get_tag_lines(self, version: str, ref: str, latest: bool = False, updated: bool = False) -> list[str]:
        """Get list items with the image tags for `version`, using `ref` to look up Dockerfiles."""
        lines = []
        # Images based on Alpine were dropped in 4.0.0, so only older releases have a second Dockerfile.
        for dockerfile, suffix in (("Dockerfile", ""), ("Dockerfile.alpine", "-alpine")):
            if not self.git("ls-tree", "--name-only", ref, dockerfile):
                continue

            tags = [f"{version}{suffix}"]
            if latest and not suffix:
                tags.insert(0, "latest")
            if updated:
                minor_version = version.rpartition(".")[0]
                tags = [*tags, f"{minor_version}{suffix}", f"{version}{suffix}-YYYYMMDD"]
            tag_list = ", ".join(f"`{tag}`" for tag in tags)
            lines.append(f"* {tag_list} ([{dockerfile}]({GITHUB_URL}/blob/{version}/{dockerfile}))")
        return lines

    def get_tags_chapter(self, ref: str, releases: list[str], updated: list[str]) -> str:
        """Get the chapter listing available image tags."""
        outdated = [version for version in newest_patch_releases(releases) if version not in updated]

        lines = [
            "## Tags",
            "",
            "These images are rebuilt weekly to include updates of dependencies. Tags with a date",
            "(`YYYYMMDD`) are immutable:",
            "",
        ]
        for version in updated:
            # The release does not have a tag yet while it is being prepared.
            version_ref = version if version in releases else ref
            lines += self.get_tag_lines(version, version_ref, latest=version == updated[0], updated=True)

        lines += ["", "These images are **no longer updated**:", ""]
        for version in outdated[:OUTDATED_RELEASES]:
            lines += self.get_tag_lines(version, version)
        return "\n".join(lines)

    def get_description(self, ref: str | None = None) -> str:
        """Get the full description."""
        releases = self.get_releases()
        if not releases:
            raise CommandError("No releases found, are git tags available?")

        # The workflow runs in the main branch, the list of releases in tags may be outdated.
        readme_ref, workflow_ref = (ref, ref) if ref else (releases[0], "origin/main")
        updated = self.get_updated_releases(workflow_ref, releases)
        if ref is None:
            # The main branch already lists the next release while it is being prepared.
            updated = [version for version in updated if version in releases]
        if not updated:
            raise CommandError(f"{DOCKER_MAINTENANCE_PATH}: No releases found.")

        # Insert the chapter on tags between the "About" chapter and the one following it.
        intro, about, rest = self.git("show", f"{readme_ref}:README.md").partition("\n## About\n")
        about_text, next_chapter, remaining = rest.partition("\n## ")
        if not about or not next_chapter:
            raise CommandError('README.md: No "About" chapter followed by another chapter found.')
        tags = self.get_tags_chapter(workflow_ref, releases, updated)
        description = f"{intro}{about}{about_text}\n{tags}\n{next_chapter}{remaining}"

        if (size := len(description.encode("utf-8"))) > MAX_BYTES:
            raise CommandError(f"Description is too long ({size} bytes, maximum is {MAX_BYTES}).")
        return description

    def request(
        self, method: str, path: str, data: dict[str, str], token: str | None = None
    ) -> requests.Response:
        """Send a request to the Docker Hub API."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            response = requests.request(
                method, f"{DOCKER_HUB_API}{path}", json=data, headers=headers, timeout=30
            )
        except requests.RequestException as ex:
            raise CommandError(f"{method} {path}: {ex}") from ex
        if not response.ok:
            raise CommandError(f"{method} {path}: HTTP {response.status_code}: {response.text[:500]}")
        return response

    def upload(self, description: str) -> None:
        """Update the description on Docker Hub."""
        username, token = os.environ.get("DOCKER_HUB_USERNAME"), os.environ.get("DOCKER_HUB_TOKEN")
        if not username or not token:
            raise CommandError("DOCKER_HUB_USERNAME and DOCKER_HUB_TOKEN must be set.")

        response = self.request("POST", "/auth/token", {"identifier": username, "secret": token})
        access_token = response.json()["access_token"]

        # NOTE: PATCH is not mentioned in the API documentation for repositories, but other tools use it (e.g.
        # https://github.com/peter-evans/dockerhub-description).
        self.request(
            "PATCH", f"/repositories/{config.DOCKER_TAG}", {"full_description": description}, access_token
        )
        ok(f"Updated description of {config.DOCKER_TAG} on Docker Hub.")

    def handle(self, args: argparse.Namespace) -> None:
        description = self.get_description(args.ref)
        if args.upload:
            self.upload(description)
        else:
            print(description, end="")
