###############
Release process
###############

.. highlight:: console

.. NOTE::

   The ``prepare-release`` skill for AI agents (in ``.opencode/skills/``) covers everything up to creating the
   release. Creating the tag is always done manually by a maintainer. The ``finish-release`` skill covers
   everything after that.

***********
Preparation
***********

All changes are made in a pull request. Run these steps when you begin to create a new release:

* Ensure that :doc:`the changelog </changelog>` is up to date.
* Ensure that :doc:`the deprecation timeline </deprecation>` is up to date.
* Update requirements in :file:`pyproject.toml`.
* Check versions of major software dependencies and:

  * Update ``[django-ca.release]`` in :file:`pyproject.toml` with current minor versions.
  * Add a deprecation notice for versions no longer supported upstream.

* Update table in ``docs/source/quickstart/as_app.rst``
* Run :command:`./dev.py validate state` and fix any errors.

Upgrade ``uv.lock``
===================

Create a file with pinned requirements, so that users can reliably reproduce a setup::

   $ uv sync --all-extras --upgrade

Update Docker maintenance action
================================

Add the new release to ``.github/workflows/docker-maintenance.yml``. The action runs weekly and fails until
the :ref:`release branch <release-branch>` is created.

Changelog
=========

Rename the changelog entry to ``docs/source/changelog/<date>_<version>.rst`` and set the same date in the
title. The date must be the current date **in UTC** when creating the release.

Docker Compose
==============

* Verify that :file:`compose.yaml` uses up-to-date version of 3rd-party containers.
* Set the default django-ca version in :file:`compose.yaml` to the new version.
* Update table in ``docs/source/quickstart/docker_compose.rst``.

******************
Test current state
******************

Push the last commit and make sure that GitHub Actions and Read The Docs run through. GitHub Actions cover the
same environments as :command:`tox`, so there is no need to run it locally.

Test demo
=========

In a checkout without existing data, this script creates the demo and tests all commands from the output::

   $ .opencode/skills/prepare-release/test-demo.sh

To do the same manually (``manage.py runserver`` should obviously be run in a separate shell)::

   $ ./dev.py clean
   $ ./dev.py init-demo
   $ python ca/manage.py runserver
   $ openssl verify -CAfile...

Test update
===========

This script creates test data with the previous version, updates to the current commit and validates the test
data. It also makes sure that the scripts for test data work with the current version. Everything is done in a
temporary clone, so your own database is not modified::

   $ .opencode/skills/prepare-release/test-update.sh $PREVIOUS_VERSION

Test admin interface
====================

* Check if the output of CAs and certs look okay: http://localhost:8000/admin
* Check if the profile selection when creating a certificate works.
* Check if pasting a CSR shows values from the CSR next to the "Subject" field.

Test tutorials
==============

Validate that the tutorials are still working::

    $ ./dev.py validate docker
    $ ./dev.py validate docker-compose --no-rebuild

Also run the source tutorial::

    $ structured-tutorial -a postgres -a redis-broker -a redis-cache -a export_source tutorials/source/tutorial.yaml

And integration tests::

    $ structured-tutorial tutorials/compose-integration/tutorial.yaml

****************
Create a release
****************

Create a release with::

   $ ./dev.py release $version

The release script will:

* Validate the current state in your repository.
* Check that you are on the ``main`` branch, that it is identical to ``main`` on GitHub and that all GitHub
  Actions were successful. This requires the `GitHub CLI <https://cli.github.com/>`_.
* Create a new signed git tag.
* Push the git tag. This **immediately publishes the release** on PyPI, Docker Hub and GitHub.

Check Docker Hub
================

The description on `Docker Hub <https://hub.docker.com/r/mathiasertl/django-ca>`_ is generated from
``README.md`` and updated after the images were uploaded, and again by the weekly update of Docker images. If
this fails, the workflow still succeeds, so check that the new release is listed. To update the description
manually::

   $ git fetch origin --tags
   $ export DOCKER_HUB_USERNAME=... DOCKER_HUB_TOKEN=...
   $ ./dev.py docker-hub-description            # only show the description
   $ ./dev.py docker-hub-description --upload

The token must have permissions to read, write and delete. GitHub Actions use the token in the ``Docker Hub
management`` environment, which is only available to tags and the ``main`` branch.

.. _release-branch:

*********************
Create release branch
*********************

Note that the release branch solely exists to update Docker images on a regular basis:

* Create the branch ``release/$version`` from the tag.
* Pin linters, mypy and their dependencies to their current minor version. New versions are released
  frequently and would otherwise cause new errors in the release branch::

      $ python .opencode/skills/finish-release/pin-tools.py
      $ uv lock

* Reduce the build matrix in ``.github/workflows/``: Run ``./dev.py validate state --release-branch`` and fix
  errors.
* Push that branch.

***************
After a release
***************

* Start new changelog entry in ``docs/source/changelog/``.
* Update :file:`ca/django_ca/deprecation.py` and its tests in :file:`ca/django_ca/tests/test_deprecation.py`,
  and remove code marked by such warnings.
* Search for deprecation comments that could be removed::

      $ grep -A 3 -r 'deprecated:' docs/source/ ca/ devscripts/

* Drop support for older software versions in the ``[django-ca.release]`` section of :file:`pyproject.toml`.
* Run :command:`./dev.py validate state` and fix any errors.
* Look for pragmas that indicate that code can be removed due to versions no longer being supported::

      $ grep -r '# pragma:' ca/ docs/source/ devscripts/ *.py

* Update :file:`compose.yaml` to use the ``latest`` version of **django-ca**.
