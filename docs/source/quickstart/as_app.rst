########################
Quickstart as Django app
########################

This guide provides instructions for running your own certificate authority as a Django app in your existing
Django project. This setup allows you to integrate django-ca into an existing Django deployment.

In this guide we do not cover creating your own Django project, deployment strategies or regular Python or
Django development.

************
Requirements
************

.. include:: /include/guide-requirements.rst

Required software
=================

You do not need any special software besides Python |minimum-python| or later and a recent version of pip.

If you want to use ACMEv2 or Celery, you need a cache that shares data between individual processes. From the
backends included in Django, Memcached and Redis do this. This document configures Redis as a cache.

It is strongly recommended that you run a `Celery task queue <https://docs.celeryproject.org/>`_. If you do,
you need a message transport like RabbitMQ or Redis. Redis is used in the examples below, because it is
easiest to set up and doubles as a cache.

Python libraries
----------------

If you're using an older system, the table blow lists what versions of Python, Django and cryptography where
tested with what release (changes to previous versions in **bold**):

.. Keep no more then 10 releases in this table.

========= =============== ============== ============== ================ ===============
django-ca Python          Django         cryptography   acme             pydantic
========= =============== ============== ============== ================ ===============
4.0       **3.12** - 3.15 5.2, 6.1       **51**         5.12+            **2.14**
3.3       3.11 - 3.15     5.2 - 6.1      50 - **51**    5.12+            2.13 - 2.14
3.2       3.11 - **3.15** 5.2 - **6.1**  49 - **50**    **5.12+**        2.13 - **2.14**
3.1       3.11 - 3.14     5.2 - 6.0      46 - **49**    **5.4 - 5.6**    2.12 - **2.13**
3.0       **3.11** - 3.14 5.2 - 6.0      **46**         5.2 - **5.4**    **2.12**
2.5       3.10 - **3.14** 5.2 - **6.0**  45 - 46        **5.0 - 5.2**    2.11 - **2.12**
2.4       3.10 - 3.13     **5.2**        **45 - 46**    **4.1 - 5.0**    **2.11**
2.3       **3.10** - 3.13 **5.1 - 5.2**  44 - **45**    **3.2 - 4.1**    2.10 - **2.11**
2.2       3.9 - 3.13      4.2, 5.1       **44**         **3.0 - 3.2**    **2.10**
2.1       3.9 - **3.13**  4.2 - 5.1      **43 - 44**    **2.11 - 3.0**   **2.9 - 2.10**
========= =============== ============== ============== ================ ===============

Note that we don't deliberately break support for older versions, we merely stop testing it. You can try your
luck with older versions.

************
Installation
************

For a minimal installation, you can install django-ca via pip:

.. code-block:: console

   user@host:~$ pip install django-ca

There are several extras available, the ``celery`` and ``redis`` extras are strongly recommended:

.. include:: /include/pip-extras.rst

To install django-ca with one or more extras, use the regular pip syntax:

.. code-block:: console

   user@host:~$ pip install django-ca[celery,redis]

.. _quickstart-as-app-verify-packages:

Verify packages
===============

For advanced security requirements, you can verify that a package was built from the **django-ca** source code
by the GitHub workflow that publishes releases. This is optional and not required for a regular installation.

The examples below verify version 3.3.0 and use `uv <https://docs.astral.sh/uv/>`_ to run the required tools.
Start by downloading the package without installing it:

.. code-block:: console

   user@host:~$ pip download --no-deps django-ca==3.3.0

Once verified, pass the downloaded file to :command:`pip install` to make sure that you install the same file.

Attestations on PyPI
--------------------

Packages on PyPI have `attestations <https://docs.pypi.org/attestations/>`_ that link them to the GitHub
repository that published them. Use `pypi-attestations <https://pypi.org/project/pypi-attestations/>`_ to verify
them:

.. code-block:: console

   user@host:~$ uvx pypi-attestations verify pypi \
   >     --repository https://github.com/mathiasertl/django-ca \
   >     django_ca-3.3.0-py3-none-any.whl
   OK: django_ca-3.3.0-py3-none-any.whl

Signatures on GitHub
--------------------

`GitHub releases <https://github.com/mathiasertl/django-ca/releases>`_ include the same packages, together
with signatures created with `Sigstore <https://www.sigstore.dev/>`_. Download the signature (the file ending
in ``.sigstore.json``) to the directory with the package and verify it. The command also verifies that the
package was built for the tag of this release:

.. code-block:: console

   user@host:~$ RELEASE=https://github.com/mathiasertl/django-ca/releases/download/3.3.0
   user@host:~$ curl -LO $RELEASE/django_ca-3.3.0-py3-none-any.whl.sigstore.json
   user@host:~$ WORKFLOW=https://github.com/mathiasertl/django-ca/.github/workflows/wheel.yml
   user@host:~$ uvx sigstore verify identity \
   >     --cert-identity $WORKFLOW@refs/tags/3.3.0 \
   >     --cert-oidc-issuer https://token.actions.githubusercontent.com \
   >     django_ca-3.3.0-py3-none-any.whl
   OK: django_ca-3.3.0-py3-none-any.whl

Reproduce the build
-------------------

Builds are reproducible: if you build a release yourself, you get exactly the same files. This requires the
same version of `hatchling <https://pypi.org/project/hatchling/>`_, which is named in the package:

.. code-block:: console

   user@host:~$ unzip -p django_ca-3.3.0-py3-none-any.whl '*/WHEEL' | grep Generator
   Generator: hatchling 1.33.0

Build the package from a new clone of the repository with this version. The example uses a Python version
provided by ``uv``, as the Python of some distributions (e.g. Fedora) compresses files differently. This leads
to different hashes, even if the contents are the same:

.. code-block:: console

   user@host:~$ git clone --branch 3.3.0 https://github.com/mathiasertl/django-ca.git
   user@host:~$ echo "hatchling==1.33.0" > constraints.txt
   user@host:~$ uv build --managed-python --python 3.15 \
   >     --build-constraints constraints.txt django-ca/
   user@host:~$ sha256sum django_ca-3.3.0-py3-none-any.whl django-ca/dist/django_ca-3.3.0-py3-none-any.whl

The hashes of both files should be identical.

*************
Configuration
*************

Simply add ``django_ca`` to your ``INSTALLED_APPS`` (and if you don't use it already,
``django_object_actions``), as well as a few other required settings:

.. literalinclude:: /include/quickstart_as_app/settings.py
   :language: python

Please check out :doc:`/settings` for settings specific to django-ca.

You also need to include the URLs in your main :file:`urls.py`:

.. literalinclude:: /include/quickstart_as_app/urls.py
   :language: python

You can verify (some) aspects of the setup using Django system checks:

.. code-block:: console

   user@host:~$ python manage.py check --deploy

Finally, invoke the regular :command:`manage.py` commands when you add new apps:

.. code-block:: console

   user@host:~$ python manage.py migrate
   user@host:~$ python manage.py collectstatic

After that, **django-ca** should show up in your admin interface (see :doc:`/web_interface`) and provide
various :command:`manage.py` commands (see :doc:`/cli/intro`).

Create admin user and set up CAs
================================

All functionality is available as custom `Django's manage.py
commands <https://docs.djangoproject.com/en/dev/ref/django-admin/>`_.

.. jinja:: manage-as-py
   :file: include/create-user.rst.jinja

.. jinja:: guide-as-app-where-to-go
   :file: include/guide-where-to-go.rst.jinja
   :header_update_levels:

.. _quickstart-as-app-setup-periodic-tasks:

********************
Setup periodic tasks
********************

To function properly, django-ca requires a few tasks to run periodically. Note that most periodic tasks need
access to the private keys of certificate authorities, so you should make sure that they are available.

If you use a `celery beat <https://docs.celeryq.dev/en/latest/userguide/periodic-tasks.html>`_ daemon, please
refer to the ``CELERY_BEAT_SCHEDULE`` setting in the current `settings.py
<https://github.com/mathiasertl/django-ca/blob/main/ca/ca/settings.py>`_ used in project-based setups.

If you do not use Celery, please refer to :ref:`periodic-tasks-explanation` for which management commands to
run periodically.

******
Update
******

.. include:: /include/update_intro.rst

You can update django-ca like any other Django app:

.. code-block:: console

   user@host:~$ pip install -U django-ca
   user@host:~$ python manage.py migrate
   user@host:~$ python manage.py collectstatic
