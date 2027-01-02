###########
4.0.0 (TBR)
###########

********
Settings
********

* **BACKWARDS INCOMPATIBLE:** The default for :ref:`settings-ca-min-key-size` was raised from ``2048`` to
  ``3072`` (fixes `#338 <https://github.com/mathiasertl/django-ca/issues/338>`_). This applies to new CAs with
  RSA or DSA keys, existing CAs with a smaller key continue to work.

  If you set :ref:`settings-ca-default-key-size` to ``2048`` (or ``1024``), **django-ca** will no longer start
  unless you raise it to at least ``3072``, or also set :ref:`settings-ca-min-key-size` to the same value.
* :ref:`settings-ca-default-key-size` and :ref:`settings-ca-min-key-size` now accept any multiple of 1024,
  e.g. ``3072``. Previously, the values had to be a power of two (see `#338
  <https://github.com/mathiasertl/django-ca/issues/338>`_).
* **BACKWARDS INCOMPATIBLE:** Default certificate lifetimes were reduced to 47 days, as announced with 3.0.0
  (fixes `#363 <https://github.com/mathiasertl/django-ca/issues/363>`_). Existing certificates are not
  affected. To keep the previous behavior, set the old values explicitly:

  * :ref:`CA_DEFAULT_EXPIRES <settings-ca-default-expires>` previously defaulted to 100 days.
  * :ref:`CA_ACME_MAX_CERT_VALIDITY <CA_ACME_MAX_CERT_VALIDITY>` previously defaulted to 90 days.

  If you set :ref:`CA_ACME_DEFAULT_CERT_VALIDITY <CA_ACME_DEFAULT_CERT_VALIDITY>` to more than 47 days,
  **django-ca** will no longer start unless you also set :ref:`CA_ACME_MAX_CERT_VALIDITY
  <CA_ACME_MAX_CERT_VALIDITY>` to at least the same value.

******
ACMEv2
******

* **Security:** Reject requests that use the unprotected JWS header, including the inner JWS of a key change.
  Fields in this header are not signed, so they could be replaced in a captured request
  (`GHSA-2x54-7442-r4q9
  <https://github.com/mathiasertl/django-ca/security/advisories/GHSA-2x54-7442-r4q9>`_). Clients that follow
  `RFC 8555, section 6.2 <https://www.rfc-editor.org/rfc/rfc8555#section-6.2>`_ are not affected.
* Add support for issuing certificates for :ref:`ML-DSA keys <cli_cas_ml_dsa>` (fixes `#332
  <https://github.com/mathiasertl/django-ca/issues/332>`_).
* Return an ``unauthorized`` error instead of an internal server error if a revocation request is signed with
  the key of a different certificate and the certificate to be revoked has a DSA, Ed25519, Ed448 or ML-DSA key
  (see `#332 <https://github.com/mathiasertl/django-ca/issues/332>`__).

*************
OCSP and CRLs
*************

* Key size limits such as :ref:`settings-ca-min-key-size` no longer apply when generating OCSP responder keys,
  as they use the key size of the certificate authority. Previously, generating keys failed for CAs with a key
  smaller than the minimum (see `#338 <https://github.com/mathiasertl/django-ca/issues/338>`_).

********
REST API
********

No changes yet.

************
Command-line
************

* :command:`manage.py init_ca`: The ``--key-size`` option now accepts any multiple of 1024, e.g. ``3072``.
  Previously, the value had to be a power of two (see `#338
  <https://github.com/mathiasertl/django-ca/issues/338>`_).
* Fix creating intermediate certificate authorities, and signing certificates, CRLs and OCSP responder
  certificates with imported ones, if only one of the certificate authority and its parent has an Ed25519,
  Ed448 or ML-DSA key (fixes `#330 <https://github.com/mathiasertl/django-ca/issues/330>`_).
* Fix signing certificates, CRLs and OCSP responder certificates with imported certificate authorities if their
  own certificate was signed using an algorithm that cannot be used for signing, e.g. SHA-1. The default from
  the settings is used instead (see `#330 <https://github.com/mathiasertl/django-ca/issues/330>`_).
* **BACKWARDS INCOMPATIBLE:** :command:`manage.py init_ca` now uses the signature hash algorithm of the parent
  by default when creating an intermediate certificate authority, as documented. The default was previously
  based on :ref:`settings-ca-default-signature-hash-algorithm`. Use ``--algorithm`` to select a different
  algorithm (see `#330 <https://github.com/mathiasertl/django-ca/issues/330>`_).
* Creating a certificate authority that is signed by a DSA key now fails for algorithms other than SHA-224 and
  SHA-256. Such certificate authorities were not usable (see `#330
  <https://github.com/mathiasertl/django-ca/issues/330>`_).

***************
Admin interface
***************

* **Security:** Creating and resigning certificates now requires the "Can add Certificate" permission.
  Previously, any staff user could create certificates, and staff users with the "Can view Certificate"
  permission could resign them (`GHSA-fxfp-8rxm-4qp5
  <https://github.com/mathiasertl/django-ca/security/advisories/GHSA-fxfp-8rxm-4qp5>`_).

  Make sure that staff users who create certificates in the admin interface have this permission. Superusers
  are not affected.
* **Security:** Certificate authorities that are disabled or not currently valid can no longer be used for
  creating or resigning certificates. Previously, they were only hidden from the form, but still accepted if
  submitted (`GHSA-wh9r-8ggc-j5v5
  <https://github.com/mathiasertl/django-ca/security/advisories/GHSA-wh9r-8ggc-j5v5>`_).

************
Celery tasks
************

No changes yet.

**********
Python API
**********

* The ``jwk`` property of certificates and certificate authorities now raises ``UnsupportedJWKKeyType``, a
  subclass of ``ValueError``, if the public key cannot be represented as a JWK (see `#332
  <https://github.com/mathiasertl/django-ca/issues/332>`__).
* Add :py:func:`~django_ca.pydantic.validators.key_size_validator` and
  :py:data:`~django_ca.pydantic.type_aliases.KeySizeInt` to validate the size of RSA and DSA keys. They accept
  any positive multiple of 1024 (see `#338 <https://github.com/mathiasertl/django-ca/issues/338>`_).
* :py:func:`~django_ca.utils.validate_private_key_parameters`,
  :py:func:`~django_ca.utils.generate_private_key` and the options for creating private keys now accept RSA
  and DSA key sizes that are a multiple of 1024, e.g. ``3072``. Previously, key sizes had to be a power of two
  (see `#338 <https://github.com/mathiasertl/django-ca/issues/338>`_).
* :py:func:`~django_ca.utils.generate_private_key`: Add the `validate_key_size` parameter to skip validating
  the key size. Custom OCSP key backends that use this function should pass ``validate_key_size=False``, as
  generating OCSP keys otherwise fails for CAs with a key smaller than :ref:`settings-ca-min-key-size` (see
  `#338 <https://github.com/mathiasertl/django-ca/issues/338>`_).
* **BACKWARDS INCOMPATIBLE:** ``django_ca.pydantic.validators.is_power_two_validator`` and
  ``django_ca.pydantic.type_aliases.PowerOfTwoInt`` were removed. Use
  :py:func:`~django_ca.pydantic.validators.key_size_validator` and
  :py:data:`~django_ca.pydantic.type_aliases.KeySizeInt` instead (see `#338
  <https://github.com/mathiasertl/django-ca/issues/338>`_).
* Add :py:attr:`CertificateAuthority.default_signing_algorithm
  <django_ca.models.CertificateAuthority.default_signing_algorithm>`, the hash algorithm a certificate
  authority uses by default when signing (see `#330 <https://github.com/mathiasertl/django-ca/issues/330>`_).

*****
Views
*****

No changes yet.

***************************
Models and database support
***************************

No changes yet.

************
Dependencies
************

* **BACKWARDS INCOMPATIBLE:** Dropped support for Python 3.11 (fixes `#359
  <https://github.com/mathiasertl/django-ca/issues/359>`_).
* **BACKWARDS INCOMPATIBLE:** Dropped support for ``Django~=6.0.0`` (fixes `#359
  <https://github.com/mathiasertl/django-ca/issues/359>`_).
* **BACKWARDS INCOMPATIBLE:** Dropped support for ``cryptography~=50.0`` (fixes `#359
  <https://github.com/mathiasertl/django-ca/issues/359>`_).
* **BACKWARDS INCOMPATIBLE:** Dropped support for ``pydantic~=2.13.0`` (fixes `#359
  <https://github.com/mathiasertl/django-ca/issues/359>`_).

*******************
Deprecation notices
*******************

None yet.

*******************
Setup and packaging
*******************

Python package
==============

* The project description on `PyPI <https://pypi.org/project/django-ca/>`_ now uses Markdown, as PyPI currently
  shows descriptions in reStructuredText as plain text (see `#375
  <https://github.com/mathiasertl/django-ca/issues/375>`_).
* The source distribution no longer includes files that are only used when developing **django-ca** itself, such
  as type stubs and configuration for editors and AI agents (see `#375
  <https://github.com/mathiasertl/django-ca/issues/375>`_).
* Document how to :ref:`verify Python packages <quickstart-as-app-verify-packages>` using attestations,
  signatures and reproducible builds (see `#375 <https://github.com/mathiasertl/django-ca/issues/375>`_).

Docker images
=============

* **BACKWARDS INCOMPATIBLE:** Dropped support for Alpine-based images (fixes `#361
  <https://github.com/mathiasertl/django-ca/issues/361>`_). If you use an image with an ``-alpine`` suffix,
  remove the suffix to use the default image instead.
* **BACKWARDS INCOMPATIBLE:** Removed the old shell-based wrapper scripts (fixes `#362
  <https://github.com/mathiasertl/django-ca/issues/362>`_). If you use them in a custom Docker or Docker Compose
  setup, use the new names instead:

  ================= ========================
  Old name          New name
  ================= ========================
  ``celerybeat.sh`` ``django-ca-celerybeat``
  ``celery.sh``     ``django-ca-celery``
  ``gunicorn.sh``   ``django-ca-gunicorn``
  ================= ========================

* The description on `Docker Hub <https://hub.docker.com/r/mathiasertl/django-ca>`__ is now updated
  automatically and lists all available tags (fixes `#389
  <https://github.com/mathiasertl/django-ca/issues/389>`__).
* Add tags for minor versions, e.g. ``mathiasertl/django-ca:4.0``. They always refer to the newest patch
  release (see `#389 <https://github.com/mathiasertl/django-ca/issues/389>`__).
* The ``latest`` tag is now only set for the newest release. Previously, it was also set for pre-releases and
  patch releases of older versions (see `#389 <https://github.com/mathiasertl/django-ca/issues/389>`__).
