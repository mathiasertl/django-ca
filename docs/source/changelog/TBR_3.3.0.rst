###########
3.3.0 (TBR)
###########

.. spelling::

    Bytecode
    bytecode
    distroless

* Add support for :ref:`ML-DSA keys <cli_cas_ml_dsa>` (``ML-DSA-44``, ``ML-DSA-65`` and ``ML-DSA-87``), a
  post-quantum signature algorithm, for both certificate authorities and end-entity certificates (fixes `#326
  <https://github.com/mathiasertl/django-ca/issues/326>`_). The HSM backends and ACMEv2 do not support these
  keys.

********
Settings
********

* **BACKWARDS INCOMPATIBLE:** The :ref:`preconfigured profiles <profiles-predefined>` now only set the
  `digitalSignature` key usage. Other key usages are not allowed for some key types and only required for
  special use cases (see `#326 <https://github.com/mathiasertl/django-ca/issues/326>`_). You have to set the
  key usage yourself if you use RSA keys and

  * have TLS clients that only support the obsolete RSA key exchange of TLS 1.2 and earlier.
  * want to receive encrypted emails with certificates using the ``enduser`` profile.

  Certificates that are already issued are not affected.

* The default for :ref:`settings-ca-default-elliptic-curve` is now ``secp384r1`` (P-384) instead of
  ``secp256r1`` (P-256), as the use of smaller curves is increasingly discouraged (fixes `#337
  <https://github.com/mathiasertl/django-ca/issues/337>`_). Existing certificate authorities are not affected.
  Set it to ``secp256r1`` to restore the old behavior.

******
ACMEv2
******

* **Security:** Requests with a private key in the JWS header are now rejected before the key is processed.
  Previously, such requests could be used to exhaust CPU resources without authentication. See the `josepy
  advisory <https://github.com/certbot/josepy/security/advisories/GHSA-9vrr-mv4r-2xhg>`_ for details (fixes
  `#336 <https://github.com/mathiasertl/django-ca/issues/336>`_).
* **Security:** A private key in the ``oldKey`` field of a request to change an account key is now also rejected
  before the key is processed (fixes `#336 <https://github.com/mathiasertl/django-ca/issues/336>`_).

*************
OCSP and CRLs
*************

* The subject of OCSP responder certificates now mirrors the CAs subject, with the CommonName replaced with
  `OCSP Responder for {CommonName-of-CA}`. Certificates must have either a non-empty subject or a critical
  SubjectAlternativeName extension according to RFC 5280. Fixes
  `#270 <https://github.com/mathiasertl/django-ca/issues/270>`_.

********
REST API
********

* Signing a certificate now returns an HTTP 400 response with the reason if the key usage is not allowed for
  the public key in the CSR or if the type of the public key is not supported (see `#326
  <https://github.com/mathiasertl/django-ca/issues/326>`_).

************
Command-line
************

* :command:`manage.py notify_expiring_certs`: The ``--days`` parameter was removed.
* :command:`manage.py init_ca`: Show a warning when creating a certificate authority with an elliptic curve
  smaller than 384 bits or an Ed25519 key (see `#337
  <https://github.com/mathiasertl/django-ca/issues/337>`_ and :ref:`cli_cas_discouraged_curves`).
* :command:`manage.py init_ca`, :command:`manage.py import_ca` and :command:`manage.py edit_ca` now show an
  error if the OCSP key backend does not support the key type of the certificate authority. Previously, only
  generating the OCSP key failed (fixes `#333 <https://github.com/mathiasertl/django-ca/issues/333>`_).

***************
Admin interface
***************

No changes yet.

************
Celery tasks
************

No changes yet.

**********
Python API
**********

* :func:`django_ca.managers.CertificateAuthorityManager.init`: The `acme_enabled`, `acme_registration` and
  `acme_requires_contact` parameters now support and default to `None`, preserving the models default.
* :class:`~django_ca.key_backends.OCSPKeyBackend`: Add `supported_key_types` to define the key types supported
  by an OCSP key backend. Custom backends that do not define it are assumed to support all key types (see
  `#333 <https://github.com/mathiasertl/django-ca/issues/333>`_).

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

* Add support for Python 3.15.
* Add support for ``pydantic~=2.14.0``.
* Add support for ``cryptography~=51.0`` (fixes `#318 <https://github.com/mathiasertl/django-ca/issues/318>`_).
  Note that with this version:

  * The elliptic curves ``brainpoolP224r1`` and ``brainpoolP320r1`` are also supported.
  * A deprecation warning is shown if you use DSA keys.
  * Some malformed certificates can no longer be processed, e.g. certificates with an empty
    SubjectAlternativeName extension or non-ASCII characters in email addresses in the subject.

* **BACKWARDS INCOMPATIBLE:** Dropped support for ``cryptography~=49.0``.
* **BACKWARDS INCOMPATIBLE:** ``acme>=5.12`` and ``josepy>=2.4.0`` are now required (fixes `#336
  <https://github.com/mathiasertl/django-ca/issues/336>`_).

*******************
Deprecation notices
*******************

* This is the last version to support ``Python~=3.11.0``.
* This is the last version to support ``Django~=6.0.0`` (see `#340
  <https://github.com/mathiasertl/django-ca/issues/340>`_).
* This is the last version to support ``pydantic~=2.13.0``.
* This is the last version to support ``cryptography~=50.0``.
* This is the last version to support DSA keys (cryptography is also deprecating and eventually removing
  support).
* This is the last version to support Alpine-based Docker images.
* Docker images: This is the last version to support the old shell-based wrapper scripts (``celery.sh``,
  ``celerybeat.sh`` and ``gunicorn.sh``). Find the new python-based equivalents below.

*******************
Setup and packaging
*******************

Docker images
=============

* **Security:** SBOMs are now included in GitHub images. Previously, only `ghcr.io`-hosted images included it.
* Wrapper scripts for starting Gunicorn and Celery where translated to Python under new names:

  ================= ========================
  Old name          New name
  ================= ========================
  ``celerybeat.sh`` ``django-ca-celerybeat``
  ``celery.sh``     ``django-ca-celery``
  ``gunicorn.sh``   ``django-ca-gunicorn``
  ================= ========================

  Old names will be removed in the next release.

* Python is now installed via `uv` and are based on the plain Debian image. This is in preparation for using
  "distroless" images.
* Bytecode is not included for improved startup times (at the expense of larger images). The bytecode adds
  about 120 MB to the image size (227 MB ->345 MB), but startup time of a simple ``manage -h`` invocation
  improves from six seconds to 1.5 seconds.
