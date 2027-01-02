###########
3.2.1 (TBR)
###########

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

******
ACMEv2
******

* **Security:** Reject requests that use the unprotected JWS header, including the inner JWS of a key change.
  Fields in this header are not signed, so they could be replaced in a captured request
  (`GHSA-2x54-7442-r4q9
  <https://github.com/mathiasertl/django-ca/security/advisories/GHSA-2x54-7442-r4q9>`_). Clients that follow
  `RFC 8555, section 6.2 <https://www.rfc-editor.org/rfc/rfc8555#section-6.2>`_ are not affected.
* **Security:** Requests with a private key in the JWS header are now rejected before the key is processed.
  Previously, such requests could be used to exhaust CPU resources without authentication. See the `josepy
  advisory <https://github.com/certbot/josepy/security/advisories/GHSA-9vrr-mv4r-2xhg>`_ for details (see
  `#344 <https://github.com/mathiasertl/django-ca/issues/344>`_).
* **Security:** A private key in the ``oldKey`` field of a request to change an account key is now also rejected
  before the key is processed (see `#344 <https://github.com/mathiasertl/django-ca/issues/344>`_).

************
Dependencies
************

* Add support for Python 3.15.
* Add support for ``pydantic~=2.14.0``.
* **BACKWARDS INCOMPATIBLE:** ``acme>=5.12`` and ``josepy>=2.4.0`` are now required (see `#344
  <https://github.com/mathiasertl/django-ca/issues/344>`_).

*************
Docker images
*************

* Copy images to Docker Hub using :command:`docker buildx imagetools create`, so that they always include the
  SBOM (see `#356 <https://github.com/mathiasertl/django-ca/issues/356>`_).

**************
Python package
**************

* The project description on `PyPI <https://pypi.org/project/django-ca/>`_ now uses Markdown, as PyPI currently
  shows descriptions in reStructuredText as plain text (see `#375
  <https://github.com/mathiasertl/django-ca/issues/375>`_).
