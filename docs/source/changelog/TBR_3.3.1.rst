###########
3.3.1 (TBR)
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

**************
Python package
**************

* The project description on `PyPI <https://pypi.org/project/django-ca/>`_ now uses Markdown, as PyPI currently
  shows descriptions in reStructuredText as plain text (see `#375
  <https://github.com/mathiasertl/django-ca/issues/375>`_).
