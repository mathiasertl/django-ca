###########
3.2.1 (TBR)
###########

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
