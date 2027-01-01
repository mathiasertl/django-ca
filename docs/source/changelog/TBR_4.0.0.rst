###########
4.0.0 (TBR)
###########

********
Settings
********

No changes yet.

******
ACMEv2
******

* Add support for issuing certificates for :ref:`ML-DSA keys <cli_cas_ml_dsa>` (fixes `#332
  <https://github.com/mathiasertl/django-ca/issues/332>`_).

*************
OCSP and CRLs
*************

No changes yet.

********
REST API
********

No changes yet.

************
Command-line
************

No changes yet.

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

No changes yet.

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

Docker images
=============

* **BACKWARDS INCOMPATIBLE:** Dropped support for Alpine-based images (fixes `#361
  <https://github.com/mathiasertl/django-ca/issues/361>`_). If you use an image with an ``-alpine`` suffix,
  remove the suffix to use the default image instead.
