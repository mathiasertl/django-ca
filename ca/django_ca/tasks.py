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

"""Asynchronous Celery tasks for django-ca.

.. seealso:: https://docs.celeryproject.org/en/stable/index.html
"""

import logging
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.utils import timezone

from django_ca.acme.errors import AcmeException
from django_ca.acme.validation import validate_csr, validate_dns_01, validate_http_01
from django_ca.celery import DjangoCaTask, run_task, shared_task
from django_ca.celery.messages import (
    AcmeIssueCertificateTaskArgs,
    ApiSignCertificateTaskArgs,
    CacheOCSPResponseTaskArgs,
    UseCertificateAuthoritiesTaskArgs,
    UseCertificateAuthorityTaskArgs,
)
from django_ca.conf import model_settings
from django_ca.constants import EXTENSION_DEFAULT_CRITICAL
from django_ca.models import (
    AcmeAuthorization,
    AcmeCertificate,
    AcmeChallenge,
    AcmeOrder,
    Certificate,
    CertificateAuthority,
    CertificateExpiryNotification,
    CertificateOrder,
)
from django_ca.profiles import profiles
from django_ca.typehints import ConfigurableExtension
from django_ca.utils import format_general_name

log = logging.getLogger(__name__)


@shared_task(base=DjangoCaTask)
def generate_crl(data: UseCertificateAuthorityTaskArgs) -> None:
    """Celery task to generate CRLs for a single certificate authority.

    .. versionadded:: 3.0.0

        This task was previously called ``cache_crl``.
    """
    assert isinstance(data, UseCertificateAuthorityTaskArgs)
    ca: CertificateAuthority = CertificateAuthority.objects.get(serial=data.serial)
    key_backend_options = ca.key_backend.use_model.model_validate(
        data.key_backend_options, context={"ca": ca, "backend": ca.key_backend}, strict=True
    )
    ca.generate_crls(key_backend_options, force=data.force)


@shared_task(base=DjangoCaTask)
def generate_crls(data: UseCertificateAuthoritiesTaskArgs | None = None) -> None:
    """Task to cache the CRLs for all CAs.

    .. versionadded:: 3.0.0

        This task was previously called ``cache_crls``.

    .. versionchanged:: 3.0.0

        The task now supports the `force` and the `exclude` parameter.
    """
    if data is None:
        data = UseCertificateAuthoritiesTaskArgs()
    assert isinstance(data, UseCertificateAuthoritiesTaskArgs)

    serials = data.serials
    if not serials:
        ca_qs = CertificateAuthority.objects.usable()
        if data.exclude:
            ca_qs = ca_qs.exclude(serial__in=data.exclude)
        serials = tuple(ca_qs.values_list("serial", flat=True))

    for serial in serials:
        try:
            options = data.key_backend_options.get(serial, {})
            message = UseCertificateAuthorityTaskArgs(
                serial=serial, force=data.force, key_backend_options=options
            )
            run_task(generate_crl, message)
        except Exception:  # pylint: disable=broad-exception-caught
            # NOTE: When using Celery, an exception will only be raised here if task.delay() itself raises an
            # exception, e.g. if the connection to the broker fails. Without celery, exceptions in
            # `generate_crl()` are raised here directly.
            log.exception("Error generating CRL for %s", serial)


@shared_task(base=DjangoCaTask)
def generate_ocsp_key(data: UseCertificateAuthorityTaskArgs) -> int | None:
    """Celery task to generate an OCSP key for a single certificate authority.

    The `serial` names the certificate authority for which to regenerate the OCSP responder certificate. All
    other arguments are passed on to :py:func:`~django_ca.models.CertificateAuthority.generate_ocsp_key`.

    The task returns the primary key of the generated certificate if it was generated, or ``None`` otherwise.
    """
    assert isinstance(data, UseCertificateAuthorityTaskArgs)

    ca: CertificateAuthority = CertificateAuthority.objects.get(serial=data.serial)
    key_backend_options = ca.key_backend.use_model.model_validate(
        data.key_backend_options, context={"ca": ca, "backend": ca.key_backend}, strict=True
    )

    cert = ca.generate_ocsp_key(key_backend_options=key_backend_options, force=data.force)
    if cert is not None:
        return cert.pk
    return None


@shared_task(base=DjangoCaTask)
def generate_ocsp_keys(data: UseCertificateAuthoritiesTaskArgs | None = None) -> None:
    """Task to generate an OCSP keys for all usable CAs."""
    if data is None:
        data = UseCertificateAuthoritiesTaskArgs()
    assert isinstance(data, UseCertificateAuthoritiesTaskArgs)

    serials = data.serials
    if not serials:
        serials = tuple(CertificateAuthority.objects.usable().values_list("serial", flat=True))

    for serial in serials:
        try:
            options = data.key_backend_options.get(serial, {})
            message = UseCertificateAuthorityTaskArgs(serial=serial, key_backend_options=options)
            run_task(generate_ocsp_key, message)
        except Exception:  # pylint: disable=broad-exception-caught
            # NOTE: When using Celery, an exception will only be raised here if task.delay() itself raises an
            # exception, e.g. if the connection to the broker fails. Without celery, exceptions in
            # generate_ocsp_key() are raised here directly.
            log.exception("Error creating OCSP responder key for %s", serial)


@shared_task(base=DjangoCaTask)
def generate_ocsp_response(data: CacheOCSPResponseTaskArgs) -> None:
    """Celery task to generate and cache an OCSP response for a single certificate.

    Does nothing when :ref:`settings-ca-ocsp-response-cache-expires` is ``None`` (caching disabled).

    The task uses SHA-256 as the hash algorithm for the issuer hash inside the OCSP response. The
    :py:class:`~django_ca.views.GenericOCSPView` only serves cached responses for requests that also use
    SHA-256, so algorithm and cached data always match.
    """
    assert isinstance(data, CacheOCSPResponseTaskArgs)

    if model_settings.CA_OCSP_RESPONSE_CACHE_EXPIRES is None:
        return  # Caching disabled — nothing to do.

    if data.ca is True:
        ca: CertificateAuthority = CertificateAuthority.objects.select_related("parent").get(
            serial=data.serial
        )
        ca.generate_ocsp_response()
    else:
        cert: Certificate = Certificate.objects.select_related("ca").get(serial=data.serial)
        cert.generate_ocsp_response()


@shared_task
def generate_ocsp_responses() -> None:
    """Celery task to renew cached OCSP responses that are about to expire.

    Does nothing when :ref:`settings-ca-ocsp-response-cache-expires` is ``None`` (caching disabled).

    Finds all non-expired, non-revoked certificates whose cached OCSP response will expire within
    :ref:`settings-ca-ocsp-response-cache-renewal` and regenerates them.  Certificates that have never had
    their response cached are also included.
    """
    if model_settings.CA_OCSP_RESPONSE_CACHE_EXPIRES is None:
        return  # Caching disabled — nothing to do.

    for ca in CertificateAuthority.objects.for_ocsp_cache():
        try:
            run_task(generate_ocsp_response, CacheOCSPResponseTaskArgs(serial=ca.serial, ca=True))
        except Exception:  # pylint: disable=broad-exception-caught
            log.exception("Error scheduling OCSP response caching for %s", ca.serial)

    for cert in Certificate.objects.for_ocsp_cache():
        try:
            run_task(generate_ocsp_response, CacheOCSPResponseTaskArgs(serial=cert.serial, ca=False))
        except Exception:  # pylint: disable=broad-exception-caught
            log.exception("Error scheduling OCSP response caching for %s", cert.serial)


@shared_task
def notify_watchers() -> None:
    """Task to send notification emails for expiring certificates."""
    if not model_settings.CA_NOTIFICATION_DAYS:  # no notifications are configured
        return

    # Retrieve non-expired, non-revoked certificates within the notification window
    now = timezone.now()
    max_expiry = now + max(model_settings.CA_NOTIFICATION_DAYS)
    certificates = (
        Certificate.objects.current(now)
        .not_revoked()
        .filter(not_after__lte=max_expiry, watchers__isnull=False)
        .distinct()
        .prefetch_related("notifications", "watchers")
    )

    notification_days = {td.days for td in model_settings.CA_NOTIFICATION_DAYS}

    for cert in certificates:
        days_until_expiry = (cert.not_after - now).days

        if days_until_expiry not in notification_days:
            continue

        # Skip if a notification was already sent for this day (uses prefetch cache)
        if any(n.days == days_until_expiry for n in cert.notifications.all()):
            continue

        # Only send if there are watchers to notify
        recipient = [w.mail for w in cert.watchers.all()]
        if not recipient:  # pragma: no cover  # already excluded via queryset - this is just a safeguard
            continue

        timestamp = cert.not_after.strftime("%Y-%m-%d")
        subj = f"Certificate expiration for {cert.cn} on {timestamp}"
        msg = f"The certificate for {cert.cn} will expire on {timestamp}."
        send_mail(subj, msg, settings.DEFAULT_FROM_EMAIL, recipient)

        CertificateExpiryNotification.objects.create(certificate=cert, days=days_until_expiry)


@shared_task(base=DjangoCaTask)
@transaction.atomic
def api_sign_certificate(data: ApiSignCertificateTaskArgs) -> int | None:
    """Sign a certificate from the given order with the given parameters."""
    assert isinstance(data, ApiSignCertificateTaskArgs)
    order = CertificateOrder.objects.select_related("certificate_authority").get(pk=data.order_pk)
    ca: CertificateAuthority = order.certificate_authority
    key_backend_options = ca.key_backend.get_use_private_key_options(ca, data.key_backend_options)

    # Get some certificate details
    algorithm = data.get_algorithm()
    csr = x509.load_pem_x509_csr(data.csr)
    extensions: list[ConfigurableExtension] = [ext.cryptography for ext in data.extensions]

    # Add any CA extensions not already set by the request
    extension_oids = tuple(ext.oid for ext in extensions)
    for oid, extension in ca.extensions_for_certificate.items():
        if oid not in extension_oids:
            extensions.append(extension)

    # Create a signed certificate
    try:
        certificate = ca.sign(
            key_backend_options,
            csr,
            subject=data.subject.cryptography,
            algorithm=algorithm,
            not_after=data.not_after,
            extensions=extensions,
        )
    except Exception:  # pylint: disable=broad-exception-caught  # really want to catch everything
        log.exception("Could not sign certificate")
        order.status = CertificateOrder.STATUS_FAILED
        order.error_code = 1
        order.error = "Could not sign certificate."
        order.save()
        return None

    # Store certificate in database
    certificate_obj = Certificate(ca=ca, csr=csr, profile=data.profile, autogenerated=data.autogenerated)
    certificate_obj.update_certificate(certificate)
    certificate_obj.save()

    # Update certificate order
    order.status = CertificateOrder.STATUS_ISSUED
    order.certificate = certificate_obj
    order.save()

    return certificate_obj.pk


@shared_task
@transaction.atomic
def acme_validate_challenge(challenge_pk: int) -> None:
    """Validate an ACME challenge."""
    if not model_settings.CA_ENABLE_ACME:
        log.error("ACME is not enabled.")
        return

    try:
        challenge: AcmeChallenge = AcmeChallenge.objects.url().get(pk=challenge_pk)
    except AcmeChallenge.DoesNotExist:
        log.error("Challenge with id=%s not found", challenge_pk)
        return

    # Whoever is invoking this task is responsible for setting the status to "processing" first.
    if challenge.status != AcmeChallenge.STATUS_PROCESSING:
        log.error(
            "%s: %s: Invalid state (must be %s)", challenge, challenge.status, AcmeChallenge.STATUS_PROCESSING
        )
        return

    # If the auth cannot be used for validation, neither can this challenge. We check auth.usable instead of
    # challenge.usable b/c a challenge in the "processing" state is not "usable" (= it is already being used).
    if challenge.auth.usable is False:
        log.error("%s: Authentication is not usable", challenge)
        return

    # Challenge is marked as invalid by default
    challenge_valid = False

    if challenge.type == AcmeChallenge.TYPE_HTTP_01:
        challenge_valid = validate_http_01(challenge)
    elif challenge.type == AcmeChallenge.TYPE_DNS_01:
        challenge_valid = validate_dns_01(challenge)
    else:  # pragma: no cover
        log.error("%s: Challenge type is not supported.", challenge)

    # Transition state of the challenge depending on if the challenge is valid or not. RFC8555, Section 7.1.6:
    #
    #   "If validation is successful, the challenge moves to the "valid" state; if there is an error, the
    #   challenge moves to the "invalid" state."
    #
    # We also transition the matching authorization object:
    #
    #   "If one of the challenges listed in the authorization transitions to the "valid" state, then the
    #   authorization also changes to the "valid" state.  If the client attempts to fulfill a challenge and
    #   fails, or if there is an error while the authorization is still pending, then the authorization
    #   transitions to the "invalid" state.
    #
    # We also transition the matching order object (section 7.4):
    #
    #   "* ready: The server agrees that the requirements have been fulfilled, and is awaiting finalization.
    #   Submit a finalization request."
    if challenge_valid:
        challenge.status = AcmeChallenge.STATUS_VALID
        challenge.validated = timezone.now()
        challenge.auth.status = AcmeAuthorization.STATUS_VALID

        # Set the order status to READY if all challenges are valid
        auths = AcmeAuthorization.objects.filter(order=challenge.auth.order)
        auths = auths.exclude(status=AcmeAuthorization.STATUS_VALID)
        if not auths.exclude(pk=challenge.auth.pk).exists():
            log.info("Order is now valid")
            challenge.auth.order.status = AcmeOrder.STATUS_READY
    else:
        challenge.status = AcmeChallenge.STATUS_INVALID

        # RFC 8555, section 7.1.6:
        #
        # If the client attempts to fulfill a challenge and fails, or if there is an error while the
        # authorization is still pending, then the authorization transitions to the "invalid" state.
        challenge.auth.status = AcmeAuthorization.STATUS_INVALID

        # RFC 8555, section 7.1.6:
        #
        #   If an error occurs at any of these stages, the order moves to the "invalid" state.
        challenge.auth.order.status = AcmeOrder.STATUS_INVALID

    log.info("%s is %s", challenge, challenge.status)
    challenge.save()
    challenge.auth.save()
    challenge.auth.order.save()


@shared_task(base=DjangoCaTask)
@transaction.atomic
def acme_issue_certificate(data: AcmeIssueCertificateTaskArgs) -> None:
    """Actually issue an ACME certificate."""
    if not model_settings.CA_ENABLE_ACME:
        log.error("ACME is not enabled.")
        return

    try:
        order_qs = AcmeOrder.objects.url().viewable().select_related("acmecertificate")
        order: AcmeOrder = order_qs.get(pk=data.order_pk)
    except AcmeOrder.DoesNotExist:
        log.error("%s: ACME order not found.", data.order_pk)
        return

    # AcmeOrderFinalize view is responsible for setting the status to "processing" after all requested
    # authorizations where validated.
    if order.status != AcmeOrder.STATUS_PROCESSING:
        log.error("%s: %s: ACME order status is not %s.", order, order.status, AcmeOrder.STATUS_PROCESSING)
        return

    try:
        order.assert_not_expired()
        order.assert_no_acme_certificate()
        authorizations = order.assert_authorizations_valid()
    except AcmeOrder.InvalidAuthorizations:
        log.critical("%s: Received ACME order with non-valid authorizations.", order)
        order.status = AcmeOrder.STATUS_INVALID
        order.set_error("serverInternal", "Internal error while issuing the certificate.")
        order.save()
        return
    except AcmeException as ex:
        # We log as critical here, as any validation should have already occurred on the view side. Any issue
        # indicates a more serious problem.
        log.critical(
            "%s: Received order not eligible for certificate issuance while processing certificate: %s",
            order,
            ex,
            exc_info=True,
        )
        return

    # Load and validate CSR. The view already did both, so this is just a safeguard. If it fails anyway, the
    # order must still be marked as invalid: letting the exception escape would roll back the surrounding
    # atomic block, leaving the order in the "processing" state and the client polling it forever.
    # NOTE: load_pem_x509_csr() cannot raise here, as AcmeIssueCertificateTaskArgs already parsed the CSR.
    names_from_order = {auth.general_name for auth in authorizations}
    csr = x509.load_pem_x509_csr(data.csr)
    ca: CertificateAuthority = order.account.ca
    profile = profiles[ca.acme_profile]
    try:
        validate_csr(csr, names_from_order, profile)
    except AcmeException:
        # Logged as critical, as the view already validated the CSR. Any issue indicates a more serious
        # problem, so the client only gets the generic error. The details are in the logged traceback, as
        # AcmeException passes its message as keyword argument and thus stringifies to an empty string.
        log.critical("%s: Received invalid CSR while processing certificate.", order, exc_info=True)
        order.status = AcmeOrder.STATUS_INVALID
        order.set_error("serverInternal", "Internal error while issuing the certificate.")
        order.save()
        return

    subject_alternative_names = x509.SubjectAlternativeName(names_from_order)
    log.info(
        "%s: Issuing certificate for %s",
        order,
        ",".join(format_general_name(name) for name in names_from_order),
    )

    extensions = [
        x509.Extension(
            oid=ExtensionOID.SUBJECT_ALTERNATIVE_NAME,
            critical=EXTENSION_DEFAULT_CRITICAL[ExtensionOID.SUBJECT_ALTERNATIVE_NAME],
            value=subject_alternative_names,
        )
    ]

    # Honor not_after from the order if set
    if order.not_after:
        not_after = order.not_after

        # Make sure not_after is tz-aware, even if USE_TZ=False.
        if timezone.is_naive(not_after):
            not_after = timezone.make_aware(not_after)
    else:
        not_after = datetime.now(tz=UTC) + model_settings.CA_ACME_DEFAULT_CERT_VALIDITY

    try:
        # Nested atomic block, so that a partially issued certificate is rolled back below (the outer
        # transaction is still committed, as the exception is handled here).
        with transaction.atomic():
            # Create AcmeCertificate object (at this point without cert, as it hasn't been issued yet)
            acme_cert: AcmeCertificate = AcmeCertificate.objects.create(
                order=order, csr=data.csr.decode("ascii")
            )

            # Initialize key backend options
            key_backend_options = ca.key_backend.get_use_private_key_options(ca, {})

            # Finally, actually create a certificate
            cert = Certificate.objects.create_cert(
                ca,
                key_backend_options,
                csr=csr,
                profile=profile,
                not_after=not_after,
                extensions=extensions,
                san_types_for_common_name=(x509.DNSName,),
            )

            acme_cert.cert = cert
            order.status = AcmeOrder.STATUS_VALID
            order.save()
            acme_cert.save()
    except Exception:
        log.exception("Error issuing certificate.")

        # NOTE: cert is reset, as it may point to a certificate that was rolled back above.
        acme_cert.cert = None
        order.status = AcmeOrder.STATUS_INVALID
        order.set_error("serverInternal", "Internal error while issuing the certificate.")
        order.save()


@shared_task
@transaction.atomic
def acme_cleanup() -> None:
    """Cleanup expired ACME orders."""
    if not model_settings.CA_ENABLE_ACME:
        # NOTE: Since this task does only cleanup, log message is only info.
        log.info("ACME is not enabled, not doing anything.")
        return

    # Delete orders that expired more than a day ago.
    threshold = timezone.now() - timedelta(days=1)
    AcmeOrder.objects.filter(expires__lt=threshold).delete()
