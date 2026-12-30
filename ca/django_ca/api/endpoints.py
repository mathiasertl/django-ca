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

"""Endpoint implementation for the API."""

from collections.abc import Iterator
from http import HTTPStatus

from ninja import NinjaAPI, Query
from ninja.errors import HttpError

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from django.core.exceptions import ValidationError
from django.core.handlers.wsgi import WSGIRequest
from django.db import transaction
from django.http import Http404, HttpResponse

from django_ca import __version__, constants
from django_ca.api.auth import BasicAuth
from django_ca.api.errors import Forbidden
from django_ca.api.schemas import (
    CertificateAuthorityFilterSchema,
    CertificateAuthorityUpdateSchema,
    CertificateFilterSchema,
    CertificateOrderSchema,
    RevokeCertificateSchema,
)
from django_ca.api.utils import get_certificate_authority
from django_ca.celery import run_task
from django_ca.celery.messages import ApiSignCertificateTaskArgs
from django_ca.constants import ExtensionOID
from django_ca.extensions.utils import validate_key_usage
from django_ca.models import Certificate, CertificateAuthority, CertificateOrder
from django_ca.profiles import Profile, profiles
from django_ca.pydantic.certificate import DjangoCertificateAuthorityModel, DjangoCertificateModel
from django_ca.pydantic.messages import ResignCertificateMessage, SignCertificateMessage
from django_ca.tasks import api_sign_certificate as sign_certificate_task

api = NinjaAPI(title="django-ca API", version=__version__, urls_namespace="django_ca:api")


@api.exception_handler(Forbidden)
def forbidden(request: WSGIRequest, exc: Exception) -> HttpResponse:  # pylint: disable=unused-argument
    """Add the exception handler for the Forbidden exception."""
    return api.create_response(request, {"detail": "Forbidden"}, status=HTTPStatus.FORBIDDEN)


@api.get(
    "/profiles/",
    response=list[Profile],
    auth=BasicAuth("django_ca.sign_certificate"),
    summary="List available profiles",
    tags=["Profiles"],
)
def list_profiles(request: WSGIRequest) -> list[Profile]:
    """Retrieve a list of currently available profiles."""
    return list(profiles)


@api.get(
    "/profiles/{str:name}/",
    response=Profile,
    auth=BasicAuth("django_ca.sign_certificate"),
    summary="List available profiles",
    tags=["Profiles"],
)
def view_profile(request: WSGIRequest, name: str) -> Profile:
    """Retrieve the named profile."""
    try:
        return profiles[name]
    except KeyError as ex:
        raise Http404(f"{name}: Profile not found.") from ex


@api.get(
    "/ca/",
    response=list[DjangoCertificateAuthorityModel],
    auth=BasicAuth("django_ca.view_certificateauthority"),
    summary="List available certificate authorities",
    tags=["Certificate authorities"],
)
def list_certificate_authorities(
    request: WSGIRequest,
    filters: CertificateAuthorityFilterSchema = Query(...),  # type: ignore[type-arg]  # noqa: B008
) -> Iterator[DjangoCertificateAuthorityModel]:
    """Retrieve a list of currently usable certificate authorities."""
    qs = CertificateAuthority.objects.enabled().exclude(api_enabled=False)
    if filters.expired is False:
        qs = qs.current()
    return (DjangoCertificateAuthorityModel.model_validate(cert) for cert in qs)


@api.get(
    "/ca/{django-ca-serial:serial}/",
    response=DjangoCertificateAuthorityModel,
    auth=BasicAuth("django_ca.view_certificateauthority"),
    summary="View certificate authority",
    tags=["Certificate authorities"],
)
def view_certificate_authority(request: WSGIRequest, serial: str) -> DjangoCertificateAuthorityModel:
    """Retrieve details of the certificate authority with the given serial."""
    ca = get_certificate_authority(serial, expired=True)  # You can *view* expired CAs
    return DjangoCertificateAuthorityModel.model_validate(ca)


@api.put(
    "/ca/{django-ca-serial:serial}/",
    response=DjangoCertificateAuthorityModel,
    auth=BasicAuth("django_ca.change_certificateauthority"),
    summary="Update certificate authority",
    tags=["Certificate authorities"],
)
def update_certificate_authority(
    request: WSGIRequest, serial: str, data: CertificateAuthorityUpdateSchema
) -> DjangoCertificateAuthorityModel:
    """Update a certificate authority.

    All request body fields are optional, so you can also update only individual fields.
    """
    ca = get_certificate_authority(serial, expired=True)

    # sign_certificate_policies is a django_ca.pydantic.extensions.ExtensionModel, so we can generate the
    # cryptography instance directly
    for field in [f for f in data.model_fields_set if f.startswith("sign_")]:
        if value := getattr(data, field):
            setattr(ca, field, value)
        else:
            setattr(ca, field, None)

    for attr, value in data.model_dump(exclude_unset=True).items():
        if attr.startswith("sign_"):  # exclude sign extensions
            continue
        setattr(ca, attr, value)

    try:
        ca.full_clean()
    except ValidationError as ex:
        raise HttpError(HTTPStatus.BAD_REQUEST, str(ex)) from ex

    ca.save()
    return DjangoCertificateAuthorityModel.model_validate(ca)


@api.post(
    "/ca/{django-ca-serial:serial}/sign/",
    response=CertificateOrderSchema,
    auth=BasicAuth("django_ca.sign_certificate"),
    summary="Sign a certificate",
    tags=["Certificates"],
)
def sign_certificate(request: WSGIRequest, serial: str, data: SignCertificateMessage) -> CertificateOrder:
    """Sign a certificate.

    The `extensions` value is optional and allows you to add additional extensions to the certificate. Usually
    extensions are defined either by the CA or by the named profile.
    """
    # Validate the CSR before creating anything.
    try:
        csr = x509.load_pem_x509_csr(data.csr)
    except ValueError as ex:
        raise HttpError(HTTPStatus.BAD_REQUEST, "Unable to parse CSR.") from ex

    # Validate key usage here as well, as errors in the task only show a generic error message to the user.
    try:
        validate_key_usage(csr.public_key(), [ext.cryptography for ext in data.extensions or []])
    except (ValueError, UnsupportedAlgorithm) as ex:
        raise HttpError(HTTPStatus.BAD_REQUEST, str(ex)) from ex

    ca = get_certificate_authority(serial)

    # TYPEHINT NOTE: django-ninja sets the user as `request.auth` and mypy does not know about it
    order = CertificateOrder.objects.create(
        certificate_authority=ca,
        user=request.auth,  # type: ignore[attr-defined]
    )

    # start task only after commit, see:
    #   https://docs.djangoproject.com/en/dev/topics/db/transactions/#django.db.transaction.on_commit
    transaction.on_commit(
        lambda: run_task(
            sign_certificate_task,
            # NOTE: Create model only in callback, as order.pk is not set before
            ApiSignCertificateTaskArgs(
                order_pk=order.pk,
                csr=data.csr,
                subject=data.subject,
                algorithm=data.algorithm,
                not_after=data.not_after,
                extensions=data.extensions,
                profile=data.profile,
                autogenerated=data.autogenerated,
                key_backend_options=data.key_backend_options,
            ),
        )
    )

    return order


@api.get(
    "/ca/{django-ca-serial:serial}/orders/{django-ca-acme-slug:slug}/",
    response=CertificateOrderSchema,
    auth=BasicAuth("django_ca.sign_certificate"),
    summary="Retrieve certificate order",
    tags=["Certificates"],
)
def get_certificate_order(request: WSGIRequest, serial: str, slug: str) -> CertificateOrder:
    """Retrieve information about the certificate order identified by `slug`."""
    order_queryset = CertificateOrder.objects.select_related("user", "certificate")
    # TYPEHINT NOTE: django-ninja sets the user as `request.auth` and mypy does not know about it
    order_queryset = order_queryset.filter(user=request.auth)  # type: ignore[attr-defined]
    return order_queryset.get(
        certificate_authority__serial=serial, certificate_authority__api_enabled=True, slug=slug
    )


@api.get(
    "/ca/{django-ca-serial:serial}/certs/",
    response=list[DjangoCertificateModel],
    auth=BasicAuth("django_ca.view_certificate"),
    summary="List certificates",
    tags=["Certificates"],
)
def list_certificates(
    request: WSGIRequest,
    serial: str,
    filters: CertificateFilterSchema = Query(...),  # type: ignore[type-arg]  # noqa: B008
) -> Iterator[DjangoCertificateModel]:
    """Retrieve certificates signed by the certificate authority named by `serial`."""
    ca = get_certificate_authority(serial, expired=True)  # You can list certificates of expired CAs
    qs = Certificate.objects.filter(ca=ca)

    if filters.expired is False:
        qs = qs.current()
    if filters.autogenerated is False:
        qs = qs.exclude(autogenerated=True)
    if filters.revoked is False:
        qs = qs.exclude(revoked=True)
    if filters.profile is not None:
        qs = qs.filter(profile=filters.profile)

    return (DjangoCertificateModel.model_validate(cert) for cert in qs)


@api.get(
    "/ca/{django-ca-serial:serial}/certs/{django-ca-serial:certificate_serial}/",
    response=DjangoCertificateModel,
    auth=BasicAuth("django_ca.view_certificate"),
    summary="View certificate",
    tags=["Certificates"],
)
def view_certificate(request: WSGIRequest, serial: str, certificate_serial: str) -> DjangoCertificateModel:
    """Retrieve details of the certificate with the given certificate serial."""
    ca = get_certificate_authority(serial, expired=True)  # You can view certificates of expired CAs
    cert = Certificate.objects.get(ca=ca, serial=certificate_serial)
    return DjangoCertificateModel.model_validate(cert)


@api.post(
    "/ca/{django-ca-serial:serial}/certs/{django-ca-serial:certificate_serial}/resign/",
    response=CertificateOrderSchema,
    auth=BasicAuth("django_ca.sign_certificate"),
    summary="Resign a certificate",
    tags=["Certificates"],
)
def resign_certificate(
    request: WSGIRequest, serial: str, certificate_serial: str, data: ResignCertificateMessage
) -> CertificateOrder:
    """Resign the named certificate.

    The certificate will be resigned using the same certificate authority and the same signing algorithm as
    the original certificate. Extensions will be copied over to the new certificate *except* where the CA
    sets its own extensions (such as CRLDistributionPoints, AuthorityInformationAccess, ...).
    """
    ca = get_certificate_authority(serial)
    try:
        cert: Certificate = Certificate.objects.get(ca=ca, serial=certificate_serial)
    except Certificate.DoesNotExist as ex:
        raise Http404(f"{certificate_serial}: Certificate not found.") from ex

    if cert.csr is None:
        raise HttpError(HTTPStatus.BAD_REQUEST, "Cannot resign certificate without a CSR.")

    # TYPEHINT NOTE: django-ninja sets the user as `request.auth` and mypy does not know about it
    order = CertificateOrder.objects.create(
        certificate_authority=ca,
        user=request.auth,  # type: ignore[attr-defined]
    )

    extensions = [
        ext
        for ext in cert.extensions.values()
        if ext.oid
        not in (
            ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
            ExtensionOID.AUTHORITY_INFORMATION_ACCESS,
            ExtensionOID.CRL_DISTRIBUTION_POINTS,
            ExtensionOID.CERTIFICATE_POLICIES,
            ExtensionOID.ISSUER_ALTERNATIVE_NAME,
            ExtensionOID.BASIC_CONSTRAINTS,
            ExtensionOID.SUBJECT_KEY_IDENTIFIER,
        )
    ]

    algorithm = None
    if cert.algorithm:
        algorithm = constants.SIGNATURE_HASH_ALGORITHM_NAMES[type(cert.algorithm)]

    # start task only after commit, see:
    #   https://docs.djangoproject.com/en/dev/topics/db/transactions/#django.db.transaction.on_commit
    transaction.on_commit(
        lambda: run_task(
            sign_certificate_task,
            # NOTE: Create model only in callback, as order.pk is not set before
            ApiSignCertificateTaskArgs(
                order_pk=order.pk,
                csr=cert.csr.pem,
                subject=cert.subject,
                algorithm=algorithm,
                not_after=data.not_after,
                extensions=extensions,
                profile=cert.profile,
                autogenerated=cert.autogenerated,
                key_backend_options=data.key_backend_options,
            ),
        )
    )

    return order


@api.post(
    "/ca/{django-ca-serial:serial}/certs/{django-ca-serial:certificate_serial}/revoke/",
    response=DjangoCertificateModel,
    auth=BasicAuth("django_ca.revoke_certificate"),
    summary="Revoke certificate",
    tags=["Certificates"],
)
def revoke_certificate(
    request: WSGIRequest, serial: str, certificate_serial: str, revocation: RevokeCertificateSchema
) -> DjangoCertificateModel:
    """Revoke a certificate with the given serial.

    Both `reason` and `compromised` fields are optional.
    """
    ca = get_certificate_authority(serial)
    try:
        cert_qs = Certificate.objects.current()
        cert: Certificate = cert_qs.get(ca=ca, serial=certificate_serial)
    except Certificate.DoesNotExist as ex:
        raise Http404(f"{certificate_serial}: Certificate not found.") from ex

    if cert.revoked is True:
        raise HttpError(HTTPStatus.BAD_REQUEST, "The certificate is already revoked.")

    cert.revoke(revocation.reason, revocation.compromised)
    return DjangoCertificateModel.model_validate(cert)
