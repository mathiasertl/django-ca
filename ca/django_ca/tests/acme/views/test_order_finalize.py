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

"""Test AcmeOrderFinalizeView."""

# pylint: disable=redefined-outer-name

import ipaddress
import logging
from datetime import timedelta
from http import HTTPStatus
from unittest import mock
from unittest.mock import patch

import pyrfc3339
from acme import messages

from cryptography import x509
from cryptography.hazmat._oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from django.test import Client
from django.urls import reverse
from django.utils import timezone

import pytest
from _pytest.logging import LogCaptureFixture
from pytest_django.fixtures import Settings

from django_ca.acme.messages import CertificateRequest
from django_ca.celery.messages import AcmeIssueCertificateTaskArgs
from django_ca.models import (
    AcmeAccount,
    AcmeAuthorization,
    AcmeCertificate,
    AcmeOrder,
    CertificateAuthority,
)
from django_ca.profiles import Profile
from django_ca.tasks import acme_issue_certificate
from django_ca.tests.acme.views.assertions import (
    assert_acme_problem,
    assert_acme_response,
    assert_unauthorized,
)
from django_ca.tests.acme.views.base import AcmeWithAccountViewTestCaseMixin
from django_ca.tests.acme.views.constants import HOST_NAME, SERVER_NAME
from django_ca.tests.acme.views.utils import acme_request
from django_ca.tests.base.constants import CERT_DATA, FIXTURES_DIR, TIMESTAMPS
from django_ca.tests.base.typehints import CaptureOnCommitCallbacks, HttpResponse
from django_ca.tests.base.utils import dns, ip, root_reverse

# ACME views require a currently valid certificate authority
pytestmark = [pytest.mark.freeze_time(TIMESTAMPS["everything_valid"])]

# Create a CSR based on root-cert
# NOTE: certbot CSRs have an empty subject
CSR = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([]))
    .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
    .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
)
CSR_PEM = CSR.public_bytes(Encoding.PEM)


@pytest.fixture
def order(order: AcmeOrder) -> AcmeOrder:
    """Override the module-level fixture to set the status to ready."""
    order.status = AcmeOrder.STATUS_READY
    order.save()
    return order


@pytest.fixture
def authz(authz: AcmeAuthorization) -> AcmeAuthorization:
    """Override the module-level fixture to set the status to valid."""
    authz.status = AcmeAuthorization.STATUS_VALID
    authz.save()
    return authz


@pytest.fixture
def hostname() -> str:
    """Override the global fixture, so that CSR fixtures use the name from the order."""
    return HOST_NAME


@pytest.fixture
def url(order: AcmeOrder) -> str:
    """URL under test."""
    return root_reverse("acme-order-finalize", slug=order.slug)


@pytest.fixture
def message() -> CertificateRequest:
    """Default message sent to the server."""
    return CertificateRequest(csr=CSR)


@pytest.fixture
def task_args(order: AcmeOrder) -> AcmeIssueCertificateTaskArgs:
    """Task args for the default task invocation."""
    return AcmeIssueCertificateTaskArgs(order_pk=order.pk, csr=CSR_PEM)


def assert_bad_csr(response: "HttpResponse", message: str, ca: CertificateAuthority) -> None:
    """Assert a badCSR error."""
    assert_acme_problem(response, "badCSR", ca=ca, status=HTTPStatus.BAD_REQUEST, message=message)


@pytest.mark.parametrize("use_tz", (True, False))
def test_basic(  # noqa: PLR0913,PLR0917
    settings: Settings,
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    usable_root: CertificateAuthority,
    order: AcmeOrder,
    authz: AcmeAuthorization,
    kid: str | None,
    task_args: AcmeIssueCertificateTaskArgs,
    use_tz: bool,
) -> None:
    """Basic test for creating an account via ACME."""
    settings.USE_TZ = use_tz
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, usable_root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, usable_root)
    assert len(callbacks) == 1

    order.refresh_from_db()
    assert mockcm.call_args_list == [mock.call(acme_issue_certificate, task_args)]

    assert resp.json() == {
        "authorizations": [f"http://{SERVER_NAME}{authz.acme_url}"],
        "expires": pyrfc3339.generate(order.expires, accept_naive=not use_tz),
        "identifiers": [{"type": "dns", "value": HOST_NAME}],
        "status": "processing",
    }


def test_unknown_key_backend(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    usable_root: CertificateAuthority,
    order: AcmeOrder,
    authz: AcmeAuthorization,
    kid: str | None,
    task_args: AcmeIssueCertificateTaskArgs,
) -> None:
    """Test that the frontend does not need to know about the backend."""
    usable_root.key_backend_alias = "unknown"
    usable_root.save()

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, usable_root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, usable_root)
    assert len(callbacks) == 1

    order = AcmeOrder.objects.get(pk=order.pk)
    assert mockcm.call_args_list == [mock.call(acme_issue_certificate, task_args)]

    assert resp.json() == {
        "authorizations": [f"http://{SERVER_NAME}{authz.acme_url}"],
        "expires": pyrfc3339.generate(order.expires, accept_naive=False),
        "identifiers": [{"type": "dns", "value": HOST_NAME}],
        "status": "processing",
    }


@pytest.mark.usefixtures("account")
def test_not_found(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    message: CertificateRequest,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test an order that does not exist."""
    url = reverse("django_ca:acme-order-finalize", kwargs={"serial": root.serial, "slug": "foo"})
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_unauthorized(resp, root, "You are not authorized to perform this request.")


def test_wrong_account(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
) -> None:
    """Test an order for a different account."""
    account = AcmeAccount.objects.create(
        ca=root, terms_of_service_agreed=True, slug="def", kid="kid", pem="bar", thumbprint="foo"
    )
    order.account = account
    order.save()

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_unauthorized(resp, root, "You are not authorized to perform this request.")


def test_not_ready(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
) -> None:
    """Test an order that is not yet ready."""
    order.status = AcmeOrder.STATUS_INVALID
    order.save()

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_acme_problem(
        resp,
        "orderNotReady",
        status=HTTPStatus.FORBIDDEN,
        message="This order is not yet ready.",
        ca=root,
    )


def test_expired_order(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
) -> None:
    """Test an order that is still ready, but has already expired.

    NOTE: The order must stay in the "ready" state, as the status is checked before the expiry.
    """
    order.expires = timezone.now() - timedelta(seconds=1)
    order.save()

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()

    # NOTE: The detail differs from the "not yet ready" errors returned for the other assertions.
    assert_acme_problem(
        resp,
        "orderNotReady",
        status=HTTPStatus.FORBIDDEN,
        message="This order has expired.",
        ca=root,
    )

    # assert_not_expired() also updates the order in the database.
    order.refresh_from_db()
    assert order.status == AcmeOrder.STATUS_INVALID
    assert order.get_error() == messages.Error.with_code("orderNotReady", detail="This order has expired.")


def test_invalid_auth(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    authz: AcmeAuthorization,
    kid: str | None,
) -> None:
    """Test an order where one of the authentications is not valid."""
    authz.status = AcmeAuthorization.STATUS_INVALID
    authz.save()

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_acme_problem(
        resp,
        "orderNotReady",
        status=HTTPStatus.FORBIDDEN,
        message="This order is not yet ready.",
        ca=root,
    )


@pytest.mark.usefixtures("authz")
def test_order_with_certificate(
    caplog: LogCaptureFixture,
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
) -> None:
    """Test an order that already has a certificate.

    This is a state that should never happen in practice, as an order is only finalized once.
    """
    AcmeCertificate.objects.create(order=order, csr=CSR_PEM.decode())

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()

    assert (
        "django_ca.models",
        logging.CRITICAL,
        f"{order}: ACME order already has a certificate.",
    ) in caplog.record_tuples

    # NOTE: AcmeOrder.HasAcmeCertificate is raised without arguments, so the client gets the generic detail
    # of AcmeResponseError, *not* the detail stored in the order below.
    assert_acme_problem(
        resp,
        "serverInternal",
        status=HTTPStatus.INTERNAL_SERVER_ERROR,
        message="Internal server error",
        ca=root,
    )

    # assert_no_acme_certificate() also updates the order in the database.
    order.refresh_from_db()
    assert order.status == AcmeOrder.STATUS_INVALID
    assert order.get_error() == messages.Error.with_code(
        "serverInternal", detail="Internal error while issuing the certificate."
    )


def test_csr_invalid_signature(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with an invalid signature."""
    # create property mock for CSR object.
    # We mock parse_acme_csr below because the actual class returned depends on the backend in use
    csr_mock = mock.MagicMock()
    # attach to type: https://docs.python.org/3/library/unittest.mock.html#unittest.mock.PropertyMock
    type(csr_mock).is_signature_valid = mock.PropertyMock(return_value=False)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        patch("django_ca.acme.views.parse_acme_csr", return_value=csr_mock),
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "CSR signature is not valid.", ca=root)


def test_csr_bad_algorithm(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with a bad algorithm."""
    with open(FIXTURES_DIR / "md5.csr.pem", "rb") as stream:
        signed_csr = x509.load_pem_x509_csr(stream.read())

    message = CertificateRequest(csr=signed_csr)
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks() as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "md5: Insecure hash algorithm.", ca=root)

    with open(FIXTURES_DIR / "sha1.csr.pem", "rb") as stream:
        signed_csr = x509.load_pem_x509_csr(stream.read())
    message = CertificateRequest(csr=signed_csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "sha1: Insecure hash algorithm.", ca=root)


@pytest.mark.usefixtures("authz")
def test_csr_with_mldsa(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
    mldsa_csr: x509.CertificateSigningRequest,
) -> None:
    """Test that CSRs with an ML-DSA key are accepted."""
    message = CertificateRequest(csr=mldsa_csr)
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, root)
    assert len(callbacks) == 1
    task_args = AcmeIssueCertificateTaskArgs(order_pk=order.pk, csr=mldsa_csr.public_bytes(Encoding.PEM))
    assert mockcm.call_args_list == [mock.call(acme_issue_certificate, task_args)]

    order.refresh_from_db()
    assert order.status == AcmeOrder.STATUS_PROCESSING


@pytest.mark.parametrize(
    ("usages", "disallowed"),
    (
        (["digitalSignature", "keyEncipherment"], "keyEncipherment"),
        (["dataEncipherment", "keyAgreement"], "dataEncipherment, keyAgreement"),
    ),
)
def test_csr_with_mldsa_with_invalid_key_usage(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    order: AcmeOrder,
    kid: str | None,
    mldsa_csr: x509.CertificateSigningRequest,
    usages: list[str],
    disallowed: str,
) -> None:
    """Test that the CSR is rejected if the profile sets a key usage that is not valid for ML-DSA keys."""
    profile = Profile(name=root.acme_profile, extensions={"key_usage": {"value": usages}})
    message = CertificateRequest(csr=mldsa_csr)
    with (
        patch("django_ca.acme.views.profiles", {root.acme_profile: profile}),
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, f"Key usage not allowed for ML-DSA keys: {disallowed}", ca=root)

    # The client can still finalize the order with a CSR for a different key.
    order.refresh_from_db()
    assert order.status == AcmeOrder.STATUS_READY


@pytest.mark.parametrize("extensions", ({}, {"key_usage": None}))
@pytest.mark.usefixtures("authz")
def test_csr_with_mldsa_without_key_usage(
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
    mldsa_csr: x509.CertificateSigningRequest,
    extensions: dict[str, None],
) -> None:
    """Test that CSRs with an ML-DSA key are accepted if the profile does not set a key usage."""
    profile = Profile(name=root.acme_profile, extensions=extensions)
    message = CertificateRequest(csr=mldsa_csr)
    with patch("django_ca.acme.views.profiles", {root.acme_profile: profile}):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, root)


@pytest.mark.usefixtures("authz")
def test_csr_with_rsa_with_key_encipherment(
    client: Client, url: str, message: CertificateRequest, root: CertificateAuthority, kid: str | None
) -> None:
    """Test that a key usage that is not valid for ML-DSA keys can still be used for RSA keys."""
    profile = Profile(name=root.acme_profile, extensions={"key_usage": {"value": ["keyEncipherment"]}})
    with patch("django_ca.acme.views.profiles", {root.acme_profile: profile}):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, root)


def test_csr_valid_subject(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    order: AcmeOrder,
    authz: AcmeAuthorization,
    kid: str | None,
) -> None:
    """Test posting a CSR where the CommonName was in the order."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COMMON_NAME, HOST_NAME),
                ]
            )
        )
        .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )

    message = CertificateRequest(csr=csr)
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 1
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, root)

    order.refresh_from_db()
    task_args = AcmeIssueCertificateTaskArgs(order_pk=order.pk, csr=csr.public_bytes(Encoding.PEM))
    assert mockcm.call_args_list == [mock.call(acme_issue_certificate, task_args)]
    assert resp.json() == {
        "authorizations": [f"http://{SERVER_NAME}{authz.acme_url}"],
        "expires": pyrfc3339.generate(order.expires),
        "identifiers": [{"type": "dns", "value": HOST_NAME}],
        "status": "processing",
    }


def test_csr_subject_no_cn(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    authz: AcmeAuthorization,
    order: AcmeOrder,
    kid: str | None,
) -> None:
    """Test posting a CSR that has a subject but no common name."""
    csr_builder = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "AT")]))
        .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
    )
    csr = csr_builder.sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 1
    assert resp.status_code == HTTPStatus.OK, resp.content
    assert_acme_response(resp, root)

    task_args = AcmeIssueCertificateTaskArgs(order_pk=order.pk, csr=csr.public_bytes(Encoding.PEM))
    assert mockcm.call_args_list == [mock.call(acme_issue_certificate, task_args)]

    assert resp.json() == {
        "authorizations": [f"http://{SERVER_NAME}{authz.acme_url}"],
        "expires": pyrfc3339.generate(order.expires),
        "identifiers": [{"type": "dns", "value": HOST_NAME}],
        "status": "processing",
    }


def test_csr_subject_with_duplicate_attribute(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with a subject that does not pass basic sanity checks."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "AT"),
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "DE"),
                ]
            )
        )
        .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, 'Subject contains multiple "countryName" fields', ca=root)


def test_csr_subject_no_domain(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR where the CommonName is not a domain name."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "user@example.com")]))
        .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "CommonName was not in order.", ca=root)


def test_csr_subject_not_in_order(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR where the CommonName was not in the order."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.net")]))
        .add_extension(x509.SubjectAlternativeName([dns(HOST_NAME)]), critical=False)
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "CommonName was not in order.", root)


def test_csr_no_san(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with no SubjectAlternativeName extension."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "No subject alternative names found in CSR.", root)


def test_csr_san_with_unsupported_type(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with a name that is neither a DNSName nor an IPAddress.

    Only DNS and IP identifiers can be requested via ACME (RFC 8555, section 9.7.7 and RFC 8738).
    """
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName([dns(HOST_NAME), x509.RFC822Name("user@example.com")]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "Name with invalid type requested.", root)


def test_csr_different_names(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test posting a CSR with different names in the SubjectAlternativeName extension."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName([dns(HOST_NAME), dns("example.net")]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)

    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "Names in CSR do not match.", root)


def test_unparsable_csr(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    message: CertificateRequest,
    root: CertificateAuthority,
    kid: str | None,
) -> None:
    """Test passing a completely unparsable CSR."""
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        patch("django_ca.acme.views.AcmeOrderFinalizeView.message_cls.encode", side_effect=[b"foo"]),
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "Unable to parse CSR.", root)


def test_csr_invalid_version(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    root: CertificateAuthority,
    url: str,
    message: CertificateRequest,
    kid: str | None,
) -> None:
    """Test passing a completely unparsable CSR."""
    # It's difficult to create a CSR with an invalid version, so we just mock the parsing function raising
    # the exception instead.
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        patch("django_ca.acme.views.parse_acme_csr", side_effect=x509.InvalidVersion("foo", 42)),
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "Invalid CSR version.", root)


@pytest.fixture
def ip_authz(order: AcmeOrder) -> AcmeAuthorization:
    """A valid IP authorization for 192.0.2.1."""
    return AcmeAuthorization.objects.create(
        order=order,
        type=AcmeAuthorization.TYPE_IP,
        value="192.0.2.1",
        status=AcmeAuthorization.STATUS_VALID,
    )


@pytest.fixture
def ip_authz_v6(order: AcmeOrder) -> AcmeAuthorization:
    """A valid IP authorization for 2001:db8::1 (compressed form)."""
    return AcmeAuthorization.objects.create(
        order=order,
        type=AcmeAuthorization.TYPE_IP,
        value="2001:db8::1",
        status=AcmeAuthorization.STATUS_VALID,
    )


@pytest.mark.usefixtures("ip_authz")
def test_csr_ip_san(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str,
) -> None:
    """Test finalizing an order for an IP identifier with an IPAddress SAN (RFC 8738)."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName([ip(ipaddress.ip_address("192.0.2.1"))]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)
    with (
        patch("django_ca.acme.views.run_task"),
        django_capture_on_commit_callbacks(execute=True),
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content


@pytest.mark.usefixtures("ip_authz")
def test_csr_ip_valid_cn(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str,
) -> None:
    """Test that a CSR CN set to the ordered IP address is accepted (RFC 8738)."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "192.0.2.1")]))
        .add_extension(
            x509.SubjectAlternativeName([ip(ipaddress.ip_address("192.0.2.1"))]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)
    with (
        patch("django_ca.acme.views.run_task"),
        django_capture_on_commit_callbacks(execute=True),
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content


@pytest.mark.usefixtures("ip_authz")
def test_csr_ip_cn_not_in_order(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str,
) -> None:
    """Test that a CSR CN set to an IP not in the order is rejected."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "192.0.2.99")]))
        .add_extension(
            x509.SubjectAlternativeName([ip(ipaddress.ip_address("192.0.2.1"))]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)
    with (
        patch("django_ca.acme.views.run_task") as mockcm,
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert len(callbacks) == 0
    mockcm.assert_not_called()
    assert_bad_csr(resp, "CommonName was not in order.", root)


@pytest.mark.usefixtures("ip_authz_v6")
def test_csr_ip_non_canonical_san(
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    client: Client,
    url: str,
    root: CertificateAuthority,
    kid: str,
) -> None:
    """A CSR with a non-compressed IPv6 SAN must match the order's compressed authorization value.

    The order stores '2001:db8::1' (compressed). The CSR presents the same address in
    non-compressed form. Both sides are normalised before comparison, so the CSR is accepted.
    """
    non_canonical_addr = ipaddress.IPv6Address("2001:0DB8:0000:0000:0000:0000:0000:0001")
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(
            x509.SubjectAlternativeName([ip(non_canonical_addr)]),
            critical=False,
        )
        .sign(CERT_DATA["root-cert"]["key"]["parsed"], hashes.SHA256())
    )
    message = CertificateRequest(csr=csr)
    with (
        patch("django_ca.acme.views.run_task"),
        django_capture_on_commit_callbacks(execute=True),
    ):
        resp = acme_request(client, url, root, message, kid=kid)
    assert resp.status_code == HTTPStatus.OK, resp.content


class TestAcmeOrderFinalizeView(AcmeWithAccountViewTestCaseMixin[CertificateRequest]):
    """Test retrieving a challenge."""
