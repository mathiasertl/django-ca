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

"""Test the whole ACME flow for certificates with ML-DSA keys."""

# pylint: disable=redefined-outer-name  # because of fixtures

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from http import HTTPStatus
from urllib.parse import urlsplit

import josepy as jose
from acme.messages import Registration, Revocation

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from django.test import Client

import pytest
import requests_mock
from freezegun.api import FrozenDateTimeFactory

from django_ca.acme.messages import CertificateRequest, NewOrder
from django_ca.models import Certificate, CertificateAuthority
from django_ca.tests.acme.views.utils import acme_request
from django_ca.tests.base.constants import CERT_DATA, TIMESTAMPS
from django_ca.tests.base.typehints import CaptureOnCommitCallbacks, HttpResponse
from django_ca.tests.base.utils import dns, key_usage, root_reverse, subject_alternative_name

# ACME views require a currently valid certificate authority
pytestmark = [pytest.mark.django_db, pytest.mark.freeze_time(TIMESTAMPS["everything_valid"])]


@pytest.fixture
def hostname() -> str:
    """Override the global fixture with a short name, as it is also used as CommonName."""
    return "mldsa.example.com"


@contextmanager
def serve_challenge(hostname: str, token: str) -> Iterator[None]:
    """Serve the response to an HTTP-01 challenge, computed from the account key like a real client does."""
    account_key = jose.jwk.JWKRSA(key=jose.util.ComparableRSAKey(CERT_DATA["root-cert"]["key"]["parsed"]))
    thumbprint = jose.json_util.encode_b64jose(account_key.thumbprint())
    url = f"http://{hostname}/.well-known/acme-challenge/{token}"
    with requests_mock.Mocker() as req_mock:
        matcher = req_mock.get(url, text=f"{token}.{thumbprint}")
        yield
    assert matcher.call_count == 1


def test_acme_flow(
    client: Client,
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
    freezer: FrozenDateTimeFactory,
    usable_root: CertificateAuthority,
    hostname: str,
    mldsa_csr: x509.CertificateSigningRequest,
) -> None:
    """Test getting and revoking a certificate, using only URLs and values returned by the server."""
    kid: str | None = None

    def request(
        url: str, message: jose.json_util.JSONObjectWithFields | bytes = b"", status: int = HTTPStatus.OK
    ) -> "HttpResponse":
        """Make an ACME request, also runs any tasks started by the view."""
        with django_capture_on_commit_callbacks(execute=True):
            response = acme_request(client, urlsplit(url).path, usable_root, message, kid=kid)
        assert response.status_code == status, response.content
        return response

    # Create an account
    registration = Registration(contact=("mailto:user@example.com",), terms_of_service_agreed=True)
    kid = request(root_reverse("acme-new-account"), registration, HTTPStatus.CREATED)["Location"]

    # Create an order
    new_order = NewOrder(identifiers=[{"type": "dns", "value": hostname}])
    response = request(root_reverse("acme-new-order"), new_order, HTTPStatus.CREATED)
    order_url = response["Location"]
    order = response.json()
    assert order["status"] == "pending"

    # Validate the challenge
    authorization = request(order["authorizations"][0]).json()
    challenge = next(chall for chall in authorization["challenges"] if chall["type"] == "http-01")
    with serve_challenge(hostname, challenge["token"]):
        request(challenge["url"])
    assert request(order["authorizations"][0]).json()["status"] == "valid"
    assert request(order_url).json()["status"] == "ready"

    # Submit the CSR, which issues the certificate
    assert Certificate.objects.exists() is False
    request(order["finalize"], CertificateRequest(csr=mldsa_csr))
    order = request(order_url).json()
    assert order["status"] == "valid", order

    # Download and check the certificate
    response = request(order["certificate"])
    assert response["Content-Type"] == "application/pem-certificate-chain"
    certificate, issuer = x509.load_pem_x509_certificates(response.content)
    assert issuer == usable_root.pub.loaded
    certificate.verify_directly_issued_by(issuer)
    assert certificate.public_key() == mldsa_csr.public_key()
    extensions = certificate.extensions
    assert extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE) == key_usage(digital_signature=True)
    assert extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ) == subject_alternative_name(dns(hostname))

    # Revoke the certificate using the account key. The certificate is not valid until time moves on.
    freezer.tick(timedelta(minutes=1))
    assert Certificate.objects.get().revoked is False
    request(root_reverse("acme-revoke"), Revocation(certificate=certificate))
    assert Certificate.objects.get().revoked is True
