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

"""Test using ML-DSA keys via the API."""

# pylint: disable=redefined-outer-name

import base64
from datetime import timedelta
from http import HTTPStatus
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from django.test.client import Client
from django.urls import reverse

import pytest

from django_ca.models import Certificate, CertificateAuthority, CertificateOrder
from django_ca.tests.base.assertions import assert_signature
from django_ca.tests.base.constants import CERT_DATA, TIMESTAMPS
from django_ca.tests.base.typehints import CaptureOnCommitCallbacks, HttpResponse, User
from django_ca.utils import generate_private_key

pytestmark = [pytest.mark.freeze_time(TIMESTAMPS["everything_valid"])]


@pytest.fixture
def api_client(client: Client, admin_user: User) -> Client:
    """HTTP client authenticated as a user with all permissions."""
    credentials = base64.b64encode(f"{admin_user.username}:password".encode()).decode()
    client.defaults["HTTP_AUTHORIZATION"] = f"Basic {credentials}"
    return client


@pytest.fixture
def mldsa_ca(mldsa_ca: CertificateAuthority) -> CertificateAuthority:
    """Override fixture to enable API access."""
    mldsa_ca.api_enabled = True
    mldsa_ca.save()
    return mldsa_ca


def sign(client: Client, ca: CertificateAuthority, csr: bytes, key_usage: list[str]) -> HttpResponse:
    """Send a request to sign a certificate."""
    data: dict[str, Any] = {
        "csr": csr.decode(),
        "subject": [{"oid": NameOID.COMMON_NAME.dotted_string, "value": "api.example.com"}],
        "extensions": [{"type": "key_usage", "value": key_usage}],
    }
    url = reverse("django_ca:api:sign_certificate", kwargs={"serial": ca.serial})
    return client.post(url, data, content_type="application/json")


def test_certificate_lifecycle(
    api_client: Client,
    mldsa_ca: CertificateAuthority,
    django_capture_on_commit_callbacks: CaptureOnCommitCallbacks,
) -> None:
    """Test viewing a CA and signing, viewing, resigning and revoking a certificate."""
    response = api_client.get(
        reverse("django_ca:api:view_certificate_authority", kwargs={"serial": mldsa_ca.serial})
    )
    assert response.status_code == HTTPStatus.OK, response.content
    ca_data = response.json()["certificate"]
    oid = mldsa_ca.pub.loaded.public_key_algorithm_oid.dotted_string
    assert ca_data["public_key_algorithm_oid"] == oid
    assert ca_data["signature_algorithm_oid"] == oid
    assert ca_data["signature_hash_algorithm"] is None
    assert ca_data["signature_algorithm_parameters"] is None

    # Sign a certificate that also uses an ML-DSA key
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    private_key = generate_private_key(None, mldsa_ca.key_type, None)
    pem = csr.sign(private_key, None).public_bytes(Encoding.PEM)
    with django_capture_on_commit_callbacks(execute=True):
        response = sign(api_client, mldsa_ca, pem, ["digital_signature"])
    assert response.status_code == HTTPStatus.OK, response.content
    cert = CertificateOrder.objects.get(slug=response.json()["slug"]).certificate
    assert isinstance(cert, Certificate)
    assert cert.pub.loaded.public_key() == private_key.public_key()
    assert_signature([mldsa_ca], cert)
    kwargs = {"serial": mldsa_ca.serial, "certificate_serial": cert.serial}

    # View the certificate
    response = api_client.get(reverse("django_ca:api:view_certificate", kwargs=kwargs))
    assert response.status_code == HTTPStatus.OK, response.content
    assert response.json()["certificate"]["public_key_algorithm_oid"] == oid
    assert response.json()["certificate"]["signature_hash_algorithm"] is None

    # Resign the certificate
    url = reverse("django_ca:api:resign_certificate", kwargs=kwargs)
    with django_capture_on_commit_callbacks(execute=True):
        response = api_client.post(url, {}, content_type="application/json")
    assert response.status_code == HTTPStatus.OK, response.content
    resigned = CertificateOrder.objects.get(slug=response.json()["slug"]).certificate
    assert isinstance(resigned, Certificate)
    assert resigned != cert
    assert resigned.pub.loaded.public_key() == private_key.public_key()
    assert_signature([mldsa_ca], resigned)

    # Revoke the certificate
    cert.not_before -= timedelta(hours=1)  # not considered valid yet with frozen time
    cert.save()
    url = reverse("django_ca:api:revoke_certificate", kwargs=kwargs)
    response = api_client.post(url, {}, content_type="application/json")
    assert response.status_code == HTTPStatus.OK, response.content
    cert.refresh_from_db()
    assert cert.revoked is True


def test_disallowed_key_usage(
    api_client: Client, root: CertificateAuthority, mldsa_csr: x509.CertificateSigningRequest
) -> None:
    """Test that a key usage not allowed for ML-DSA keys returns a useful error."""
    root.api_enabled = True
    root.save()
    response = sign(api_client, root, mldsa_csr.public_bytes(Encoding.PEM), ["key_encipherment"])
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.content
    assert response.json() == {"detail": "Key usage not allowed for ML-DSA keys: keyEncipherment"}
    assert CertificateOrder.objects.exists() is False


def test_unsupported_public_key(api_client: Client, root: CertificateAuthority) -> None:
    """Test sending a CSR with a public key of an unknown type."""
    root.api_enabled = True
    root.save()
    der = CERT_DATA["ed25519-cert"]["csr"]["parsed"].public_bytes(Encoding.DER)
    ed25519_oid = b"\x06\x03\x2b\x65\x70"  # 1.3.101.112
    assert ed25519_oid in der
    encoded = base64.encodebytes(der.replace(ed25519_oid, b"\x06\x03\x2b\x65\x7f"))
    pem = b"-----BEGIN CERTIFICATE REQUEST-----\n" + encoded + b"-----END CERTIFICATE REQUEST-----\n"

    response = sign(api_client, root, pem, ["digital_signature"])
    assert response.status_code == HTTPStatus.BAD_REQUEST, response.content
    assert "key type" in response.json()["detail"]
    assert CertificateOrder.objects.exists() is False
