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

"""Test management commands with certificate authorities that use an ML-DSA key."""

from io import BytesIO

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

import pytest

from django_ca.models import Certificate, CertificateAuthority
from django_ca.tests.base.assertions import assert_command_error, assert_signature
from django_ca.tests.base.constants import CERT_DATA, TIMESTAMPS
from django_ca.tests.base.utils import cmd, cmd_e2e, cn

pytestmark = [pytest.mark.freeze_time(TIMESTAMPS["everything_valid"]), pytest.mark.django_db]

csr: bytes = CERT_DATA["root-cert"]["csr"]["parsed"].public_bytes(Encoding.PEM)
subject = x509.Name([cn("cert.example.com")])


def test_certificate_lifecycle(mldsa_ca: CertificateAuthority) -> None:
    """Test signing, viewing, resigning and revoking a certificate."""
    cmd("sign_cert", ca=mldsa_ca, subject=subject, stdin=csr)
    cert = Certificate.objects.get()
    assert cert.algorithm is None
    assert_signature([mldsa_ca], cert)

    stdout, stderr = cmd_e2e(["view_cert", cert.serial])
    assert "cert.example.com" in stdout
    assert stderr == ""

    stdout, stderr = cmd_e2e(["resign_cert", cert.serial])
    assert stderr == ""
    resigned = Certificate.objects.exclude(pk=cert.pk).get()
    assert resigned.pub.pem == stdout.strip() + "\n"
    assert_signature([mldsa_ca], resigned)

    cmd_e2e(["revoke_cert", cert.serial])
    cert.refresh_from_db()
    assert cert.revoked is True


def test_sign_cert_with_algorithm(mldsa_ca: CertificateAuthority) -> None:
    """Test that a signature hash algorithm is not allowed when signing with an ML-DSA key."""
    msg = rf"^{mldsa_ca.key_type} keys do not allow an algorithm for signing\.$"
    with assert_command_error(msg):
        cmd("sign_cert", ca=mldsa_ca, subject=subject, algorithm=hashes.SHA256(), stdin=csr)
    assert Certificate.objects.exists() is False


def test_view_ca(mldsa_ca: CertificateAuthority) -> None:
    """Test viewing a certificate authority."""
    stdout, stderr = cmd_e2e(["view_ca", mldsa_ca.serial])
    assert "mldsa.example.com" in stdout
    assert stderr == ""


def test_dump_crl(mldsa_ca: CertificateAuthority) -> None:
    """Test generating a CRL."""
    stdout, stderr = cmd_e2e(["dump_crl", f"--ca={mldsa_ca.serial}"], stdout=BytesIO(), stderr=BytesIO())
    assert stderr == b""
    crl = x509.load_pem_x509_crl(stdout)
    public_key = mldsa_ca.pub.loaded.public_key()
    assert crl.is_signature_valid(public_key)  # type: ignore[arg-type]
