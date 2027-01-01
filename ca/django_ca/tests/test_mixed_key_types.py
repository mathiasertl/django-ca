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

"""Test intermediate CAs that have a different kind of key than their parent."""

# pylint: disable=redefined-outer-name  # requested pytest fixtures show up this way.

from datetime import timedelta
from io import BytesIO
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, rsa
from cryptography.hazmat.primitives.asymmetric.padding import MGF1, PSS
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from django.test import Client
from django.utils import timezone

import pytest

from django_ca.constants import SIGNATURE_HASH_ALGORITHM_NAMES
from django_ca.key_backends.storages.models import StoragesUsePrivateKeyOptions
from django_ca.models import Certificate, CertificateAuthority, CertificateRevocationList
from django_ca.tests.base.assertions import assert_crls, assert_signature
from django_ca.tests.base.constants import CERT_DATA, TIMESTAMPS
from django_ca.tests.base.utils import basic_constraints, cmd, cmd_e2e, cn, key_usage
from django_ca.typehints import ParsableKeyType, SignatureHashAlgorithm
from django_ca.utils import generate_private_key

CSR = CERT_DATA["root-cert"]["csr"]["parsed"]
KEY_BACKEND_OPTIONS = StoragesUsePrivateKeyOptions(password=None)
SUBJECT = x509.Name([cn("cert.example.com")])

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.freeze_time(TIMESTAMPS["everything_valid"]),
    pytest.mark.usefixtures("tmpcadir", "clear_cache"),
    # Key type of the CA, key type of the parent, algorithm used by the parent, algorithm expected for the CA
    pytest.mark.parametrize(
        ("key_type", "parent_key_type", "parent_algorithm", "algorithm"),
        (
            ("Ed25519", "EC", hashes.SHA256(), None),
            ("Ed448", "RSA", hashes.SHA512(), None),
            ("ML-DSA-65", "RSA", hashes.SHA512(), None),
            ("ML-DSA-65", "DSA", hashes.SHA256(), None),
            ("RSA", "Ed448", None, hashes.SHA512()),
            ("RSA", "ML-DSA-65", None, hashes.SHA512()),
            ("EC", "Ed25519", None, hashes.SHA512()),
            ("EC", "ML-DSA-65", None, hashes.SHA512()),
            ("DSA", "ML-DSA-65", None, hashes.SHA256()),
            ("DSA", "RSA", hashes.SHA512(), hashes.SHA256()),
        ),
    ),
]


@pytest.fixture
def parent(
    tmp_path: Path,
    key_type: ParsableKeyType,
    parent_key_type: ParsableKeyType,
    parent_algorithm: SignatureHashAlgorithm | None,
) -> CertificateAuthority:
    """Import a parent and an intermediate CA created by a different tool and return the parent."""
    now = timezone.now()
    # Use small keys where possible, as generating large DSA keys is slow.
    parent_key = generate_private_key(
        2048 if parent_key_type in ("RSA", "DSA") else None, parent_key_type, None
    )
    child_key = generate_private_key(2048 if key_type in ("RSA", "DSA") else None, key_type, None)
    parent_subject = x509.Name([cn("parent.example.com")])

    for name, key, path_length in (("parent", parent_key, 1), ("child", child_key, 0)):
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([cn(f"{name}.example.com")]))
            .issuer_name(parent_subject)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .serial_number(x509.random_serial_number())
            .public_key(key.public_key())
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        )
        for extension in (
            basic_constraints(ca=True, path_length=path_length),
            key_usage(crl_sign=True, key_cert_sign=True),
        ):
            builder = builder.add_extension(extension.value, critical=extension.critical)
        certificate = builder.sign(parent_key, parent_algorithm)

        key_path, pem_path = tmp_path / f"{name}.key", tmp_path / f"{name}.pem"
        key_path.write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        pem_path.write_bytes(certificate.public_bytes(Encoding.PEM))
        ca_parent = CertificateAuthority.objects.filter(name="parent").first()
        cmd("import_ca", name, str(key_path), str(pem_path), parent=ca_parent)

    return CertificateAuthority.objects.get(name="parent")


@pytest.fixture
def child(parent: CertificateAuthority) -> CertificateAuthority:
    """The imported intermediate CA."""
    ca = CertificateAuthority.objects.get(name="child")
    assert ca.parent == parent
    assert_signature([parent], ca)
    return ca


def test_sign(
    parent: CertificateAuthority, child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None
) -> None:
    """Test signing certificates using the Python API."""
    signed = child.sign(KEY_BACKEND_OPTIONS, CSR, SUBJECT)
    assert signed.signature_hash_algorithm == algorithm
    signed.verify_directly_issued_by(child.pub.loaded)

    cert = Certificate.objects.create_cert(child, KEY_BACKEND_OPTIONS, CSR, subject=SUBJECT)
    assert cert.algorithm == algorithm
    assert_signature([parent, child], cert)


def test_commands(
    parent: CertificateAuthority, child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None
) -> None:
    """Test signing and resigning certificates and generating a CRL with management commands."""
    cmd("sign_cert", ca=child, subject=SUBJECT, stdin=CSR.public_bytes(Encoding.PEM))
    cert = Certificate.objects.get(cn="cert.example.com")
    assert cert.algorithm == algorithm
    assert_signature([parent, child], cert)

    cmd_e2e(["resign_cert", cert.serial])
    resigned = Certificate.objects.filter(cn="cert.example.com").exclude(pk=cert.pk).get()
    assert resigned.algorithm == algorithm
    assert_signature([parent, child], resigned)

    stdout, stderr = cmd_e2e(["dump_crl", f"--ca={child.serial}"], stdout=BytesIO(), stderr=BytesIO())
    assert stderr == b""
    crl = x509.load_pem_x509_crl(stdout)
    assert crl.signature_hash_algorithm == algorithm
    assert crl.is_signature_valid(child.pub.loaded.public_key())  # type: ignore[arg-type]


def test_generate_crls(child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None) -> None:
    """Test generating CRLs."""
    child.generate_crls(KEY_BACKEND_OPTIONS)
    assert_crls(child)
    crls = CertificateRevocationList.objects.filter(ca=child)
    assert len(crls) == 2
    for crl in crls:
        assert crl.loaded.signature_hash_algorithm == algorithm
        assert crl.loaded.is_signature_valid(child.pub.loaded.public_key())  # type: ignore[arg-type]


def test_generate_ocsp_key(
    parent: CertificateAuthority, child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None
) -> None:
    """Test generating an OCSP responder certificate."""
    cert = child.generate_ocsp_key(KEY_BACKEND_OPTIONS)
    assert cert is not None
    assert cert.algorithm == algorithm
    assert_signature([parent, child], cert)


def test_sign_data(child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None) -> None:
    """Test signing raw data with default parameters."""
    signature = child.sign_data(b"data")
    public_key = child.pub.loaded.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        assert algorithm is not None
        padding = PSS(mgf=MGF1(algorithm), salt_length=PSS.MAX_LENGTH)
        public_key.verify(signature, b"data", padding=padding, algorithm=algorithm)
    elif isinstance(public_key, dsa.DSAPublicKey):
        assert algorithm is not None
        public_key.verify(signature, b"data", algorithm)
    else:
        assert signature  # other key types do not use the default signing algorithm


def test_admin_interface(
    admin_client: Client, child: CertificateAuthority, algorithm: SignatureHashAlgorithm | None
) -> None:
    """Test the signature hash algorithm that is selected when adding a certificate."""
    # Make sure that the child is the CA selected by default
    CertificateAuthority.objects.exclude(pk=child.pk).update(enabled=False)
    name = None if algorithm is None else SIGNATURE_HASH_ALGORITHM_NAMES[type(algorithm)]

    response = admin_client.get(Certificate.admin_add_url)
    assert response.context["adminform"].form.initial["ca"] == child
    assert response.context["adminform"].form.initial["algorithm"] == (name or "")
    assert response.context["cas"][child.pk]["signature_hash_algorithm"] == name
