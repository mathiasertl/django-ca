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

"""Private key implementations that use an HSM in the background."""

import hashlib
from copy import deepcopy
from types import MappingProxyType
from typing import ClassVar, NoReturn, Self, cast

import pkcs11
from pkcs11 import MGF, Mechanism, MLDSAParameterSet, Session
from pkcs11.constants import Attribute
from pkcs11.util.ec import encode_ec_public_key, encode_ecdsa_signature
from pkcs11.util.rsa import encode_rsa_public_key

from asn1crypto.core import OctetString
from asn1crypto.keys import PublicKeyInfo
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa, utils as asym_utils
from cryptography.hazmat.primitives.asymmetric.padding import (
    PSS,
    AsymmetricPadding,
    PKCS1v15,
    calculate_max_pss_salt_length,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.utils import NoDigestInfo, Prehashed
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.utils import Buffer

from django_ca.key_backends.hsm.typehints import SupportedKeyType
from django_ca.typehints import MLDSAKeyType


class PKCS11PrivateKeyMixin:
    """Mixin providing common functionality to PKCS11 key implementations."""

    key_type: pkcs11.KeyType

    def __init__(
        self,
        session: Session,
        key_id: str,
        key_label: str,
        pkcs11_private_key: pkcs11.PrivateKey | None = None,
        pkcs11_public_key: pkcs11.PublicKey | None = None,
    ) -> None:
        self._session = session
        self._key_id = key_id.encode()
        self._key_label = key_label
        self._pkcs11_private_key = pkcs11_private_key
        self._pkcs11_public_key = pkcs11_public_key

        super().__init__()

    def __copy__(self) -> Self:  # pragma: no cover
        return type(self)(
            self._session,
            self._key_id.decode(),
            self._key_label,
            self._pkcs11_private_key,
            self._pkcs11_public_key,
        )

    def __deepcopy__(self, memo: object) -> Self:  # pragma: no cover
        return type(self)(
            deepcopy(self._session),
            self._key_id.decode(),
            self._key_label,
            deepcopy(self._pkcs11_private_key),
            deepcopy(self._pkcs11_public_key),
        )

    def decrypt(self, ciphertext: bytes, padding: AsymmetricPadding) -> bytes:
        raise NotImplementedError(
            "Decryption is not implemented for keys stored in a hardware security module (HSM)."
        )

    def private_bytes(
        self,
        encoding: serialization.Encoding,
        format: serialization.PrivateFormat,  # noqa: A002  # given by cryptography
        encryption_algorithm: serialization.KeySerializationEncryption,
    ) -> bytes:
        raise NotImplementedError(
            "Private bytes cannot be retrieved for keys stored in a hardware security module (HSM)."
        )

    def private_numbers(self) -> NoReturn:
        raise NotImplementedError(
            "Private numbers cannot be retrieved for keys stored in a hardware security module (HSM)."
        )

    @property
    def pkcs11_private_key(self) -> pkcs11.PrivateKey:
        if self._pkcs11_private_key is None:
            # TYPEHINT NOTE: pkcs11 does a lot of mixin magic
            self._pkcs11_private_key = self._session.get_key(  # type: ignore[assignment]
                key_type=self.key_type,
                object_class=pkcs11.ObjectClass.PRIVATE_KEY,
                id=self._key_id,
                label=self._key_label,
            )
        assert self._pkcs11_private_key is not None
        return self._pkcs11_private_key

    @property
    def pkcs11_public_key(self) -> pkcs11.PublicKey:
        if self._pkcs11_public_key is None:
            # TYPEHINT NOTE: pkcs11 does a lot of mixin magic
            self._pkcs11_public_key = self._session.get_key(  # type: ignore[assignment]
                key_type=self.key_type,
                object_class=pkcs11.ObjectClass.PUBLIC_KEY,
                id=self._key_id,
                label=self._key_label,
            )
        assert self._pkcs11_public_key is not None
        return self._pkcs11_public_key


class PKCS11EdwardsPrivateKeyMixin[EdwardsPublicKeyTypeVar: (ed448.Ed448PublicKey, ed25519.Ed25519PublicKey)](
    PKCS11PrivateKeyMixin
):
    """Specialized mixin for Ed448 and Ed5519 keys (which handle identical)."""

    public_key_algorithm: ClassVar[str]
    key_type = pkcs11.KeyType.EC_EDWARDS
    cryptograph_key_type: EdwardsPublicKeyTypeVar

    def private_bytes_raw(self) -> bytes:
        raise NotImplementedError(
            "Private bytes cannot be retrieved for keys stored in a hardware security module (HSM)."
        )

    def public_key(self) -> EdwardsPublicKeyTypeVar:
        ec_point = bytes(OctetString.load(self.pkcs11_public_key[Attribute.EC_POINT]))
        value = {"algorithm": {"algorithm": self.public_key_algorithm}, "public_key": ec_point}
        public_key: bytes = PublicKeyInfo(value).dump()

        return cast(EdwardsPublicKeyTypeVar, load_der_public_key(public_key))

    def sign(self, data: bytes) -> bytes:
        return self.pkcs11_private_key.sign(data, mechanism=pkcs11.Mechanism.EDDSA)  # type: ignore[no-any-return,attr-defined]


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11RSAPrivateKey(PKCS11PrivateKeyMixin, rsa.RSAPrivateKey):
    """Private key implementation for RSA keys stored in a HSM."""

    key_type = pkcs11.KeyType.RSA

    def public_key(self) -> RSAPublicKey:
        der_public_key = encode_rsa_public_key(self.pkcs11_public_key)
        return cast(RSAPublicKey, load_der_public_key(der_public_key))

    @property
    def key_size(self) -> int:
        return self.public_key().key_size

    def _get_pss_signing_parameters(
        self, padding: PSS, algorithm: hashes.HashAlgorithm | Prehashed
    ) -> tuple[Mechanism, MGF, int]:
        # PYLINT NOTE: No public access available.
        mgf_algorithm: hashes.HashAlgorithm = padding.mgf._algorithm  # pylint: disable=protected-access
        if isinstance(mgf_algorithm, hashes.SHA224):
            pkcs11_mgf_algorithm = MGF.SHA224
        elif isinstance(mgf_algorithm, hashes.SHA256):
            pkcs11_mgf_algorithm = MGF.SHA256
        elif isinstance(mgf_algorithm, hashes.SHA384):
            pkcs11_mgf_algorithm = MGF.SHA384
        elif isinstance(mgf_algorithm, hashes.SHA512):
            pkcs11_mgf_algorithm = MGF.SHA512
        else:
            raise ValueError(f"{mgf_algorithm.name}: Hash algorithm not supported.")

        if isinstance(algorithm, Prehashed):
            algorithm = algorithm._algorithm  # pylint: disable=protected-access  # only way to access

        if isinstance(algorithm, hashes.SHA224):
            pkcs11_algorithm = Mechanism.SHA224
        elif isinstance(algorithm, hashes.SHA256):
            pkcs11_algorithm = Mechanism.SHA256
        elif isinstance(algorithm, hashes.SHA384):
            pkcs11_algorithm = Mechanism.SHA384
        elif isinstance(algorithm, hashes.SHA512):
            pkcs11_algorithm = Mechanism.SHA512
        else:
            raise ValueError(f"{algorithm.name}: Hash algorithm not supported.")

        # PYLINT NOTE: No public access available.
        salt_length = padding._salt_length  # pylint: disable=protected-access
        if salt_length == PSS.MAX_LENGTH:
            pkcs11_salt_length = calculate_max_pss_salt_length(self, algorithm)
        elif salt_length == PSS.DIGEST_LENGTH:
            raise ValueError("DIGEST_LENGTH is not supported when signing.")
        elif salt_length == PSS.AUTO:
            raise ValueError("AUTO is not supported when signing.")
        else:
            pkcs11_salt_length = cast(int, salt_length)  # it's already an int

        return (pkcs11_algorithm, pkcs11_mgf_algorithm, pkcs11_salt_length)

    def sign(
        self,
        data: bytes,
        padding: AsymmetricPadding,
        algorithm: "asym_utils.Prehashed | hashes.HashAlgorithm | NoDigestInfo",
    ) -> bytes:
        mechanism_param = None
        if isinstance(padding, PSS):
            if isinstance(algorithm, hashes.HashAlgorithm | Prehashed):
                mechanism_param = self._get_pss_signing_parameters(padding, algorithm)
            else:  # pragma: no cover
                raise ValueError(f"{algorithm}: Not supported as padding algorithm.")

        if isinstance(algorithm, hashes.SHA224) and isinstance(padding, PSS):
            # NOTE: using Mechanism.RSA_PKCS_PSS as suggested in the docs does not work at all.
            mechanism: pkcs11.Mechanism = pkcs11.Mechanism.SHA224_RSA_PKCS_PSS
        elif isinstance(algorithm, hashes.SHA224) and isinstance(padding, PKCS1v15):
            mechanism = pkcs11.Mechanism.SHA224_RSA_PKCS
        elif isinstance(algorithm, hashes.SHA256) and isinstance(padding, PSS):
            mechanism = pkcs11.Mechanism.SHA256_RSA_PKCS_PSS
        elif isinstance(algorithm, hashes.SHA256) and isinstance(padding, PKCS1v15):
            mechanism = pkcs11.Mechanism.SHA256_RSA_PKCS
        elif isinstance(algorithm, hashes.SHA384) and isinstance(padding, PSS):
            mechanism = pkcs11.Mechanism.SHA384_RSA_PKCS_PSS
        elif isinstance(algorithm, hashes.SHA384) and isinstance(padding, PKCS1v15):
            mechanism = pkcs11.Mechanism.SHA384_RSA_PKCS
        elif isinstance(algorithm, hashes.SHA512) and isinstance(padding, PSS):
            mechanism = pkcs11.Mechanism.SHA512_RSA_PKCS_PSS
        elif isinstance(algorithm, hashes.SHA512) and isinstance(padding, PKCS1v15):
            mechanism = pkcs11.Mechanism.SHA512_RSA_PKCS
        elif isinstance(algorithm, Prehashed) and isinstance(padding, PKCS1v15):
            # NOTE: pkcs11.Mechanism.RSA_PKCS does not work.
            raise ValueError("Prehashed data with PKCS1v15 is not supported.")
        elif isinstance(algorithm, Prehashed) and isinstance(padding, PSS):
            mechanism = pkcs11.Mechanism.RSA_PKCS_PSS
        elif isinstance(algorithm, hashes.SHA3_224 | hashes.SHA3_384 | hashes.SHA3_256 | hashes.SHA3_512):
            raise ValueError("SHA3 is not support by the HSM backend.")
        else:
            assert isinstance(algorithm, hashes.HashAlgorithm)  # Cannot be pre-hashed at this point
            raise ValueError(
                f"{algorithm.name} with {padding.name} padding: Unknown signing algorithm and/or padding."
            )

        # TYPEHINT NOTE: library is not type-hinted.
        return self.pkcs11_private_key.sign(data, mechanism=mechanism, mechanism_param=mechanism_param)  # type: ignore[no-any-return,attr-defined]


class PKCS11EllipticCurvePrivateKey(PKCS11PrivateKeyMixin, ec.EllipticCurvePrivateKey):
    """Private key implementation for EC keys stored in a HSM."""

    key_type = pkcs11.KeyType.EC

    @property
    def curve(self) -> ec.EllipticCurve:
        return self.public_key().curve

    def exchange(self, algorithm: ec.ECDH, peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        raise NotImplementedError(
            "exchange is not implemented for keys stored in a hardware security module (HSM)."
        )

    @property
    def key_size(self) -> int:
        return self.public_key().key_size

    def public_key(self) -> ec.EllipticCurvePublicKey:
        public_key = encode_ec_public_key(self.pkcs11_public_key)
        return cast(ec.EllipticCurvePublicKey, load_der_public_key(public_key))

    def sign(
        self,
        data: bytes | bytearray | memoryview,
        signature_algorithm: ec.EllipticCurveSignatureAlgorithm,
    ) -> bytes:
        if isinstance(signature_algorithm.algorithm, hashes.SHA224):
            hasher = hashlib.sha224()
        elif isinstance(signature_algorithm.algorithm, hashes.SHA256):
            hasher = hashlib.sha256()
        elif isinstance(signature_algorithm.algorithm, hashes.SHA384):
            hasher = hashlib.sha384()
        elif isinstance(signature_algorithm.algorithm, hashes.SHA512):
            hasher = hashlib.sha512()
        elif isinstance(
            signature_algorithm.algorithm,
            hashes.SHA3_224 | hashes.SHA3_384 | hashes.SHA3_256 | hashes.SHA3_512,
        ):
            raise ValueError("SHA3 is not support by the HSM backend.")
        elif isinstance(signature_algorithm.algorithm, asym_utils.Prehashed):
            raise ValueError("Signing of prehashed data is not supported.")
        else:
            raise ValueError(f"{signature_algorithm.algorithm.name}: Signature algorithm is not supported.")

        hasher.update(data)
        data = hasher.digest()

        signature = self.pkcs11_private_key.sign(data, mechanism=pkcs11.Mechanism.ECDSA)  # type: ignore[attr-defined]
        return encode_ecdsa_signature(signature)


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11Ed25519PrivateKey(  # type: ignore[misc]  # mypy complains about sign() not matching.
    PKCS11EdwardsPrivateKeyMixin[ed25519.Ed25519PublicKey], ed25519.Ed25519PrivateKey
):
    """Private key implementation for Ed25519 keys stored in a HSM."""

    public_key_algorithm = "ed25519"


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11Ed448PrivateKey(  # type: ignore[misc]  # mypy complains about sign() not matching.
    PKCS11EdwardsPrivateKeyMixin[ed448.Ed448PublicKey], ed448.Ed448PrivateKey
):
    """Private key implementation for Ed448 keys stored in a HSM."""

    public_key_algorithm = "ed448"


class PKCS11MLDSAPrivateKeyMixin[
    MLDSAPublicKeyTypeVar: (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)
](PKCS11PrivateKeyMixin):
    """Specialized mixin for ML-DSA keys (which only differ in the parameter set)."""

    key_type = pkcs11.KeyType.ML_DSA
    public_key_class: type[MLDSAPublicKeyTypeVar]

    def private_bytes_raw(self) -> bytes:
        raise NotImplementedError(
            "Private bytes cannot be retrieved for keys stored in a hardware security module (HSM)."
        )

    def public_key(self) -> MLDSAPublicKeyTypeVar:
        return self.public_key_class.from_public_bytes(self.pkcs11_public_key[Attribute.VALUE])

    def sign(self, data: Buffer, context: Buffer | None = None) -> bytes:
        # RFC 9881 requires an empty context for X.509, which is also what the mechanism uses by default.
        if context:
            raise NotImplementedError("Signing with a context is not supported for ML-DSA keys in an HSM.")
        key = cast(pkcs11.SignMixin, self.pkcs11_private_key)
        return key.sign(bytes(data), mechanism=Mechanism.ML_DSA)

    def sign_mu(self, mu: Buffer) -> bytes:
        raise NotImplementedError("Signing a precomputed mu is not supported for ML-DSA keys in an HSM.")


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11MLDSA44PrivateKey(PKCS11MLDSAPrivateKeyMixin[mldsa.MLDSA44PublicKey], mldsa.MLDSA44PrivateKey):
    """Private key implementation for ML-DSA-44 keys stored in an HSM."""

    public_key_class = mldsa.MLDSA44PublicKey


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11MLDSA65PrivateKey(PKCS11MLDSAPrivateKeyMixin[mldsa.MLDSA65PublicKey], mldsa.MLDSA65PrivateKey):
    """Private key implementation for ML-DSA-65 keys stored in an HSM."""

    public_key_class = mldsa.MLDSA65PublicKey


# pylint: disable-next=abstract-method  # private key functions are deliberately not implemented in base.
class PKCS11MLDSA87PrivateKey(PKCS11MLDSAPrivateKeyMixin[mldsa.MLDSA87PublicKey], mldsa.MLDSA87PrivateKey):
    """Private key implementation for ML-DSA-87 keys stored in an HSM."""

    public_key_class = mldsa.MLDSA87PublicKey


PKCS11MLDSAPrivateKeyTypes = PKCS11MLDSA44PrivateKey | PKCS11MLDSA65PrivateKey | PKCS11MLDSA87PrivateKey
PKCS11PrivateKeyTypes = (
    PKCS11RSAPrivateKey
    | PKCS11Ed25519PrivateKey
    | PKCS11Ed448PrivateKey
    | PKCS11EllipticCurvePrivateKey
    | PKCS11MLDSAPrivateKeyTypes
)

MLDSA_PARAMETER_SETS: MappingProxyType[MLDSAKeyType, MLDSAParameterSet] = MappingProxyType(
    {
        "ML-DSA-44": MLDSAParameterSet.ML_DSA_44,
        "ML-DSA-65": MLDSAParameterSet.ML_DSA_65,
        "ML-DSA-87": MLDSAParameterSet.ML_DSA_87,
    }
)
PRIVATE_KEY_CLASSES: MappingProxyType[SupportedKeyType, type[PKCS11PrivateKeyTypes]] = MappingProxyType(
    {
        "RSA": PKCS11RSAPrivateKey,
        "EC": PKCS11EllipticCurvePrivateKey,
        "Ed25519": PKCS11Ed25519PrivateKey,
        "Ed448": PKCS11Ed448PrivateKey,
        "ML-DSA-44": PKCS11MLDSA44PrivateKey,
        "ML-DSA-65": PKCS11MLDSA65PrivateKey,
        "ML-DSA-87": PKCS11MLDSA87PrivateKey,
    }
)
