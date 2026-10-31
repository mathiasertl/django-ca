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

"""Validators for Pydantic models."""

import base64
import binascii
import ipaddress
import json
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, TypeVar
from urllib.parse import urlsplit

import idna

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from django_ca import constants
from django_ca.constants import (
    ELLIPTIC_CURVE_NAMES,
    SIGNATURE_HASH_ALGORITHM_NAMES,
    SIGNATURE_HASH_ALGORITHM_NAMES_WITH_LEGACY,
)

if TYPE_CHECKING:
    from django_ca.pydantic import GeneralNameModel

T = TypeVar("T")


def dict_env_validator(value: object) -> object:
    """Parse a JSON environment variable as dict."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError as ex:
            raise ValueError("Input should be a valid JSON-encoded string") from ex
    return value


def signature_hash_algorithm_validator(value: object) -> object:
    """Convert an :class:`~cg:cryptography.hazmat.primitives.hashes.HashAlgorithm` into a canonical name."""
    if isinstance(value, hashes.HashAlgorithm):
        try:
            return SIGNATURE_HASH_ALGORITHM_NAMES[type(value)]  # type: ignore[index]
        except KeyError as ex:
            raise ValueError(f"{value.name}: Hash algorithm is not supported.") from ex
    return value


def signature_hash_algorithm_validator_with_legacy_names(value: object) -> object:
    """Same, but allows legacy names."""
    if isinstance(value, hashes.HashAlgorithm):
        try:
            return SIGNATURE_HASH_ALGORITHM_NAMES_WITH_LEGACY[type(value)]  # type: ignore[index]
        except KeyError as ex:  # pragma: no cover
            raise ValueError(f"{value.name}: Hash algorithm is not supported.") from ex
    return value


def access_method_parser(value: object) -> object:
    """Convert access method type aliases to dotted string."""
    if oid := constants.ACCESS_METHOD_TYPES.get(value):  # type: ignore[call-overload]
        return oid.dotted_string
    return value


def base64_str_validator(value: str) -> str:
    """Validator that asserts that the passed string is a valid Base64 encoded string."""
    try:
        base64.b64decode(value.encode("ascii"))
    except binascii.Error as ex:
        raise ValueError(f"{value}: Not a valid base64 string") from ex
    return value


def bytes_to_base64_str_validator(value: object) -> object:
    """Encode bytes as base64-encoded string."""
    if isinstance(value, bytes):
        return base64.b64encode(value).decode(encoding="ascii")
    return value


def certificate_constraints_validator(model: "GeneralNameModel") -> "GeneralNameModel":
    """Validate certificate constraints settings (CA_PERMIT_NAMES/CA_PROHIBIT_NAMES and EXTEND-variants)."""
    if model.type in ("DNS", "URI"):
        assert isinstance(model.value, str)  # only to make mypy happy
        model.value = model.value.lstrip("*").strip()
    elif model.type == "IP":
        if isinstance(model.value, ipaddress.IPv4Address | ipaddress.IPv6Address):
            model.value = ipaddress.ip_network(model.value)  # /32 or /128
    elif model.type != "email":  # we don't need to modify emails
        raise ValueError(f"{model.type}: Unsupported value ")
    return model


def crl_scope_validator(
    only_contains_ca_certs: bool,
    only_contains_user_certs: bool,
    only_contains_attribute_certs: bool,
    only_some_reasons: Iterable[x509.ReasonFlags] | None,
) -> None:
    """Validate the scope of a certificate revocation list (CRL)."""
    contains = (only_contains_ca_certs, only_contains_user_certs, only_contains_attribute_certs)
    if len([c for c in contains if c is True]) > 1:
        raise ValueError(
            "Only one of `only_contains_ca_certs`, `only_contains_user_certs` and "
            "`only_contains_attribute_certs` can be set."
        )

    if only_some_reasons is not None:
        for reason in only_some_reasons:
            reason_flag_crl_scope_validator(reason)


def dns_validator(name: str) -> str:
    """IDNA encoding for domains.

    Examples::

        >>> dns_validator('example.com')
        'example.com'
        >>> dns_validator('exämple.com')
        'xn--exmple-cua.com'
        >>> dns_validator('.exämple.com')
        '.xn--exmple-cua.com'
        >>> dns_validator('*.exämple.com')
        '*.xn--exmple-cua.com'
    """
    try:
        name = name.lower()
        if name.startswith("*."):
            return f"*.{idna.encode(name[2:]).decode('utf-8')}"
        if name.startswith("."):
            return f".{idna.encode(name[1:]).decode('utf-8')}"
        return idna.encode(name).decode("utf-8")
    except idna.IDNAError as ex:
        raise ValueError(f"Invalid domain: {name}: {ex}") from ex


def elliptic_curve_validator(value: object) -> object:
    """Convert a |EllipticCurve| into a canonical name."""
    if isinstance(value, ec.EllipticCurve):
        return ELLIPTIC_CURVE_NAMES[type(value)]
    return value


def email_validator(addr: str) -> str:
    """Validate an email address.

    This function raises ``ValueError`` if the email address is not valid.

    >>> email_validator("user@example.com")
    'user@example.com'
    >>> email_validator("user@exämple.com")
    'user@xn--exmple-cua.com'

    """
    if "@" not in addr:
        raise ValueError(f"Invalid email address: {addr}")

    node, domain = addr.rsplit("@", 1)

    if not node:
        raise ValueError(f"{addr}: node part is empty")

    try:
        domain = idna.encode(domain).decode("utf-8").lower()
    except idna.IDNAError as ex:
        raise ValueError(f"Invalid domain: {domain}: {ex}") from ex

    return f"{node}@{domain}"


def extended_key_usage_validator(value: str) -> str:
    """Convert human-readable ExtendedKeyUsage values into dotted strings."""
    if value in constants.EXTENDED_KEY_USAGE_OIDS:
        return constants.EXTENDED_KEY_USAGE_OIDS[value].dotted_string
    return value


def int_to_hex_parser(value: object) -> object:
    """Convert an integer to an upper-case hex-string."""
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:X}"
    return value


def is_power_two_validator(value: int) -> int:
    """Validate that a given integer is a power of two."""
    if not (value != 0 and ((value & (value - 1)) == 0)):
        raise ValueError(f"{value}: Must be a power of two")
    return value


def key_usage_validator(value: object) -> object:
    """Convert a human-readable key usage name to a valid parameter."""
    if value in constants.KEY_USAGE_PARAMETERS:
        return constants.KEY_USAGE_PARAMETERS[value]  # type: ignore[index]
    return value


def name_oid_dotted_string_parser(value: object) -> object:
    """Convert human-readable NameOID values into dotted strings."""
    if value in constants.NAME_OID_TYPES:
        return constants.NAME_OID_TYPES[value].dotted_string  # type: ignore[index]
    return value


def name_oid_parser(value: object) -> object:
    """Parse a NameOID string or dotted string to a x509 Object Identifier."""
    if value in constants.NAME_OID_TYPES:
        return constants.NAME_OID_TYPES[value]  # type: ignore[index]
    if isinstance(value, str):
        try:
            return x509.ObjectIdentifier(value)
        except ValueError as ex:
            raise ValueError(f"{value}: Invalid object identifier") from ex
    return value


def non_empty_validator(value: list[str]) -> list[str]:
    """Validate that the given list is not empty."""
    if len(value) == 0:
        raise ValueError("value must not be empty")
    return value


def oid_parser(value: str | x509.ObjectIdentifier) -> str:
    """Validate a :py:class:`~cryptography.x509.ObjectIdentifier`."""
    if isinstance(value, x509.ObjectIdentifier):
        return value.dotted_string
    return value


def oid_validator(value: str) -> str:
    """Validate that the given value is a valid dotted string."""
    try:
        x509.ObjectIdentifier(value)
    except ValueError as ex:
        raise ValueError(f"{value}: Invalid object identifier") from ex
    return value


def pem_csr_validator(value: bytes) -> bytes:
    """Validate that the given bytes is a valid CSR in PEM format."""
    if not value.startswith(b"-----BEGIN CERTIFICATE REQUEST-----\n") or not value.strip().endswith(
        b"\n-----END CERTIFICATE REQUEST-----"
    ):
        raise ValueError("Invalid PEM data.")
    return value


def reason_flag_validator(value: object) -> object:
    """Validate a ``str`` to a :class:`~cg:cryptography.x509.ReasonFlags`."""
    if isinstance(value, str):
        return x509.ReasonFlags[value]
    return value


def reason_flag_crl_scope_validator(value: x509.ReasonFlags) -> x509.ReasonFlags:
    """Ensure that the :class:`~cg:cryptography.x509.ReasonFlags` is allowed in a CRL scope."""
    if value in (x509.ReasonFlags.unspecified, x509.ReasonFlags.remove_from_crl):
        raise ValueError("unspecified and remove_from_crl are not valid for `only_some_reasons`.")
    return value


def serial_validator(value: str) -> str:
    """Validator for serials."""
    value = value.replace(":", "").upper()
    if value != "0":
        value = value.lstrip("0")
    return value


def future_validator(value: datetime) -> datetime:
    """Validate that the given datetime is in the future."""
    if value <= datetime.now(UTC):
        raise ValueError(f"{value} must be in the future")
    return value


def timedelta_as_number_parser(unit: Literal["seconds", "hours", "days"] = "seconds") -> Callable[[Any], Any]:
    """Validator for ``timedelta``.

    .. WARNING:: This validator differs in that it has to be called with a unit for ``timedeltas``.
    """

    def validator(value: object) -> object:
        if isinstance(value, float | int):
            return timedelta(**{unit: value})
        return value

    return validator


def tls_feature_validator(value: str | x509.TLSFeatureType) -> str:
    """Validate a :py:class:`~cryptography.x509.TLSFeatureType`."""
    if isinstance(value, x509.TLSFeatureType):
        return constants.TLS_FEATURE_KEYS[value]
    if value == "OCSPMustStaple":
        return "status_request"
    if value == "MultipleCertStatusRequest":
        return "status_request_v2"
    return value


def unique_validator(value: Sequence[T]) -> Sequence[T]:
    """Validate that every string in the list is unique."""
    for val in value:
        if value.count(val) > 1:
            raise ValueError(f"{val}: value must be unique")
    return value


def url_validator(url: str) -> str:
    """IDNA encoding for domains in URLs.

    Examples::

        >>> url_validator('https://example.com')
        'https://example.com'
        >>> url_validator('https://exämple.com/foobar')
        'https://xn--exmple-cua.com/foobar'
        >>> url_validator('https://exämple.com:8000/foobar')
        'https://xn--exmple-cua.com:8000/foobar'
    """
    try:
        parsed = urlsplit(url)
    except Exception as ex:
        raise ValueError(f"Could not parse URL: {url}: {ex}") from ex

    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"URL requires scheme and network location: {url}")

    try:
        # Just reading the port may raise ValueError if it cannot be parsed as integer.
        parsed.port  # noqa: B018
    except ValueError as ex:
        raise ValueError(f"Invalid port: {url}: {ex}") from ex

    if parsed.hostname and parsed.port:
        try:
            hostname = idna.encode(parsed.hostname).decode("utf-8")
        except idna.IDNAError as ex:
            raise ValueError(f"Invalid domain: {parsed.hostname}: {ex}") from ex

        # pylint: disable-next=protected-access  # no public API for this
        parsed = parsed._replace(netloc=f"{hostname}:{parsed.port}")
    else:
        try:
            netloc = idna.encode(parsed.netloc).decode("utf-8")
        except idna.IDNAError as ex:
            raise ValueError(f"Invalid domain: {parsed.netloc}: {ex}") from ex

        # pylint: disable-next=protected-access  # no public API for this
        parsed = parsed._replace(netloc=netloc)

    return parsed.geturl()
