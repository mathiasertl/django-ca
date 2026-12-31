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

"""Test key backend base class."""

import argparse
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes

import pytest
from pytest_django.fixtures import Settings

from django_ca.constants import DEFAULT_KEY_BACKEND_KEY, PARSABLE_KEY_TYPES
from django_ca.key_backends import KeyBackend, OCSPKeyBackend, key_backends, ocsp_key_backends
from django_ca.models import CertificateAuthority
from django_ca.tests.base.assertions import assert_improperly_configured
from django_ca.tests.base.utils import DummyBackend, DummyModel
from django_ca.typehints import ParsableKeyType, SignatureHashAlgorithm

pytestmark = pytest.mark.usefixtures("clean_key_backends")  # every test gets clean key backends


def test_key_backends_getitem_with_default() -> None:
    """Test dict-style lookup ."""
    assert isinstance(key_backends[DEFAULT_KEY_BACKEND_KEY], KeyBackend)


def test_key_backends_getitem_caching() -> None:
    """Test that lookups are cached properly."""
    patch_target = "django_ca.key_backends.key_backends._get_key_backend"
    value = "xxx"
    with patch(patch_target, autospec=True, return_value=value) as load_mock:
        assert key_backends[DEFAULT_KEY_BACKEND_KEY] == value  # type: ignore[comparison-overlap]
    load_mock.assert_called_once_with(DEFAULT_KEY_BACKEND_KEY)

    with patch(patch_target, autospec=True, return_value=value) as load_mock:
        assert key_backends[DEFAULT_KEY_BACKEND_KEY] == value  # type: ignore[comparison-overlap]
    load_mock.assert_not_called()


def test_key_backends_getitem_with_invalid_backend() -> None:
    """Test looking up the wrong backend."""
    with pytest.raises(ValueError, match=r"^wrong-backend: key backend is not configured\.$"):
        key_backends["wrong-backend"]


def test_key_backends_iter(settings: Settings) -> None:
    """Test dict-style lookup ."""
    assert list(key_backends) == [
        key_backends[DEFAULT_KEY_BACKEND_KEY],
        key_backends["secondary"],
        key_backends["hsm"],
        key_backends["db"],
    ]

    settings.CA_KEY_BACKENDS = {
        DEFAULT_KEY_BACKEND_KEY: {
            "BACKEND": "django_ca.key_backends.storages.StoragesBackend",
            "OPTIONS": {"storage_alias": "django-ca"},
        },
        "test": {
            "BACKEND": f"{__name__}.DummyBackend",
            "OPTIONS": {},
        },
    }

    assert list(key_backends) == [
        key_backends[DEFAULT_KEY_BACKEND_KEY],
        DummyBackend(alias="test"),
    ]


def test_key_backends_class_not_found(settings: Settings) -> None:
    """Test configuring a class that cannot be found."""
    settings.CA_KEY_BACKENDS = {
        DEFAULT_KEY_BACKEND_KEY: {
            "BACKEND": "not_found.NotFoundBackend",
            "OPTIONS": {},
        },
    }

    with assert_improperly_configured(
        r"^Could not find backend 'not_found.NotFoundBackend': No module named 'not_found'$"
    ):
        key_backends[DEFAULT_KEY_BACKEND_KEY]


def test_key_backends_class_is_not_key_backend(settings: Settings) -> None:
    """Test configuring a class that is not a KeyBackend subclass."""
    backend_path = f"{DummyModel.__module__}.DummyModel"
    settings.CA_KEY_BACKENDS = {
        DEFAULT_KEY_BACKEND_KEY: {
            "BACKEND": backend_path,
            "OPTIONS": {},
        },
    }

    with assert_improperly_configured(rf"^{backend_path}: Class does not refer to a key backend\.$"):
        key_backends[DEFAULT_KEY_BACKEND_KEY]


def test_key_backend_overwritten_methods(settings: Settings) -> None:
    """Test methods usually overwritten by StoragesBackend."""
    settings.CA_KEY_BACKENDS = {
        DEFAULT_KEY_BACKEND_KEY: {
            "BACKEND": f"{DummyModel.__module__}.DummyBackend",
            "OPTIONS": {},
        },
    }

    parser = argparse.ArgumentParser()
    group = parser.add_argument_group("group")

    backend = key_backends[DEFAULT_KEY_BACKEND_KEY]
    assert backend.add_use_private_key_arguments(group) is None  # type: ignore[func-returns-value]
    assert backend.add_create_private_key_arguments(group) is None  # type: ignore[func-returns-value]
    assert backend.add_store_private_key_arguments(group) is None  # type: ignore[func-returns-value]


def test_sign_data_not_implemented(settings: Settings, root: CertificateAuthority) -> None:
    """Test that the default sign_data() method raises NotImplementedError."""
    settings.CA_KEY_BACKENDS = {
        DEFAULT_KEY_BACKEND_KEY: {
            "BACKEND": f"{DummyModel.__module__}.DummyBackend",
            "OPTIONS": {},
        },
    }

    with pytest.raises(NotImplementedError, match=r"^This backend does not support signing data\.$"):
        key_backends[DEFAULT_KEY_BACKEND_KEY].sign_data(root, DummyModel(), b"")


@pytest.mark.parametrize(
    ("alias", "expected"),
    (
        ("default", PARSABLE_KEY_TYPES),
        ("db", PARSABLE_KEY_TYPES),
        ("hsm", ("RSA", "EC", "Ed25519", "Ed448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")),
    ),
)
def test_ocsp_key_backends_supported_key_types(alias: str, expected: tuple[str, ...]) -> None:
    """Test the key types supported by the OCSP key backends included in the project."""
    assert ocsp_key_backends[alias].supported_key_types == expected


def test_ocsp_key_backend_supported_key_types_default() -> None:
    """Test that custom OCSP key backends that do not define supported key types support all of them."""

    class CustomOCSPKeyBackend(OCSPKeyBackend):  # pylint: disable=abstract-method
        """Custom backend that does not define any supported key types."""

    assert CustomOCSPKeyBackend.supported_key_types == PARSABLE_KEY_TYPES


@pytest.mark.parametrize(
    ("key_type", "expected"),
    (
        ("RSA", hashes.SHA384()),
        ("EC", hashes.SHA384()),
        ("DSA", hashes.SHA224()),
        ("Ed448", None),
        ("ML-DSA-65", None),
    ),
)
def test_validate_signature_hash_algorithm_with_default_from_settings(
    settings: Settings, key_type: ParsableKeyType, expected: SignatureHashAlgorithm | None
) -> None:
    """Test that the default comes from the settings if neither an algorithm nor a default is passed."""
    settings.CA_DEFAULT_SIGNATURE_HASH_ALGORITHM = "SHA-384"
    settings.CA_DEFAULT_DSA_SIGNATURE_HASH_ALGORITHM = "SHA-224"
    backend = key_backends[DEFAULT_KEY_BACKEND_KEY]
    assert backend.validate_signature_hash_algorithm(key_type, None) == expected
