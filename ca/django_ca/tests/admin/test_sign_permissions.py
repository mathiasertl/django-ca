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

"""Test who can sign certificates with which certificate authority in the admin interface."""

# pylint: disable=redefined-outer-name  # several fixtures are defined here

from datetime import timedelta
from http import HTTPStatus
from typing import Any

from django.contrib.auth.models import Permission
from django.test import Client
from django.urls import reverse

import pytest
from pytest_django.asserts import assertRedirects

from django_ca.models import Certificate, CertificateAuthority
from django_ca.tests.admin.test_add_cert import CSR, form_data
from django_ca.tests.base.assertions import assert_create_cert_signals
from django_ca.tests.base.constants import TIMESTAMPS
from django_ca.tests.base.typehints import HttpResponse, User

HOSTNAME = "permissions.example.com"

# NOTE: All tests require a usable CA. Without one, requests are always forbidden, regardless of permissions.
pytestmark = [pytest.mark.freeze_time(TIMESTAMPS["everything_valid"])]


@pytest.fixture(params=["add", "resign"])
def url(request: pytest.FixtureRequest, root_cert: Certificate) -> str:
    """Parametrized fixture for the URLs of all views that sign certificates."""
    if request.param == "add":
        return Certificate.admin_add_url
    return reverse("admin:django_ca_certificate_actions", kwargs={"pk": root_cert.pk, "tool": "resign"})


def add_permissions(user: User, *codenames: str) -> None:
    """Add the given permissions to the user."""
    permissions = Permission.objects.filter(content_type__app_label="django_ca", codename__in=codenames)
    assert len(permissions) == len(codenames)
    user.user_permissions.add(*permissions)


def assert_invalid_ca(response: HttpResponse) -> None:
    """Assert that the form was rejected because of the selected CA, and that nothing was signed."""
    assert response.status_code == HTTPStatus.OK
    assert response.context["adminform"].form.errors == {
        "ca": ["Select a valid choice. That choice is not one of the available choices."]
    }
    assert not Certificate.objects.filter(cn=HOSTNAME).exists()


@pytest.mark.parametrize(
    "permissions", ((), ("view_certificate",), ("view_certificate", "change_certificate"))
)
def test_insufficient_permissions(
    user: User,
    staff_client: Client,
    usable_root: CertificateAuthority,
    url: str,
    permissions: tuple[str, ...],
) -> None:
    """Test that staff users cannot sign certificates without the permission to add certificates."""
    add_permissions(user, *permissions)

    with assert_create_cert_signals(False, False):
        assert staff_client.get(url).status_code == HTTPStatus.FORBIDDEN
        response = staff_client.post(url, data=form_data(CSR, usable_root, HOSTNAME))
    assert response.status_code == HTTPStatus.FORBIDDEN
    assert not Certificate.objects.filter(cn=HOSTNAME).exists()


def test_sufficient_permissions(
    user: User, staff_client: Client, usable_root: CertificateAuthority, url: str
) -> None:
    """Test that staff users can sign certificates if they have the permission to add certificates."""
    add_permissions(user, "view_certificate", "add_certificate")

    assert staff_client.get(url).status_code == HTTPStatus.OK
    with assert_create_cert_signals():
        response = staff_client.post(url, data=form_data(CSR, usable_root, HOSTNAME))
    assertRedirects(response, Certificate.admin_changelist_url)
    assert Certificate.objects.get(cn=HOSTNAME).ca == usable_root


@pytest.mark.usefixtures("usable_ec")  # requests are always forbidden if no CA is usable
@pytest.mark.parametrize(
    "attributes",
    (
        {"enabled": False},
        {"not_before": TIMESTAMPS["everything_valid"] + timedelta(days=1)},
        {"not_after": TIMESTAMPS["everything_valid"] - timedelta(minutes=1)},
    ),
)
def test_unusable_certificate_authority(
    admin_client: Client, usable_root: CertificateAuthority, url: str, attributes: dict[str, Any]
) -> None:
    """Test that CAs that are disabled or not currently valid cannot be used, even if the key is available."""
    data = form_data(CSR, usable_root, HOSTNAME)
    CertificateAuthority.objects.filter(pk=usable_root.pk).update(**attributes)

    with assert_create_cert_signals(False, False):
        response = admin_client.post(url, data=data)
    assert_invalid_ca(response)


def test_unknown_certificate_authority(
    admin_client: Client, usable_root: CertificateAuthority, url: str
) -> None:
    """Test submitting the ID of a CA that does not exist."""
    with assert_create_cert_signals(False, False):
        response = admin_client.post(url, data={**form_data(CSR, usable_root, HOSTNAME), "ca": 0})
    assert_invalid_ca(response)
