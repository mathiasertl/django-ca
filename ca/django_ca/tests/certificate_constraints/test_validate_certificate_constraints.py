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

"""Testing certificate constraints."""

import ipaddress

import pytest
from pytest_django import Settings

from django_ca.tests.base.utils import dns, ip, subject_alternative_name, uri
from django_ca.validation.certificate_constraints import NameForbiddenError, validate_certificate_constraints


@pytest.fixture(autouse=True)
def name_constraint_settings(settings: Settings) -> None:
    """Module-level fixture to configure some prohibited names."""
    settings.CA_PROHIBIT_NAMES = [
        ip(ipaddress.IPv4Address("127.0.0.1")),
        ip(ipaddress.IPv4Network("192.168.0.0/16")),
        ip(ipaddress.IPv6Network("2002::/16")),
        dns(".subdomains.prohibited"),
        dns("hostname.prohibited"),
        uri("https://EXAMPLE.COM"),  # upper-case, to assert that casing doesn't matter
    ]
    settings.CA_PERMIT_NAMES = [
        ip(ipaddress.IPv4Network("10.0.0.0/24")),
        ip(ipaddress.IPv6Network("fd00::/16")),
        dns(".subdomains.allowed"),  # allow only subdomains
        dns("hostname.allowed"),  # allow hostname and any subdomain
        uri("https://example.org"),
        # Wildcard URIs are not yet supported - Our pydantic models don't allow it.
        # uri("https://.example.net"),
    ]


@pytest.mark.parametrize("ip_addr", ("10.0.0.1", "fd00::1"))
def test_validate_permitted_ip(ip_addr: str) -> None:
    """Validate permitted IPs."""
    san = subject_alternative_name(ip(ipaddress.ip_address(ip_addr)), critical=True)
    validate_certificate_constraints(None, san)


@pytest.mark.parametrize("ip_addr", ("127.0.0.1", "192.168.0.1", "2002::1"))
def test_validate_prohibited_ip(ip_addr: str) -> None:
    """Validate prohibited IPs."""
    san = subject_alternative_name(ip(ipaddress.ip_address(ip_addr)), critical=True)
    with pytest.raises(NameForbiddenError, match=rf"{ip_addr}: IP address is within prohibited subtree"):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize("ip_addr", ("8.8.8.8", "fd01::1"))
def test_validate_not_permitted_ip(ip_addr: str) -> None:
    """Validate IPs that are neither permitted nor prohibited."""
    san = subject_alternative_name(ip(ipaddress.ip_address(ip_addr)), critical=True)
    with pytest.raises(
        NameForbiddenError, match=rf"{ip_addr}: IP address is not within any permitted subtree\."
    ):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize(
    "domain", ("hostname.allowed", "subdomain.hostname.allowed", "example.subdomains.allowed")
)
def test_validate_permitted_dns(domain: str) -> None:
    """Validate permitted DNS names."""
    san = subject_alternative_name(dns(domain), critical=True)
    validate_certificate_constraints(None, san)


@pytest.mark.parametrize(
    "domain", ("hostname.subdomains.prohibited", "hostname.prohibited", "sub.hostname.prohibited")
)
def test_validate_prohibited_dns(domain: str) -> None:
    """Validate prohibited DNS names."""
    san = subject_alternative_name(dns(domain), critical=True)
    with pytest.raises(NameForbiddenError, match=rf"^{domain}: DNS name is within prohibited subtree"):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize("domain", ("example.com", "subdomains.allowed"))
def test_validate_not_permitted_dns(domain: str) -> None:
    """Validate not permitted DNS names."""
    san = subject_alternative_name(dns(domain), critical=True)
    with pytest.raises(
        NameForbiddenError, match=rf"^{domain}: DNS name is not within any permitted subtree\.$"
    ):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize("raw_uri", ("https://example.org", "https://EXAMPLE.ORG"))
def test_validate_permitted_uri(raw_uri: str) -> None:
    """Validate permitted URIs."""
    san = subject_alternative_name(uri(raw_uri), critical=True)
    validate_certificate_constraints(None, san)


@pytest.mark.parametrize("raw_uri", ("https://example.com", "https://EXAMPLE.COM", "htts://test.example.org"))
def test_validate_not_permitted_uri(raw_uri: str) -> None:
    """Validate not permitted URIs."""
    san = subject_alternative_name(uri(raw_uri), critical=True)
    with pytest.raises(
        NameForbiddenError, match=rf"^{raw_uri}: URI host is not within any permitted subtree\.$"
    ):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize("raw_uri", ("http://[::1/", "http://[::1"))
def test_malformed_uri(raw_uri: str) -> None:
    """Validate prohibited DNS names."""
    san = subject_alternative_name(uri(raw_uri), critical=True)
    with pytest.raises(NameForbiddenError, match=r"Invalid URI\."):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize(
    "raw_uri",
    ("https://user:password@example.com/", "https://:password@example.com/", "https://user@example.com/"),
)
def test_uri_with_username_or_password(raw_uri: str) -> None:
    """Validate prohibited DNS names."""
    san = subject_alternative_name(uri(raw_uri), critical=True)
    with pytest.raises(
        NameForbiddenError, match=rf"^{raw_uri}: username or password are not allowed in URIs\.$"
    ):
        validate_certificate_constraints(None, san)


def test_uri_with_invalid_port() -> None:
    """Validate URI with an invalid port."""
    san = subject_alternative_name(uri("https://example.com:999999/"), critical=True)
    with pytest.raises(NameForbiddenError, match=r"Invalid port\.$"):
        validate_certificate_constraints(None, san)


def test_uri_without_scheme() -> None:
    """Validate URI without a scheme."""
    san = subject_alternative_name(uri("example.com/foo/bar"), critical=True)
    with pytest.raises(NameForbiddenError, match=r"Scheme is required\.$"):
        validate_certificate_constraints(None, san)


@pytest.mark.parametrize("raw_uri", ("https://", "https://."))
def test_uri_without_hostname(raw_uri: str) -> None:
    """Validate URI without a hostname."""
    san = subject_alternative_name(uri(raw_uri), critical=True)
    with pytest.raises(NameForbiddenError, match=r"No host name found\.$"):
        validate_certificate_constraints(None, san)
