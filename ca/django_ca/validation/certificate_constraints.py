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

"""X.509 NameConstraints checking (RFC 5280, section 4.2.1.10)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from django_ca.conf import model_settings
from django_ca.pydantic.general_name import GeneralNameModel
from django_ca.utils import validate_hostname

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


class NameForbiddenError(Exception):
    """Exception raised when a given name is not acceptable in the current configuration."""


def _network(constraint: GeneralNameModel) -> IPNetwork:
    """Return the network of an `IP` constraint.

    `value` may be a network (the usual case, address + netmask in the
    certificate) or a single address, which is treated as a host network
    (/32 or /128).
    """
    # NOTE: the model settings validator already casts address instances to networks
    assert isinstance(constraint.value, (IPv4Network, IPv6Network))
    return constraint.value


def _normalize_ip(constraints: Iterable[GeneralNameModel]) -> tuple[IPNetwork, ...]:
    """Normalize the `IP` constraints into networks, once per constraint list.

    Constraints of other types constrain other name types and are skipped.
    The global validation function calls this and hands the result to
    `validate_ip`.
    """
    return tuple(_network(c) for c in constraints if c.type == "IP")


def _in_network(ip: IPAddress, net: IPNetwork) -> bool:
    # The address family decides which constraints can match. IPv4-mapped IPv6
    # addresses (::ffff:a.b.c.d) are deliberately NOT unmapped: in a certificate
    # they are 16 octets, i.e. IPv6, and must match IPv6 subtrees only.
    return ip.version == net.version and ip in net


def validate_ip(ip: IPAddress, permitted: tuple[IPNetwork, ...], prohibited: tuple[IPNetwork, ...]) -> None:
    """Validate that `ip` satisfies the given (already normalized) constraints.

    Raises NameForbiddenError if it does not.

    Rules (RFC 5280, 4.2.1.10 / 6.1.4):
    * Prohibited subtrees take precedence: a match in any of them rejects.
    * If `permitted` is non-empty, the address must fall within one of its
      networks. If it is empty, IP names are unconstrained (apart from
      `prohibited`).
    """
    if not permitted and not prohibited:
        return

    for net in prohibited:
        if _in_network(ip, net):
            raise NameForbiddenError(f"{ip}: IP address is within prohibited subtree {net}.")

    if permitted and not any(_in_network(ip, net) for net in permitted):
        raise NameForbiddenError(f"{ip}: IP address is not within any permitted subtree.")


def _normalize_dns(constraints: Iterable[GeneralNameModel]) -> tuple[str, ...]:
    """Normalize the `DNS` constraints, once per constraint list.

    DNS names are case-insensitive, so constraints are lower-cased. Constraints in wildcard
    form are reduced to their domain part with a leading dot (``*.example.com`` becomes
    ``.example.com``, i.e. subdomains only). Values are assumed to be valid DNS names
    (A-labels for internationalized names). Constraints of other types are skipped.
    """
    return tuple(str(c.value) for c in constraints if c.type == "DNS")


def _dns_in_subtree(name: str, constraint: str) -> bool:
    """Return True if `name` is within the DNS subtree given by `constraint`.

    Matching is done on label boundaries, so "badexample.com" is NOT within
    "example.com".
    """
    if constraint.startswith("."):
        # Leading dot: subdomains only, the domain itself is not included. RFC 5280 does not
        # define this form for dNSName (it is only defined for URIs and email addresses), so
        # this is the same convention applied to DNS names.
        return name.endswith(constraint)

    if name == constraint:
        # RFC 5280, 4.2.1.10: a name can be formed by adding zero or more labels to the left of
        # the constraint. This is the "zero labels" case ...
        return True

    # ... and this is the "one or more labels" case.
    return name.endswith("." + constraint)


def validate_dns(name: str, permitted: tuple[str, ...], prohibited: tuple[str, ...]) -> None:
    """Validate that the DNS name satisfies the given (already normalized) constraints.

    Raises NameForbiddenError if it does not. Same rules as `validate_ip`: prohibited subtrees win, and
    an empty `permitted` tuple means DNS names are unconstrained.

    Wildcard names need no special handling: ``*.example.com`` is within
    ``example.com`` (and ``*.example.com``), but not within ``sub.example.com``.
    """
    if not permitted and not prohibited:
        return

    name = name.lower()

    for subtree in prohibited:
        if _dns_in_subtree(name, subtree):
            raise NameForbiddenError(f"{name}: DNS name is within prohibited subtree '{subtree}'.")

    if permitted and not any(_dns_in_subtree(name, subtree) for subtree in permitted):
        raise NameForbiddenError(f"{name}: DNS name is not within any permitted subtree.")


def _normalize_uri(constraints: Iterable[GeneralNameModel]) -> tuple[str, ...]:
    """Normalize the `URI` constraints, once per constraint list.

    A URI constraint is a host name (``example.com``) or a domain (``.example.com``), not a URI
    pattern. Host names are case-insensitive, so constraints are lower-cased. Constraints of
    other types are skipped.
    """
    uris = []
    for constraint in constraints:
        if constraint.type != "URI":
            continue
        parsed = urlsplit(str(constraint.value))
        if parsed.hostname is None:
            raise ValueError(f"{constraint}: URL constraint contains no hostname.")
        uris.append(parsed.hostname)
    return tuple(uris)


def _uri_host(uri: str) -> str:
    """Return the (lower-cased) host name of `uri`, raise NameForbiddenError if it has none.

    RFC 5280, 4.2.1.10: URIs without an authority component with a fully qualified domain name
    (no authority at all, or an IP address as host) cannot be checked and must be rejected.
    """
    try:
        split = urlsplit(uri)
    except ValueError as ex:
        raise NameForbiddenError(f"{uri}: Invalid URI.") from ex

    if not split.scheme:
        raise NameForbiddenError(f"{uri}: Scheme is required.")

    if split.username or split.password:
        raise NameForbiddenError(f"{uri}: username or password are not allowed in URIs.")

    try:
        split.port  # noqa: B018 # attr access raises Value Error
    except ValueError as ex:
        raise NameForbiddenError(f"{uri}: Invalid port.") from ex

    host = split.hostname  # already lower-cased, without userinfo, port and brackets

    _no_host_found_error = f"{uri}: No host name found."
    if host is None:
        raise NameForbiddenError(_no_host_found_error)

    # "example.com." is the same host as "example.com", so it must not escape a constraint.
    host = host.removesuffix(".")

    if not host:
        raise NameForbiddenError(_no_host_found_error)
    return host


def _uri_host_in_subtree(host: str, constraint: str) -> bool:
    """Return True if `host` is within the URI subtree given by `constraint`.

    Unlike for DNS names, a constraint without a leading dot only matches that exact host.
    """
    if constraint.startswith("."):
        # Leading dot: subdomains only, the domain itself is not included.
        return host.endswith(constraint)

    return host == constraint


def validate_uri(uri: str, permitted: tuple[str, ...], prohibited: tuple[str, ...]) -> None:
    """Validate that the URI satisfies the given (already normalized) constraints.

    Raises NameForbiddenError if it does not. Only the host of the URI is checked (no scheme, userinfo,
    port or path). Prohibited subtrees win, and an empty `permitted` tuple means URIs are
    unconstrained. If there are constraints, URIs without a host name or with an IP address as
    host are rejected, as they cannot be checked.
    """
    # NOTE: _uri_host may already raise NameForbiddenError (e.g. for usernames/passwords in URLs), so it must
    #   come even before checking if there's any permitted/prohibited general names.
    host = _uri_host(uri)

    if not permitted and not prohibited:
        return

    error = "URI host is not within any permitted subtree."
    for subtree in prohibited:
        if _uri_host_in_subtree(host, subtree):
            raise NameForbiddenError(f"{uri}: {error}")

    if permitted and not any(_uri_host_in_subtree(host, subtree) for subtree in permitted):
        raise NameForbiddenError(f"{uri}: {error}")


def _normalize_email(constraints: Iterable[GeneralNameModel]) -> tuple[str, ...]:
    """Normalize the `email` constraints, once per constraint list.

    A constraint is a mailbox (``user@example.com``), a host (``example.com``) or a domain
    (``.example.com``). The domain is case-insensitive and lower-cased, while the local part of a
    mailbox is left as is. Constraints of other types are skipped.
    """
    normalized = []
    for constraint in constraints:
        if constraint.type != "email":
            continue

        local, at, domain = str(constraint.value).rpartition("@")
        normalized.append(f"{local}{at}{domain.lower()}")
    return tuple(normalized)


def _email_in_subtree(local: str, domain: str, constraint: str) -> bool:
    """Return True if the mailbox is within the email subtree given by `constraint`."""
    if constraint == "":
        # An empty constraint matches every address (same as for DNS names).
        return True

    if "@" in constraint:
        # A single mailbox.
        constraint_local, _, constraint_domain = constraint.rpartition("@")
        return local == constraint_local and domain == constraint_domain

    if constraint.startswith("."):
        # Leading dot: mailboxes on subdomains only, not on the domain itself.
        return domain.endswith(constraint)

    # Any mailbox on exactly this host.
    return domain == constraint


def validate_email(
    address: str,
    permitted: tuple[str, ...] = (),
    prohibited: tuple[str, ...] = (),
) -> None:
    """Validate that the email address satisfies the given (already normalized) constraints.

    Raises NameForbiddenError if it does not. Prohibited subtrees win, and an empty `permitted` tuple
    means email addresses are unconstrained. If there are constraints, addresses without a local
    part or domain are rejected, as they cannot be checked.
    """
    if not permitted and not prohibited:
        return

    local, _, domain = address.rpartition("@")
    if not local or not domain:
        raise NameForbiddenError(f"{address}: Not a valid email address, cannot check name constraints.")
    domain = domain.lower()

    for subtree in prohibited:
        if _email_in_subtree(local, domain, subtree):
            raise NameForbiddenError(f"{address}: email address is within prohibited subtree '{subtree}'.")

    if permitted and not any(_email_in_subtree(local, domain, subtree) for subtree in permitted):
        raise NameForbiddenError(f"{address}: email address is not within any permitted subtree.")


def validate_subject_alternative_name(
    san: x509.SubjectAlternativeName | Sequence[x509.GeneralName],
    permitted: tuple[GeneralNameModel, ...] | None = None,
    prohibited: tuple[GeneralNameModel, ...] | None = None,
) -> None:
    """Validate that all names in the SubjectAlternativeName extension satisfy the name constraints.

    For convenience, the function also accepts any sequence of general names.

    Raises NameForbiddenError for the first name that does not. The constraints are read from
    `model_settings`. Only `DNSName`, `IPAddress`, `UniformResourceIdentifier` and `RFC822Name`
    entries are validated so far, other name types are currently not checked.
    """
    if permitted is None:
        permitted = tuple(model_settings.get_permitted_names())
    if prohibited is None:
        prohibited = tuple(model_settings.get_prohibited_names())

    # Normalize the constraints once, not once per name.
    permitted_dns = _normalize_dns(permitted)
    prohibited_dns = _normalize_dns(prohibited)
    permitted_ips = _normalize_ip(permitted)
    prohibited_ips = _normalize_ip(prohibited)
    permitted_uris = _normalize_uri(permitted)
    prohibited_uris = _normalize_uri(prohibited)
    permitted_emails = _normalize_email(permitted)
    prohibited_emails = _normalize_email(prohibited)

    for general_name in san:
        if isinstance(general_name, x509.DNSName):
            validate_dns(general_name.value, permitted_dns, prohibited_dns)
        elif isinstance(general_name, x509.IPAddress):
            ip = general_name.value
            if isinstance(ip, (IPv4Network, IPv6Network)):
                # cryptography also allows networks here (8/32 octets), but a SAN is a single address.
                raise NameForbiddenError(f"{ip}: IP address in SubjectAlternativeName must not be a network.")
            validate_ip(ip, permitted_ips, prohibited_ips)
        elif isinstance(general_name, x509.UniformResourceIdentifier):
            validate_uri(general_name.value, permitted_uris, prohibited_uris)
        elif isinstance(general_name, x509.RFC822Name):
            validate_email(general_name.value, permitted_emails, prohibited_emails)
        # TODO: directoryName, ...


def validate_name(
    value: x509.Name, permitted: tuple[GeneralNameModel, ...], prohibited: tuple[GeneralNameModel, ...]
) -> None:
    """Validate that all CommonName attributes in `Name` match the configured name constraints.

    The function will only validate common names that are valid DNS names. CommonName is a free-form text
    field, historically it has been used only to as hostname during certificate validation. RFC 5280, section
    4.2.1.6 also specifies that only DNS names may be represented in the subject field.
    """
    common_names = value.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not common_names:
        return

    permitted_dns = _normalize_dns(permitted)
    prohibited_dns = _normalize_dns(prohibited)

    for name in common_names:
        try:
            assert isinstance(name.value, str)
            hostname = validate_hostname(name.value, allow_port=False)
        except ValueError:
            continue

        validate_dns(hostname, permitted_dns, prohibited_dns)


def validate_certificate_constraints(
    name: x509.Name | None, subject_alternative_name: x509.Extension[x509.SubjectAlternativeName] | None
) -> None:
    """Validate certificate constraints for the given certificate."""
    # The settings return iterators, which can only be consumed once.
    permitted = tuple(model_settings.get_permitted_names())
    prohibited = tuple(model_settings.get_prohibited_names())

    if name:
        validate_name(name, permitted, prohibited)
    if subject_alternative_name is not None:
        validate_subject_alternative_name(subject_alternative_name.value, permitted, prohibited)
