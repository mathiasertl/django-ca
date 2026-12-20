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

"""Views for the django-ca app.

.. seealso::

   * https://docs.djangoproject.com/en/dev/topics/class-based-views/
   * https://django-ca.readthedocs.io/en/latest/python/views.html
"""

import abc
import ipaddress
import json
import logging
import secrets
import typing
from collections.abc import Sequence
from datetime import UTC, datetime
from http import HTTPStatus
from typing import Generic, TypeVar, cast

import acme.jws
import josepy as jose
from acme import messages
from acme.jws import JWS, Header

from cryptography import x509
from cryptography.hazmat._oid import ExtensionOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import transaction
from django.http import Http404, HttpRequest, HttpResponse, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.views.generic.base import View

from django_ca.acme.errors import AcmeBadCSR, AcmeException, AcmeForbidden, AcmeMalformed, AcmeUnauthorized
from django_ca.acme.messages import CertificateRequest, NewOrder
from django_ca.acme.responses import (
    AcmeResponse,
    AcmeResponseAccount,
    AcmeResponseAccountCreated,
    AcmeResponseAuthorization,
    AcmeResponseBadNonce,
    AcmeResponseCertificateAuthorityNotFound,
    AcmeResponseChallenge,
    AcmeResponseConflict,
    AcmeResponseError,
    AcmeResponseMalformed,
    AcmeResponseMalformedPayload,
    AcmeResponseOrder,
    AcmeResponseOrderCreated,
    AcmeResponseOrders,
    AcmeResponseUnauthorized,
    AcmeResponseUnsupportedMediaType,
)
from django_ca.acme.utils import parse_acme_csr
from django_ca.acme.validation import validate_csr
from django_ca.celery import run_task
from django_ca.celery.messages import AcmeIssueCertificateTaskArgs
from django_ca.conf import model_settings
from django_ca.constants import REASON_CODES
from django_ca.models import (
    AcmeAccount,
    AcmeAuthorization,
    AcmeCertificate,
    AcmeChallenge,
    AcmeOrder,
    Certificate,
    CertificateAuthority,
)
from django_ca.pydantic.validators import email_validator
from django_ca.querysets import AcmeAccountQuerySet
from django_ca.tasks import acme_issue_certificate, acme_validate_challenge
from django_ca.utils import int_to_hex
from django_ca.validation.certificate_constraints import (
    NameForbiddenError,
    validate_certificate_constraints,
    validate_subject_alternative_name,
)

log = logging.getLogger(__name__)
MessageTypeVar = TypeVar("MessageTypeVar", bound=jose.json_util.JSONObjectWithFields)
DirectoryMetaAlias = dict[str, str | list[str]]


if typing.TYPE_CHECKING:
    from django.http.response import HttpResponseBase


class ContactValidationMixin:
    """Mixin for validating contact information."""

    def validate_contacts(self, message: messages.Registration) -> None:
        """Validate the contact information for this message."""
        for contact in message.contact:
            if contact.startswith(messages.Registration.email_prefix):
                addr = contact[len(messages.Registration.email_prefix) :]

                # RFC 8555, section 7.3
                #
                #   Clients MUST NOT provide a "mailto" URL in the "contact" field that contains "hfields"
                #   [RFC6068] or more than one "addr-spec" in the "to" component.

                # We rule our quoted local address fields, otherwise it's extremely hard to validate
                # email addresses.
                if addr.startswith('"'):
                    raise AcmeMalformed(
                        code="invalidContact", detail="Quoted local part in email is not allowed."
                    )

                # Since the local part is not quoted, it cannot contain a ',' either, so a ',' means there
                # is more than one "addr-spec" in the "to" component. (see RFC 8555 quote above)
                if "," in addr:
                    raise AcmeMalformed(
                        code="invalidContact", detail="More than one addr-spec is not allowed."
                    )

                # Validate that there are no hfields in the address.
                # NOTE: ',' appears to be valid in the local part according to RFC 5322
                _local, domain = addr.split("@", 1)
                if "?" in domain:
                    raise AcmeMalformed(code="invalidContact", detail=f"{domain}: hfields are not allowed.")

                # Finally, verify that we're getting at least a valid domain.
                try:
                    email_validator(addr)
                except ValueError as ex:
                    raise AcmeMalformed(
                        code="invalidContact", detail=f"{domain}: Not a valid email address."
                    ) from ex
            else:
                # RFC 8555, section 7.3
                #
                #   If the server rejects a contact URL for using an unsupported scheme, it MUST raise an
                #   error of type "unsupportedContact", ...
                raise AcmeMalformed(
                    code="unsupportedContact", detail=f"{contact}: Unsupported address scheme."
                )


class AcmeDirectory(View):
    """
    `Equivalent LE URL <https://acme-v02.api.letsencrypt.org/directory>`__.

    .. seealso:: `RFC 8555, section 7.1.1 <https://tools.ietf.org/html/rfc8555#section-7.1.1>`_
    """

    def _url(self, request: HttpRequest, name: str, ca: CertificateAuthority) -> str:
        return request.build_absolute_uri(reverse(f"django_ca:{name}", kwargs={"serial": ca.serial}))

    def get(self, request: HttpRequest, serial: str | None = None) -> HttpResponse:
        if not model_settings.CA_ENABLE_ACME:
            raise Http404("Page not found.")

        if serial is None:
            try:
                # NOTE: default() already calls usable()
                ca = CertificateAuthority.objects.acme().default()
            except ImproperlyConfigured:
                return AcmeResponseCertificateAuthorityNotFound()
        else:
            try:
                # NOTE: Serial is already sanitized by URL converter
                ca = CertificateAuthority.objects.acme().usable().get(serial=serial)
            except CertificateAuthority.DoesNotExist:
                return AcmeResponseCertificateAuthorityNotFound()

        # Get some random data into the directory view, as explained in the Let's Encrypt directory:
        #   https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417
        rnd = jose.json_util.encode_b64jose(secrets.token_bytes(16))

        directory: dict[str, str | DirectoryMetaAlias] = {
            rnd: "https://community.letsencrypt.org/t/adding-random-entries-to-the-directory/33417",
            "keyChange": self._url(request, "acme-key-change", ca),
            "newAccount": self._url(request, "acme-new-account", ca),
            "newNonce": self._url(request, "acme-new-nonce", ca),
            "newOrder": self._url(request, "acme-new-order", ca),
            "revokeCert": self._url(request, "acme-revoke", ca),
        }

        # Construct a "meta" object if and add it if any fields are defined. Note that the meta object is
        # optional (RFC 8555, section 7.1.1: "The object MAY additionally contain a "meta" field.").
        meta: DirectoryMetaAlias = {}
        if ca.website:
            meta["website"] = ca.website
        if ca.terms_of_service:
            meta["termsOfService"] = ca.terms_of_service
        if ca.caa_identity:
            meta["caaIdentities"] = [ca.caa_identity]  # array of string
        if meta:
            directory["meta"] = meta

        return JsonResponse(directory)


class AcmeGetNonceViewMixin:
    """View mixin that provides methods to get and validate a Nonce.

    Note that this mixin depends on the presence of a ``serial`` argument to the URL resolver.
    """

    kwargs: dict[str, str]
    nonce_length = 32
    """Length of generated Nonces."""

    def get_cache_key(self, nonce: str) -> str:
        """Get the cache key for the given request and nonce."""
        return f"acme-nonce-{self.kwargs['serial']}-{nonce}"

    def get_nonce(self) -> str:
        """Get a random Nonce and add it to the cache."""
        data = secrets.token_bytes(self.nonce_length)
        nonce = jose.json_util.encode_b64jose(data)
        timeout = model_settings.CA_ACME_NONCE_TIMEOUT.total_seconds()
        cache.set(self.get_cache_key(nonce), 0, timeout)
        return nonce

    def validate_nonce(self, nonce: str) -> bool:
        """Validate that the given nonce was issued and was not used before."""
        try:
            count = cache.incr(self.get_cache_key(nonce))
        except ValueError:
            # raised if cache_key is not set
            return False

        # Return False if the Nonce was already used.
        # NOTE: "incr" returns the *new* value, so "1" is the expected value.
        return not count > 1


@method_decorator(csrf_exempt, name="dispatch")
class AcmeBaseView(AcmeGetNonceViewMixin, View, metaclass=abc.ABCMeta):
    """Base class for all ACME views."""

    requires_key = False  # True if we require a full key (-> new accounts)
    accepts_kid_or_jwk = False  # Set to true to accept both KID or JWK
    jwk: jose.jwk.JWK
    jws: acme.jws.JWS

    @abc.abstractmethod
    def process_acme_request(self, slug: str | None) -> AcmeResponse:
        """Abstract method expected to implement processing a message.

        The `slug` argument is the URL slug that identifies an ACME object and is None for requests that
        either create an object or do not process any object.
        """

    def is_account_usable(self, account: AcmeAccount) -> bool:
        """Method determining if an account is usable.

        Implementing views may override this function if what makes an account "usable" is different. Notably,
        the AccountView considers accounts usable even if the terms of service where not agreed, as the user
        can then agree to the terms of service.
        """
        # Check for various conditions that make an account unusable and raise an appropriate exception
        if account.status == AcmeAccount.STATUS_DEACTIVATED:
            # NOTE: Account may have other status that makes it unusable, these cases are covered by
            # account.usable below.
            raise AcmeUnauthorized(detail="Account has been deactivated.")
        if account.ca.terms_of_service and not account.terms_of_service_agreed:
            raise AcmeUnauthorized(detail="Account did not agree to the terms of service.")

        # COVERAGE NOTE: The check for the CA is already done when selecting the CA, so account.ca.usable
        # should always be true at this point. Check is left here as an additional precaution.
        if not account.ca.usable:  # pragma: no cover
            raise AcmeUnauthorized(detail="Certificate Authority is not usable.")

        # This should return True unless the account was revoked by the server, in which case we let the main
        # function return a generic error message instead.
        return account.usable

    def set_link_relations(self, response: "HttpResponseBase", **kwargs: str) -> None:
        """Set Link relations headers according to RFC8288.

        `RFC8555, section 7.1 <https://tools.ietf.org/html/rfc8555#section-7.1>`_ states:

            The "index" link relation is present on all resources other than the directory and indicates the
            URL of the directory.

        .. seealso:: https://tools.ietf.org/html/rfc8288
        """
        kwargs["index"] = reverse("django_ca:acme-directory", kwargs={"serial": self.kwargs["serial"]})
        response["Link"] = ", ".join(
            f'<{self.request.build_absolute_uri(v)}>;rel="{k}"' for k, v in kwargs.items()
        )

    # def log_request(self):
    #    """Function for logging prepared requests."""
    #    if getattr(settings, 'LOG_ACME_REQUESTS', None):
    #        prepared_key = self.__class__.__name__
    #        prepared_path = os.path.join(settings.FIXTURES_DIR, 'prepared-acme-requests.json')
    #        prepared_data = {}
    #        if os.path.exists(prepared_path):
    #            with open(prepared_path) as stream:
    #                prepared_data = json.load(stream)
    #        if prepared_key not in prepared_data:
    #            prepared_data[prepared_key] = []
    #        prepared_data[prepared_key].append(self.prepared)
    #        with open(prepared_path, 'w') as stream:
    #            json.dump(prepared_data, stream, indent=4)

    def dispatch(self, request: HttpRequest, serial: str, slug: str | None = None) -> "HttpResponseBase":
        if not model_settings.CA_ENABLE_ACME:
            raise Http404("Page not found.")

        # COVERAGE NOTE: Checking just for safety here.
        if not isinstance(serial, str):  # pragma: no cover
            raise ImproperlyConfigured("View expects a str for a serial")
        if slug is not None and not isinstance(slug, str):  # pragma: no cover
            raise ImproperlyConfigured("View expects a str for a slug")

        try:
            response = cast(AcmeResponse, super().dispatch(request, serial=serial, slug=slug))
        except AcmeException as ex:
            response = ex.get_response()
        except Exception:  # pylint: disable=broad-except
            log.exception("Uncaught ACME request exception.")
            response = AcmeResponseError(detail="Internal server error")

        self.set_link_relations(response)

        # self.log_request()

        # RFC 8555, section 6.7:
        # An ACME server provides nonces to clients using the HTTP Replay-Nonce header field, as specified in
        # Section 6.5.1.  The server MUST include a Replay-Nonce header field in every successful response to
        # a POST request and SHOULD provide it in error responses as well.
        response["replay-nonce"] = self.get_nonce()
        return response

    def post(  # noqa: PLR0911
        self, request: HttpRequest, serial: str, slug: str | None = None
    ) -> AcmeResponse:
        # pylint: disable=attribute-defined-outside-init

        # TODO: RFC 8555, 6.2 has a nice list of things to check here that we don't yet fully cover
        if request.content_type != "application/jose+json":
            # RFC 8555, 6.2:
            # Because client requests in ACME carry JWS objects in the Flattened JSON Serialization, they
            # must have the Content-Type header field set to "application/jose+json".  If a request does not
            # meet this requirement, then the server MUST return a response with status code 415 (Unsupported
            # Media Type).
            return AcmeResponseUnsupportedMediaType()

        # self.prepared['body'] = json.loads(request.body.decode('utf-8'))

        try:
            self.jws: acme.jws.JWS = acme.jws.JWS.json_loads(request.body)
            assert isinstance(self.jws, acme.jws.JWS)  # ensure type-safety
        except (jose.errors.DeserializationError, TypeError):
            return AcmeResponseMalformed(detail="Could not parse JWS token.")

        combined: acme.jws.Header = self.jws.signature.combined
        assert isinstance(combined, acme.jws.Header)
        if combined.jwk and combined.kid:
            # 'The "jwk" and "kid" fields are mutually exclusive.  Servers MUST reject requests that contain
            # both.'
            return AcmeResponseMalformed(detail="jwk and kid are mutually exclusive.")

        # Get certificate authority for this request
        try:
            self.ca = CertificateAuthority.objects.acme().usable().get(serial=serial)
        except CertificateAuthority.DoesNotExist:
            return AcmeResponseCertificateAuthorityNotFound()

        if combined.jwk:
            if not self.requires_key and not self.accepts_kid_or_jwk:
                return AcmeResponseMalformed(detail="Request requires a JWK key ID.")

            self.jwk = combined.jwk  # set JWK from request
        elif combined.kid:
            if self.requires_key and not self.accepts_kid_or_jwk:
                return AcmeResponseMalformed(detail="Request requires a full JWK key.")

            # combined.kid is a full URL pointing to the account.
            try:
                account_qs = AcmeAccount.objects.viewable().url()
                account = account_qs.get(ca=self.ca, kid=combined.kid)
            except AcmeAccount.DoesNotExist:
                return AcmeResponseUnauthorized(detail="Account not found.")

            if self.is_account_usable(account) is False:
                # RFC 855, 7.3.6:
                #
                #   If a server receives a POST or POST-as-GET from a deactivated account, it MUST return an
                #   error response with status code 401 (Unauthorized) and type
                #   "urn:ietf:params:acme:error:unauthorized".
                return AcmeResponseUnauthorized(detail="Account not usable.")
            # self.prepared['thumbprint'] = account.thumbprint
            # self.prepared['pem'] = account.pem
            # self.prepared['account_pk'] = account.pk

            self.jwk = jose.jwk.JWK.load(account.pem.encode("utf-8"))  # load JWK from database
            self.account = account
        else:
            # ... 'Either "jwk" (JSON Web Key) or "kid" (Key ID)'
            return AcmeResponseMalformed(detail="JWS contained neither key nor key ID.")

        if len(self.jws.signatures) != 1:  # pragma: no cover
            # RFC 8555, 6.2: "The JWS MUST NOT have multiple signatures"
            return AcmeResponseMalformed(detail="Multiple JWS signatures encountered.")

        # "The JWS Protected Header MUST include the following fields:..."
        if not combined.alg:  # pragma: no cover
            # ... "alg"
            return AcmeResponseMalformed(detail="No algorithm specified.")

        if combined.alg.name not in model_settings.CA_ACME_JWS_SIGNATURE_ALGORITHMS:
            return AcmeResponseMalformed(detail=f"JWS algorithm {combined.alg.name!r} is not allowed.")

        # Verify JWS signature
        try:
            if not self.jws.verify(self.jwk):
                return AcmeResponseMalformed(detail="JWS signature invalid.")
        except Exception:  # noqa: BLE001
            return AcmeResponseMalformed(detail="JWS signature invalid.")

        # self.prepared['nonce'] = jose.encode_b64jose(combined.nonce)
        if combined.nonce is None or not self.validate_nonce(jose.json_util.encode_b64jose(combined.nonce)):
            # ... "nonce"
            return AcmeResponseBadNonce()

        if combined.url != request.build_absolute_uri():
            # ... "url"
            # RFC 8555 is not really clear on the required response code, but merely says "If the two do not
            # match, then the server MUST reject the request as unauthorized."
            return AcmeResponseUnauthorized(detail="URL does not match.")

        return self.process_acme_request(slug=slug)


class AcmePostAsGetView(AcmeBaseView, metaclass=abc.ABCMeta):
    """Base class for ACME post-as-get requests."""

    ignore_body = False  # True if we want to ignore the message body

    @abc.abstractmethod
    def acme_request(self, slug: str) -> AcmeResponse:
        """Abstract method to process an ACME post-as-get request.

        Actual view subclasses are expected to implement this function.

        Note that the `slug` argument is never ``None`` for post-as-get requests, as the request would then
        contain no information.
        """

    def process_acme_request(self, slug: str | None) -> AcmeResponse:
        if self.ignore_body is False and self.jws.payload != b"":
            return AcmeResponseMalformed(detail="Non-empty payload in get-as-post request.")
        if slug is None:  # pragma: no cover; just a safety measure
            return AcmeResponseError(detail="PostAsGet view called with slug.")

        return self.acme_request(slug=slug)


class AcmeMessageBaseView(AcmeBaseView, Generic[MessageTypeVar], metaclass=abc.ABCMeta):
    """Base class for ACME requests with a message payload."""

    message_cls: type[MessageTypeVar]

    @abc.abstractmethod
    def acme_request(self, message: MessageTypeVar, slug: str | None) -> AcmeResponse:
        """Process ACME request.

        Actual view subclasses are expected to implement this function.
        """

    def process_acme_request(self, slug: str | None) -> AcmeResponse:
        try:
            message = self.message_cls.json_loads(self.jws.payload)
            log.debug("ACME message: %s", message)
        except jose.errors.DeserializationError as e:
            return AcmeResponseMalformedPayload(detail=", ".join(e.args))

        return self.acme_request(message, slug)


class AcmeNewNonceView(AcmeGetNonceViewMixin, View):
    """View to retrieve a new nonce for replay protection.

    Equivalent LE URL: https://acme-v02.api.letsencrypt.org/acme/new-nonce

    .. seealso::

       * `RFC 8555, section 6.5 <https://tools.ietf.org/html/rfc8555#section-6.5>`_
       * `RFC 8555, section 7.2 <https://tools.ietf.org/html/rfc8555#section-7.2>`_
    """

    # NOINSPECTION NOTE: It's okay to be more specific here
    # noinspection PyMethodOverriding
    def dispatch(self, request: HttpRequest, serial: str) -> "HttpResponseBase":
        if not model_settings.CA_ENABLE_ACME:
            raise Http404("Page not found.")

        # COVERAGE NOTE: Checking just for safety here.
        if not isinstance(serial, str):  # pragma: no cover
            raise ImproperlyConfigured("View expects a str for a serial")

        return super().dispatch(request, serial)

    def get_headers(self) -> dict[str, str]:
        """Get headers used in responses to both HEAD and GET requests."""
        return {
            "replay-nonce": self.get_nonce(),
            # RFC 8555, section 7.2:
            #
            #   The server MUST include a Cache-Control header field with the "no-store" directive in
            #   responses
            "cache-control": "no-store",
        }

    def head(self, request: HttpRequest, serial: str) -> HttpResponse:
        """Get a new Nonce with a HEAD request."""
        # pylint: disable=method-hidden; false positive - View.setup() sets head as property if not defined
        # pylint: disable=unused-argument; false positive - really used by AcmeGetNonceViewMixin
        return HttpResponse(headers=self.get_headers())

    def get(self, request: HttpRequest, serial: str) -> HttpResponse:
        """Get a new Nonce with a GET request.

        Note that certbot always does a HEAD request, but RFC 8555, section 7.2 mandates support for GET
        requests.
        """
        # pylint: disable=unused-argument; false positive - really used by AcmeGetNonceViewMixin
        headers = self.get_headers()
        return HttpResponse(status=HTTPStatus.NO_CONTENT, headers=headers)  # 204, unlike HEAD, which has 200


class AcmeNewAccountView(ContactValidationMixin, AcmeMessageBaseView[messages.Registration]):
    """Implements endpoint for creating a new account, that is ``/acme/new-account``.

    This view is called when the ACME client tries to register a new account.

    .. seealso:: `RFC 8555, 7.3 <https://tools.ietf.org/html/rfc8555#section-7.3>`_
    """

    message_cls = messages.Registration
    requires_key = True

    def acme_request(self, message: messages.Registration, slug: str | None) -> AcmeResponseAccount:
        """Process ACME request."""
        pem = (
            self.jwk.key.public_bytes(
                encoding=Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
            )
            .decode("utf-8")
            .strip()
        )
        thumbprint = jose.json_util.encode_b64jose(self.jwk.thumbprint())

        # Queryset used for fetching accounts. The CA is used for loading its serial, which is used in URLs.
        account_qs: AcmeAccountQuerySet = AcmeAccount.objects.url()

        # RFC 8555, section 7.3:
        #
        #   If this field is present with the value "true", then the server MUST NOT create a new account if
        #   one does not already exist.  This allows a client to look up an account URL based on an account
        #   key (see Section 7.3.1).
        if message.only_return_existing:
            try:
                account = account_qs.get(thumbprint=thumbprint, pem=pem)
                return AcmeResponseAccount(self.request, account)
            except AcmeAccount.DoesNotExist as ex:
                # RFC 8555, section 7.3:
                #
                #   ... account does not exist, then the server MUST return an error response with status code
                #   400 (Bad Request) and type "urn:ietf:params:acme:error:accountDoesNotExist".
                raise AcmeMalformed(code="accountDoesNotExist", detail="Account does not exist.") from ex

        # RFC 8555, section 7.3.1
        #
        #   If the server receives a newAccount request signed with a key for which it already has an account
        #   registered with the provided account key, then it MUST return a response with status code 200 (OK)
        #   and provide the URL of that account in the Location header field.
        try:
            # NOTE: Filter for thumbprint too b/c index for the field should speed up lookups.
            account = account_qs.get(ca=self.ca, thumbprint=thumbprint, pem=pem)
            return AcmeResponseAccount(self.request, account)
        except AcmeAccount.DoesNotExist:
            pass

        if self.ca.acme_registration is False:
            raise AcmeUnauthorized(detail="Account registration is disabled.")

        if self.ca.acme_requires_contact and not message.emails:
            # NOTE: RFC 8555 does not specify an error code in this case
            raise AcmeUnauthorized(detail="Must provide at least one contact address.")

        # Make sure that contact addresses are valid
        self.validate_contacts(message)

        # certbot/acme 1.31.0 does not send this value at all the CA does not have any terms of service.
        # This issue was not present in 1.29.0 and is no longer present in 2.0.0, but any other client may of
        # course not send this value.
        if message.terms_of_service_agreed is None:
            terms_of_service_agreed = False
        else:
            terms_of_service_agreed = message.terms_of_service_agreed

        account = AcmeAccount(
            ca=self.ca,
            contact="\n".join(message.contact),
            status=AcmeAccount.STATUS_VALID,
            terms_of_service_agreed=terms_of_service_agreed,
            thumbprint=thumbprint,
            pem=pem,
        )
        account.set_kid(self.request)

        # Call full_clean() so that model validation can do its magic
        try:
            account.full_clean()
            account.save()
        except ValidationError as ex:
            # Add a pretty list of validation errors to the detail field in the response
            subproblems = ", ".join(
                sorted([f"{k}: {v1.rstrip('.')}" for k, v in ex.message_dict.items() for v1 in v])
            )
            raise AcmeMalformed(detail=f"Invalid account: {subproblems}.") from ex

        # self.prepared['thumbprint'] = account.thumbprint
        # self.prepared['pem'] = account.pem
        # self.prepared['account_pk'] = account.pem

        # RFC 8555, section 7.3
        #
        #   The server returns this account object in a 201 (Created) response, with the account URL in a
        #   Location header field.
        #
        # AcmeResponseAccountCreated adds the Location field currently.
        return AcmeResponseAccountCreated(self.request, account)


class AcmeAccountView(ContactValidationMixin, AcmeMessageBaseView[messages.Registration]):
    """View allowing the update of accounts or receiving current account details."""

    message_cls = messages.Registration

    def is_account_usable(self, account: AcmeAccount) -> bool:
        """Overridden to make accounts usable that have not agreed to the terms of service.

        A client may agree to the terms of service after account creation, then making the account usable for
        other operations.
        """
        if account.status == AcmeAccount.STATUS_DEACTIVATED:
            # NOTE: Account may have other status that makes it unusable, these cases are covered by
            # the check if the status is valid below
            raise AcmeUnauthorized(detail="Account has been deactivated.")

        # COVERAGE NOTE: The check for the CA is already done when selecting the CA, so account.ca.usable
        # should always be true at this point. Check is left here as an additional precaution.
        if not account.ca.usable:  # pragma: no cover
            raise AcmeUnauthorized(detail="Certificate Authority is not usable.")

        return account.status == AcmeAccount.STATUS_VALID

    @transaction.atomic
    def _deactivate_account(self, account: AcmeAccount) -> None:
        # RFC 8555, section 7.3.6 - Account Deactivation
        log.info("Deactivating account %s", account.slug)
        account.status = AcmeAccount.STATUS_DEACTIVATED
        account.save()

        # Cancel all pending operations
        account.orders.filter(status=AcmeOrder.STATUS_PENDING).update(status=AcmeOrder.STATUS_INVALID)
        AcmeAuthorization.objects.filter(
            order__account=account, status=AcmeAuthorization.STATUS_PENDING
        ).update(status=AcmeAuthorization.STATUS_DEACTIVATED)

    def acme_request(self, message: messages.Registration, slug: str | None = None) -> AcmeResponseAccount:
        if slug != self.account.slug:
            raise AcmeMalformed(detail="Account slug does not match account that signed the request.")

        if message.status == AcmeAccount.STATUS_DEACTIVATED:
            self._deactivate_account(self.account)
        elif message.contact:
            self.validate_contacts(message)
            self.account.contact = "\n".join(message.contact)
            self.account.save()
        elif message.terms_of_service_agreed is not None:
            self.account.terms_of_service_agreed = message.terms_of_service_agreed
            self.account.save()
        else:
            raise AcmeMalformed(detail="Only contact information can be updated.")

        return AcmeResponseAccount(self.request, self.account)


class AcmeAccountOrdersView(AcmePostAsGetView):
    """View listing all orders for an account.

    Returns a paginated list of order URLs for the authenticated account. Pagination is cursor-based:
    when more orders than the page size exist, a ``cursor`` query parameter is appended to the "next"
    link relation in the ``Link`` response header.

    RFC 8555, section 7.1.2.1 requirements implemented here:

    * SHOULD include pending orders.
    * SHOULD NOT include invalid orders.
    * Results are ordered most-recently-created first.
    * Pagination via ``Link: <url>;rel="next"`` header.

    .. seealso:: `RFC 8555, 7.1.2.1 <https://tools.ietf.org/html/rfc8555#section-7.1.2.1>`_
    """

    # Number of order URLs returned per page. Intentionally not configurable at this time.
    _page_size = 100

    # Set by acme_request() when a next page exists; read by set_link_relations().
    _next_orders_url: str | None = None

    def set_link_relations(self, response: "HttpResponseBase", **kwargs: str) -> None:
        if self._next_orders_url is not None:
            kwargs["next"] = self._next_orders_url
        super().set_link_relations(response, **kwargs)

    def acme_request(self, slug: str) -> AcmeResponse:
        # RFC 8555, section 10.5: the authenticated account (resolved from the KID) must own the
        # account slug embedded in the URL.  Returning 401 avoids leaking whether a given slug exists.
        if self.account.slug != slug:
            raise AcmeUnauthorized()

        # RFC 8555, section 7.1.2.1:
        #   SHOULD include pending orders and SHOULD NOT include orders that are invalid.
        orders_qs = (
            AcmeOrder.objects.viewable()
            .account(self.account)
            .url()
            .exclude(status=AcmeOrder.STATUS_INVALID)
            .order_by("-pk")
        )

        # Cursor-based pagination: the cursor is the PK of the last order on the previous page.
        # Orders with PK strictly less than the cursor belong to subsequent pages.
        cursor = self.request.GET.get("cursor")
        if cursor is not None:
            try:
                orders_qs = orders_qs.filter(pk__lt=int(cursor))
            except (ValueError, TypeError):
                return AcmeResponseMalformed(detail="Invalid pagination cursor.")

        # Fetch one extra item to detect whether a next page exists.
        page = list(orders_qs[: self._page_size + 1])
        if len(page) > self._page_size:
            next_cursor = page[self._page_size].pk
            page = page[: self._page_size]
            self._next_orders_url = (
                reverse(
                    "django_ca:acme-account-orders",
                    kwargs={"serial": self.ca.serial, "slug": slug},
                )
                + f"?cursor={next_cursor}"
            )

        order_urls = [self.request.build_absolute_uri(order.acme_url) for order in page]
        return AcmeResponseOrders(order_urls)


class AcmeNewOrderView(AcmeMessageBaseView[NewOrder]):
    """Implements endpoint for applying for a new certificate, that is ``/acme/new-order``.

    This is the first request of an ACME client when requesting a new certificate.

    If the client receives a successful response, it will next fetch the authorizations listed in it, which
    are served by :py:class:`~django_ca.views.AcmeAuthorizationView`.

    ``certbot`` sends the :py:class:`~acme:acme.messages.NewOrder` message via
    :py:meth:`~acme:acme.client.ClientV2.new_order`.

    .. seealso:: `RFC 8555, 7.4 <https://tools.ietf.org/html/rfc8555#section-7.4>`_
    """

    message_cls = NewOrder

    def _validate_certificate_constraints(self, identifiers: Sequence[messages.Identifier]) -> None:
        general_names: list[x509.IPAddress | x509.DNSName] = []
        for ident in identifiers:
            if ident.typ == messages.IDENTIFIER_FQDN:
                general_names.append(x509.DNSName(ident.value))
            elif ident.typ == messages.IDENTIFIER_IP:
                general_names.append(x509.IPAddress(ipaddress.ip_address(ident.value)))
            else:
                raise ValueError(f"{ident.typ}: Unsupported identifier type.")

        try:
            validate_subject_alternative_name(general_names)
        except NameForbiddenError as ex:
            raise AcmeForbidden(code="rejectedIdentifier", detail=str(ex)) from ex

    @transaction.atomic
    def _create_order(
        self,
        not_before: datetime | None,
        not_after: datetime | None,
        identifiers: list[messages.Identifier],
    ) -> tuple[AcmeOrder, list[str]]:
        order = AcmeOrder.objects.create(account=self.account, not_before=not_before, not_after=not_after)
        authorizations = [
            self.request.build_absolute_uri(authz.acme_url) for authz in order.add_authorizations(identifiers)
        ]
        return order, authorizations

    def acme_request(self, message: NewOrder, slug: str | None = None) -> AcmeResponseOrderCreated:
        """Process ACME request."""
        now = datetime.now(UTC)

        # josepy message classes define field names as class variables, but instance attributes are of the
        # same type (similar to Django). So we cast josepy fields to the actual type.
        not_before = cast(datetime | None, message.not_before)
        not_after = cast(datetime | None, message.not_after)
        raw_identifiers = typing.cast(list[messages.Identifier], message.identifiers)

        # Validate and normalize identifiers. For IP identifiers (RFC 8738, section 3) the value
        # MUST be a valid textual IP address; normalize to canonical form so storage and comparison
        # are unambiguous (RFC 1123 §2.1 for IPv4, RFC 5952 §4 for IPv6).
        identifiers: list[messages.Identifier] = []
        for ident in raw_identifiers:
            if ident.typ == messages.IDENTIFIER_IP:
                try:
                    canonical = ipaddress.ip_address(ident.value).compressed
                except ValueError as ex:
                    raise AcmeMalformed(detail=f"Invalid IP address: {ident.value}") from ex
                ident = messages.Identifier(typ=messages.IDENTIFIER_IP, value=canonical)
            identifiers.append(ident)

        if not_before and not_before < now:
            raise AcmeMalformed(detail="Certificate cannot be valid before now.")
        if not_after and not_after > now + model_settings.CA_ACME_MAX_CERT_VALIDITY:
            raise AcmeMalformed(detail="Certificate cannot be valid that long.")
        if not_before and not_after and not_before > not_after:
            raise AcmeMalformed(detail="notBefore must be before notAfter.")
        if not identifiers:
            # NOTE: Catches sending an empty tuple, which is not caught in message deserialization
            raise AcmeMalformed(detail="The following fields are required: identifiers")

        if settings.USE_TZ is False:
            if not_before is not None and timezone.is_aware(not_before):
                not_before = timezone.make_naive(not_before)
            if not_after is not None and timezone.is_aware(not_after):
                not_after = timezone.make_naive(not_after)

        self._validate_certificate_constraints(identifiers)
        order, authorizations = self._create_order(not_before, not_after, identifiers)

        expires = order.expires
        if expires.tzinfo is None:  # acme.messages.Order requires a timezone-aware object
            expires = expires.replace(tzinfo=UTC)

        response = AcmeResponseOrderCreated(
            authorizations=authorizations,
            expires=expires,
            finalize=self.request.build_absolute_uri(order.acme_finalize_url),
            identifiers=identifiers,
            not_after=message.not_after,
            not_before=message.not_before,
            status=order.status,
        )
        response["Location"] = self.request.build_absolute_uri(order.acme_url)
        return response


class AcmeOrderView(AcmePostAsGetView):
    """Implements endpoint for viewing an order, that is ``/acme/order/<slug>/``.

    A client calls this view after calling :py:class:`~django_ca.views.AcmeOrderFinalizeView`, presumably
    to retrieve final information about this certificate. This view itself is sparsely documented in RFC 8555.

    This view does seem to be a little redundant too, as the response is almost identical to the response the
    client received in the previous request. Nevertheless, certbot still calls this view and fails without it.

    .. seealso:: `RFC 8555, 7.4 <https://tools.ietf.org/html/rfc8555#section-7.4>`_
    """

    def acme_request(self, slug: str) -> AcmeResponseOrder:
        try:
            order_qs = AcmeOrder.objects.viewable().account(self.account).url()
            order: AcmeOrder = order_qs.get(slug=slug)
        except AcmeOrder.DoesNotExist as ex:
            # RFC 8555, section 10.5: Avoid leaking info that this slug does not exist by
            # return a normal unauthorized message.
            raise AcmeUnauthorized() from ex
        # self.prepared['order'] = order.slug

        expires = order.expires
        if expires.tzinfo is None:  # acme.messages.Order requires a timezone-aware object
            expires = expires.replace(tzinfo=UTC)

        authorizations = order.authorizations.url()  # type: ignore[attr-defined]
        if order.status in [AcmeOrder.STATUS_VALID, AcmeOrder.STATUS_INVALID]:
            # RFC 8555, section 7.1.3:
            #
            #   For final orders (in the "valid" or "invalid" state), the authorizations that were completed.
            authorizations = authorizations.filter(status=AcmeAuthorization.STATUS_VALID)

        cert_url = None
        try:
            cert: AcmeCertificate = AcmeCertificate.objects.select_related("cert").url().get(order=order)
            if cert.cert and order.status == AcmeOrder.STATUS_VALID:
                # WARNING: certbot (at least version 0.31.0) will try to fetch the certificate immediately if
                # we return the URL. That view will fail if the certificate is not yet issued, and certbot
                # fails with an error.
                # This behavior is independent of the status of the order, despite the fact this is the field
                # that should be used for this according to RFC 8555.
                cert_url = self.request.build_absolute_uri(cert.acme_url)
        except AcmeCertificate.DoesNotExist:
            pass

        response = AcmeResponseOrder(
            status=order.status,
            expires=expires,
            identifiers=tuple({"type": a.type, "value": a.value} for a in authorizations),
            authorizations=tuple(self.request.build_absolute_uri(a.acme_url) for a in authorizations),
            certificate=cert_url,
            error=order.get_error(),
        )
        response["Location"] = self.request.build_absolute_uri(order.acme_url)
        return response


class AcmeOrderFinalizeView(AcmeMessageBaseView[CertificateRequest]):
    """Implements endpoint for applying for certificate issuance, that is ``/acme/order/<slug>/finalize``.

    The client is supposed to call this URL to submit its CSR, once "it believes it has fulfilled the server's
    requirements".

    Note that in practice, the client can call this endpoint only once while the order is "ready". The
    endpoint returns an error if the order is not ready, and the call updates the state to "processing".

    .. seealso:: `RFC 8555, 7.4 <https://tools.ietf.org/html/rfc8555#section-7.4>`_
    """

    message_cls = CertificateRequest

    def load_csr(self, message: CertificateRequest) -> x509.CertificateSigningRequest:
        """Parse and validate the CSR, returns the PEM as str."""
        # Note: Jose wraps the CSR in a josepy.util.ComparableX509, that has *no* public member methods.
        # The only public attribute or function is the wrapped object. We encode it back to get the regular
        # PEM.
        # Note that the CSR received here is not an actual PEM, see AcmeCertificate.parse_csr()
        try:
            csr = parse_acme_csr(message.encode("csr"))
        except x509.InvalidVersion as ex:
            raise AcmeBadCSR(detail="Invalid CSR version.") from ex
        except Exception as ex:
            log.exception("Error parsing CSR.")
            raise AcmeBadCSR(detail="Unable to parse CSR.") from ex

        return csr

    @transaction.atomic
    def create_certificate(self, order: AcmeOrder, csr: x509.CertificateSigningRequest) -> None:
        """Create certificate and update order in a transaction."""
        # Update the status of the order to "processing"
        order.status = AcmeOrder.STATUS_PROCESSING
        order.save()

        csr_pem = csr.public_bytes(Encoding.PEM)
        message = AcmeIssueCertificateTaskArgs(order_pk=order.pk, csr=csr_pem)
        # start task only after commit, see:
        # https://docs.djangoproject.com/en/dev/topics/db/transactions/#django.db.transaction.on_commit
        transaction.on_commit(lambda: run_task(acme_issue_certificate, message))

    def acme_request(self, message: CertificateRequest, slug: str | None) -> AcmeResponseOrder:
        """Process ACME request."""
        try:
            order: AcmeOrder = AcmeOrder.objects.viewable().account(account=self.account).url().get(slug=slug)
        except AcmeOrder.DoesNotExist as ex:
            # RFC 8555, section 10.5: Avoid leaking info that this slug does not exist by
            # return a normal unauthorized message.
            raise AcmeUnauthorized() from ex
        # self.prepared['order'] = order.slug

        # RFC 8555, section 7.4:
        #
        #   A request to finalize an order will result in error if the order is not in the "ready" state.  In
        #   such cases, the server MUST return a 403 (Forbidden) error with a problem document of type
        #   "orderNotReady".  The client should then send a POST-as-GET request to the order resource to
        #   obtain its current state.  The status of the order will indicate what action the client should
        #   take (see below).
        if order.status != AcmeOrder.STATUS_READY:
            # NOTE: The provision quoted above means that you will *always* get "orderNotReady", even if you
            # fetch this URL and the certificate has already been issued. We might consider returning the
            # order instead in this case.
            # The spec also says you should send a POST-as-GET after a certain time, if the order is in the
            # processing state, but it's not entirely clear if that request should go here or the normal order
            # resource.
            # Further investigation is on what LE and certbot do is needed here.
            raise AcmeForbidden(code="orderNotReady", detail="This order is not yet ready.")

        expires = order.assert_not_expired()
        authorizations = order.assert_authorizations_valid()
        order.assert_no_acme_certificate()

        # Validate that the order can be issued with the given names
        names_from_order = tuple(auth.general_name for auth in authorizations)
        try:
            validate_subject_alternative_name(names_from_order)
        except NameForbiddenError as ex:
            raise AcmeForbidden(code="rejectedIdentifier", detail=str(ex)) from ex

        # Parse and validate the CSR
        csr = self.load_csr(message)

        # Validate that names in the CSR match the names in the order
        validate_csr(csr, names_from_order)

        self.create_certificate(order, csr)

        response = AcmeResponseOrder(
            status=order.status,
            expires=expires,
            identifiers=tuple({"type": a.type, "value": a.value} for a in authorizations),
            authorizations=tuple(self.request.build_absolute_uri(a.acme_url) for a in authorizations),
        )
        response["Location"] = self.request.build_absolute_uri(order.acme_url)
        return response


class AcmeCertificateView(AcmePostAsGetView):
    """Implements endpoint to download a certificate, that is ``/acme/cert/<slug>/``.

    This is the final view called in the certificate validation process and downloads the issued certificate.

    .. seealso:: `RFC8555, 8555, 7.4.2 <https://tools.ietf.org/html/rfc8555#section-7.4.2>`_
    """

    # This is the only view that does not return JSON, thus acme_request() returns the superclass
    # HttpResponse, and not an AcmeResponse (which is always JSON).
    def acme_request(self, slug: str) -> HttpResponse:  # type: ignore[override]
        cert_qs = AcmeCertificate.objects.viewable().account(self.account).select_related("cert__ca")
        try:
            cert: AcmeCertificate = cert_qs.get(slug=slug)
        except AcmeCertificate.DoesNotExist as ex:
            raise AcmeUnauthorized() from ex

        # COVERAGE NOTE: This should not happen in practice, as viewable() above already excludes those
        # instances. We add this check here just to be sure (and to make mypy happy).
        if cert.cert is None:  # pragma: no cover
            raise AcmeUnauthorized()

        issued_cert: Certificate = cert.cert

        # Validate that we where able to issue such a certificate
        subject_alternative_name = issued_cert.extensions[ExtensionOID.SUBJECT_ALTERNATIVE_NAME]
        assert isinstance(subject_alternative_name.value, x509.SubjectAlternativeName)
        try:
            validate_certificate_constraints(issued_cert.subject, subject_alternative_name)
        except NameForbiddenError as ex:
            raise AcmeForbidden(code="rejectedIdentifier", detail=str(ex)) from ex

        # self.prepared['cert'] = slug
        # self.prepared['csr'] = cert.csr
        # self.prepared['order'] = cert.order.slug
        return HttpResponse(issued_cert.bundle_as_pem, content_type="application/pem-certificate-chain")


class AcmeAuthorizationView(AcmePostAsGetView):
    """Implements endpoint for identifier authorization, that is ``/acme/authz/<slug>/``.

    This is the second request when a client requests a new certificate and represents an authorization
    request for one of the identifiers in the order. The URL for this view is returned by the
    :py:class:`~django_ca.views.AcmeNewOrderView`.

    This view returns URLs to the challenges served by ::py:class:`~django_ca.views.AcmeChallengeView`. The
    client will then post to one of these challenges to start the validation process.

    The client periodically polls this view after initiating a challenge to know when the server has
    successfully validated the challenge.

    Note that this resource accepts both a post-as-get request but also a response body: RFC 8555, section
    7.5.2 describes deactivating an account authorization.

    .. seealso:: `RFC 8555, 7.5 <https://tools.ietf.org/html/rfc8555#section-7.5>`_
    """

    def acme_request(self, slug: str) -> AcmeResponseAuthorization:
        # TODO: implement deactivating an authorization (section 7.5.2)

        auth_qs = AcmeAuthorization.objects.viewable().account(account=self.account).url()
        try:
            auth = auth_qs.get(slug=slug)
        except AcmeAuthorization.DoesNotExist as ex:
            # RFC 8555, section 10.5: Avoid leaking info that this slug does not exist by
            # return a normal unauthorized message.
            raise AcmeUnauthorized() from ex

        # self.prepared['order'] = auth.order.slug
        # self.prepared['auth'] = auth.slug
        challenges = auth.get_challenges()

        expires = auth.expires
        if expires.tzinfo is None:  # acme.Order requires a timezone-aware object
            expires = expires.replace(tzinfo=UTC)

        # RFC8555, section 7.5.1:
        #
        #   "When finalizing an authorization, the server MAY remove challenges other than the one that was
        #   completed".
        #
        # The example response at the end of section 7.5.1 also only shows the valid challenge.
        if auth.status == AcmeAuthorization.STATUS_VALID:
            challenges = [c for c in challenges if c.status == AcmeChallenge.STATUS_VALID]

        resp = AcmeResponseAuthorization(
            identifier=auth.identifier,
            challenges=tuple(c.get_challenge(self.request) for c in challenges),
            status=auth.status,
            expires=expires,
        )
        return resp


class AcmeChallengeView(AcmePostAsGetView):
    """Implements ``/acme/chall/<slug>``, indicating to the server that the challenge can now be validated.

    The client calls this view to tell the server to start validation of the resource of this challenges
    resource using the challenge method (http-01, dns-01, ...) for this challenge.

    After this view is called, the client will poll :py:class:`~django_ca.views.AcmeAuthorizationView` to know
    when the server has validated the challenge. After successful validation the client calls
    :py:class:`~django_ca.views.AcmeOrderFinalizeView` to request issuing of the certificate.

    .. seealso::

        * `RFC 8555, section 7.1.5 <https://tools.ietf.org/html/rfc8555#section-7.1.5>`_
        * `RFC 8555, section 7.5.1 <https://tools.ietf.org/html/rfc8555#section-7.5.1>`_
    """

    ignore_body = True

    def set_link_relations(self, response: "HttpResponseBase", **kwargs: str) -> None:
        """Set the "up" link header to the matching authorization.

        `RFC8555, section 7.1 <https://tools.ietf.org/html/rfc8555#section-7.1>`_ states:

            The "up" link relation is used with challenge resources to indicate the authorization resource to
            which a challenge belongs.
        """
        if response.status_code < HTTPStatus.BAD_REQUEST:
            # Only return an up relation if no error is thrown
            kwargs["up"] = self.auth.acme_url
        super().set_link_relations(response, **kwargs)

    @transaction.atomic
    def save_challenge(self, challenge: AcmeChallenge) -> None:
        """Save challenge and launch Celery task."""
        challenge.save()

        # Actually perform challenge validation asynchronously
        # start task only after commit, see:
        # https://docs.djangoproject.com/en/2.2/topics/db/transactions/#django.db.transaction.on_commit
        transaction.on_commit(lambda: run_task(acme_validate_challenge, challenge.pk))

    def acme_request(self, slug: str) -> AcmeResponseChallenge:
        challenge_qs = AcmeChallenge.objects.viewable().account(self.account).url()
        try:
            challenge = challenge_qs.get(slug=slug)
        except AcmeChallenge.DoesNotExist as ex:
            # RFC 8555, section 10.5: Avoid leaking info that this slug does not exist by
            # return a normal unauthorized message.
            raise AcmeUnauthorized() from ex

        # Set self.auth attribute, we need it in set_link_relations()
        self.auth = challenge.auth  # pylint: disable=attribute-defined-outside-init

        # Ensure that the challenge is permitted.
        general_name = self.auth.general_name
        try:
            validate_subject_alternative_name([general_name])
        except NameForbiddenError as ex:
            raise AcmeForbidden(code="rejectedIdentifier", detail=str(ex)) from ex

        # self.prepared['order'] = challenge.auth.order.slug
        # self.prepared['auth'] = challenge.auth.slug
        # self.prepared['challenge'] = slug

        if challenge.usable is True:  # if not -> no state change
            # RFC8555, Section 7.1.6:
            #
            #   They transition to the "processing" state when the client responds to the challenge
            challenge.status = AcmeChallenge.STATUS_PROCESSING

            self.save_challenge(challenge)

        return AcmeResponseChallenge(
            chall=challenge.acme_challenge,
            _url=self.request.build_absolute_uri(challenge.acme_url),
            status=challenge.status,
            validated=challenge.validated,
        )


class AcmeCertificateRevocationView(AcmeMessageBaseView[messages.Revocation]):
    """View providing ACMEv2 certificate revocation.

    .. seealso::

        `RFC 8555, section 7.6 <https://tools.ietf.org/html/rfc8555#section-7.6>`_
    """

    accepts_kid_or_jwk = True
    message_cls = messages.Revocation

    def get_certificate(self, serial: str) -> Certificate:
        """Get the certificate that is to be revoked by this request.

        This function handles the special authorization requirements for this request (they can be signed by
        either the account key pair or the certificate key pair).
        """
        certs = Certificate.objects.filter(ca=self.ca).current()

        # If the request is signed with the certificate key (and not the account), a JWK is set for this
        # request, and we verify it was signed by the certificate on record.
        if self.jws.signature.combined.jwk:  # -> kid is None
            # NOTE: RFC 8555, section 7.6 states:
            #
            #   The server MUST also consider a revocation request valid if it is signed with the private key
            #   corresponding to the public key in the certificate.
            #
            # This implies that the account used to request the certificate may even be revoked or invalid, as
            # long as the private key is used to sign the request. So we don't look at the ACME account at all
            # here.
            cert: Certificate = certs.get(serial=serial)

            jwk = cert.jwk

            # The JWS signature was already verified using the JWK from the request in the base class. But we
            # still need to verify that it was signed by the certificate that is to be revoked (and not just
            # any certificate).
            #
            # Theoretically, cert.jwk != self.jwk would be a sufficient check, but we do not trust the
            # __eq__ implementation given the linked GitHub issues, so we also verify the signature a second
            # time based on the database key.
            #   https://josepy.readthedocs.io/en/latest/api/util/
            if jwk != self.jwk or not self.jws.verify(jwk):
                raise AcmeUnauthorized(detail="Request signed by the wrong certificate.")
        else:
            # Get the certificate by serial if it *has* an ACME account.
            # NOTE: The base class already makes sure that the account is currently valid.
            certs = certs.filter(acmecertificate__order__account__isnull=False)
            certs = certs.select_related("acmecertificate__order__account")
            cert = certs.get(serial=serial)

            # If the request is from the account that issued the certificate, the certificate can be revoked.
            # NOTE: self.account is **only** set if the request has no JWK.
            if cert.acmecertificate.order.account == self.account:
                return cert

            # If the account holds authorizations for all the identifiers in the certificate, it can also
            # be revoked, so get a list of all currently valid authorizations that the account holds.
            # Both DNS and IP authorizations are considered (RFC 8738).
            authz = set(AcmeAuthorization.objects.valid().account(account=self.account).names())

            # Get names from the certificate, first from the CommonName...
            # NOTE: returns empty list if subject does not have a CommonName.
            names = [cn.value for cn in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

            # ... then from the SubjectAlternativeName extension
            try:
                san = cert.pub.loaded.extensions.get_extension_for_class(x509.SubjectAlternativeName)

                # Only DNS and IP SANs are supported for authorization-based revocation (RFC 8738).
                for san_name in san.value:
                    if isinstance(san_name, x509.DNSName):
                        names.append(san_name.value)
                    elif isinstance(san_name, x509.IPAddress):
                        # IP address values are ipaddress objects; convert to canonical text form
                        # to match the value stored in AcmeAuthorization.
                        names.append(str(san_name.value))
                    else:
                        raise AcmeUnauthorized(
                            detail="Certificate contains unsupported subjectAlternativeNames."
                        )
            except x509.ExtensionNotFound:
                pass

            # Finally test if the account holds all authorizations required for revoking this certificate.
            if not set(names) <= authz:
                raise AcmeUnauthorized(detail="Account does not hold necessary authorizations.")

        return cert

    def acme_request(self, message: messages.Revocation, slug: str | None) -> AcmeResponse:
        reason_code = message.reason
        if reason_code is None:
            reason_code = 0

        try:
            reason = REASON_CODES[reason_code]
        except KeyError as ex:
            raise AcmeMalformed(
                code="badRevocationReason", detail=f"{message.reason}: Unsupported revocation reason."
            ) from ex

        # Get cryptography certificate from ACME message
        cg_cert = message.certificate

        if not isinstance(cg_cert, x509.Certificate):  # pragma: no cover
            # COVERAGE NOTE: message deserialization already raises an error when no certificate is passed,
            # so this check here is just for more safety (and to make mypy happy).
            raise AcmeMalformed(detail="Request did not contain a certificate.")

        try:
            cert = self.get_certificate(int_to_hex(cg_cert.serial_number))
        except Certificate.DoesNotExist as ex:
            raise AcmeUnauthorized(detail="Certificate not found.") from ex

        # Check that the certificate in the payload matches with the one on record
        if cert.pub.loaded != cg_cert:
            raise AcmeUnauthorized(detail="Certificate does not match records.")

        # RFC 8555, section 7.6
        #
        #   if the certificate has already been revoked, the server returns an error response with status code
        #   400 (Bad Request) and type "urn:ietf:params:acme:error:alreadyRevoked".
        if cert.revoked:
            raise AcmeMalformed(code="alreadyRevoked", detail="Certificate was already revoked.")

        # Finally actually revoke the certificate
        cert.revoke(reason=reason)
        return AcmeResponse({})  # No response specified in RFC 8555!


class AcmeKeyChangeView(AcmeBaseView):
    """Implements key rollover for an ACME account.

    The client posts an outer JWS (signed with the *old* account key, using KID) whose payload is itself a
    JWS (signed with the *new* key, using JWK). The inner JWS payload contains the account URL and the old
    public key so the server can authenticate both sides of the rollover.

    .. seealso:: `RFC 8555, section 7.3.5 <https://tools.ietf.org/html/rfc8555#section-7.3.5>`_
    """

    def process_acme_request(self, slug: str | None) -> AcmeResponse:  # noqa: PLR0911
        # RFC 8555, section 7.3.5:
        #
        #   The client should send the keyChange request to the key-change URL, with the payload being a
        #   "inner" JWS signed with the new account key.
        #
        # On receiving a keyChange request, the server MUST perform the
        # following steps in addition to the typical JWS validation:
        #
        # 1. Validate the POST request belongs to a currently active account, ...
        # -> Already done by AcmeBaseView

        # 2.  Check that the payload of the JWS is a well-formed JWS object (the "inner JWS").
        # -> Parse the jws payload of the outer JWS.
        try:
            inner_jws = acme.jws.JWS.json_loads(self.jws.payload)
            assert isinstance(inner_jws, JWS)
        except (jose.errors.DeserializationError, TypeError):
            return AcmeResponseMalformed(detail="Could not parse inner JWS.")

        inner_combined: Header = inner_jws.signature.combined
        assert isinstance(inner_combined, Header)

        # The inner JWS MUST have its "url" header parameter set to the same value as the outer JWS.
        if inner_combined.url != self.request.build_absolute_uri():
            return AcmeResponseMalformed(
                detail='Inner JWS MUST have the same "url" header parameter as the outer JWS.'
            )
        # The inner JWS MUST omit the "nonce" header parameter.
        if inner_combined.nonce:
            return AcmeResponseMalformed(detail='Inner JWS MUST omit the "nonce" header parameter.')

        # 3. Check that the JWS protected header of the inner JWS has a "jwk" field.
        # -> Also check that there is no KID persent.
        if not inner_combined.jwk:
            return AcmeResponseMalformed(detail="Inner JWS must use JWK for the new key.")
        if inner_combined.kid:
            return AcmeResponseMalformed(detail="Inner JWS must not use KID.")  # pragma: no cover

        new_jwk = inner_combined.jwk
        assert isinstance(new_jwk, jose.jwk.JWK)

        if (
            inner_combined.alg
            and inner_combined.alg.name not in model_settings.CA_ACME_JWS_SIGNATURE_ALGORITHMS
        ):
            return AcmeResponseMalformed(
                detail=f"Inner JWS algorithm {inner_combined.alg.name!r} is not allowed."
            )

        # 4. Check that the inner JWS verifies using the key in its "jwk" field.
        try:
            if not inner_jws.verify(new_jwk):
                return AcmeResponseMalformed(detail="Inner JWS signature invalid.")
        except Exception:  # pragma: no cover  # noqa: BLE001
            return AcmeResponseMalformed(detail="Inner JWS signature invalid.")

        # Parse payload of the inner JWS
        try:
            inner_payload: dict[str, str] = json.loads(inner_jws.payload)
            assert isinstance(inner_payload, dict)
        except (json.JSONDecodeError, TypeError):  # pragma: no cover
            return AcmeResponseMalformed(detail="Could not parse inner JWS payload.")

        # 5. Check that the payload of the inner JWS is a well-formed keyChange object (as described above).
        account_url = inner_payload.get("account")
        old_key_data = inner_payload.get("oldKey")

        if not account_url:
            return AcmeResponseMalformed(detail="Inner payload missing 'account' field.")
        if not old_key_data:
            return AcmeResponseMalformed(detail="Inner payload missing 'oldKey' field.")

        # 6. Check that the "url" parameters of the inner and outer JWSs are the same.
        # -> Already done under point 2.

        # 7. Check that the "account" field of the keyChange object contains the URL for the account matching
        # the old key (i.e., the "kid" field in the outer JWS).
        if account_url != self.account.kid:
            return AcmeResponseMalformed(detail="'account' in inner JWS does not match requesting account.")

        # oldKey: The JWK representation of the old key.
        try:
            old_jwk: jose.jwk.JWK = jose.jwk.JWK.json_loads(json.dumps(old_key_data))
            assert isinstance(old_jwk, jose.jwk.JWK)
        except Exception:  # pragma: no cover  # noqa: BLE001
            return AcmeResponseMalformed(detail="Could not parse 'oldKey' from inner JWS.")

        # 8. Check that the "oldKey" field of the keyChange object is the same as the account key for the
        # account in question.
        # We compare PEM representations for reliability, and also check josepy equality as a secondary
        # measure (mirroring the revocation view pattern).
        try:
            old_pem = (
                old_jwk.key.public_bytes(
                    encoding=Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                .decode("utf-8")
                .strip()
            )
        except Exception:  # pragma: no cover  # noqa: BLE001
            return AcmeResponseMalformed(detail="Could not serialize 'oldKey'.")

        if old_pem != self.account.pem or old_jwk != self.jwk:
            return AcmeResponseMalformed(detail="'oldKey' does not match current account key.")

        # Derive PEM and thumbprint for the new key.
        try:
            new_pem = (
                new_jwk.key.public_bytes(
                    encoding=Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                .decode("utf-8")
                .strip()
            )
        except Exception:  # pragma: no cover  # noqa: BLE001
            return AcmeResponseMalformed(detail="Could not serialize new key.")

        new_thumbprint = jose.json_util.encode_b64jose(new_jwk.thumbprint())

        # RFC 8555, section 7.3.5:
        #
        #   If the server is unable to update the account key because the new key is already associated with
        #   another account, the server SHOULD return a response with status code 409 (Conflict) and provide
        #   the URL of that account in the Location header field of the response.
        try:
            conflicting_account: AcmeAccount = AcmeAccount.objects.get(ca=self.ca, thumbprint=new_thumbprint)
        except AcmeAccount.DoesNotExist:
            pass
        else:
            response = AcmeResponseConflict()
            response["Location"] = conflicting_account.kid
            return response

        # 5. Update the account with the new key.
        with transaction.atomic():
            self.account.pem = new_pem
            self.account.thumbprint = new_thumbprint
            self.account.save()

        return AcmeResponseAccount(self.request, self.account)
