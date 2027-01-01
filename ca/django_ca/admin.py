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

"""ModelAdmin classes for django-ca.

.. seealso:: https://docs.djangoproject.com/en/dev/ref/contrib/admin/
"""

import copy
import functools
import json
import logging
from collections.abc import Iterator
from datetime import UTC, date, datetime
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, ClassVar, Literal, TypeVar, Union, cast

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from django.contrib import admin
from django.contrib.admin.views.main import ChangeList
from django.contrib.messages import constants as messages
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.core.handlers.wsgi import WSGIRequest
from django.db import models
from django.forms import ModelForm
from django.forms.widgets import MediaDefiningClass
from django.http import (
    Http404,
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseRedirect,
    JsonResponse,
)
from django.template.loader import render_to_string
from django.template.response import TemplateResponse
from django.urls import path, reverse
from django.urls.resolvers import URLPattern
from django.utils import timezone
from django.utils.html import format_html
from django.utils.translation import gettext_lazy as _

from django_object_actions import DjangoObjectActions

from django_ca import constants
from django_ca.conf import model_settings
from django_ca.constants import END_ENTITY_CERTIFICATE_EXTENSION_KEYS, EXTENSION_KEY_OIDS, ReasonFlags
from django_ca.extensions import get_extension_name
from django_ca.extensions.utils import certificate_policies_is_simple, extension_as_admin_html
from django_ca.forms import (
    CertificateAuthorityForm,
    CreateCertificateForm,
    ResignCertificateForm,
    RevokeCertificateForm,
    X509CertMixinAdminForm,
)
from django_ca.models import (
    AcmeAccount,
    AcmeAuthorization,
    AcmeCertificate,
    AcmeChallenge,
    AcmeOrder,
    Certificate,
    CertificateAuthority,
    Watcher,
    X509CertMixin,
)
from django_ca.profiles import profiles
from django_ca.pydantic.extensions import ConfigurableExtensionModelList
from django_ca.pydantic.name import NameModel
from django_ca.querysets import CertificateQuerySet
from django_ca.signals import post_issue_cert
from django_ca.typehints import (
    ConfigurableExtensionDict,
    ConfigurableExtensionKey,
    CRLExtensionType,
    SignatureHashAlgorithmName,
    X509CertMixinTypeVar,
)
from django_ca.utils import SERIAL_RE, add_colons, format_name_rfc4514, name_for_display

if TYPE_CHECKING:
    from django.contrib.admin.filters import _ListFilterChoices

FormfieldOverrides = dict[type["models.Field[object, object]"], dict[str, object]]
log = logging.getLogger(__name__)

#: Tuple of extensions that can be set when creating a new certificate via the admin interface.
CERTIFICATE_EXTENSIONS: tuple[ConfigurableExtensionKey, ...] = tuple(
    sorted(
        [
            "authority_information_access",
            "certificate_policies",
            "crl_distribution_points",
            "extended_key_usage",
            "freshest_crl",
            "issuer_alternative_name",
            "key_usage",
            "ocsp_no_check",
            "subject_alternative_name",
            "tls_feature",
        ]
    )
)

if TYPE_CHECKING:
    AcmeAccountAdminBase = admin.ModelAdmin[AcmeAccount]
    AcmeAuthorizationAdminBase = admin.ModelAdmin[AcmeAuthorization]
    AcmeCertificateAdminBase = admin.ModelAdmin[AcmeCertificate]
    AcmeChallengeAdminBase = admin.ModelAdmin[AcmeChallenge]
    AcmeOrderAdminBase = admin.ModelAdmin[AcmeOrder]
    CertificateAdminBase = admin.ModelAdmin[Certificate]
    CertificateAuthorityAdminBase = admin.ModelAdmin[CertificateAuthority]
    ModelAdminBase = admin.ModelAdmin[models.Model]
    ModelAdminGenericBase = admin.ModelAdmin[X509CertMixinTypeVar]
    QuerySet = models.QuerySet[models.Model]
    WatcherAdminBase = admin.ModelAdmin[Watcher]
    MixinBase = ModelAdminBase
    CertificateModelForm = ModelForm[Certificate]

    from django_stubs_ext import StrOrPromise, StrPromise
else:
    AcmeAccountAdminBase = admin.ModelAdmin
    AcmeAuthorizationAdminBase = admin.ModelAdmin
    AcmeCertificateAdminBase = admin.ModelAdmin
    AcmeChallengeAdminBase = admin.ModelAdmin
    AcmeOrderAdminBase = admin.ModelAdmin
    CertificateAdminBase = admin.ModelAdmin
    CertificateAuthorityAdminBase = admin.ModelAdmin
    ModelAdminBase = admin.ModelAdmin
    ModelAdminGenericBase = admin.ModelAdmin
    QuerySet = models.QuerySet
    WatcherAdminBase = admin.ModelAdmin

    # NOTE: Cannot be ``object``: generic classes could not inherit from it, as Generic is always added as
    #       last base class.
    class MixinBase:
        """Base class for mixins."""

    CertificateModelForm = ModelForm

FieldSets = (
    list[tuple[Union[str, "StrPromise"] | None, dict[str, Any]]]
    | tuple[tuple[Union[str, "StrPromise"] | None, dict[str, Any]], ...]
)
QuerySetTypeVar = TypeVar("QuerySetTypeVar", bound=QuerySet)

EXTENSION_FIELDS = tuple(key for key in CERTIFICATE_EXTENSIONS if key != "subject_alternative_name")


@admin.register(Watcher)
class WatcherAdmin(WatcherAdminBase):
    """ModelAdmin for :py:class:`~django_ca.models.Watcher`."""


class CertificateMixin[X509CertMixinTypeVar: X509CertMixin](MixinBase, metaclass=MediaDefiningClass):
    """Mixin for CA/Certificate."""

    form = X509CertMixinAdminForm  # type: ignore[assignment]  # django-stubs false positive
    x509_fieldset_index: int
    model: type[X509CertMixinTypeVar]
    readonly_fields: ClassVar[tuple[str, ...]] = (
        "issuer_field",
        "not_after",
        "not_before",
        "pub_pem",
        "serial_field",
        "signature_hash_algorithm",
        "subject_field",
    )

    @admin.display(description=_("Public key"))
    def pub_pem(self, obj: X509CertMixinTypeVar) -> str:
        """Get the CSR in PEM form for display."""
        return obj.pub.pem

    def get_urls(self) -> list[URLPattern]:
        """Overridden to add urls for download/download_bundle views."""
        info = f"{self.model._meta.app_label}_{self.model._meta.model_name}"
        urls = [
            path(
                "<int:pk>/download/", self.admin_site.admin_view(self.download_view), name=f"{info}_download"
            ),
            path(
                "<int:pk>/download_bundle/",
                self.admin_site.admin_view(self.download_bundle_view),
                name=f"{info}_download_bundle",
            ),
        ]
        urls += super().get_urls()
        return urls

    def _download_response(self, request: HttpRequest, pk: int, bundle: bool = False) -> HttpResponse:
        if not request.user.is_staff or not self.has_change_permission(request):
            # NOTE: is_staff is already assured by ModelAdmin, but just to be sure
            raise PermissionDenied

        # get object in question
        try:
            obj = self.model._default_manager.get(pk=pk)
        except self.model.DoesNotExist as ex:
            raise Http404 from ex

        # get filetype
        filetype = request.GET.get("format", "PEM").lower().strip()

        if filetype == "pem":
            if bundle is True:
                data = obj.bundle_as_pem.encode("ascii")
            else:
                data = obj.pub.pem.encode("ascii")
        elif filetype == "der":
            if bundle is True:
                return HttpResponseBadRequest(_("DER/ASN.1 certificates cannot be downloaded as a bundle."))
            data = obj.pub.der
        else:
            return HttpResponseBadRequest()

        # get filename (NOTE: do not use the Common Name for the filename, some certs don't have one!)
        if bundle is True:
            filename = f"{obj.serial}_bundle.{filetype}"
        else:
            filename = f"{obj.serial}.{filetype}"

        response = HttpResponse(data, content_type="application/pkix-cert")
        response["Content-Disposition"] = f"attachment; filename={filename}"
        return response

    def download_view(self, request: HttpRequest, pk: int) -> HttpResponse:
        """A view that allows the user to download a certificate in PEM or DER/ASN1 format."""
        return self._download_response(request, pk)

    def download_bundle_view(self, request: HttpRequest, pk: int) -> HttpResponse:
        """A view that allows the user to download a certificate bundle in PEM format."""
        return self._download_response(request, pk, bundle=True)

    def has_delete_permission(self, request: HttpRequest, obj: models.Model | None = None) -> bool:
        # pylint: disable=unused-argument; Django standard
        return False

    @admin.display(description=_("Primary name"))
    def primary_name(self, obj: X509CertMixinTypeVar) -> "StrOrPromise":
        """Display the first Subject Alternative Name or the Common Name."""
        extensions = obj.extensions
        if san := extensions.get(ExtensionOID.SUBJECT_ALTERNATIVE_NAME):
            # NOTE: Do not format the general name here, as this should be obvious from the list display.
            return san.value[0].value  # type: ignore[no-any-return,index]
        if obj.cn:
            return obj.cn
        # COVERAGE NOTE: Should not happen, certs have either a subject or a Subject Alternative Name
        return _("<none>")  # pragma: no cover

    @admin.display(description=_("Issuer"))
    def issuer_field(self, obj: X509CertMixinTypeVar) -> str:
        """Display the issuer as list."""
        name = name_for_display(obj.issuer)
        return render_to_string("django_ca/admin/x509_name.html", context={"name": name})

    @admin.display(description=_("Signature hash algorithm"))
    def signature_hash_algorithm(
        self, obj: X509CertMixinTypeVar
    ) -> SignatureHashAlgorithmName | Literal["None"]:
        """Display the signature hash algorithm as string."""
        algorithm = obj.algorithm
        if algorithm is None:
            return "None"
        return constants.SIGNATURE_HASH_ALGORITHM_NAMES.get(type(algorithm), "None")

    @admin.display(description=_("Serial"), ordering="serial")
    def serial_field(self, obj: X509CertMixinTypeVar) -> str:
        """Display the serial (with colons added)."""
        return add_colons(obj.serial)

    @admin.display(description=_("Subject"))
    def subject_field(self, obj: X509CertMixinTypeVar) -> str:
        """Display the subject as list."""
        name = name_for_display(obj.subject)
        return render_to_string("django_ca/admin/x509_name.html", context={"name": name})

    def get_search_results(
        self, request: HttpRequest, queryset: QuerySet, search_term: str
    ) -> tuple[QuerySet, bool]:
        """Overridden to strip any colons from search terms (so you can search for serials with colons)."""
        # Replace ':' from any search term that looks like a serial
        search_term = " ".join(
            [
                t.replace(":", "").upper() if SERIAL_RE.match(t.upper().strip(":")) else t
                for t in search_term.split()
            ]
        )

        return super().get_search_results(request, queryset, search_term)

    ##################################
    # Properties for x509 extensions #
    ##################################

    def output_template(self, obj: X509CertMixinTypeVar, oid: x509.ObjectIdentifier) -> str:
        """Render extension for the given object."""
        ext = obj.extensions.get(oid)

        if ext is None:
            # SubjectAlternativeName is displayed unconditionally in the main section, so a certificate
            # without this extension will yield a KeyError in this case.
            return render_to_string(["django_ca/admin/extensions/missing.html"])

        return extension_as_admin_html(ext)

    def __getattr__(self, name: str) -> object:
        if name.startswith("oid_"):
            oid = x509.ObjectIdentifier(name[4:].replace("_", "."))
            func = functools.partial(self.output_template, oid=oid)
            func.short_description = get_extension_name(oid)  # type: ignore[attr-defined]  # django standard
            return func
        raise AttributeError(name)

    def get_oid_name(self, oid: x509.ObjectIdentifier) -> str:
        """Get a normalized name for the given OID."""
        return f"oid_{oid.dotted_string.replace('.', '_')}"

    # TYPE NOTE: django-stubs typehints obj as Optional[Model], but we can be more specific here
    def get_fieldsets(  # type: ignore[override]
        self, request: HttpRequest, obj: X509CertMixinTypeVar | None = None
    ) -> FieldSets:
        fieldsets = super().get_fieldsets(request, obj=obj)

        if obj is None:
            # TYPEHINT NOTE: django-stubs uses an internal TypeVar for type hinting, making it impossible to
            # correctly typehint this function.
            return fieldsets  # type: ignore[return-value]

        fieldsets = copy.deepcopy(fieldsets)
        for ext in obj.sorted_extensions:
            field = self.get_oid_name(ext.oid)
            fieldsets[self.x509_fieldset_index][1]["fields"] = (
                *fieldsets[self.x509_fieldset_index][1]["fields"],
                field,
            )
        return fieldsets  # type: ignore[return-value]  # see other return above

    def get_readonly_fields(  # type: ignore[override]
        self, request: HttpRequest, obj: X509CertMixinTypeVar | None = None
    ) -> list[str] | tuple[object, ...]:
        fields = list(super().get_readonly_fields(request, obj=obj))

        if obj is None:  # pragma: no cover
            # This is never True because CertificateAdmin (the only case where objects are added) doesn't call
            # the superclass in this case.
            return fields

        if not obj.revoked:
            # We can only change the date when the certificate was compromised if it's actually revoked.
            fields.append("compromised")

        extension_fields = [self.get_oid_name(oid) for oid in obj.extensions]
        return fields + extension_fields

    class Media:
        css: ClassVar[dict[str, tuple[str, ...]]] = {
            "all": ("django_ca/admin/css/base.css",),
        }


@admin.register(CertificateAuthority)
class CertificateAuthorityAdmin(CertificateMixin[CertificateAuthority], CertificateAuthorityAdminBase):
    """ModelAdmin for :py:class:`~django_ca.models.CertificateAuthority`."""

    formfield_overrides: ClassVar[FormfieldOverrides] = {models.URLField: {"assume_scheme": "https"}}
    fieldsets = (
        (
            None,
            {
                "fields": (
                    "name",
                    "enabled",
                    "subject_field",
                    "serial_field",
                    ("not_before", "not_after"),
                    "signature_hash_algorithm",
                    "parent",
                    "issuer_field",
                    "caa_identity",
                    "website",
                    "terms_of_service",
                ),
            },
        ),
        (
            _("ACME"),
            {
                "fields": ("acme_enabled", "acme_registration", "acme_profile", "acme_requires_contact"),
            },
        ),
        (_("API"), {"fields": ["api_enabled"]}),
        (
            _("Details"),
            {
                "description": _("Information to add to newly signed certificates."),
                "fields": (
                    "sign_authority_information_access",
                    "sign_certificate_policies",
                    "sign_crl_distribution_points",
                    "sign_issuer_alternative_name",
                ),
            },
        ),
        (
            _("OCSP responder configuration"),
            {"fields": ("ocsp_responder_key_validity", "ocsp_response_validity")},
        ),
        (
            _("Certificate"),
            {
                "fields": ("pub_pem",),
                # The "as-code" class is used so CSS can only match this section (and only in an
                # existing cert).
                "classes": ("as-code",),
            },
        ),
        (
            _("X509 extensions"),
            {
                "fields": (),  # dynamically added by add_fieldsets
            },
        ),
    )
    form = CertificateAuthorityForm  # type: ignore[assignment]
    list_display = ("enabled", "name", "serial_field")
    list_display_links = ("enabled", "name")
    readonly_fields = ("parent", *CertificateMixin.readonly_fields)
    search_fields = ("cn", "name", "serial")

    x509_fieldset_index = 4

    def has_add_permission(self, request: HttpRequest) -> bool:
        return False

    # TYPE NOTE: django-stubs typehints obj as Optional[Model], but we can be more specific here
    def get_fieldsets(  # type: ignore[override]
        self, request: HttpRequest, obj: CertificateAuthority | None = None
    ) -> FieldSets:
        """Collapse the "Revocation" section unless the certificate is revoked."""
        fieldsets = list(copy.deepcopy(super().get_fieldsets(request, obj=obj)))

        if obj is None:  # pragma: no cover  # we never add certificate authorities, so it's never None
            return fieldsets

        # Mark certificate policies as read-only if the configured extension is to complex for the widget.
        sign_certificate_policies = obj.sign_certificate_policies
        if sign_certificate_policies and not certificate_policies_is_simple(sign_certificate_policies.value):
            detail_fields = list(fieldsets[3][1]["fields"])
            sign_certificate_policies_index = detail_fields.index("sign_certificate_policies")
            detail_fields[sign_certificate_policies_index] = "sign_certificate_policies_readonly"
            fieldsets[3][1]["fields"] = tuple(detail_fields)

        if not model_settings.CA_ENABLE_ACME:
            fieldsets[1][1]["description"] = _("ACME support is currently disabled in the configuration.")
            fieldsets[1][1]["classes"] = ["collapse"]
        if not model_settings.CA_ENABLE_REST_API:
            fieldsets[2][1]["description"] = _("REST API support is currently disabled in the configuration.")
            fieldsets[2][1]["classes"] = ["collapse"]

        return fieldsets

    def get_readonly_fields(  # type: ignore[override]
        self, request: HttpRequest, obj: CertificateAuthority | None = None
    ) -> list[str] | tuple[object, ...]:
        fields = tuple(super().get_readonly_fields(request, obj=obj))
        if obj is None:  # pragma: no cover  # we never add certificate authorities, so it's never None
            return fields

        sign_certificate_policies = obj.sign_certificate_policies
        if sign_certificate_policies and not certificate_policies_is_simple(sign_certificate_policies.value):
            fields = (*fields, "sign_certificate_policies_readonly")

        if not model_settings.CA_ENABLE_ACME:
            fields += tuple(self.fieldsets[1][1]["fields"])
        if not model_settings.CA_ENABLE_REST_API:
            fields += tuple(self.fieldsets[2][1]["fields"])

        return fields

    def sign_certificate_policies_readonly(self, obj: CertificateAuthority) -> str:
        """Display the sign_certificate_policies_readonly as read-only field."""
        # COVERAGE NOTE: This function is only called for complex certificate policy extensions, hence it is
        # never None here.
        if obj.sign_certificate_policies is None:  # pragma: no cover
            return ""
        return extension_as_admin_html(
            obj.sign_certificate_policies,
            extra_context={
                "warning": _("This extension is to complex to be modified in the admin interface.")
            },
        )

    class Media:
        css: ClassVar[dict[str, tuple[str, ...]]] = {
            "all": (
                "django_ca/admin/css/base.css",
                "django_ca/admin/css/certificateauthorityadmin.css",
            ),
        }


class DefaultListFilter(admin.SimpleListFilter):  # pylint: disable=abstract-method; lookup is not overwritten
    """Baseclass filter that lets you set the default filter.

    Inspired by https://stackoverflow.com/a/16556771.
    """

    parameter_name: str

    def choices(self, changelist: ChangeList) -> Iterator["_ListFilterChoices"]:
        for lookup, title in self.lookup_choices:
            yield {
                "selected": self.value() == lookup,
                "query_string": changelist.get_query_string(
                    {
                        self.parameter_name: lookup,
                    },
                    [],
                ),
                "display": title,
            }


class StatusListFilter(DefaultListFilter):
    """Filter for status."""

    title = _("Status")
    parameter_name = "status"

    # TODO: We should check if we can use "" for the first lookup for more type safety
    def lookups(  # type: ignore[override]  # we are more specific here
        self, request: HttpRequest, model_admin: ModelAdminBase
    ) -> list[tuple[str | None, "StrPromise"]]:
        return [
            (None, _("Valid")),
            ("expired", _("Expired")),
            ("revoked", _("Revoked")),
            ("all", _("All")),
        ]

    # TYPE NOTE: django-stubs defines queryset as QuerySet[Any], but we can be more specific here
    def queryset(  # type: ignore[override]
        self, request: HttpRequest, queryset: CertificateQuerySet
    ) -> CertificateQuerySet:
        if self.value() is None:
            return queryset.current().not_revoked()
        if self.value() == "expired":
            return queryset.expired().not_revoked()
        if self.value() == "revoked":
            return queryset.revoked()
        return queryset


class AutoGeneratedFilter(DefaultListFilter):
    """Filter for certificates that were automatically generated."""

    title = _("autogeneration")
    parameter_name = "auto"

    # TODO: We should check if we can use "" for the first lookup for more type safety
    def lookups(  # type: ignore[override]  # we are more specific here
        self, request: HttpRequest, model_admin: ModelAdminBase
    ) -> list[tuple[str | None, "StrPromise"]]:
        return [
            (None, _("No")),
            ("auto", _("Yes")),
            ("all", _("All")),
        ]

    # TYPE NOTE: django-stubs defines queryset as QuerySet[Any], but we can be more specific here
    def queryset(  # type: ignore[override]
        self, request: HttpRequest, queryset: CertificateQuerySet
    ) -> CertificateQuerySet:
        if self.value() == "auto":
            return Certificate.objects.filter(autogenerated=True)
        if self.value() is None:
            return Certificate.objects.filter(autogenerated=False)
        return queryset


@admin.register(Certificate)
class CertificateAdmin(DjangoObjectActions, CertificateMixin[Certificate], CertificateAdminBase):
    """ModelAdmin for :py:class:`~django_ca.models.Certificate`."""

    actions = ("revoke",)
    change_actions = ("revoke_change", "resign")
    add_form_template = "admin/django_ca/certificate/add_form.html"
    change_form_template = "admin/django_ca/certificate/change_form.html"
    list_display = ("primary_name", "profile", "serial_field", "status", "not_after_date")
    list_filter = ("profile", AutoGeneratedFilter, StatusListFilter, "ca")
    readonly_fields = (
        "csr_pem",
        "revoked",
        "revoked_date",
        "revoked_reason",
        "ca",
        "profile",
        "oid_2_5_29_17",  # SubjectAlternativeName
        *CertificateMixin.readonly_fields,
    )
    search_fields = ("cn", "serial")

    fieldsets = (
        (
            None,
            {
                "fields": (
                    "subject_field",
                    "oid_2_5_29_17",  # SubjectAlternativeName
                    "serial_field",
                    ("not_before", "not_after"),
                    "signature_hash_algorithm",
                    "ca",
                    "issuer_field",
                    "autogenerated",
                    "watchers",
                    "profile",
                ),
            },
        ),
        (
            _("X.509 Extensions"),
            {
                "fields": (),
                "classes": ("collapse",),
            },
        ),
        (
            _("Revocation"),
            {
                "fields": (
                    ("revoked", "revoked_reason"),
                    ("revoked_date", "compromised"),
                ),
            },
        ),
        (
            _("Certificate"),
            {
                "fields": ("pub_pem", "csr_pem"),
                # The "as-code" class is used so CSS can only match this section (and only in an
                # existing cert).
                "classes": ("collapse", "as-code"),
            },
        ),
    )
    add_fieldsets: FieldSets = (
        (
            None,
            {
                "fields": (
                    "csr",
                    ("ca", "password"),
                    "profile",
                    "subject",
                    "subject_alternative_name",
                    "algorithm",
                    ("not_after", "autogenerated"),
                    "watchers",
                ),
            },
        ),
        (_("X.509 Extensions"), {"fields": EXTENSION_FIELDS, "classes": ("collapse", "x509-extensions")}),
    )

    # same as add_fieldsets but without the csr
    resign_fieldsets: FieldSets = (
        (
            None,
            {
                "fields": [
                    ("ca", "password"),
                    "profile",
                    "subject",
                    "subject_alternative_name",
                    "algorithm",
                    "not_after",
                    "watchers",
                ],
            },
        ),
        (_("X.509 Extensions"), {"fields": EXTENSION_FIELDS}),
    )
    x509_fieldset_index = 1

    def get_ca_details(self) -> dict[int, dict[str, object]]:
        """Get CA details for the embedded JSON data."""
        data: dict[int, dict[str, object]] = {}
        for ca in CertificateAuthority.objects.usable():
            if ca.is_usable() is False:
                continue

            extensions = ConfigurableExtensionModelList.validate_python(
                ca.extensions_for_certificate.values()
            )

            hash_algorithm_name: str | None = None
            if (ca_algorithm := ca.default_signing_algorithm) is not None:
                hash_algorithm_name = constants.SIGNATURE_HASH_ALGORITHM_NAMES[type(ca_algorithm)]

            data[ca.pk] = {
                "signature_hash_algorithm": hash_algorithm_name,
                "extensions": {ext.type: ext.model_dump(mode="json") for ext in extensions},
                "name": ca.name,
            }
        return data

    def has_add_permission(self, request: HttpRequest) -> bool:
        if not super().has_add_permission(request):
            return False

        # Only grant add permissions if there is at least one usable CA
        for ca in CertificateAuthority.objects.usable():
            if ca.is_usable():
                return True
        return False

    @admin.display(description=_("CSR"))
    def csr_pem(self, obj: Certificate) -> str:
        """Get the CSR in PEM form for display."""
        return obj.csr.pem

    # TYPE NOTE: django-stubs typehints obj as Optional[Model], but we can be more specific here
    def get_form(  # type: ignore[override]
        self,
        request: HttpRequest,
        obj: Certificate | None = None,
        change: bool = False,
        **kwargs: object,
    ) -> type[CertificateModelForm]:
        """Override to get specialized forms for signing/resigning certs."""
        if hasattr(request, "_resign_obj"):
            # The form needs the CSR of the original certificate for validation.
            resign_obj: Certificate = request._resign_obj  # pylint: disable=protected-access
            return type(
                "ResignCertificateForm",
                (ResignCertificateForm,),
                {"original_csr": resign_obj.csr.loaded, "__module__": ResignCertificateForm.__module__},
            )
        if obj is None:
            return CreateCertificateForm

        # TYPE NOTE: django-stubs does not seem to add typehints for this function
        return cast(type[CertificateModelForm], super().get_form(request, obj=obj, change=change, **kwargs))

    def get_changeform_initial_data(self, request: HttpRequest) -> dict[str, Any]:
        """Get initial data based on default profile.

        When resigning a certificate, get initial data from the certificate.
        """
        data: dict[str, Any] = super().get_changeform_initial_data(request)

        hash_algorithm_name = ""

        if hasattr(request, "_resign_obj"):
            # resign the cert, so we add initial data from the original cert

            resign_obj: Certificate = request._resign_obj  # pylint: disable=protected-access

            if resign_obj.algorithm is not None:
                hash_algorithm_name = constants.SIGNATURE_HASH_ALGORITHM_NAMES[type(resign_obj.algorithm)]

            if resign_obj.profile:
                profile_name = resign_obj.profile
            else:
                profile_name = model_settings.CA_DEFAULT_PROFILE

            data = {
                "ca": resign_obj.ca,
                "profile": profile_name,
                "subject": resign_obj.subject,
                "watchers": resign_obj.watchers.all(),
            }

            # Add values from editable extensions
            extensions = resign_obj.extensions
            for key in CERTIFICATE_EXTENSIONS:
                data[key] = extensions.get(EXTENSION_KEY_OIDS[key])
        else:
            # Form for a completely new certificate

            ca = None
            try:
                ca = CertificateAuthority.objects.default()
            except ImproperlyConfigured as ex:
                log.error(ex)

            # If the default CA is not usable, use the first one that we can use instead.
            if ca is None or ca.is_usable() is False:
                for usable_ca in CertificateAuthority.objects.usable().preferred_order():
                    if usable_ca.is_usable():
                        ca = usable_ca

            # NOTE: This should not happen because if no CA is usable from the admin interface, the "add"
            # button would not even show up.
            if ca is None:  # pragma: no cover
                raise ImproperlyConfigured("Cannot determine default CA.")

            profile = profiles[model_settings.CA_DEFAULT_PROFILE]
            data["ca"] = ca
            data["subject"] = profile.subject

            if (ca_algorithm := ca.default_signing_algorithm) is not None:
                hash_algorithm_name = constants.SIGNATURE_HASH_ALGORITHM_NAMES[type(ca_algorithm)]

            data.update(
                {
                    END_ENTITY_CERTIFICATE_EXTENSION_KEYS[oid]: ext
                    for oid, ext in ca.extensions_for_certificate.items()
                }
            )

            for key in CERTIFICATE_EXTENSIONS:
                ext = profile.extensions.get(key)
                if ext is not None:
                    data[key] = ext.cryptography

        data["algorithm"] = hash_algorithm_name

        return data

    def add_view(
        self,
        request: HttpRequest,
        form_url: str = "",
        extra_context: dict[str, object] | None = None,
    ) -> HttpResponse:
        extra_context = extra_context or {}
        extra_context["csr_details_url"] = reverse(f"admin:{self.csr_details_view_name}")
        extra_context["name_to_rfc4514_url"] = reverse(f"admin:{self.name_to_rfc4514_view_name}")
        extra_context["profiles"] = {profile.name: profile.model_dump(mode="json") for profile in profiles}
        extra_context["cas"] = self.get_ca_details()

        extra_context["oid_names"] = {
            oid.dotted_string: name for oid, name in constants.NAME_OID_DISPLAY_NAMES.items()
        }

        return super().add_view(
            request,
            form_url=form_url,
            extra_context=extra_context,
        )

    @property
    def csr_details_view_name(self) -> str:
        """URL for the CSR details view."""
        return f"{self.model._meta.app_label}_{self.model._meta.verbose_name}_csr_details"

    def csr_details_view(self, request: HttpRequest) -> JsonResponse:
        """Returns details of a CSR request."""
        if not request.user.is_staff or not self.has_change_permission(request):
            # NOTE: is_staff is already assured by ModelAdmin, but just to be sure
            raise PermissionDenied

        try:
            raw_csr = json.loads(request.body)["csr"]
            csr = x509.load_pem_x509_csr(raw_csr.encode("ascii"))
        except Exception:  # noqa: BLE001  # docs don't list possible exceptions
            return JsonResponse({"message": "Cannot parse CSR."}, status=HTTPStatus.BAD_REQUEST)

        subject = NameModel.model_validate(csr.subject).model_dump(mode="json")
        return JsonResponse({"subject": subject})

    @property
    def name_to_rfc4514_view_name(self) -> str:
        """View name of ``name_to_rfc4514_view``."""
        return f"{self.model._meta.app_label}_{self.model._meta.verbose_name}_name_to_rfc4514"

    def name_to_rfc4514_view(self, request: HttpRequest) -> JsonResponse:
        """API that accepts a serialized x509.Name and converts it to an RFC 4514 string.

        This endpoint is called when updating the `relative_name` of a CRL Distribution Points extension.
        """
        if not request.user.is_staff or not self.has_change_permission(request):
            # NOTE: is_staff is already assured by ModelAdmin, but just to be sure
            raise PermissionDenied

        name_model = NameModel.model_validate_json(request.body, strict=True)
        return JsonResponse({"name": format_name_rfc4514(name_model.cryptography)})

    def get_urls(self) -> list[URLPattern]:
        # Remove the delete action from the URLs
        # Remove the delete action from the URLs
        urls = super().get_urls()

        # add csr-details and profiles
        urls.insert(
            0,
            path(
                "ajax/csr-details",
                self.admin_site.admin_view(self.csr_details_view),
                name=self.csr_details_view_name,
            ),
        )
        urls.insert(
            0,
            path(
                "ajax/name-to-rfc4514",
                self.admin_site.admin_view(self.name_to_rfc4514_view),
                name=self.name_to_rfc4514_view_name,
            ),
        )

        return urls

    def resign(self, request: HttpRequest, obj: Certificate) -> HttpResponse:
        """View for resigning an existing certificate."""
        if not self.has_view_permission(request, obj) or not self.has_add_permission(request):
            # NOTE: is_staff/is_active is checked by self.admin_site.admin_view()
            raise PermissionDenied

        if not obj.csr:
            self.message_user(
                request, _("Certificate has no CSR (most likely because it was imported)."), messages.ERROR
            )
            return HttpResponseRedirect(obj.admin_change_url)

        # TYPE/PYLINT NOTE: _resign_obj is used by django-ca
        request._resign_obj = obj  # type: ignore[attr-defined] # pylint: disable=protected-access
        context = {
            "title": _("Resign %s for %s") % (obj._meta.verbose_name, obj),
            "original_obj": obj,
            "object_action": _("Resign"),
            "profiles": {profile.name: profile.model_dump(mode="json") for profile in profiles},
            "oid_names": {oid.dotted_string: name for oid, name in constants.NAME_OID_DISPLAY_NAMES.items()},
            "django_ca_action": "resign",
        }

        return self.changeform_view(request, extra_context=context)

    resign.short_description = _("Resign this certificate.")  # type: ignore[attr-defined] # django standard

    def revoke_change(self, request: WSGIRequest, obj: Certificate) -> HttpResponse:
        """View for the revoke action."""
        if not self.has_change_permission(request, obj):
            # NOTE: is_staff/is_active is checked by self.admin_site.admin_view()
            raise PermissionDenied

        if obj.revoked:
            self.message_user(request, _("Certificate is already revoked."), level=messages.ERROR)
            return HttpResponseRedirect(obj.admin_change_url)

        if request.method == "POST":
            form = RevokeCertificateForm(request.POST, instance=obj)
            if form.is_valid():
                reason = form.cleaned_data["revoked_reason"]
                if reason:
                    reason = ReasonFlags[reason]
                else:
                    reason = ReasonFlags.unspecified
                obj.revoke(reason=reason, compromised=form.cleaned_data["compromised"] or None)
                return HttpResponseRedirect(obj.admin_change_url)
        else:
            form = RevokeCertificateForm(instance=obj)

        context = dict(self.admin_site.each_context(request), form=form, object=obj, opts=obj._meta)
        return TemplateResponse(request, "admin/django_ca/certificate/revoke_form.html", context)

    revoke_change.label = _("Revoke")  # type: ignore[attr-defined] # django standard
    revoke_change.short_description = _("Revoke this certificate")  # type: ignore[attr-defined]

    @admin.action(description=_("Revoke selected certificates"), permissions=("change",))
    def revoke(self, request: HttpRequest, queryset: CertificateQuerySet) -> None:
        """Implement the revoke() action."""
        for cert in queryset:
            cert.revoke()

    def get_change_actions(self, request: HttpRequest, object_id: int, form_url: str) -> list[str]:
        actions = list(super().get_change_actions(request, object_id, form_url))
        try:
            obj = self.model.objects.get(pk=object_id)
        except self.model.DoesNotExist:
            return []

        if obj.revoked:
            actions.remove("revoke_change")
        return actions

    # TYPE NOTE: django-stubs typehints obj as Optional[Model], but we can be more specific here
    def get_fieldsets(  # type: ignore[override]
        self, request: HttpRequest, obj: Certificate | None = None
    ) -> FieldSets:
        """Collapse the "Revocation" section unless the certificate is revoked."""
        fieldsets = super().get_fieldsets(request, obj=obj)

        san_field_name = "oid_2_5_29_17"
        if san_field_name in fieldsets[self.x509_fieldset_index][1]["fields"]:
            fieldsets[self.x509_fieldset_index][1]["fields"] = tuple(
                f for f in fieldsets[self.x509_fieldset_index][1]["fields"] if f != san_field_name
            )

        if hasattr(request, "_resign_obj"):
            fieldsets = copy.deepcopy(self.resign_fieldsets)
            fieldsets[1][1]["description"] = render_to_string(["django_ca/admin/extensions-help.html"])
            return fieldsets
        if obj is None:
            fieldsets = copy.deepcopy(self.add_fieldsets)
            fieldsets[1][1]["description"] = render_to_string(["django_ca/admin/extensions-help.html"])
            return fieldsets

        if obj.revoked is False:
            fieldsets[2][1]["classes"] = [
                "collapse",
            ]
        return fieldsets

    def get_readonly_fields(  # type: ignore[override]
        self, request: HttpRequest, obj: Certificate | None = None
    ) -> list[str] | tuple[object, ...]:
        if obj is None:
            return []
        return super().get_readonly_fields(request, obj=obj)

    @admin.display(description=_("Status"))
    def status(self, obj: Certificate) -> "StrPromise":
        """Get a string for the status of a certificate."""
        if obj.revoked:
            return _("Revoked")
        if obj.not_after < timezone.now():
            return _("Expired")
        return _("Valid")

    @admin.display(description=_("Not after"), ordering="not_after")
    def not_after_date(self, obj: Certificate) -> date:
        """Get the date (without time) when a cert expires."""
        return obj.not_after.date()

    # TYPE NOTE: django-stubs typehints obj as Model, but we can be more specific here
    def save_model(  # type: ignore[override]
        self,
        request: HttpRequest,
        obj: Certificate,
        form: ResignCertificateForm | CreateCertificateForm,
        change: bool,
    ) -> None:
        data = form.cleaned_data

        # If this is a new certificate, initialize it.
        if change is False:
            profile = profiles[data["profile"]]

            if hasattr(request, "_resign_obj"):
                orig_cert: Certificate = request._resign_obj  # pylint: disable=protected-access
                obj.csr = csr = orig_cert.csr.loaded
            else:
                # Note: ``obj.csr`` is set by model form already
                csr = data["csr"]

            # NOTE: Use replace() and not astimzeone(), as we want to expire at midnight in UTC time.
            #   astimezone() will assume that the naive datetime object is in the system local time and
            #   convert it to what the system would consider midnight in its local time.
            not_after = datetime.combine(data["not_after"], datetime.min.time()).replace(tzinfo=UTC)

            # Set Subject Alternative Name from form
            extensions: ConfigurableExtensionDict = {}

            # Update extensions handled through the form
            for key in CERTIFICATE_EXTENSIONS:
                if data[key] is not None:
                    extensions[EXTENSION_KEY_OIDS[key]] = data[key]

            # Update extensions from the profile that cannot (yet) be changed in the web interface
            for ext_model in profile.extensions.values():
                # If the extension is set to None by the profile, we do not add or modify it
                # (A none value means that the extension is unset if the profile is selected by the user)
                if ext_model is None:
                    continue

                extension = ext_model.cryptography
                oid = extension.oid

                # We currently only support the first distribution point, append others from profile
                if (
                    oid in (ExtensionOID.CRL_DISTRIBUTION_POINTS, ExtensionOID.FRESHEST_CRL)
                    and oid in extensions
                ):
                    profile_ext = cast(CRLExtensionType, extension.value)

                    if len(profile_ext) > 1:  # pragma: no branch  # false positive
                        form_ext = cast(x509.Extension[CRLExtensionType], extensions[oid])
                        distribution_points = form_ext.value.__class__(list(form_ext.value) + profile_ext[1:])
                        # TYPEHINT NOTE: list has Extension[A] | Extension[B], but value has Extension[A | B].
                        extension = x509.Extension(  # type: ignore[assignment]
                            oid=oid, critical=form_ext.critical, value=distribution_points
                        )

                        # TYPEHINT NOTE: list has Extension[A] | Extension[B], but value has Extension[A | B].
                        extensions[oid] = extension

                    continue

                if ext_model.type in CERTIFICATE_EXTENSIONS:  # already handled in form
                    continue

                # Add any extension from the profile currently not changeable in the web interface
                extensions[oid] = extension  # pragma: no cover  # all extensions should be handled above!

            ca: CertificateAuthority = data["ca"]
            certificate = ca.sign(
                data["key_backend_options"],
                csr,
                subject=data["subject"],
                algorithm=data["algorithm"],
                not_after=not_after,
                extensions=list(extensions.values()),
            )

            obj.profile = profile.name
            obj.update_certificate(certificate)
            obj.save()
            post_issue_cert.send(sender=self.model, cert=obj)
        else:
            obj.save()

    class Media:
        css: ClassVar[dict[str, tuple[str, ...]]] = {
            "all": (
                "django_ca/admin/css/base.css",
                "django_ca/admin/css/certificateadmin.css",
            ),
        }
        js = (
            "admin/js/jquery.init.js",
            "django_ca/admin/js/utils.js",
            "django_ca/admin/js/sign.js",
        )


if model_settings.CA_ENABLE_ACME:  # pragma: no branch

    class ExpiredListFilter(DefaultListFilter):
        """Filter for expired ACME orders."""

        title = _("Expired")
        parameter_name = "expired"

        def lookups(
            self, request: HttpRequest, model_admin: ModelAdminBase
        ) -> list[tuple[str, "StrPromise"]]:
            return [
                ("0", _("No")),
                ("1", _("Yes")),
            ]

        def queryset(self, request: HttpRequest, queryset: QuerySetTypeVar) -> QuerySetTypeVar:
            now = timezone.now()

            if self.value() == "0":
                return queryset.filter(expires__gt=now)
            if self.value() == "1":
                return queryset.filter(expires__lt=now)
            return queryset

    @admin.register(AcmeAccount)
    class AcmeAccountAdmin(AcmeAccountAdminBase):
        """ModelAdmin class for :py:class:`~django_ca.models.AcmeAccount`."""

        formfield_overrides: ClassVar[FormfieldOverrides] = {models.URLField: {"assume_scheme": "https"}}
        list_display = ("first_contact", "ca", "slug", "status", "created", "terms_of_service_agreed")
        list_filter = ("ca", "status", "terms_of_service_agreed")
        readonly_fields = ("pem", "created")
        search_fields = ("contact",)

        @admin.display(description=_("Contact"), ordering="contact")
        def first_contact(self, obj: AcmeAccount) -> str:
            """Return the first contact address."""
            return str(obj)

        def has_add_permission(self, request: HttpRequest) -> bool:
            return False

    @admin.register(AcmeOrder)
    class AcmeOrderAdmin(AcmeOrderAdminBase):
        """ModelAdmin class for :py:class:`~django_ca.models.AcmeOrder`."""

        list_display = (
            "slug",
            "ca",
            "status",
            "account_link",
            "expires",
        )
        list_filter = ("status", ExpiredListFilter)
        list_select_related = ("account",)
        search_fields = ("account__contact", "slug")

        @admin.display(description=_("CA"), ordering="account__ca")
        def ca(self, obj: AcmeOrder) -> str:
            """Property to get a link to the CA."""
            return format_html('<a href="{}">{}</a>', obj.account.ca.admin_change_url, obj.account.ca)

        @admin.display(description=_("Account"), ordering="account__contact")
        def account_link(self, obj: AcmeOrder) -> str:
            """Property to get a link to the ACME account."""
            return format_html('<a href="{}">{}</a>', obj.account.admin_change_url, obj.account)

        def has_add_permission(self, request: HttpRequest) -> bool:
            return False

    @admin.register(AcmeAuthorization)
    class AcmeAuthorizationAdmin(AcmeAuthorizationAdminBase):
        """ModelAdmin class for :py:class:`~django_ca.models.AcmeAuthorization`."""

        list_display = ("slug", "value", "status", "ca", "account", "order_display")
        list_filter = ("status", "order__account__ca")
        list_select_related = ("order__account__ca",)
        search_fields = ("value", "slug", "order__account__contact")

        @admin.display(description=_("Account"), ordering="order__account__contact")
        def account(self, obj: AcmeAuthorization) -> str:
            """Property to get a link to the ACME account."""
            return format_html('<a href="{}">{}</a>', obj.order.account.admin_change_url, obj.order.account)

        @admin.display(description=_("CA"), ordering="account__ca")
        def ca(self, obj: AcmeAuthorization) -> str:
            """Property to get a link to the CA."""
            return format_html(
                '<a href="{}">{}</a>', obj.order.account.ca.admin_change_url, obj.order.account.ca
            )

        @admin.display(description=_("Order"), ordering="order__slug")
        def order_display(self, obj: AcmeAuthorization) -> str:
            """Property to get a link to the ACME order."""
            return format_html('<a href="{}">{}</a>', obj.order.admin_change_url, obj.order.slug)

        def has_add_permission(self, request: HttpRequest) -> bool:
            return False

    @admin.register(AcmeChallenge)
    class AcmeChallengeAdmin(AcmeChallengeAdminBase):
        """ModelAdmin class for :py:class:`~django_ca.models.AcmeChallenge`."""

        list_display = ("slug", "auth", "type", "status", "validated")
        list_filter = ("type", "status", "auth__order")

        def has_add_permission(self, request: HttpRequest) -> bool:
            return False

    @admin.register(AcmeCertificate)
    class AcmeCertificateAdmin(AcmeCertificateAdminBase):
        """ModelAdmin class for :py:class:`~django_ca.models.AcmeCertificate`."""

        list_display = ("slug", "status", "cert", "ca", "account", "order_link")
        list_filter = ("order__status", "order__account__ca")
        list_select_related = ("order__account__ca",)

        @admin.display(description=_("Account"), ordering="order__account__contact")
        def account(self, obj: AcmeCertificate) -> str:
            """Property to get a link to the ACME account."""
            return format_html('<a href="{}">{}</a>', obj.order.account.admin_change_url, obj.order.account)

        @admin.display(description=_("CA"), ordering="order__account__ca")
        def ca(self, obj: AcmeCertificate) -> str:
            """Property to get a link to the CA."""
            return format_html(
                '<a href="{}">{}</a>', obj.order.account.ca.admin_change_url, obj.order.account.ca
            )

        @admin.display(description=_("Order"), ordering="order")
        def order_link(self, obj: AcmeCertificate) -> str:
            """Property to get a link to the oder."""
            return format_html('<a href="{}">{}</a>', obj.order.admin_change_url, obj.order.slug)

        @admin.display(description=_("Status"), ordering="order__status")
        def status(self, obj: AcmeCertificate) -> str:
            """Property to get the order status."""
            return obj.order.status

        def has_add_permission(self, request: HttpRequest) -> bool:
            return False
