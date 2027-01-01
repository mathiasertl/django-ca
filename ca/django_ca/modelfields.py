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

"""django-ca model fields.

.. seealso:: https://docs.djangoproject.com/en/dev/howto/custom-model-fields/
"""

import abc
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, ClassVar, cast

from pydantic import ValidationError as PydanticValidationError

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from django import forms
from django.core.exceptions import ValidationError
from django.db import models
from django.db.backends.base.base import BaseDatabaseWrapper
from django.db.models.expressions import Expression
from django.utils.translation import gettext_lazy as _

from django_ca import constants, fields
from django_ca.pydantic.extensions import (
    AuthorityInformationAccessModel,
    CertificatePoliciesModel,
    CRLDistributionPointsModel,
    ExtensionModel,
    IssuerAlternativeNameModel,
)
from django_ca.typehints import (
    JSON,
    SerializedNoticeReference,
    SerializedPolicyInformation,
    SerializedPydanticExtension,
    SerializedUserNotice,
)

DecodableCertificate = str | bytes | x509.Certificate
DecodableCertificateSigningRequest = str | bytes | x509.CertificateSigningRequest
# TYPE NOTE: WrapperTypeVar (see below) is bound to LazyField[Any, Any], as a bound cannot use other type
#   variables ("LazyField[DecodableTypeVar, ...]").
#   If we list concrete subclasses instead, typing functions that take DecodableTypeVar and return a
#   WrapperTypeVar instance becomes difficult, as mypy has no way of knowing that DecodableTypeVar argument
#   matches the type in required by the constructor of WrapperTypeVar.

# django-stubs models.Field subclasses generic, so we need  a different base when type checking.
if TYPE_CHECKING:
    GenericModelField = models.fields.Field[Any, Any]

    class LazyBinaryFieldBase[
        DecodableTypeVar: (DecodableCertificate, DecodableCertificateSigningRequest),
        WrapperTypeVar: "LazyField[Any, Any]",
    ](
        models.BinaryField[DecodableTypeVar | WrapperTypeVar, WrapperTypeVar],
    ):
        """Base class for binary fields with generics for type checking."""

else:
    GenericModelField = models.fields.Field

    class LazyBinaryFieldBase[
        DecodableTypeVar: (DecodableCertificate, DecodableCertificateSigningRequest),
        WrapperTypeVar: "LazyField[Any, Any]",
    ](models.BinaryField):
        """Generic class for binary fields at runtime."""


class LazyField[
    LoadedTypeVar: (x509.CertificateSigningRequest, x509.Certificate),
    DecodableTypeVar: (DecodableCertificate, DecodableCertificateSigningRequest),
](metaclass=abc.ABCMeta):
    """Abstract base class for lazy field values.

    Subclasses of this class can be used by *binary* fields to load a cryptography value when first accessed.
    """

    _bytes: bytes
    _loaded: LoadedTypeVar | None = None
    _pem_token: ClassVar[bytes]
    _type: type[LoadedTypeVar]

    def __init__(self, value: DecodableTypeVar) -> None:
        """Constructor must accept a decodable type var."""
        if isinstance(value, bytes):  # SQLite passes bytes
            if value.startswith(self._pem_token):
                self._loaded = self.load_pem(value)
                value = self._loaded.public_bytes(Encoding.DER)

            self._bytes = value
        elif isinstance(value, bytearray):
            self._bytes = bytes(value)
        elif isinstance(value, memoryview):  # PostgreSQL driver passes memoryview
            self._bytes = value.tobytes()
        elif isinstance(value, str):
            self._loaded = self.load_pem(value.encode())
            self._bytes = self._loaded.public_bytes(Encoding.DER)
        elif isinstance(value, self._type):
            self._loaded = value
            self._bytes = self._loaded.public_bytes(Encoding.DER)
        else:
            raise ValueError(f"{value}: Could not parse {self._type.__name__}")

    def __eq__(self, other: object) -> bool:
        return isinstance(other, self.__class__) and self._bytes == other._bytes

    def __hash__(self) -> int:  # pragma: no cover
        return hash(self._bytes)

    def __repr__(self) -> str:
        name = self.__class__.__name__
        value = self.loaded.subject.rfc4514_string()
        return f"<{name}: {value}>"

    @abc.abstractmethod
    def load_pem(self, value: bytes) -> LoadedTypeVar:
        """Return the loaded value from the given bytes."""

    @property
    @abc.abstractmethod
    def loaded(self) -> LoadedTypeVar:
        """The stored value parsed into a cryptography object."""

    @property
    def der(self) -> bytes:
        """The handled object in its raw DER representation."""
        return self._bytes

    @property
    def pem(self) -> str:
        """The handled object as str-encoded PEM."""
        return self.loaded.public_bytes(Encoding.PEM).decode()


class LazyCertificateSigningRequest(
    LazyField[x509.CertificateSigningRequest, DecodableCertificateSigningRequest]
):
    """A lazy field for a :py:class:`~cg:cryptography.x509.CertificateSigningRequest."""

    _pem_token = b"-----BEGIN CERTIFICATE REQUEST-----"
    _type = x509.CertificateSigningRequest

    def load_pem(self, value: bytes) -> x509.CertificateSigningRequest:
        return x509.load_pem_x509_csr(value)

    @property
    def loaded(self) -> x509.CertificateSigningRequest:
        """The CSR as :py:class:`cg:cryptography.x509.CertificateSigningRequest`."""
        if self._loaded is None:
            self._loaded = x509.load_der_x509_csr(self._bytes)
        return self._loaded


class LazyCertificate(LazyField[x509.Certificate, DecodableCertificate]):
    """A lazy field for a :py:class:`~cg:cryptography.x509.Certificate."""

    _pem_token = b"-----BEGIN CERTIFICATE-----"
    _type = x509.Certificate

    def load_pem(self, value: bytes) -> x509.Certificate:
        return x509.load_pem_x509_certificate(value)

    @property
    def loaded(self) -> x509.Certificate:
        """The certificate as :py:class:`cg:cryptography.x509.Certificate`."""
        if self._loaded is None:
            self._loaded = x509.load_der_x509_certificate(self._bytes)
        return self._loaded


class LazyBinaryField[
    DecodableTypeVar: (DecodableCertificate, DecodableCertificateSigningRequest),
    WrapperTypeVar: "LazyField[Any, Any]",
](LazyBinaryFieldBase[DecodableTypeVar, WrapperTypeVar]):
    """Base class for binary fields that parse the value when first used."""

    formfield_class: type[forms.Field]
    wrapper: type[WrapperTypeVar]

    def __init__(self, *args: object, **kwargs: object) -> None:
        kwargs.setdefault("editable", True)
        # TYPEHINT NOTE: args/kwargs is hinted to object, django-stubs knows more specific types for arguments
        super().__init__(*args, **kwargs)  # type: ignore[call-overload]

    def deconstruct(self) -> tuple[str, str, Sequence[str], dict[str, str]]:
        """Used in migrations."""
        name, path, args, kwargs = super().deconstruct()

        # COVERAGE NOTE: parent field sets this to False, so we override the default. But we don't actually
        #   need a non-editable field, so we never manually set this to False.
        if self.editable is True:  # pragma: no branch
            del kwargs["editable"]

        return name, path, args, kwargs

    def from_db_value(  # pylint: disable=unused-argument
        self, value: bytes | None, expression: Expression, condition: BaseDatabaseWrapper
    ) -> WrapperTypeVar | None:
        """Called when data is loaded from the database.

        This is called when

        * An object is loaded from the database (``Certificate.objects.get()``, ...)
        * A queryset is used (*not* just creating it -> QS are lazy)
        """
        if value is None:
            return None
        return self.wrapper(value)

    def get_prep_value(self, value: object) -> bytes | None:
        """Get the raw database value.

        This is called when

        * ``Certificate.save()`` is called
        * Also called for queryset methods when using a field of this type (e.g. ``.filter(csr=...)``).
        """
        if not value:
            return None
        if isinstance(value, self.wrapper):
            return value.der
        return self.wrapper(value).der

    def formfield(
        self,
        form_class: type[forms.Field] | None = None,
        choices_form_class: type[forms.ChoiceField] | None = None,
        **kwargs: object,
    ) -> forms.Field | None:
        # COVERAGE NOTE: not None e.g. for ModelForm which defines a form field, but we never do that.
        if form_class is None:  # pragma: no branch
            form_class = self.formfield_class
        # TYPEHINT NOTE: args/kwargs is hinted to object, django-stubs knows more specific types for arguments
        return super().formfield(
            form_class=form_class,
            choices_form_class=choices_form_class,
            **kwargs,  # type: ignore[arg-type]
        )

    def to_python(self, value: object) -> WrapperTypeVar | None:
        """Called during deserialization and during Certificate.full_clean().

        Note that this function is **not** called if the field value is ``None`` or ``b""``. It is however
        called with ``""`` (the empty string).
        """
        if not value:
            return None
        if isinstance(value, self.wrapper):
            return value
        return self.wrapper(value)


class CertificateSigningRequestField(
    LazyBinaryField[DecodableCertificateSigningRequest, LazyCertificateSigningRequest]
):
    """Django model field for CSRs."""

    formfield_class = fields.CertificateSigningRequestField
    wrapper = LazyCertificateSigningRequest


class CertificateField(LazyBinaryField[DecodableCertificate, LazyCertificate]):
    """Django model field for Certificates."""

    # NOTE: Since certificates are never submitted in a form, there never is an active form field for this
    #       field, and formfield() is never called for this class. Thus, it's okay to use the wrong class.
    formfield_class = fields.CertificateSigningRequestField
    wrapper = LazyCertificate


class ExtensionField[ExtensionTypeTypeVar: x509.ExtensionType, ExtensionModelTypeVar: ExtensionModel[Any]](
    models.JSONField
):
    """Base class for fields storing a `x509.Extension` class.

    Since the docs are a bit confusing, here is how the methods are called in some scenarios

    full_clean():
    1. to_python() (with the value stored in the instance)
    2. validate() (always an ext, thanks to to_python()

    save():
    1. get_prep_value()

    load():
    1. from_db_value() (with `value` being a string)
    """

    extension_class: type[ExtensionTypeTypeVar]
    formfield_class: type[fields.ExtensionField[ExtensionTypeTypeVar]]
    model_class: type[ExtensionModelTypeVar]
    default_error_messages = {  # noqa: RUF012  # defined in base class, cannot be overwritten
        "unparsable-extension": _("The value cannot be parsed to an extension."),
        "invalid-type": _("%(value)s: Not a cryptography.x509.Extension class."),
        "invalid-extension-type": _("Expected an instance of %(extension_class)s."),
    }

    if TYPE_CHECKING:

        def __get__(  # type: ignore[override]
            self, instance: object, owner: object
        ) -> x509.Extension[ExtensionTypeTypeVar] | None: ...

        def __set__(
            self,
            instance: object,
            value: x509.Extension[ExtensionTypeTypeVar]  # type: ignore[override]
            | ExtensionModelTypeVar
            | SerializedPydanticExtension
            | None,
        ) -> None: ...

    def formfield(
        self,
        form_class: type[forms.Field] | None = None,
        choices_form_class: type[forms.ChoiceField] | None = None,
        **kwargs: object,
    ) -> forms.Field | None:
        # COVERAGE NOTE: not None e.g. for ModelForm which defines a form field, but we never do that.
        if form_class is None:  # pragma: no branch
            form_class = self.formfield_class

        # TYPEHINT NOTE: args/kwargs is hinted to object, django-stubs knows more specific types for arguments
        return super(models.JSONField, self).formfield(
            form_class=form_class,
            choices_form_class=choices_form_class,
            **kwargs,  # type: ignore[arg-type]
        )

    def unparsable(self, value: object) -> ValidationError:
        """Raise a ValidationError for an unparsable value."""
        return ValidationError(
            self.error_messages["unparsable-extension"], code="unparsable-extension", params={"value": value}
        )

    # COVERAGE NOTE: Currently overwritten in the only implementing subclass
    def parse_raw_extension(self, value: object) -> x509.Extension[ExtensionTypeTypeVar]:  # pragma: no cover
        """Give implementing subclasses the opportunity to implement their own parsing."""
        raise self.unparsable(value)

    def from_db_value(
        self, value: str | None, expression: Expression, connection: BaseDatabaseWrapper
    ) -> x509.Extension[ExtensionTypeTypeVar] | None:
        """Convert the value loaded from the database to a cryptography extension."""
        if value is None:
            return value

        # PYLINT NOTE: pylint does not find the base class of classes using type parameters.
        # pylint: disable-next=no-member
        parsed_json: JSON = super().from_db_value(value, expression, connection)

        if isinstance(parsed_json, dict) and "type" in parsed_json:
            return self.model_class.model_validate(parsed_json).cryptography

        # The passed value looks like arbitrary data, so we give the implementing subclass the opportunity
        # to parse the value. parse_raw_extension() just raises ValidationError in the base class.
        return self.parse_raw_extension(parsed_json)

    def to_python(self, value: object) -> x509.Extension[ExtensionTypeTypeVar] | None:
        """Convert the set value to the correct Python type.

        This function is called during full_clean() to convert the value to the expected Python type:

        >>> obj.certificate_policies = x509.Extension(...)
        >>> obj.full_clean()  # to_python() is called here

        As such the method must handle *any* value gracefully (or raise ValidationError) and return a correct
        x509.Extension instance.
        """
        if isinstance(value, x509.Extension) and isinstance(value.value, self.extension_class):
            return value
        if isinstance(value, self.model_class):
            return value.cryptography

        # COVERAGE NOTE: Despite extensive tests, this method never seems to be called with `value=None`. The
        # docs however strongly recommend that we handle this case, hence the block below.
        if value is None:  # pragma: no cover
            return value

        if isinstance(value, dict) and "type" in value:
            try:
                return self.model_class.model_validate(value, strict=True).cryptography
            except PydanticValidationError as ex:
                raise self.unparsable(value) from ex

        # The passed value looks like arbitrary data, so we give the implementing subclass the opportunity
        # to parse the value. parse_raw_extension() just raises ValidationError in the base class.
        return self.parse_raw_extension(value)

    def get_prep_value(self, value: object) -> SerializedPydanticExtension | None:
        """Prepare the value so that it can be stored in the database.

        This function is invoked during ``save()``. `value` may be the cryptography extension value (in
        particular, if ``full_clean()`` -> ``to_python()`` was called before) or the serialized extension.
        """
        if value is None:  # pragma: no cover  # this happens during migrations
            return value
        if isinstance(value, dict):
            # Run to_python() to make sure that we can deserialize the extension again when loading.
            # Otherwise, we could just pass any dict and it would work.
            self.to_python(value)

            return value  # type: ignore[return-value]

        if isinstance(value, self.model_class):
            return value.model_dump(mode="json")

        if not isinstance(value, x509.Extension):
            raise ValidationError(
                self.error_messages["invalid-type"],
                code="invalid-type",
                params={"value": value},
            )
        if not isinstance(value.value, self.extension_class):
            raise ValidationError(
                self.error_messages["invalid-extension-type"],
                code="invalid-extension-type",
                params={"extension_class": self.extension_class.__name__},
            )

        return self.model_class.model_validate(value).model_dump(mode="json")

    # PYLINT NOTE: pylint does not find the base class of classes using type parameters.
    # pylint: disable-next=unused-argument
    def validate(self, value: object, model_instance: models.Model | None) -> None:
        """Handle field-specific validation.

        This method is called during full_clean(), but *after* `to_python()` is called. We can thus expect
        `value` to be the appropriate extension already, and we just double-check.

        Note that we *have to* override the function of the parent class, as JSONField.validate() validates
        that the value is JSON serializable (which the extension of course isn't).
        """
        if not isinstance(value, x509.Extension):  # pragma: no cover
            raise ValidationError(
                self.error_messages["invalid-type"],
                code="invalid-type",
                params={"value": value},
            )
        if not isinstance(value.value, self.extension_class):  # pragma: no cover
            raise ValidationError(
                self.error_messages["invalid-extension-type"],
                code="invalid-type",
                params={"extension_class": self.extension_class.__name__},
            )


class AuthorityInformationAccessField(
    ExtensionField[x509.AuthorityInformationAccess, AuthorityInformationAccessModel]
):
    """Field storing a :py:class:`~cg:cryptography.x509.AuthorityInformationAccess`-based extension."""

    description = _("An Authority Information Access extension object.")
    extension_class = x509.AuthorityInformationAccess
    formfield_class = fields.AuthorityInformationAccessField
    model_class = AuthorityInformationAccessModel


class CRLDistributionPointsField(ExtensionField[x509.CRLDistributionPoints, CRLDistributionPointsModel]):
    """Field storing a :py:class:`~cg:cryptography.x509.CRLDistributionPoints`-based extension."""

    description = _("An CRL Distribution Points extension object.")
    extension_class = x509.CRLDistributionPoints
    formfield_class = fields.CRLDistributionPointField
    model_class = CRLDistributionPointsModel


class CertificatePoliciesField(ExtensionField[x509.CertificatePolicies, CertificatePoliciesModel]):
    """Field storing a :py:class:`~cg:cryptography.x509.CertificatePolicies`-based extension."""

    description = _("A Certificate Policies extension object.")
    extension_class = x509.CertificatePolicies
    formfield_class = fields.CertificatePoliciesField
    model_class = CertificatePoliciesModel

    def _parse_notice_reference(self, value: SerializedNoticeReference | None) -> x509.NoticeReference | None:
        if not value:
            return None

        return x509.NoticeReference(
            organization=value.get("organization"), notice_numbers=value["notice_numbers"]
        )

    def _parse_user_notice(self, value: SerializedUserNotice) -> x509.UserNotice:
        notice_reference = self._parse_notice_reference(value.get("notice_reference"))
        return x509.UserNotice(notice_reference=notice_reference, explicit_text=value.get("explicit_text"))

    def _parse_policy_qualifiers(
        self, value: list[str | SerializedUserNotice] | None
    ) -> list[str | x509.UserNotice] | None:
        if value is None:
            return None

        qualifiers: list[str | x509.UserNotice] = []

        for qual in value:
            if isinstance(qual, str):
                qualifiers.append(qual)
            else:
                qualifiers.append(self._parse_user_notice(qual))
        return qualifiers

    def _parse_certificate_policies(
        self, value: list[SerializedPolicyInformation]
    ) -> x509.CertificatePolicies:
        policies: list[x509.PolicyInformation] = []
        for pol in value:
            identifier = x509.ObjectIdentifier(pol["policy_identifier"])
            qualifiers = self._parse_policy_qualifiers(pol.get("policy_qualifiers"))

            policies.append(
                x509.PolicyInformation(policy_identifier=identifier, policy_qualifiers=qualifiers)
            )

        return x509.CertificatePolicies(policies)

    def parse_raw_extension(self, value: object) -> x509.Extension[x509.CertificatePolicies]:
        oid = self.extension_class.oid
        if not isinstance(value, dict):
            raise self.unparsable(value)

        critical = value.get("critical", constants.EXTENSION_DEFAULT_CRITICAL[oid])
        if not isinstance(critical, bool):
            raise self.unparsable(value)

        serialized_certificate_policies: list[SerializedPolicyInformation] = cast(
            list[SerializedPolicyInformation], value.get("value")
        )
        if not isinstance(serialized_certificate_policies, list):
            raise self.unparsable(value)

        try:
            parsed = self._parse_certificate_policies(serialized_certificate_policies)
        except Exception as ex:
            raise self.unparsable(value) from ex
        return x509.Extension(oid=oid, critical=critical, value=parsed)


class IssuerAlternativeNameField(ExtensionField[x509.IssuerAlternativeName, IssuerAlternativeNameModel]):
    """Field storing a :py:class:`~cg:cryptography.x509.IssuerAlternativeName`-based extension."""

    description = _("An Issuer Alternative Name extension object.")
    extension_class = x509.IssuerAlternativeName
    formfield_class = fields.IssuerAlternativeNameField
    model_class = IssuerAlternativeNameModel
