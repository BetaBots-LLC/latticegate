"""Typed claims: the ``claims=`` option of ``jwt.verify`` and
``create_authenticator`` takes a Pydantic model class. Pydantic is an
optional dependency (``pip install latticegate[pydantic]``), imported only
when a model is given."""

from __future__ import annotations

from typing import Any

from ._util import shown as printable
from .errors import LatticegateError, configuration_error

#: The claims the token decides: a model may require and narrow them, never
#: supply or change them (as the npm package's claims schema).
TOKEN_CLAIMS = (
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "scope",
    "client_id",
    "act",
    "may_act",
    "auth_time",
    "acr",
    "amr",
    "roles",
    "groups",
    "entitlements",
    "azp",
    "sid",
    "cnf",
    "latticegate_upstream",
    "latticegate_test_token",
)


def claims_model(model: object, name: str) -> Any:
    """The model class of a ``claims`` option, checked; ``None`` for none."""
    if model is None:
        return None
    try:
        import pydantic  # noqa: PLC0415 - optional, imported when used
    except ImportError:
        raise configuration_error(
            f"{name} is a claims model, and Pydantic is not installed: pip install 'latticegate[pydantic]'"
        ) from None
    if not (isinstance(model, type) and issubclass(model, pydantic.BaseModel)):
        raise configuration_error(
            f"{name} must be a Pydantic model class (a subclass of pydantic.BaseModel), such as "
            "class Claims(BaseModel): sub: str; org_id: str"
        )
    return model


def apply_model(model: Any, claims: dict[str, Any]) -> Any:
    """The verified ``claims`` validated by ``model`` in strict mode: an
    instance of it.
    Claims it refuses are ``ERR_JWT_CLAIMS_REJECTED`` (the message names the
    places, never the values); a model that supplies or changes a claim the
    token decides is ``ERR_CONFIGURATION``."""
    import pydantic  # noqa: PLC0415 - checked by claims_model

    try:
        # Strict: a claim must already have the model's type ("yes" is not
        # True, "42" is not 42); the token's issuer decides the types.
        instance = model.model_validate(claims, strict=True)
    except pydantic.ValidationError as error:
        # Claim names are chosen by whoever holds a signing key: each shown
        # as at most 64 printable ASCII characters, as the core shows them.
        places = sorted(
            {
                ".".join(printable(str(part)) for part in issue["loc"])[:200] or "(the claims)"
                for issue in error.errors()
            }
        )
        shown = ", ".join(places[:5]) + (f" and {len(places) - 5} more" if len(places) > 5 else "")
        raise LatticegateError(
            "ERR_JWT_CLAIMS_REJECTED",
            f"the token's claims do not match {model.__name__} (at {shown}); the issuer must issue the "
            "claims this service requires. Change the model only if this service's configuration is "
            "the mistake",
            "policy",
        ) from None
    dumped = instance.model_dump(mode="json", by_alias=True)
    for name in TOKEN_CLAIMS:
        if name not in dumped:
            continue
        if name in claims and dumped[name] != claims[name]:
            raise configuration_error(
                f"the claims model {model.__name__} changes the claim {name!r}, which the token decides; "
                "a model may require and narrow it, never change it: declare it with the type the token "
                "carries"
            )
        if name not in claims and dumped[name] is not None:
            raise configuration_error(
                f"the claims model {model.__name__} supplies the claim {name!r}, which the token decides "
                "and this token does not carry; remove its default, or make it Optional with None"
            )
    return instance
