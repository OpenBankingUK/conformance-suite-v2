"""Permission requirements for Open Banking AIS account-access consents."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from conformance.catalogue import EndpointRef

type AisPermissionProfile = Literal["basic", "detail"]
"""Legacy AIS permission profile labels used for consent/token binding."""

_AIS_BASE_PATH = "/open-banking/v4.0/aisp"

_CONSENT_PERMISSIONS_BY_ENDPOINT: Mapping[str, Mapping[AisPermissionProfile, tuple[str, ...]]] = {
    f"{_AIS_BASE_PATH}/accounts": {
        "basic": ("ReadAccountsBasic",),
        "detail": ("ReadAccountsDetail",),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}": {
        "basic": ("ReadAccountsBasic",),
        "detail": ("ReadAccountsDetail", "ReadPAN"),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/balances": {"basic": ("ReadBalances",), "detail": ("ReadBalances",)},
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/beneficiaries": {
        "basic": ("ReadBeneficiariesBasic",),
        "detail": ("ReadBeneficiariesDetail",),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/direct-debits": {
        "basic": ("ReadDirectDebits",),
        "detail": ("ReadDirectDebits",),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/offers": {"basic": ("ReadOffers",), "detail": ("ReadOffers",)},
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/party": {"basic": ("ReadParty",), "detail": ("ReadParty",)},
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/parties": {"basic": ("ReadParty",), "detail": ("ReadParty",)},
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/product": {"basic": ("ReadProducts",), "detail": ("ReadProducts",)},
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/scheduled-payments": {
        "basic": ("ReadScheduledPaymentsBasic",),
        "detail": ("ReadScheduledPaymentsDetail",),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/standing-orders": {
        "basic": ("ReadStandingOrdersBasic",),
        "detail": ("ReadStandingOrdersDetail",),
    },
    f"{_AIS_BASE_PATH}/accounts/{{AccountId}}/transactions": {
        "basic": ("ReadTransactionsBasic", "ReadTransactionsCredits", "ReadTransactionsDebits"),
        "detail": ("ReadTransactionsDetail", "ReadTransactionsCredits", "ReadTransactionsDebits"),
    },
    f"{_AIS_BASE_PATH}/balances": {"basic": ("ReadBalances",), "detail": ("ReadBalances",)},
    f"{_AIS_BASE_PATH}/beneficiaries": {
        "basic": ("ReadBeneficiariesBasic",),
        "detail": ("ReadBeneficiariesDetail",),
    },
    f"{_AIS_BASE_PATH}/direct-debits": {"basic": ("ReadDirectDebits",), "detail": ("ReadDirectDebits",)},
    f"{_AIS_BASE_PATH}/offers": {"basic": ("ReadOffers",), "detail": ("ReadOffers",)},
    f"{_AIS_BASE_PATH}/party": {"basic": ("ReadPartyPSU",), "detail": ("ReadPartyPSU",)},
    f"{_AIS_BASE_PATH}/products": {"basic": ("ReadProducts",), "detail": ("ReadProducts",)},
    f"{_AIS_BASE_PATH}/scheduled-payments": {
        "basic": ("ReadScheduledPaymentsBasic",),
        "detail": ("ReadScheduledPaymentsDetail",),
    },
    f"{_AIS_BASE_PATH}/standing-orders": {
        "basic": ("ReadStandingOrdersBasic",),
        "detail": ("ReadStandingOrdersDetail",),
    },
    f"{_AIS_BASE_PATH}/statements": {
        "basic": ("ReadStatementsBasic",),
        "detail": ("ReadStatementsDetail",),
    },
    f"{_AIS_BASE_PATH}/transactions": {
        "basic": ("ReadTransactionsBasic", "ReadTransactionsCredits", "ReadTransactionsDebits"),
        "detail": ("ReadTransactionsDetail", "ReadTransactionsCredits", "ReadTransactionsDebits"),
    },
}
"""AIS consent permission requirements keyed by canonical endpoint path."""


def ais_consent_permissions_for_endpoints(
    endpoint_refs: tuple[EndpointRef, ...],
    permission_profile: AisPermissionProfile,
) -> tuple[str, ...]:
    """Return ordered AIS consent permissions required by endpoint references.

    Args:
        endpoint_refs: Canonical endpoints that make the test case applicable.
        permission_profile: Basic or detail account-access permission profile.

    Returns:
        Permission codes required by the endpoint references.

    Raises:
        ValueError: If a protected AIS endpoint has no permission mapping.
    """
    permissions: list[str] = []
    for endpoint_ref in endpoint_refs:
        # Legacy negative-path cases use /foobar and a trailing slash as endpoint refs.
        endpoint_path = endpoint_ref.path.removesuffix("/foobar").rstrip("/")
        if endpoint_path not in _CONSENT_PERMISSIONS_BY_ENDPOINT:
            raise ValueError(f"No AIS consent permission mapping for endpoint '{endpoint_ref.path}'")
        matching_endpoint = endpoint_path
        for permission in _CONSENT_PERMISSIONS_BY_ENDPOINT[matching_endpoint][permission_profile]:
            if permission not in permissions:
                permissions.append(permission)
    if not permissions:
        raise ValueError("Protected AIS test case has no consent permission mapping")
    return tuple(permissions)
