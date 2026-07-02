"""Network access checks.

Inputs: SHOW NETWORK POLICIES, SHOW PARAMETERS IN ACCOUNT.

SHOW NETWORK POLICIES reports only entry *counts*; the actual CIDR lists
require ``DESC NETWORK POLICY <name>``. The RCM includes a manual procedure
to inspect the allowed list contents (e.g. for 0.0.0.0/0 entries) with that
expanded evidence.
"""

from __future__ import annotations

from sfaudit.checks.base import Status, as_int, check, result


@check(
    "SFA-NET-001", "At least one network policy is defined", "NET",
    requires=("show_network_policies",),
    cis_ref="CIS 3.x (network policies)", waf_ref="Security",
)
def network_policy_exists(store, config):
    """SHOW NETWORK POLICIES must return at least one policy. With none
    defined, the account accepts authentication attempts from any IP."""
    rows = store.rows("show_network_policies")
    if rows:
        return result(Status.PASS,
                      f"{len(rows)} network polic(ies) are defined.",
                      [f"Policy: {r.get('name', '?')}" for r in rows])
    return result(Status.FAIL, "No network policies are defined in the account.")


@check(
    "SFA-NET-002", "A network policy is active at the account level", "NET",
    requires=("show_parameters_account",),
    cis_ref="CIS 3.x (network policies)", waf_ref="Security",
)
def network_policy_active(store, config):
    """The account parameter NETWORK_POLICY must be set (non-empty). A policy
    that exists but is not activated at account level (or attached per-user)
    provides no protection. User-level attachments are not visible in this
    evidence; if the account-level value is empty this fails pending client
    demonstration of user-level coverage."""
    row = store.parameter("NETWORK_POLICY")
    value = (row or {}).get("value", "").strip()
    if value:
        return result(Status.PASS,
                      f"Account-level NETWORK_POLICY is set to '{value}'.",
                      [f"NETWORK_POLICY = {value} (level: {(row or {}).get('level', '?')})"])
    return result(Status.FAIL,
                  "No account-level NETWORK_POLICY is set; request evidence of "
                  "user-level policy coverage if IP restriction is handled per user.")


@check(
    "SFA-NET-003", "Network policies define a non-empty allowed IP list", "NET",
    requires=("show_network_policies",),
    cis_ref="CIS 3.x (network policies)", waf_ref="Security",
)
def network_policy_allowlist(store, config):
    """Each policy's entries_in_allowed_ip_list must be greater than zero.
    A policy with only a blocked list is deny-listing, which is weaker than
    allow-listing known networks. Contents of the lists require
    DESC NETWORK POLICY output (manual RCM step)."""
    empty = [
        r.get("name", "?")
        for r in store.rows("show_network_policies")
        if as_int(r.get("entries_in_allowed_ip_list", ""), 0) == 0
    ]
    if not store.rows("show_network_policies"):
        return result(Status.NOT_TESTED, "No network policies to evaluate.")
    if not empty:
        return result(Status.PASS,
                      "All network policies define at least one allowed IP entry.")
    return result(Status.FAIL,
                  f"{len(empty)} network polic(ies) have an empty allowed IP list.",
                  [f"Policy with empty allowed list: {name}" for name in empty])
