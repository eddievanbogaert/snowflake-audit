"""Identity and access management checks.

Inputs: SHOW ROLES, ACCOUNT_USAGE.GRANTS_TO_ROLES, ACCOUNT_USAGE.GRANTS_TO_USERS.

Note on GRANTS_TO_ROLES semantics: a role granted to another role appears as
PRIVILEGE = 'USAGE', GRANTED_ON = 'ROLE', NAME = <granted role>,
GRANTED_TO = 'ROLE', GRANTEE_NAME = <parent role>. Privilege grants appear
with GRANTED_ON set to the object type (DATABASE, SCHEMA, TABLE, ...).

Several tests here would ideally also use SHOW USERS (default roles, MFA,
password vs. key-pair auth). That artifact is not part of the baseline
request; the related controls appear in the RCM as manual procedures with an
expanded evidence request.
"""

from __future__ import annotations

from sfaudit.checks.base import Status, active, as_int, check, result


def _users_granted_role(store, role_name: str) -> list[str]:
    """Distinct users holding ``role_name`` per GRANTS_TO_USERS (active rows)."""
    users = {
        row.get("grantee_name", "").strip()
        for row in active(store.rows("grants_to_users"))
        if row.get("role", "").strip().upper() == role_name.upper()
    }
    return sorted(u for u in users if u)


def _roles_granted_role(store, role_name: str) -> list[str]:
    """Parent roles that have been granted ``role_name`` per GRANTS_TO_ROLES."""
    parents = {
        row.get("grantee_name", "").strip()
        for row in active(store.rows("grants_to_roles"))
        if row.get("granted_on", "").strip().upper() == "ROLE"
        and row.get("name", "").strip().upper() == role_name.upper()
        and row.get("granted_to", "").strip().upper() == "ROLE"
    }
    return sorted(p for p in parents if p)


@check(
    "SFA-IAM-001", "At least two users hold ACCOUNTADMIN", "IAM",
    requires=("grants_to_users",),
    cis_ref="CIS 1.x (ACCOUNTADMIN assignment)", waf_ref="Security",
)
def accountadmin_minimum(store, config):
    """Count distinct users with an active grant of the ACCOUNTADMIN role in
    GRANTS_TO_USERS. Fewer than ``accountadmin_min_users`` (default 2) fails:
    a single administrator's departure or lockout would strand the account."""
    users = _users_granted_role(store, "ACCOUNTADMIN")
    detail = [f"ACCOUNTADMIN users ({len(users)}): {', '.join(users) or '(none)'}"]
    if len(users) >= config.accountadmin_min_users:
        return result(Status.PASS,
                      f"{len(users)} users hold ACCOUNTADMIN (minimum "
                      f"{config.accountadmin_min_users}).", detail)
    return result(Status.FAIL,
                  f"Only {len(users)} user(s) hold ACCOUNTADMIN; minimum expected is "
                  f"{config.accountadmin_min_users}.", detail)


@check(
    "SFA-IAM-002", "ACCOUNTADMIN is limited to a small set of users", "IAM",
    requires=("grants_to_users",),
    cis_ref="CIS 1.x (ACCOUNTADMIN assignment)", waf_ref="Security",
)
def accountadmin_maximum(store, config):
    """Count distinct users with ACCOUNTADMIN. More than
    ``accountadmin_max_users`` (default 5) fails: the top-level admin role
    should be tightly held and day-to-day work done under lesser roles."""
    users = _users_granted_role(store, "ACCOUNTADMIN")
    detail = [f"ACCOUNTADMIN users ({len(users)}): {', '.join(users) or '(none)'}"]
    if len(users) <= config.accountadmin_max_users:
        return result(Status.PASS,
                      f"{len(users)} users hold ACCOUNTADMIN (threshold "
                      f"{config.accountadmin_max_users}).", detail)
    return result(Status.FAIL,
                  f"{len(users)} users hold ACCOUNTADMIN, above the engagement "
                  f"threshold of {config.accountadmin_max_users}.", detail)


@check(
    "SFA-IAM-003", "ACCOUNTADMIN is not granted to other roles", "IAM",
    requires=("grants_to_roles",),
    cis_ref="CIS 1.x (admin role hierarchy)", waf_ref="Security",
)
def accountadmin_not_in_hierarchy(store, config):
    """Look for active GRANTS_TO_ROLES rows where the ACCOUNTADMIN role itself
    has been granted to another role. Any such grant fails: it extends
    top-level admin through the role hierarchy, bypassing direct assignment
    review."""
    parents = _roles_granted_role(store, "ACCOUNTADMIN")
    if not parents:
        return result(Status.PASS, "ACCOUNTADMIN is not granted to any role.")
    return result(Status.FAIL,
                  f"ACCOUNTADMIN is granted to {len(parents)} role(s).",
                  [f"Granted to role: {p}" for p in parents])


@check(
    "SFA-IAM-004", "SECURITYADMIN is not granted to other roles", "IAM",
    requires=("grants_to_roles",),
    cis_ref="CIS 1.x (admin role hierarchy)", waf_ref="Security",
)
def securityadmin_not_in_hierarchy(store, config):
    """Same test as SFA-IAM-003 for SECURITYADMIN, which carries global
    MANAGE GRANTS and can escalate itself. The default Snowflake hierarchy
    grants SECURITYADMIN to ACCOUNTADMIN by design, so that grant is
    excluded; any other parent role fails."""
    parents = [p for p in _roles_granted_role(store, "SECURITYADMIN")
               if p.upper() != "ACCOUNTADMIN"]
    if not parents:
        return result(Status.PASS,
                      "SECURITYADMIN is granted only within the default hierarchy.")
    return result(Status.FAIL,
                  f"SECURITYADMIN is granted to {len(parents)} non-default role(s).",
                  [f"Granted to role: {p}" for p in parents])


@check(
    "SFA-IAM-005", "SECURITYADMIN is limited to a small set of users", "IAM",
    requires=("grants_to_users",),
    cis_ref="CIS 1.x (admin role assignment)", waf_ref="Security",
)
def securityadmin_maximum(store, config):
    """Count distinct users with SECURITYADMIN; more than
    ``securityadmin_max_users`` (default 5) fails."""
    users = _users_granted_role(store, "SECURITYADMIN")
    detail = [f"SECURITYADMIN users ({len(users)}): {', '.join(users) or '(none)'}"]
    if len(users) <= config.securityadmin_max_users:
        return result(Status.PASS,
                      f"{len(users)} users hold SECURITYADMIN (threshold "
                      f"{config.securityadmin_max_users}).", detail)
    return result(Status.FAIL,
                  f"{len(users)} users hold SECURITYADMIN, above the engagement "
                  f"threshold of {config.securityadmin_max_users}.", detail)


@check(
    "SFA-IAM-006", "No privileges are granted to the PUBLIC role", "IAM",
    requires=("grants_to_roles",),
    cis_ref="CIS 1.x (PUBLIC role)", waf_ref="Security",
)
def public_role_grants(store, config):
    """List active GRANTS_TO_ROLES rows where GRANTEE_NAME = PUBLIC. PUBLIC is
    implicitly held by every user and every role, so anything granted to it is
    effectively granted account-wide. Any privilege or role grant fails."""
    rows = [
        r for r in active(store.rows("grants_to_roles"))
        if r.get("grantee_name", "").strip().upper() == "PUBLIC"
    ]
    if not rows:
        return result(Status.PASS, "No active grants to PUBLIC were found.")
    details = [
        f"{r.get('privilege', '?')} ON {r.get('granted_on', '?')} "
        f"{r.get('name', '?')} (granted by {r.get('granted_by', '?')})"
        for r in rows
    ]
    return result(Status.FAIL,
                  f"{len(rows)} active grant(s) to PUBLIC expose objects account-wide.",
                  details)


@check(
    "SFA-IAM-007", "MANAGE GRANTS is restricted", "IAM",
    requires=("grants_to_roles",),
    cis_ref="CIS 1.x (privilege administration)", waf_ref="Security",
)
def manage_grants_holders(store, config):
    """Inventory roles holding the account-level MANAGE GRANTS privilege
    (beyond SECURITYADMIN, which holds it by design). Extra holders are
    flagged for review: each can grant any privilege on any object."""
    holders = sorted({
        r.get("grantee_name", "").strip()
        for r in active(store.rows("grants_to_roles"))
        if r.get("privilege", "").strip().upper() == "MANAGE GRANTS"
    } - {"", "SECURITYADMIN", "ACCOUNTADMIN"})
    if not holders:
        return result(Status.PASS,
                      "No custom roles hold MANAGE GRANTS beyond the built-in admins.")
    return result(Status.REVIEW,
                  f"{len(holders)} custom role(s) hold MANAGE GRANTS; confirm each is "
                  "intended and monitored.",
                  [f"Role with MANAGE GRANTS: {h}" for h in holders])


@check(
    "SFA-IAM-008", "No orphaned roles (no users, no parent roles)", "IAM",
    requires=("show_roles",),
    cis_ref="CIS 1.x (role hygiene)", waf_ref="Operational Excellence",
)
def orphaned_roles(store, config):
    """From SHOW ROLES, list custom roles with assigned_to_users = 0 and
    granted_to_roles = 0. Orphaned roles suggest stale RBAC design and
    complicate access reviews; flagged for review rather than failed."""
    builtin = {"ACCOUNTADMIN", "SECURITYADMIN", "SYSADMIN", "USERADMIN",
               "PUBLIC", "ORGADMIN", "GLOBALORGADMIN"}
    orphans = [
        r.get("name", "")
        for r in store.rows("show_roles")
        if r.get("name", "").upper() not in builtin
        and as_int(r.get("assigned_to_users", ""), 0) == 0
        and as_int(r.get("granted_to_roles", ""), 0) == 0
    ]
    if not orphans:
        return result(Status.PASS, "No orphaned custom roles were found.")
    return result(Status.REVIEW,
                  f"{len(orphans)} custom role(s) have no users and no parent roles; "
                  "confirm whether they are stale.",
                  [f"Orphaned role: {name}" for name in sorted(orphans)])


@check(
    "SFA-IAM-009", "Grants with GRANT OPTION are limited to admin roles", "IAM",
    requires=("grants_to_roles",),
    cis_ref="CIS 1.x (privilege administration)", waf_ref="Security",
)
def grant_option_usage(store, config):
    """List active privilege grants made WITH GRANT OPTION to roles other than
    the built-in admin roles. Grant option lets the holder re-grant the
    privilege, decentralizing access administration; flagged for review."""
    admin = {"ACCOUNTADMIN", "SECURITYADMIN", "SYSADMIN", "USERADMIN"}
    rows = [
        r for r in active(store.rows("grants_to_roles"))
        if (r.get("grant_option", "").strip().lower() in ("true", "t", "yes", "1"))
        and r.get("grantee_name", "").strip().upper() not in admin
    ]
    if not rows:
        return result(Status.PASS,
                      "No non-admin roles hold privileges WITH GRANT OPTION.")
    details = [
        f"{r.get('grantee_name', '?')}: {r.get('privilege', '?')} ON "
        f"{r.get('granted_on', '?')} {r.get('name', '?')}"
        for r in rows
    ]
    return result(Status.REVIEW,
                  f"{len(rows)} grant(s) WITH GRANT OPTION held by non-admin roles; "
                  "confirm re-grant authority is intended.", details)
