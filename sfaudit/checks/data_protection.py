"""Data protection checks.

Inputs: SHOW MASKING POLICIES, SHOW ROW ACCESS POLICIES, SHOW DATABASES,
SHOW STORAGE INTEGRATIONS, SHOW REPLICATION ACCOUNTS,
SHOW PARAMETERS IN ACCOUNT.
"""

from __future__ import annotations

from sfaudit.checks.base import Status, as_int, check, is_true, result


def _parameter_is_true(store, name: str):
    row = store.parameter(name)
    if row is None:
        return None, None
    return is_true(row.get("value", "")), row


def _boolean_parameter_check(store, name: str, rationale: str):
    """Shared body for 'account parameter <name> must be TRUE' checks."""
    value, row = _parameter_is_true(store, name)
    if row is None:
        return result(Status.NOT_TESTED,
                      f"Parameter {name} not present in the provided "
                      "SHOW PARAMETERS output.")
    detail = [f"{name} = {row.get('value', '')} (level: {row.get('level', '') or 'default'})"]
    if value:
        return result(Status.PASS, f"{name} is enabled.", detail)
    return result(Status.FAIL, f"{name} is not enabled. {rationale}", detail)


@check(
    "SFA-DAT-001", "Masking policies are in use", "DAT",
    requires=("show_masking_policies",),
    cis_ref="CIS 4.x (data masking)", waf_ref="Security",
)
def masking_policies_exist(store, config):
    """SHOW MASKING POLICIES should return at least one policy if the account
    stores data classified as sensitive. Existence alone does not prove
    coverage, so a populated inventory is marked REVIEW (map policies to the
    client's data classification), and an empty one is also REVIEW pending
    confirmation that no column-level masking obligation exists."""
    rows = store.rows("show_masking_policies")
    if not rows:
        return result(Status.REVIEW,
                      "No masking policies exist; confirm whether the data "
                      "classification requires column-level masking.")
    details = [
        f"{r.get('database_name', '?')}.{r.get('schema_name', '?')}.{r.get('name', '?')}"
        for r in rows
    ]
    return result(Status.REVIEW,
                  f"{len(rows)} masking polic(ies) exist; map coverage against the "
                  "client's sensitive-data inventory.", details)


@check(
    "SFA-DAT-002", "Row access policies are in use", "DAT",
    requires=("show_row_access_policies",),
    cis_ref="CIS 4.x (row access policies)", waf_ref="Security",
)
def row_access_policies_exist(store, config):
    """Same inventory test as SFA-DAT-001 for row access policies. Both
    outcomes are REVIEW: coverage requires the client's data classification
    and multi-tenancy requirements as context."""
    rows = store.rows("show_row_access_policies")
    if not rows:
        return result(Status.REVIEW,
                      "No row access policies exist; confirm whether row-level "
                      "segregation is required (e.g. multi-entity data).")
    details = [
        f"{r.get('database_name', '?')}.{r.get('schema_name', '?')}.{r.get('name', '?')}"
        for r in rows
    ]
    return result(Status.REVIEW,
                  f"{len(rows)} row access polic(ies) exist; map coverage against "
                  "row-level segregation requirements.", details)


@check(
    "SFA-DAT-003", "Ad hoc unload to inline URLs is prevented", "DAT",
    requires=("show_parameters_account",),
    cis_ref="CIS 4.x (data exfiltration controls)", waf_ref="Security",
)
def prevent_unload_inline_url(store, config):
    """Account parameter PREVENT_UNLOAD_TO_INLINE_URL must be TRUE, blocking
    COPY INTO <ad hoc URL> exfiltration to arbitrary external locations."""
    return _boolean_parameter_check(
        store, "PREVENT_UNLOAD_TO_INLINE_URL",
        "Users can unload data to arbitrary external URLs.")


@check(
    "SFA-DAT-004", "Stage creation requires a storage integration", "DAT",
    requires=("show_parameters_account",),
    cis_ref="CIS 4.x (data exfiltration controls)", waf_ref="Security",
)
def require_storage_integration_creation(store, config):
    """Account parameter REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION must
    be TRUE so external stages can only reference governed integrations,
    not raw credentials to arbitrary buckets."""
    return _boolean_parameter_check(
        store, "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION",
        "External stages can be created with embedded credentials to "
        "ungoverned locations.")


@check(
    "SFA-DAT-005", "Stage operations require a storage integration", "DAT",
    requires=("show_parameters_account",),
    cis_ref="CIS 4.x (data exfiltration controls)", waf_ref="Security",
)
def require_storage_integration_operation(store, config):
    """Account parameter REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION must
    be TRUE, closing the loophole of operating on pre-existing credentialed
    stages after creation-time enforcement was enabled."""
    return _boolean_parameter_check(
        store, "REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_OPERATION",
        "Pre-existing credentialed stages remain usable for unload.")


@check(
    "SFA-DAT-006", "Periodic data rekeying is enabled", "DAT",
    requires=("show_parameters_account",),
    cis_ref="CIS 4.x (encryption key rotation)", waf_ref="Security",
)
def periodic_rekeying(store, config):
    """Account parameter PERIODIC_DATA_REKEYING must be TRUE so data encrypted
    with keys older than one year is automatically re-encrypted."""
    return _boolean_parameter_check(
        store, "PERIODIC_DATA_REKEYING",
        "Data remains protected only by aging encryption keys.")


@check(
    "SFA-DAT-007", "Databases retain Time Travel history", "DAT",
    requires=("show_databases",),
    cis_ref="CIS 4.x (data retention)", waf_ref="Reliability",
)
def database_retention(store, config):
    """From SHOW DATABASES, flag non-shared databases whose retention_time is
    below ``database_min_retention_days`` (default 1). Retention 0 disables
    Time Travel, removing point-in-time recovery from accidental or malicious
    change. Imported shares are excluded (retention is the provider's)."""
    low = []
    for row in store.rows("show_databases"):
        if (row.get("origin") or "").strip():
            continue  # imported share
        if (row.get("kind") or "").strip().upper() == "IMPORTED DATABASE":
            continue
        retention = as_int(row.get("retention_time", ""), None)
        if retention is not None and retention < config.database_min_retention_days:
            low.append(f"{row.get('name', '?')} (retention_time = {retention})")
    if not low:
        return result(Status.PASS,
                      "All local databases meet the minimum Time Travel retention "
                      f"of {config.database_min_retention_days} day(s).")
    return result(Status.FAIL,
                  f"{len(low)} database(s) fall below the minimum retention of "
                  f"{config.database_min_retention_days} day(s).", low)


@check(
    "SFA-DAT-008", "Minimum data retention is enforced account-wide", "DAT",
    requires=("show_parameters_account",),
    cis_ref="CIS 4.x (data retention)", waf_ref="Reliability",
)
def account_min_retention(store, config):
    """Account parameter MIN_DATA_RETENTION_TIME_IN_DAYS should be at least
    ``account_min_data_retention_days`` (default 7) so object owners cannot
    reduce Time Travel below the account floor."""
    row = store.parameter("MIN_DATA_RETENTION_TIME_IN_DAYS")
    if row is None:
        return result(Status.NOT_TESTED,
                      "Parameter MIN_DATA_RETENTION_TIME_IN_DAYS not present in the "
                      "provided SHOW PARAMETERS output.")
    value = as_int(row.get("value", ""), 0) or 0
    detail = [f"MIN_DATA_RETENTION_TIME_IN_DAYS = {value}"]
    if value >= config.account_min_data_retention_days:
        return result(Status.PASS,
                      f"Account minimum retention is {value} day(s).", detail)
    return result(Status.FAIL,
                  f"Account minimum retention is {value} day(s); expected at least "
                  f"{config.account_min_data_retention_days}.", detail)


@check(
    "SFA-DAT-009", "Storage integrations are enabled and governed", "DAT",
    requires=("show_storage_integrations",),
    cis_ref="CIS 4.x (external stages)", waf_ref="Security",
)
def storage_integrations_inventory(store, config):
    """Inventory SHOW STORAGE INTEGRATIONS for review. Disabled integrations
    suggest stale external connectivity to clean up; each enabled integration's
    STORAGE_ALLOWED_LOCATIONS should be verified against approved buckets via
    DESC STORAGE INTEGRATION (manual RCM step)."""
    rows = store.rows("show_storage_integrations")
    if not rows:
        return result(Status.PASS,
                      "No storage integrations are defined (no governed external "
                      "stage connectivity to review).")
    details = [
        f"{r.get('name', '?')}: type={r.get('type', '?')}, "
        f"enabled={r.get('enabled', '?')}"
        for r in rows
    ]
    return result(Status.REVIEW,
                  f"{len(rows)} storage integration(s) defined; verify allowed "
                  "locations against approved external storage.", details)


@check(
    "SFA-DAT-010", "Replication targets are approved", "DAT",
    requires=("show_replication_accounts",),
    cis_ref="CIS 4.x (replication)", waf_ref="Security",
)
def replication_accounts_inventory(store, config):
    """Inventory SHOW REPLICATION ACCOUNTS for review: every account that data
    can replicate to is a potential egress path and must map to an approved
    entity/region in the client's architecture documentation."""
    rows = store.rows("show_replication_accounts")
    if not rows:
        return result(Status.PASS,
                      "No replication accounts are enabled (no cross-account "
                      "replication paths).")
    details = [
        f"{r.get('organization_name', '?')}.{r.get('account_name', '?')} "
        f"({r.get('snowflake_region', '?')})"
        for r in rows
    ]
    return result(Status.REVIEW,
                  f"{len(rows)} replication account(s) enabled; confirm each against "
                  "approved data residency and DR architecture.", details)


@check(
    "SFA-DAT-011", "Imported shares are identified and approved", "DAT",
    requires=("show_databases",),
    cis_ref="CIS 4.x (data sharing)", waf_ref="Security",
)
def imported_shares_inventory(store, config):
    """From SHOW DATABASES, inventory databases created from inbound shares
    (non-empty origin). Third-party data entering the environment should map
    to an approved provider list."""
    shared = [
        f"{r.get('name', '?')} (origin: {r.get('origin', '?')})"
        for r in store.rows("show_databases")
        if (r.get("origin") or "").strip()
    ]
    if not shared:
        return result(Status.PASS, "No databases are imported from shares.")
    return result(Status.REVIEW,
                  f"{len(shared)} database(s) are imported from shares; confirm the "
                  "providers are approved.", shared)
