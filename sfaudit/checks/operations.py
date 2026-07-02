"""Operations and cost-governance checks.

Inputs: SHOW WAREHOUSES, SHOW RESOURCE MONITORS. These map primarily to the
Snowflake Well-Architected Framework cost-optimization pillar; runaway compute
is also a denial-of-wallet risk.
"""

from __future__ import annotations

from sfaudit.checks.base import Status, as_int, check, is_true, result


@check(
    "SFA-OPS-001", "Warehouses auto-suspend promptly", "OPS",
    requires=("show_warehouses",),
    waf_ref="Cost Optimization",
)
def warehouse_auto_suspend(store, config):
    """Every warehouse should have AUTO_SUSPEND set and at or below
    ``warehouse_auto_suspend_max_seconds`` (default 600). Null/zero means the
    warehouse never suspends on its own and bills continuously while idle."""
    offenders = []
    for row in store.rows("show_warehouses"):
        suspend = as_int(row.get("auto_suspend", ""), None)
        if suspend is None or suspend <= 0:
            offenders.append(f"{row.get('name', '?')}: auto_suspend not set")
        elif suspend > config.warehouse_auto_suspend_max_seconds:
            offenders.append(f"{row.get('name', '?')}: auto_suspend = {suspend}s")
    if not offenders:
        return result(Status.PASS,
                      "All warehouses auto-suspend within "
                      f"{config.warehouse_auto_suspend_max_seconds}s.")
    return result(Status.FAIL,
                  f"{len(offenders)} warehouse(s) never suspend or exceed the "
                  f"{config.warehouse_auto_suspend_max_seconds}s threshold.", offenders)


@check(
    "SFA-OPS-002", "Warehouses auto-resume", "OPS",
    requires=("show_warehouses",),
    waf_ref="Operational Excellence",
)
def warehouse_auto_resume(store, config):
    """Warehouses with AUTO_RESUME disabled require manual intervention after
    suspension, which in practice pressures teams to disable auto-suspend.
    Flagged for review because some batch-only warehouses are intentionally
    manual."""
    offenders = [
        r.get("name", "?")
        for r in store.rows("show_warehouses")
        if not is_true(r.get("auto_resume", ""))
    ]
    if not offenders:
        return result(Status.PASS, "All warehouses have auto_resume enabled.")
    return result(Status.REVIEW,
                  f"{len(offenders)} warehouse(s) do not auto-resume; confirm this "
                  "is intentional.",
                  [f"auto_resume disabled: {name}" for name in offenders])


@check(
    "SFA-OPS-003", "Warehouses are covered by resource monitors", "OPS",
    requires=("show_warehouses", "show_resource_monitors"),
    waf_ref="Cost Optimization",
)
def warehouse_resource_monitor_coverage(store, config):
    """Each warehouse should reference a resource monitor, or an account-level
    monitor (level = ACCOUNT) must exist to cap total credit consumption.
    Without either, no automated ceiling exists on compute spend."""
    monitors = store.rows("show_resource_monitors")
    account_level = any(
        (m.get("level", "") or "").strip().upper() == "ACCOUNT" for m in monitors
    )
    uncovered = [
        r.get("name", "?")
        for r in store.rows("show_warehouses")
        if not (r.get("resource_monitor", "") or "").strip()
        or (r.get("resource_monitor", "") or "").strip().lower() in ("null", "none")
    ]
    if account_level:
        return result(Status.PASS,
                      "An account-level resource monitor caps total credit usage.",
                      [f"Warehouses without their own monitor: {len(uncovered)}"])
    if not uncovered:
        return result(Status.PASS,
                      "Every warehouse is assigned a resource monitor.")
    return result(Status.FAIL,
                  f"No account-level monitor exists and {len(uncovered)} warehouse(s) "
                  "have no resource monitor.",
                  [f"No monitor: {name}" for name in uncovered])


@check(
    "SFA-OPS-004", "Resource monitors have quotas and suspend actions", "OPS",
    requires=("show_resource_monitors",),
    waf_ref="Cost Optimization",
)
def resource_monitor_actions(store, config):
    """A resource monitor without a credit quota and a suspend trigger only
    notifies -- it cannot stop consumption. Flag monitors missing either."""
    rows = store.rows("show_resource_monitors")
    if not rows:
        return result(Status.NOT_TESTED,
                      "No resource monitors exist to evaluate (see SFA-OPS-003).")
    weak = []
    for row in rows:
        quota = as_int(row.get("credit_quota", ""), None)
        has_suspend = bool((row.get("suspend_at", "") or "").strip()
                           or (row.get("suspend_immediately_at", "") or "").strip())
        if quota is None or quota <= 0:
            weak.append(f"{row.get('name', '?')}: no credit quota")
        elif not has_suspend:
            weak.append(f"{row.get('name', '?')}: no suspend trigger")
    if not weak:
        return result(Status.PASS,
                      "All resource monitors define a quota and a suspend trigger.")
    return result(Status.FAIL,
                  f"{len(weak)} resource monitor(s) cannot actually stop consumption.",
                  weak)
