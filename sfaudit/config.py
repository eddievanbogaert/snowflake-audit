"""Audit configuration: thresholds used by deterministic checks.

Every numeric judgment a check makes (e.g. "how many ACCOUNTADMIN users is
too many") comes from this configuration, never from a constant buried in
check code. Defaults are documented here and can be overridden per engagement
with a YAML file passed to ``sfaudit check --config``.

Threshold defaults are starting points for discussion with the client, not
authoritative benchmark values -- always confirm them against the engagement's
agreed criteria (e.g. the CIS Snowflake Foundations Benchmark v1.0.0 text and
the client's own standards).
"""

from __future__ import annotations

from dataclasses import dataclass, fields
from pathlib import Path

import yaml


@dataclass
class AuditConfig:
    #: Minimum users holding ACCOUNTADMIN. Snowflake and CIS guidance both
    #: recommend at least two, so a single departure cannot lock the account.
    accountadmin_min_users: int = 2

    #: Maximum users holding ACCOUNTADMIN before we flag over-provisioning.
    accountadmin_max_users: int = 5

    #: Maximum users holding SECURITYADMIN before we flag over-provisioning.
    securityadmin_max_users: int = 5

    #: Warehouses should suspend within this many seconds of inactivity.
    warehouse_auto_suspend_max_seconds: int = 600

    #: Databases with Time Travel retention below this (days) are flagged.
    database_min_retention_days: int = 1

    #: Expected minimum for the MIN_DATA_RETENTION_TIME_IN_DAYS parameter.
    account_min_data_retention_days: int = 7

    @classmethod
    def load(cls, path: Path | str | None = None) -> "AuditConfig":
        """Build a config from defaults, optionally overridden by a YAML file.

        Unknown keys in the file are rejected so typos fail loudly instead of
        silently keeping a default.
        """
        config = cls()
        if path is None:
            return config
        data = yaml.safe_load(Path(path).read_text()) or {}
        valid = {f.name for f in fields(cls)}
        for key, value in data.items():
            if key not in valid:
                raise ValueError(
                    f"unknown config key {key!r}; valid keys: {sorted(valid)}"
                )
            setattr(config, key, int(value))
        return config
