"""Check registry and runner.

Importing this package imports every check module, which registers its checks
into :data:`sfaudit.checks.base.REGISTRY` via the ``@check`` decorator.
"""

from __future__ import annotations

from sfaudit.checks import data_protection, iam, network, operations  # noqa: F401  (registration side effects)
from sfaudit.checks.base import REGISTRY, CheckDef, CheckResult, Status
from sfaudit.config import AuditConfig
from sfaudit.evidence import EvidenceStore

__all__ = ["REGISTRY", "CheckDef", "CheckResult", "Status", "run_checks"]


def run_checks(
    store: EvidenceStore,
    config: AuditConfig,
    check_ids: list[str] | None = None,
) -> list[CheckResult]:
    """Run all registered checks (or the given subset) in id order."""
    ids = sorted(check_ids if check_ids is not None else REGISTRY)
    unknown = [i for i in ids if i not in REGISTRY]
    if unknown:
        raise KeyError(f"unknown check id(s): {', '.join(unknown)}")
    return [REGISTRY[i].func(store, config) for i in ids]
