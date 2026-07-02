"""Building blocks for deterministic checks.

A *check* is a plain Python function decorated with :func:`check`. It receives
the :class:`~sfaudit.evidence.EvidenceStore` and the
:class:`~sfaudit.config.AuditConfig` and returns a :class:`CheckResult`.

Design rules (kept deliberately strict so results are defensible):

* Checks read only the parsed evidence and config -- no network, no clock
  dependence, no randomness.
* Every result carries the evidence file(s) consulted and the specific rows
  that support the conclusion, so a reviewer can retrace the logic by hand.
* A check whose required evidence is missing returns ``NOT_TESTED`` with the
  reason, rather than guessing.
* ``REVIEW`` marks items that are inherently judgmental (inventories to
  discuss with the client, or configurations that need business context).
  These are the natural inputs to the AI-assisted interpretation stage.

Framework mappings (``cis_ref``, ``waf_ref``) are indicative pointers to help
locate the relevant guidance; verify each against the engagement's copy of the
CIS Snowflake Foundations Benchmark v1.0.0 and the Snowflake Well-Architected
Framework before relying on them in a deliverable.
"""

from __future__ import annotations

import enum
import functools
import inspect
from dataclasses import dataclass, field
from typing import Callable, TYPE_CHECKING

if TYPE_CHECKING:  # avoid import cycles at runtime
    from sfaudit.config import AuditConfig
    from sfaudit.evidence import EvidenceStore


class Status(enum.Enum):
    PASS = "PASS"            # objective criterion met
    FAIL = "FAIL"            # objective criterion not met
    REVIEW = "REVIEW"        # requires judgment / discussion; see details
    NOT_TESTED = "NOT_TESTED"  # required evidence missing or unusable


@dataclass
class CheckResult:
    check_id: str
    title: str
    status: Status
    summary: str                      # one-sentence conclusion
    domain: str                       # IAM / NET / DAT / OPS ...
    evidence: list[str] = field(default_factory=list)   # filenames consulted
    details: list[str] = field(default_factory=list)    # supporting rows/facts
    cis_ref: str = ""                 # indicative CIS v1.0.0 section(s)
    waf_ref: str = ""                 # indicative Snowflake WAF pillar
    logic: str = ""                   # plain-English restatement of the test


@dataclass(frozen=True)
class CheckDef:
    check_id: str
    title: str
    domain: str
    cis_ref: str
    waf_ref: str
    requires: tuple[str, ...]         # artifact keys the check needs
    func: Callable[["EvidenceStore", "AuditConfig"], CheckResult]

    @property
    def doc(self) -> str:
        return inspect.cleandoc(self.func.__doc__ or "")


#: Global registry, populated by the @check decorator at import time.
REGISTRY: dict[str, CheckDef] = {}


def check(check_id: str, title: str, domain: str, requires: tuple[str, ...],
          cis_ref: str = "", waf_ref: str = ""):
    """Register a check function.

    The decorator handles the boilerplate every check shares:

    * if any required artifact is missing, it short-circuits to NOT_TESTED
      with the ingest problem message;
    * it stamps the result with the check's id/title/domain/refs and the
      names of the evidence files actually consulted;
    * it records the function docstring as the documented test logic.
    """

    def decorator(func):
        @functools.wraps(func)
        def wrapper(store: "EvidenceStore", config: "AuditConfig") -> CheckResult:
            missing = [k for k in requires if not store.has(k)]
            if missing:
                reasons = "; ".join(
                    f"{k}: {store.problems.get(k, 'not provided')}" for k in missing
                )
                result = CheckResult(
                    check_id=check_id, title=title, domain=domain,
                    status=Status.NOT_TESTED,
                    summary=f"Required evidence unavailable ({reasons}).",
                )
            else:
                result = func(store, config)
                result.check_id = check_id
                result.title = title
                result.domain = domain
                result.evidence = sorted({store.source_name(k) for k in requires})
            result.cis_ref = cis_ref
            result.waf_ref = waf_ref
            result.logic = inspect.cleandoc(func.__doc__ or "")
            return result

        REGISTRY[check_id] = CheckDef(
            check_id=check_id, title=title, domain=domain,
            cis_ref=cis_ref, waf_ref=waf_ref, requires=requires, func=wrapper,
        )
        return wrapper

    return decorator


def result(status: Status, summary: str, details: list[str] | None = None) -> CheckResult:
    """Convenience constructor used inside check bodies; the decorator fills
    in id/title/domain/evidence/refs afterwards."""
    return CheckResult(
        check_id="", title="", domain="",
        status=status, summary=summary, details=details or [],
    )


# -- shared parsing helpers -------------------------------------------------

def as_int(value: str, default: int | None = None) -> int | None:
    """Parse an integer cell tolerantly ('' , 'null', '3.0' all handled)."""
    text = (value or "").strip().lower()
    if text in ("", "null", "none"):
        return default
    try:
        return int(float(text))
    except ValueError:
        return default


def is_true(value: str) -> bool:
    """Interpret Snowflake boolean-ish CSV cells ('true', 'TRUE', 'Y', '1')."""
    return (value or "").strip().lower() in ("true", "t", "y", "yes", "1", "on")


def active(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    """Filter ACCOUNT_USAGE rows to those not soft-deleted (DELETED_ON empty)."""
    return [r for r in rows if not (r.get("deleted_on") or "").strip()]
