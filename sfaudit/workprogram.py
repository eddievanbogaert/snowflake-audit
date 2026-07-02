"""Compile a scoped work program and RCM from the YAML control library.

The library (``rcm/controls.yaml``) is the single source of truth for
controls; scope presets (``rcm/scopes.yaml``) select subsets by domain or
control id. Loading validates that every ``automated`` procedure references a
registered check, so the library cannot drift from the code.

Outputs:

* ``work_program.md`` -- procedures listed per control, ready to annotate;
* ``rcm.csv``         -- one row per control for the engagement RCM, with a
                         column linking automated procedures to check ids.

When check results are supplied (from ``sfaudit check``), the work program
pre-populates each automated procedure with its current status so the
remaining manual effort is obvious.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from sfaudit.checks import REGISTRY
from sfaudit.checks.base import CheckResult

DEFAULT_CONTROLS = Path(__file__).resolve().parent.parent / "rcm" / "controls.yaml"
DEFAULT_SCOPES = Path(__file__).resolve().parent.parent / "rcm" / "scopes.yaml"


@dataclass
class Procedure:
    type: str                    # "automated" | "manual"
    check: str = ""              # check id when automated
    description: str = ""        # text when manual


@dataclass
class Control:
    id: str
    title: str
    domain: str
    risk: str
    objective: str
    cis_ref: str = ""
    waf_ref: str = ""
    procedures: list[Procedure] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)


def load_controls(path: Path | str = DEFAULT_CONTROLS) -> list[Control]:
    data = yaml.safe_load(Path(path).read_text())
    controls = []
    for raw in data.get("controls", []):
        procedures = []
        for proc in raw.get("procedures", []):
            procedure = Procedure(
                type=proc["type"],
                check=proc.get("check", ""),
                description=(proc.get("description", "") or "").strip(),
            )
            if procedure.type == "automated":
                if procedure.check not in REGISTRY:
                    raise ValueError(
                        f"control {raw['id']}: automated procedure references "
                        f"unknown check {procedure.check!r}"
                    )
                procedure.description = REGISTRY[procedure.check].doc
            procedures.append(procedure)
        controls.append(
            Control(
                id=raw["id"], title=raw["title"], domain=raw["domain"],
                risk=(raw.get("risk", "") or "").strip(),
                objective=(raw.get("objective", "") or "").strip(),
                cis_ref=raw.get("cis_ref", ""), waf_ref=raw.get("waf_ref", ""),
                procedures=procedures, evidence=raw.get("evidence", []),
            )
        )
    return controls


def load_scopes(path: Path | str = DEFAULT_SCOPES) -> dict[str, dict]:
    return yaml.safe_load(Path(path).read_text()).get("scopes", {})


def select_controls(
    controls: list[Control],
    scope: str | None = None,
    control_ids: list[str] | None = None,
    scopes_path: Path | str = DEFAULT_SCOPES,
) -> list[Control]:
    """Filter the library by a named scope and/or explicit control ids."""
    selected = controls
    if scope:
        scopes = load_scopes(scopes_path)
        if scope not in scopes:
            raise KeyError(f"unknown scope {scope!r}; available: {sorted(scopes)}")
        preset = scopes[scope]
        domains = set(preset.get("domains", []))
        ids = set(preset.get("controls", []))
        selected = [
            c for c in selected if c.domain in domains or c.id in ids
        ]
    if control_ids:
        wanted = set(control_ids)
        unknown = wanted - {c.id for c in controls}
        if unknown:
            raise KeyError(f"unknown control id(s): {sorted(unknown)}")
        selected = [c for c in selected if c.id in wanted]
    return selected


def _status_lookup(results: list[CheckResult] | None) -> dict[str, CheckResult]:
    return {r.check_id: r for r in (results or [])}


def work_program_markdown(
    controls: list[Control],
    scope_name: str = "full",
    results: list[CheckResult] | None = None,
) -> str:
    """Render the scoped work program as a Markdown workpaper."""
    statuses = _status_lookup(results)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "# Snowflake Audit Work Program",
        "",
        f"Scope: **{scope_name}** — {len(controls)} control(s). Generated: {now}",
        "",
        "Framework references are indicative; verify against the engagement "
        "copies of the CIS Snowflake Foundations Benchmark v1.0.0 and the "
        "Snowflake Well-Architected Framework.",
    ]
    for domain in sorted({c.domain for c in controls}):
        lines += ["", f"## Domain: {domain}"]
        for control in [c for c in controls if c.domain == domain]:
            lines += [
                "",
                f"### {control.id} — {control.title}",
                "",
                f"**Risk:** {control.risk}",
                "",
                f"**Control objective:** {control.objective}",
                "",
                f"**Framework refs (indicative):** {control.cis_ref or '—'}"
                f"{' / WAF: ' + control.waf_ref if control.waf_ref else ''}",
                "",
                "**Procedures:**",
                "",
            ]
            for i, proc in enumerate(control.procedures, start=1):
                description = " ".join(proc.description.split())
                if proc.type == "automated":
                    status = statuses.get(proc.check)
                    status_note = (
                        f" — current result: **{status.status.value}** ({status.summary})"
                        if status else ""
                    )
                    lines.append(
                        f"{i}. *(automated: `{proc.check}`)* "
                        f"{description}{status_note}"
                    )
                else:
                    lines.append(f"{i}. *(manual)* {description}")
            if control.evidence:
                lines += ["", "**Evidence:**", ""]
                lines += [f"- {e}" for e in control.evidence]
    return "\n".join(lines) + "\n"


def rcm_csv(
    controls: list[Control],
    results: list[CheckResult] | None = None,
) -> str:
    """Render the scoped RCM as CSV (one row per control)."""
    statuses = _status_lookup(results)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["control_id", "domain", "title", "risk", "control_objective",
         "cis_ref", "waf_ref", "automated_checks", "automated_status",
         "manual_procedures", "evidence"]
    )
    for control in controls:
        automated = [p.check for p in control.procedures if p.type == "automated"]
        manual = [p.description for p in control.procedures if p.type == "manual"]
        auto_status = "; ".join(
            f"{check}={statuses[check].status.value}" if check in statuses else f"{check}=?"
            for check in automated
        )
        writer.writerow(
            [control.id, control.domain, control.title,
             " ".join(control.risk.split()), " ".join(control.objective.split()),
             control.cis_ref, control.waf_ref,
             "; ".join(automated), auto_status,
             " | ".join(" ".join(m.split()) for m in manual),
             "; ".join(control.evidence)]
        )
    return buffer.getvalue()
