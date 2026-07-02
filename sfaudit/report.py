"""Render check results into workpaper files.

Three formats are produced from the same result objects so nothing can drift:

* ``findings.md``   -- human-readable workpaper with the documented logic for
                       every check (the "show your work" artifact);
* ``findings.csv``  -- flat table for tie-out and pivoting;
* ``findings.json`` -- machine-readable results consumed by the AI handoff.
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from datetime import datetime, timezone

from sfaudit.checks.base import CheckResult, Status

STATUS_ORDER = [Status.FAIL, Status.REVIEW, Status.NOT_TESTED, Status.PASS]


def summarize(results: list[CheckResult]) -> dict[str, int]:
    counts = {status.value: 0 for status in STATUS_ORDER}
    for item in results:
        counts[item.status.value] += 1
    return counts


def to_json(results: list[CheckResult]) -> str:
    payload = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "summary": summarize(results),
        "results": [
            {**asdict(item), "status": item.status.value} for item in results
        ],
    }
    return json.dumps(payload, indent=2)


def to_csv(results: list[CheckResult]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["check_id", "title", "domain", "status", "summary",
         "cis_ref", "waf_ref", "evidence", "details"]
    )
    for item in results:
        writer.writerow(
            [item.check_id, item.title, item.domain, item.status.value,
             item.summary, item.cis_ref, item.waf_ref,
             "; ".join(item.evidence), " | ".join(item.details)]
        )
    return buffer.getvalue()


def to_markdown(results: list[CheckResult], evidence_dir: str = "") -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    counts = summarize(results)
    lines = [
        "# Snowflake Configuration Review — First-Line Findings",
        "",
        f"Generated: {now}",
    ]
    if evidence_dir:
        lines.append(f"Evidence directory: `{evidence_dir}`")
    lines += [
        "",
        "All results in this report were produced by deterministic checks over "
        "the client-provided query exports. Each check documents its exact "
        "logic below; no model output is included in this file.",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "|---|---|",
    ]
    lines += [f"| {status.value} | {counts[status.value]} |" for status in STATUS_ORDER]

    for status in STATUS_ORDER:
        group = [r for r in results if r.status is status]
        if not group:
            continue
        lines += ["", f"## {status.value} ({len(group)})", ""]
        for item in group:
            lines += [
                f"### {item.check_id} — {item.title}",
                "",
                f"**Status:** {item.status.value}  ",
                f"**Domain:** {item.domain}  ",
                f"**Framework refs (indicative):** {item.cis_ref or '—'}"
                f"{' / ' + item.waf_ref if item.waf_ref else ''}  ",
                f"**Evidence:** {', '.join(f'`{e}`' for e in item.evidence) or '—'}",
                "",
                f"**Conclusion:** {item.summary}",
                "",
            ]
            if item.logic:
                lines += ["**Test logic:**", "", f"> {item.logic}".replace("\n", "\n> "), ""]
            if item.details:
                lines += ["**Supporting detail:**", ""]
                lines += [f"- {d}" for d in item.details]
                lines += [""]
    return "\n".join(lines) + "\n"
