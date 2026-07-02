"""Build an AI handoff bundle from deterministic outputs.

A bundle is a plain directory:

    ai_bundle/
      00_README.md           -- what the bundle is and how to use it
      01_prompt.md           -- the selected prompt template
      02_evidence_digest.md  -- what evidence was provided (names, hashes,
                                row counts, ingest problems) -- no raw data
      03_findings.json       -- full deterministic results
      documents/             -- (optional) client documents for review

By default the bundle contains *derived* material only (findings and file
metadata), not the raw evidence rows, so it can be shared with an AI tool
without re-disclosing the underlying exports. Pass ``include_evidence=True``
to copy the raw CSVs in when the review requires them and the tool is
approved for that data.
"""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path

from sfaudit import report
from sfaudit.checks.base import CheckResult
from sfaudit.evidence import ARTIFACTS, EvidenceStore

PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"

BUNDLE_README = """\
# AI handoff bundle

Generated: {now}

This bundle packages the *outputs* of the deterministic first-line analysis
for model-assisted interpretation. The deterministic results in
`03_findings.json` are authoritative; the model's task and reasoning rules are
in `01_prompt.md`.

Usage: provide `01_prompt.md` as the instruction and attach
`02_evidence_digest.md` and `03_findings.json` (plus anything under
`documents/`). Keep the model's full output alongside this bundle in the
workpapers, and record what was adopted, edited, or discarded during review.
"""


def evidence_digest(store: EvidenceStore) -> str:
    """Summarize the evidence set without reproducing row-level data."""
    lines = [
        "# Evidence digest",
        "",
        f"Evidence directory: `{store.root}`",
        "",
        "| Artifact | Source query | File | Rows |",
        "|---|---|---|---|",
    ]
    for key, spec in ARTIFACTS.items():
        if store.has(key):
            lines.append(
                f"| {key} | `{spec.source_query}` | {store.source_name(key)} "
                f"| {len(store.rows(key))} |"
            )
        else:
            lines.append(f"| {key} | `{spec.source_query}` | *not usable* | — |")
    if store.problems:
        lines += ["", "## Ingest problems", ""]
        lines += [f"- **{key}**: {reason}" for key, reason in sorted(store.problems.items())]
    lines += ["", "## File inventory (SHA-256)", ""]
    lines += ["```", store.inventory_csv().rstrip(), "```", ""]
    return "\n".join(lines)


def available_prompts() -> list[str]:
    return sorted(p.stem for p in PROMPTS_DIR.glob("*.md"))


def build_bundle(
    store: EvidenceStore,
    results: list[CheckResult],
    out_dir: Path | str,
    prompt: str = "interpret_findings",
    documents: list[Path] | None = None,
    include_evidence: bool = False,
) -> Path:
    """Write the bundle directory and return its path."""
    prompt_path = PROMPTS_DIR / f"{prompt}.md"
    if not prompt_path.exists():
        raise KeyError(f"unknown prompt {prompt!r}; available: {available_prompts()}")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    (out / "00_README.md").write_text(BUNDLE_README.format(now=now))
    (out / "01_prompt.md").write_text(prompt_path.read_text())
    (out / "02_evidence_digest.md").write_text(evidence_digest(store))
    (out / "03_findings.json").write_text(report.to_json(results))

    if documents:
        docs_dir = out / "documents"
        docs_dir.mkdir(exist_ok=True)
        for doc in documents:
            shutil.copy2(doc, docs_dir / Path(doc).name)

    if include_evidence:
        raw_dir = out / "evidence_raw"
        raw_dir.mkdir(exist_ok=True)
        for path in store.files.values():
            shutil.copy2(path, raw_dir / path.name)

    return out
