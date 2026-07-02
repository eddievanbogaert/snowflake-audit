"""Command-line interface.

    sfaudit inventory   <evidence_dir>          -- hash and list evidence files
    sfaudit check       <evidence_dir>          -- run deterministic checks
    sfaudit workprogram [--scope NAME]          -- build work program + RCM
    sfaudit ai-bundle   <evidence_dir>          -- build AI handoff bundle
    sfaudit ai-run      <bundle_dir>            -- (optional) call the Anthropic API

All outputs land under the workpapers directory (default ``./workpapers``).
"""

from __future__ import annotations

import argparse
from pathlib import Path

from sfaudit import report, workprogram
from sfaudit.checks import run_checks
from sfaudit.config import AuditConfig
from sfaudit.evidence import EvidenceStore


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    print(f"wrote {path}")


def _load_and_check(args) -> tuple[EvidenceStore, list]:
    store = EvidenceStore.load(args.evidence_dir)
    config = AuditConfig.load(getattr(args, "config", None))
    results = run_checks(store, config)
    return store, results


def cmd_inventory(args) -> int:
    store = EvidenceStore.load(args.evidence_dir)
    _write(Path(args.out) / "evidence_inventory.csv", store.inventory_csv())
    for key, reason in sorted(store.problems.items()):
        print(f"note: {key}: {reason}")
    return 0


def cmd_check(args) -> int:
    store, results = _load_and_check(args)
    out = Path(args.out)
    _write(out / "evidence_inventory.csv", store.inventory_csv())
    _write(out / "findings.md", report.to_markdown(results, str(store.root)))
    _write(out / "findings.csv", report.to_csv(results))
    _write(out / "findings.json", report.to_json(results))
    counts = report.summarize(results)
    print("summary: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    return 1 if counts.get("FAIL") else 0


def cmd_workprogram(args) -> int:
    controls = workprogram.load_controls(args.controls)
    selected = workprogram.select_controls(
        controls, scope=args.scope,
        control_ids=args.control or None,
        scopes_path=args.scopes,
    )
    results = None
    if args.evidence_dir:
        store = EvidenceStore.load(args.evidence_dir)
        results = run_checks(store, AuditConfig.load(args.config))
    out = Path(args.out)
    _write(out / "work_program.md",
           workprogram.work_program_markdown(selected, args.scope or "custom", results))
    _write(out / "rcm.csv", workprogram.rcm_csv(selected, results))
    return 0


def cmd_ai_bundle(args) -> int:
    from sfaudit.ai import bundle

    store, results = _load_and_check(args)
    out = bundle.build_bundle(
        store, results,
        out_dir=args.out,
        prompt=args.prompt,
        documents=[Path(d) for d in args.document],
        include_evidence=args.include_evidence,
    )
    print(f"bundle written to {out}")
    return 0


def cmd_ai_run(args) -> int:
    from sfaudit.ai import runner

    out = runner.run_bundle(args.bundle_dir, args.out, model=args.model)
    print(f"transcript written to {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sfaudit",
        description="Deterministic-first toolkit for auditing Snowflake environments.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("inventory", help="hash and list evidence files")
    p.add_argument("evidence_dir")
    p.add_argument("--out", default="workpapers")
    p.set_defaults(func=cmd_inventory)

    p = sub.add_parser("check", help="run deterministic checks over evidence")
    p.add_argument("evidence_dir")
    p.add_argument("--out", default="workpapers")
    p.add_argument("--config", help="YAML file overriding threshold defaults")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("workprogram", help="build a scoped work program and RCM")
    p.add_argument("--scope", help="named scope from rcm/scopes.yaml (e.g. full, iam)")
    p.add_argument("--control", action="append", default=[],
                   help="explicit control id (repeatable)")
    p.add_argument("--controls", default=str(workprogram.DEFAULT_CONTROLS),
                   help="path to controls.yaml")
    p.add_argument("--scopes", default=str(workprogram.DEFAULT_SCOPES),
                   help="path to scopes.yaml")
    p.add_argument("--evidence-dir",
                   help="if given, pre-populate automated procedures with results")
    p.add_argument("--config", help="YAML file overriding threshold defaults")
    p.add_argument("--out", default="workpapers")
    p.set_defaults(func=cmd_workprogram)

    p = sub.add_parser("ai-bundle", help="build an AI handoff bundle")
    p.add_argument("evidence_dir")
    p.add_argument("--out", default="workpapers/ai_bundle")
    p.add_argument("--prompt", default="interpret_findings",
                   help="prompt template name (interpret_findings, review_document)")
    p.add_argument("--document", action="append", default=[],
                   help="client document to include for review (repeatable)")
    p.add_argument("--include-evidence", action="store_true",
                   help="copy raw evidence CSVs into the bundle")
    p.add_argument("--config", help="YAML file overriding threshold defaults")
    p.set_defaults(func=cmd_ai_bundle)

    p = sub.add_parser("ai-run", help="send a bundle to the Anthropic API (optional)")
    p.add_argument("bundle_dir")
    p.add_argument("--out", default="workpapers/ai_transcripts")
    p.add_argument("--model", default="claude-opus-4-8")
    p.set_defaults(func=cmd_ai_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
