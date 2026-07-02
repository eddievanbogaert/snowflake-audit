# snowflake-audit

A starter kit for auditing the implementation and use of Snowflake in
enterprise settings. It imports standard query exports (CSV) plus other
flat-file evidence, runs **deterministic, documented first-line analysis** in
plain Python, rolls results up into a **scoped work program / risk & control
matrix (RCM)**, and only then hands off to a model for clearly-attributed
second-line interpretation.

Audit criteria: the CIS Snowflake Foundations Benchmark v1.0.0 and the
Snowflake Well-Architected Framework (WAF). Framework references emitted by
the tool are *indicative* — verify them against the engagement copies before
issuing anything.

## Design principles

1. **Deterministic first.** Every first-line conclusion comes from documented
   Python over the evidence files: standard-library CSV parsing, no type
   inference, no model in the loop. Each check embeds its test logic in the
   report so a client auditor can retrace it by hand.
2. **Evidence discipline.** Every input file is SHA-256 hashed into an
   inventory; every finding cites the files behind it; missing evidence
   yields `NOT_TESTED`, never a guess.
3. **AI second, and on the record.** Model-assisted interpretation happens in
   an explicit handoff step with prompts that require citations,
   fact/inference separation, and confidence levels. When the built-in runner
   is used, the full request and response (including summarized model
   reasoning) is written to the workpapers for review and edit.

## Pipeline

```
evidence/client/*.csv ──► sfaudit inventory   (hash + chain of custody)
                      ──► sfaudit check       (deterministic findings: md/csv/json)
                      ──► sfaudit workprogram (scoped work program + RCM)
                      ──► sfaudit ai-bundle   (handoff bundle for interpretation)
                      ──► sfaudit ai-run      (optional: Anthropic API + transcript)
```

## Quickstart

```bash
pip install -e .            # core (Python 3.10+, PyYAML only)
pip install -e ".[ai]"      # optional: adds the Anthropic API runner

# Try it against the synthetic sample account:
sfaudit check evidence/sample
sfaudit workprogram --scope security_baseline --evidence-dir evidence/sample
sfaudit ai-bundle evidence/sample

# Real engagement: drop client exports into evidence/client/ (gitignored)
sfaudit check evidence/client --config engagement.yaml
```

Outputs land in `./workpapers/` (gitignored): `evidence_inventory.csv`,
`findings.{md,csv,json}`, `work_program.md`, `rcm.csv`, and AI bundles /
transcripts.

- **Evidence request & file naming:** [docs/evidence_request.md](docs/evidence_request.md)
- **Methodology & AI guardrails:** [docs/methodology.md](docs/methodology.md)

## What's inside

| Path | Purpose |
|---|---|
| `sfaudit/evidence.py` | CSV ingest, artifact registry, SHA-256 inventory |
| `sfaudit/checks/` | 27 deterministic checks (IAM / network / data protection / ops) |
| `sfaudit/config.py` | Engagement-tunable thresholds (documented defaults) |
| `sfaudit/report.py` | Findings workpapers (Markdown / CSV / JSON) |
| `rcm/controls.yaml` | Control library mapped to checks, CIS v1.0.0, and WAF |
| `rcm/scopes.yaml` | Scope presets (`full`, `security_baseline`, `iam`, ...) |
| `sfaudit/ai/` | Handoff bundles, reviewable prompts, optional API runner |
| `evidence/sample/` | Synthetic account with deliberate findings, used by tests |

`evidence/sample/` is entirely fictional and exists so the pipeline runs out
of the box. Client evidence belongs in `evidence/client/`, which git ignores.

## Customizing an engagement

- **Scope:** pick a preset (`--scope iam`) or list controls (`--control SFA-C-IAM-01`),
  or add engagement scopes to `rcm/scopes.yaml`.
- **Thresholds:** override defaults with `--config engagement.yaml`
  (see `sfaudit/config.py` for keys and rationale).
- **Controls:** extend `rcm/controls.yaml`; automated procedure references are
  validated against the check registry at load time.
- **Checks:** add a function under `sfaudit/checks/` with the `@check`
  decorator; the docstring *is* the documented test logic.

## Disclosure

Portions of this repository were developed with AI assistance (Anthropic's
Claude); all code, control content, and methodology are reviewed and
maintained by the author. This is a personal project: it is not affiliated
with or endorsed by any employer, and all sample data is synthetic.

## License

MIT — see [LICENSE](LICENSE).
