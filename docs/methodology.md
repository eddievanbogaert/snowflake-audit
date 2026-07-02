# Methodology

## Stages and artifacts

| Stage | Command | Artifact | Nature |
|---|---|---|---|
| 1. Evidence intake | `sfaudit inventory` | `evidence_inventory.csv` | Deterministic |
| 2. First-line analysis | `sfaudit check` | `findings.{md,csv,json}` | Deterministic |
| 3. Work program / RCM | `sfaudit workprogram` | `work_program.md`, `rcm.csv` | Deterministic |
| 4. AI handoff | `sfaudit ai-bundle` | `ai_bundle/` | Deterministic packaging |
| 5. AI interpretation | `sfaudit ai-run` (or any approved tool) | `transcript.md` | Model-assisted, reviewed |

## Deterministic analysis

- **Parsing.** Standard-library CSV reading only. Headers are normalized to
  lowercase; values stay raw strings. No type inference, no imputation.
- **Statuses.** `PASS`/`FAIL` are reserved for objective criteria; `REVIEW`
  marks judgment items (inventories, business-context questions);
  `NOT_TESTED` means the required evidence was missing or unusable, with the
  reason recorded. Checks never guess around missing data.
- **Thresholds.** Every numeric judgment comes from `AuditConfig`
  (`sfaudit/config.py`), with documented defaults, and can be overridden per
  engagement. Threshold choices are engagement decisions, not tool facts.
- **Traceability.** Each result carries: the check id, the evidence files
  consulted, the supporting rows, the plain-English test logic (the check's
  docstring, reproduced verbatim in `findings.md`), and indicative framework
  references. Re-running `sfaudit check` on the same files yields the same
  results.
- **Frameworks.** CIS v1.0.0 / WAF references are pointers for the auditor,
  not reproductions of benchmark text. Verify section numbers against the
  engagement copies; the benchmark text itself is licensed by CIS.

## Work program and RCM

`rcm/controls.yaml` is the single source of truth: each control maps a risk
to an objective, automated procedures (validated against the check registry
at load time), manual procedures, and required evidence. Scopes select
controls by domain or id. When an evidence directory is supplied, automated
procedures are pre-populated with current results so the remaining manual
effort is explicit.

## AI-assisted interpretation (guardrails)

The model is used for **second-line interpretation only**: prioritizing
deterministic findings, suggesting business-context questions for REVIEW
items, drafting follow-up evidence requests and finding language, and
accelerating review of non-standard documentation.

Controls on that use:

1. **Explicit handoff.** Stage 5 only ever sees the outputs of stages 1–4
   (findings, digests, documents) — packaged in a bundle whose contents are
   listed and hashed. Raw evidence is excluded from bundles unless
   deliberately included with `--include-evidence`.
2. **Prompt discipline.** The prompts (versioned in
   `sfaudit/ai/prompts/`) require citation of check ids and files for every
   claim, explicit "Inference:" labeling of judgment, confidence levels, and
   prohibit invented framework references. Uncited output is discarded on
   review.
3. **Full transcript.** `sfaudit ai-run` records the exact request content
   (with SHA-256), model id, token usage, summarized model reasoning, and the
   complete response in the workpapers.
4. **Human adjudication.** Model output is a draft. The reviewer records what
   was adopted, edited, or discarded; findings are only ever issued from the
   auditor-owned workpapers, never directly from a transcript.
5. **Determinism boundary.** Nothing model-generated flows back into stages
   1–4. If interpretation suggests a new test, it is implemented as a
   documented check or a manual RCM procedure and re-run deterministically.

## Data handling

- `evidence/client/` and `workpapers/` are gitignored; nothing
  engagement-specific should ever be committed.
- Confirm the client has approved any external AI tool (including the
  Anthropic API) for the data classification involved *before* running
  stage 5; the bundle-first design lets you use an internally approved tool
  instead by pasting the bundle contents.
