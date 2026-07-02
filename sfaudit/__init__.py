"""sfaudit -- a deterministic-first toolkit for auditing Snowflake environments.

The package is organized around a simple pipeline:

1. ``sfaudit.evidence``     -- load and inventory client-provided CSV evidence
                               (outputs of standard SHOW / ACCOUNT_USAGE queries).
2. ``sfaudit.checks``       -- deterministic, documented first-line analysis.
                               Every check is plain Python over the parsed CSVs,
                               so results can be reproduced and explained to
                               client auditors line by line.
3. ``sfaudit.report``       -- render check results to Markdown / CSV / JSON
                               workpapers.
4. ``sfaudit.workprogram``  -- compile a scoped work program and risk & control
                               matrix (RCM) from the YAML control library.
5. ``sfaudit.ai``           -- package deterministic results and evidence
                               digests into an AI handoff bundle for
                               second-line interpretation, with prompts that
                               require cited evidence and explicit reasoning.

Only the core standard library (plus PyYAML for the control library) is used
for the deterministic stages. The optional AI runner requires the ``anthropic``
package.
"""

__version__ = "0.1.0"
