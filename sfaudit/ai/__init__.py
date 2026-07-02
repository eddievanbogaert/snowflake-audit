"""AI handoff: bundle deterministic outputs for model-assisted interpretation.

The deterministic pipeline (evidence -> checks -> report) never touches a
model. This subpackage handles the explicit handoff afterwards:

* :mod:`sfaudit.ai.bundle` writes a self-contained directory (findings,
  evidence digest, prompt) that can be pasted into any approved AI tool;
* :mod:`sfaudit.ai.runner` optionally sends a bundle to the Anthropic API and
  writes the full request/response transcript to the workpapers so the
  model's contribution is reviewable and attributable.
"""
