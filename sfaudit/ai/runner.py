"""Optional: send an AI handoff bundle to the Anthropic API.

Requires the ``anthropic`` package (``pip install sfaudit[ai]`` or
``pip install anthropic``) and an ``ANTHROPIC_API_KEY`` in the environment.
Nothing in the deterministic pipeline imports this module.

Auditability design:

* The full request content (prompt + attachments, byte for byte) and the full
  response -- including the model's summarized reasoning -- are written to a
  transcript in the output directory, so the workpapers show exactly what the
  model saw and said.
* The model and a content SHA-256 of the request are recorded so the run can
  be attributed and, if needed, repeated for comparison. Model outputs are not
  deterministic; the transcript, not reproducibility, is the review artifact.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MODEL = "claude-opus-4-8"

BUNDLE_PARTS = ("01_prompt.md", "02_evidence_digest.md", "03_findings.json")


def _compose_request_text(bundle_dir: Path) -> str:
    """Concatenate the bundle parts into one user message, clearly delimited."""
    sections = []
    for name in BUNDLE_PARTS:
        path = bundle_dir / name
        if not path.exists():
            raise FileNotFoundError(f"bundle is missing {name}; rebuild with `sfaudit ai-bundle`")
        sections.append(f"<file name=\"{name}\">\n{path.read_text()}\n</file>")
    docs_dir = bundle_dir / "documents"
    if docs_dir.is_dir():
        for doc in sorted(docs_dir.iterdir()):
            if doc.suffix.lower() in (".md", ".txt", ".csv", ".json"):
                sections.append(f"<file name=\"documents/{doc.name}\">\n{doc.read_text()}\n</file>")
    sections.append(
        "Follow the instructions in 01_prompt.md exactly, including its rules "
        "for citations, fact/inference separation, and output format."
    )
    return "\n\n".join(sections)


def run_bundle(
    bundle_dir: Path | str,
    out_dir: Path | str,
    model: str = DEFAULT_MODEL,
) -> Path:
    """Send the bundle to the API and write transcript files; returns out_dir."""
    try:
        import anthropic
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise SystemExit(
            "The 'anthropic' package is required for ai-run. "
            "Install it with: pip install anthropic"
        ) from exc

    bundle_dir = Path(bundle_dir)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    request_text = _compose_request_text(bundle_dir)
    request_sha = hashlib.sha256(request_text.encode()).hexdigest()

    client = anthropic.Anthropic()
    # Streaming keeps long analyses under HTTP timeouts; summarized thinking
    # is requested so the model's reasoning is documented in the transcript.
    with client.messages.stream(
        model=model,
        max_tokens=64000,
        thinking={"type": "adaptive", "display": "summarized"},
        messages=[{"role": "user", "content": request_text}],
    ) as stream:
        message = stream.get_final_message()

    thinking_parts = [b.thinking for b in message.content if b.type == "thinking" and b.thinking]
    text_parts = [b.text for b in message.content if b.type == "text"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    transcript = [
        "# AI interpretation transcript",
        "",
        f"Generated: {now}",
        f"Model: `{message.model}`",
        f"Request content SHA-256: `{request_sha}`",
        f"Stop reason: {message.stop_reason}",
        f"Tokens: input={message.usage.input_tokens}, output={message.usage.output_tokens}",
        "",
        "Reviewer note: model output below is a draft for auditor review. "
        "Record what was adopted, edited, or discarded.",
    ]
    if thinking_parts:
        transcript += ["", "## Model reasoning (summarized)", ""]
        transcript += thinking_parts
    transcript += ["", "## Model output", ""]
    transcript += text_parts

    (out / "transcript.md").write_text("\n".join(transcript) + "\n")
    (out / "request_sent.md").write_text(request_text)
    (out / "response_raw.json").write_text(
        json.dumps(message.model_dump(), indent=2, default=str)
    )
    return out
