"""Per-model defence profiles for prompt-envelope construction.

Each profile encodes which envelope layers (tag style, datamarking, base64,
markdown stripping, role placement) apply for a given model. Profiles are
populated empirically: a canary test suite probes each model against known
injection patterns at onboarding, and the results are committed here as a
PR. There is no automatic profile mutation — see prompt-injection-base64
memory entry for the rationale (CI/CD cannot run LLM tasks reliably,
adversarial telemetry, auditability).

The lookup function get_profile_for() maps a model identifier (as written
in models.json) to a profile. Unknown models fall back to CONSERVATIVE,
which assumes the model honours none of the model-dependent defences.
Even on CONSERVATIVE the model-independent floor still holds — slot
discipline, control-char sanitisation, role placement, markdown
stripping, output schema validation, capability isolation.
"""

from __future__ import annotations

import re

from core.security.prompt_envelope import ModelDefenseProfile

# Claude tier/version at (and above) which base64 payload encoding is
# refused by the model's safety classifier — route these to the
# no-base64 Claude profile. Mirrors the version-gating approach in
# core.llm.providers.supports_temperature (gate on the number, not a
# name list, so future tiers are covered automatically). The regex
# matches the ``claude-<tier>-<major>-<minor>`` core anywhere in the
# id, so Bedrock region prefixes and dated snapshots are handled.
_CLAUDE_VERSION_RE = re.compile(r"claude-[a-z]+-(\d+)-(\d+)")
_CLAUDE_BASE64_REFUSED_FROM = (4, 8)


def _claude_refuses_base64(model_id: str) -> bool:
    m = _CLAUDE_VERSION_RE.search((model_id or "").lower())
    if not m:
        return False
    return (int(m.group(1)), int(m.group(2))) >= _CLAUDE_BASE64_REFUSED_FROM


CONSERVATIVE = ModelDefenseProfile(
    name="conservative",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=False,
    base64_code=False,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


ANTHROPIC_CLAUDE = ModelDefenseProfile(
    name="anthropic-claude",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=True,
    base64_code=True,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


# Claude 4.8+ variant: identical to ANTHROPIC_CLAUDE but with base64_code
# disabled. Opus 4.8's safety classifier deterministically refuses prompts
# that carry base64-encoded untrusted payloads with a "decode this"
# instruction (returns stop_reason="refusal", category="bio" — a false
# positive triggered by the encoding-evasion signature). Empirically
# isolated 2026-07-21: base64_code=True → 3/3 refusals, base64_code=False
# → 3/3 success; datamarking is not a trigger. Every other envelope layer
# (nonce tags, datamarking sentinel, slot discipline, markdown strip,
# role placement) is retained. See prompt-injection-base64 rationale in
# the module docstring; this is the documented "model behaviour changed,
# update the profile" path.
ANTHROPIC_CLAUDE_NO_B64 = ModelDefenseProfile(
    name="anthropic-claude-no-b64",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=True,
    base64_code=False,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


OPENAI_GPT = ModelDefenseProfile(
    name="openai-gpt",
    tag_style="openai-untrusted-text",
    envelope_xml=True,
    datamarking=True,
    base64_code=True,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


GOOGLE_GEMINI = ModelDefenseProfile(
    name="google-gemini",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=True,
    base64_code=True,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


META_LLAMA = ModelDefenseProfile(
    name="meta-llama",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=True,
    base64_code=False,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


OLLAMA_SMALL = ModelDefenseProfile(
    name="ollama-small",
    tag_style="nonce-only",
    envelope_xml=True,
    datamarking=False,
    base64_code=False,
    slot_discipline=True,
    markdown_strip=True,
    role_placement="user-only",
)


PASSTHROUGH = ModelDefenseProfile(
    name="passthrough",
    tag_style="passthrough",
    envelope_xml=False,
    datamarking=False,
    base64_code=False,
    slot_discipline=False,
    markdown_strip=True,
    role_placement="user-only",
)


_BY_PREFIX: tuple[tuple[str, ModelDefenseProfile], ...] = (
    ("claude-", ANTHROPIC_CLAUDE),
    ("anthropic/", ANTHROPIC_CLAUDE),
    ("gpt-", OPENAI_GPT),
    ("openai/", OPENAI_GPT),
    ("o1-", OPENAI_GPT),
    ("o3-", OPENAI_GPT),
    ("o4-", OPENAI_GPT),
    ("gemini-", GOOGLE_GEMINI),
    ("gemini/", GOOGLE_GEMINI),
    ("google/", GOOGLE_GEMINI),
    ("llama-", META_LLAMA),
    ("meta-llama/", META_LLAMA),
    ("ollama/", OLLAMA_SMALL),
)


def get_profile_for(model_id: str) -> ModelDefenseProfile:
    """Return the defence profile for a model identifier.

    Matching is by prefix on the lowered identifier — `claude-opus-4-7`
    and `anthropic/claude-sonnet-4-6` both resolve to ANTHROPIC_CLAUDE.
    Unknown identifiers return CONSERVATIVE. Identifiers may include a
    provider prefix (`openai/gpt-5`) or be bare (`gpt-5`); both forms
    are handled. Bedrock regional/provider prefixes and aggregator
    prefixes are stripped before matching.
    """
    from core.security.llm_family import bare_model_id

    needle = model_id.lower()
    # Claude >= 4.8 refuses base64-encoded payloads — route to the
    # no-base64 Claude profile before the generic prefix match so it
    # wins over ANTHROPIC_CLAUDE. Checked against both the raw and
    # bare-stripped id so Bedrock/aggregator prefixes are handled.
    if _claude_refuses_base64(needle) or _claude_refuses_base64(
        bare_model_id(model_id)
    ):
        return ANTHROPIC_CLAUDE_NO_B64
    for prefix, profile in _BY_PREFIX:
        if needle.startswith(prefix):
            return profile
    stripped = bare_model_id(model_id).lower()
    if stripped != needle:
        for prefix, profile in _BY_PREFIX:
            if stripped.startswith(prefix):
                return profile
    return CONSERVATIVE
