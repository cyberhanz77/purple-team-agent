from __future__ import annotations

import os
from typing import Literal

from pydantic_ai.models.openai import OpenAIChatModel, OpenAIChatModelSettings
from pydantic_ai.providers.ollama import OllamaProvider

from shared.guardrails import log_tool_event

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
FAST_MODEL_NAME = os.getenv("FAST_MODEL", "qwen3.5:4b")
REASONING_MODEL_NAME = os.getenv("REASONING_MODEL", "gpt-oss:20b")
REASONING_EFFORT = os.getenv("REASONING_EFFORT", "medium").strip().lower()


def get_tier(tier: Literal["fast", "reasoning"], stage: str) -> tuple[OpenAIChatModel, OpenAIChatModelSettings, str]:
    """Return a configured local model, isolated settings, and model label for the requested tier."""
    if tier == "fast":
        model_name = FAST_MODEL_NAME
        settings = OpenAIChatModelSettings(max_tokens=4096, timeout=180.0)
    else:
        model_name = REASONING_MODEL_NAME
        settings = OpenAIChatModelSettings(max_tokens=6144, timeout=300.0)
        if REASONING_EFFORT in {"low", "medium", "high"} and model_name.startswith("gpt-oss"):
            settings["openai_reasoning_effort"] = REASONING_EFFORT

    log_tool_event("router", "select_model", {"stage": stage, "tier": tier, "model": model_name}, "ok")
    model = OpenAIChatModel(
        model_name=model_name,
        provider=OllamaProvider(base_url=OLLAMA_BASE_URL),
    )
    return model, settings, model_name


def should_escalate_cycle(appsec_severity: str, soc_verdict: str) -> tuple[bool, str]:
    """Escalate to the reasoning tier if either track finds real risk or ambiguity."""
    if appsec_severity.lower() in {"high", "critical"}:
        return True, f"AppSec severity={appsec_severity}"
    if soc_verdict.lower() in {"true_positive", "needs_human_review"}:
        return True, f"SOC verdict={soc_verdict}"
    return False, "Low-risk benign cycle"
