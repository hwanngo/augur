import os
from dataclasses import dataclass


@dataclass(frozen=True)
class AIConfig:
    generator: str            # "fake" | "claude"
    model: str
    temperature: float
    max_n: int
    max_tokens: int

    @property
    def api_key(self) -> str | None:
        return os.environ.get("ANTHROPIC_API_KEY")


def load_ai_config() -> AIConfig:
    return AIConfig(
        generator=os.environ.get("FUTURESCOPE_AI_GENERATOR", "fake"),
        model=os.environ.get("FUTURESCOPE_AI_MODEL", "claude-opus-4-8"),
        temperature=float(os.environ.get("FUTURESCOPE_AI_TEMPERATURE", "0.7")),
        max_n=int(os.environ.get("FUTURESCOPE_AI_MAX_N", "10")),
        max_tokens=int(os.environ.get("FUTURESCOPE_AI_MAX_TOKENS", "4096")),
    )
