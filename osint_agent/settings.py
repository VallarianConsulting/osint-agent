"""Environment configuration. Nothing that varies is hardcoded, and nothing invalid
is trusted: an out-of-range value keeps the default and is reported."""
from __future__ import annotations

from dataclasses import dataclass, field

from .http import DEFAULT_USER_AGENT

DEFAULTS = {
    "timeout_seconds": 10,
    "max_calls_per_minute": 12,
    "window_seconds": 60,
}


@dataclass
class Settings:
    timeout_seconds: int = DEFAULTS["timeout_seconds"]
    max_calls_per_minute: int = DEFAULTS["max_calls_per_minute"]
    window_seconds: int = DEFAULTS["window_seconds"]
    model: dict = field(default_factory=dict)
    user_agent: str = DEFAULT_USER_AGENT
    hibp_key: str = ""
    model_send_values: bool = False
    search: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)


def load_settings(env: dict | None = None) -> Settings:
    import os
    env = env if env is not None else os.environ
    s = Settings()
    for name, key, lo, hi in [
        ("OSINT_TIMEOUT_SECONDS", "timeout_seconds", 1, 120),
        ("OSINT_MAX_CALLS_PER_MINUTE", "max_calls_per_minute", 1, 200),
        ("OSINT_WINDOW_SECONDS", "window_seconds", 5, 3600),
    ]:
        raw = (env.get(name) or "").strip()
        if not raw:
            continue
        try:
            n = int(raw)
        except ValueError:
            s.warnings.append(f"{name} is not a number, keeping default {getattr(s, key)}")
            continue
        if not lo <= n <= hi:
            s.warnings.append(f"{name} out of range ({lo}..{hi}), keeping default {getattr(s, key)}")
            continue
        setattr(s, key, n)

    s.model = {
        "base_url": (env.get("OPENAI_BASE_URL") or "").strip(),
        "api_key": (env.get("OPENAI_API_KEY") or "").strip(),
        "model": (env.get("OPENAI_MODEL") or "").strip(),
    }
    s.hibp_key = (env.get("HIBP_API_KEY") or "").strip()
    flag = (env.get("OSINT_MODEL_SEND_VALUES") or "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        s.model_send_values = True
    elif flag:
        s.warnings.append("OSINT_MODEL_SEND_VALUES is not a yes/no value, keeping the default (values are not sent)")
    s.user_agent = (env.get("OSINT_USER_AGENT") or DEFAULT_USER_AGENT).strip()
    s.search = {
        "base_url": (env.get("SEARCH_BASE_URL") or "").strip(),
        "api_key": (env.get("SEARCH_API_KEY") or "").strip(),
    }
    return s
