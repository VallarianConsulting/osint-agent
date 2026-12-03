"""An injectable clock and a rate limiter. Both are testable without sleeping."""
from __future__ import annotations

from datetime import datetime, timezone


class Clock:
    def now(self) -> datetime:  # pragma: no cover - interface
        raise NotImplementedError


class SystemClock(Clock):
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FixedClock(Clock):
    def __init__(self, at: datetime):
        self._at = at

    def now(self) -> datetime:
        return self._at

    def advance(self, seconds: int) -> None:
        from datetime import timedelta
        self._at = self._at + timedelta(seconds=seconds)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


class RateLimiter:
    """Max `max_calls` per tool per `window_seconds`. Refuses instead of blocking:
    a tool that has to wait for a token is a tool that can hold up a whole run."""

    def __init__(self, clock: Clock, max_calls: int, window_seconds: int):
        if max_calls < 1 or window_seconds < 1:
            raise ValueError("rate limit needs max_calls >= 1 and window_seconds >= 1")
        self.clock = clock
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._hits: dict[str, list[datetime]] = {}

    def allow(self, key: str) -> bool:
        now = self.clock.now()
        hits = [h for h in self._hits.get(key, []) if (now - h).total_seconds() < self.window_seconds]
        if len(hits) >= self.max_calls:
            self._hits[key] = hits
            return False
        hits.append(now)
        self._hits[key] = hits
        return True

    def used(self, key: str) -> int:
        now = self.clock.now()
        return len([h for h in self._hits.get(key, []) if (now - h).total_seconds() < self.window_seconds])
