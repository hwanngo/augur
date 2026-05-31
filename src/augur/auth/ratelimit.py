import threading
import time


class RateLimiter:
    """In-process per-key failure counter with lockout. Single-box use only."""
    def __init__(self, max_failures: int = 5, window_seconds: int = 900,
                 lockout_seconds: int = 900) -> None:
        self.max = max_failures
        self.window = window_seconds
        self.lockout = lockout_seconds
        self._fails: dict[str, list[float]] = {}
        self._locked: dict[str, float] = {}
        self._lock = threading.Lock()

    def is_locked(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            until = self._locked.get(key)
            if until is None:
                return False
            if now >= until:
                del self._locked[key]
                self._fails.pop(key, None)
                return False
            return True

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            xs = [t for t in self._fails.get(key, []) if now - t < self.window]
            xs.append(now)
            self._fails[key] = xs
            if len(xs) >= self.max:
                self._locked[key] = now + self.lockout

    def reset(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)
            self._locked.pop(key, None)
