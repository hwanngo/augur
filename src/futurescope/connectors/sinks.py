import json
import urllib.request
from dataclasses import asdict
from pathlib import Path

from futurescope.connectors.base import SinkBase
from futurescope.engine.scoring import Detection


def _public(detection: Detection) -> dict:
    """Detection as a JSON-safe dict, dropping internal _-prefixed fields."""
    return {k: v for k, v in asdict(detection).items() if not k.startswith("_")}


def _post_json(url: str, payload: dict, timeout: float) -> int:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


class StdoutSink(SinkBase):
    """Human-readable detection lines on stdout (CLI default)."""
    def emit(self, detection: Detection) -> None:
        matched = len(detection.matched_steps)
        total = matched + len(detection.missing_steps)
        pct = round(detection.proximity * 100)
        print(f"[{detection.severity:8}] {detection.scenario_id}  {pct:3d}%  "
              f"{matched}/{total}  {detection.name}  hosts={detection.affected_hosts}")


class JsonlFileSink(SinkBase):
    """Append one detection JSON object per line to a file (durable, diffable)."""
    def __init__(self, path: str, mode: str = "a") -> None:
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(path, mode)

    def emit(self, detection: Detection) -> None:
        self._fh.write(json.dumps(_public(detection)) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()


class WebhookSink(SinkBase):
    """POST each detection as JSON to a URL (generic SOAR / webhook integration)."""
    def __init__(self, url: str, timeout: float = 5.0) -> None:
        self.url = url
        self.timeout = timeout

    def emit(self, detection: Detection) -> None:
        _post_json(self.url, _public(detection), self.timeout)


class SlackSink(WebhookSink):
    """POST a Slack-style {"text": ...} message per detection (ChatOps integration)."""
    def emit(self, detection: Detection) -> None:
        matched = len(detection.matched_steps)
        total = matched + len(detection.missing_steps)
        pct = round(detection.proximity * 100)
        hosts = ", ".join(detection.affected_hosts)
        text = (f":rotating_light: *{detection.severity}* {detection.name} "
                f"({detection.scenario_id}) — {pct}% ({matched}/{total}) on {hosts}")
        _post_json(self.url, {"text": text}, self.timeout)


# Roadmap (not implemented; see docs/adr/0004-connector-layer.md):
# JiraSink, CortexXsoarSink — vendor SDK Sinks, deferred.
