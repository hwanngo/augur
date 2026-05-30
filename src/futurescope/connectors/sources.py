import json
import sys
from pathlib import Path
from typing import Iterable

from futurescope.ingest.jsonl import read_jsonl


class JsonlSource:
    """Read a single JSONL file (the first Source — wraps the existing reader)."""
    def __init__(self, path: str) -> None:
        self.path = path

    def read(self) -> Iterable[dict]:
        return read_jsonl(self.path)


class DirectorySource:
    """Read every file matching `glob` under `directory`, sorted by name, concatenated."""
    def __init__(self, directory: str, glob: str = "*.jsonl") -> None:
        self.directory = directory
        self.glob = glob

    def read(self) -> Iterable[dict]:
        events: list[dict] = []
        for f in sorted(Path(self.directory).glob(self.glob)):
            events.extend(read_jsonl(f))
        return events


class StdinSource:
    """Read JSONL events from standard input (e.g. piped from another tool)."""
    def read(self) -> Iterable[dict]:
        out: list[dict] = []
        for line in sys.stdin:
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out


# Roadmap (not implemented; see docs/adr/0004-connector-layer.md):
# SplunkSource, SentinelSource, ElasticSource — vendor SDK Sources, deferred.
