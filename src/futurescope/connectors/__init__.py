from futurescope.connectors.base import Sink, SinkBase, Source
from futurescope.connectors.runner import run_hunt
from futurescope.connectors.sinks import JsonlFileSink, SlackSink, StdoutSink, WebhookSink
from futurescope.connectors.sources import DirectorySource, JsonlSource, StdinSource

SOURCES = {"jsonl": JsonlSource, "directory": DirectorySource, "stdin": StdinSource}
SINKS = {"stdout": StdoutSink, "jsonl": JsonlFileSink, "webhook": WebhookSink, "slack": SlackSink}


def get_source(name: str, **kwargs) -> Source:
    return SOURCES[name](**kwargs)


def get_sink(name: str, **kwargs) -> Sink:
    return SINKS[name](**kwargs)


__all__ = ["Source", "Sink", "SinkBase", "run_hunt", "get_source", "get_sink", "SOURCES", "SINKS"]
