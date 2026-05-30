import argparse
import sys
from datetime import datetime, timezone

from futurescope.simulator.baseline import generate_baseline
from futurescope.simulator.config import SimConfig
from futurescope.simulator.profiles import default_profiles
from futurescope.simulator.sinks import JsonlBatchSink

_BASE = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def main(argv=None) -> None:
    p = argparse.ArgumentParser(prog="futurescope.simulator",
                                description="Deterministic multi-OS log generator (PoC)")
    p.add_argument("--batch", action="store_true", help="render one window to a JSONL file (default)")
    p.add_argument("--stream", action="store_true", help="(P4) continuous emit to a directory")
    p.add_argument("--seed", type=int, default=1337)
    p.add_argument("--duration", type=int, default=3600, help="simulated seconds")
    p.add_argument("--rate", type=int, default=12, help="events per minute")
    p.add_argument("--out", default="data/sim_feed.jsonl", help="output JSONL path (--batch)")
    args = p.parse_args(argv)

    if args.stream:
        print("--stream is implemented in P4; use --batch for now.", file=sys.stderr)
        return

    config = SimConfig(seed=args.seed, duration_seconds=args.duration, rate_per_minute=args.rate)
    raws = generate_baseline(default_profiles(), config, _BASE)
    sink = JsonlBatchSink(args.out)
    sink.write(raws)
    sink.close()
    print(f"wrote {len(raws)} events to {args.out}", file=sys.stderr)
    print(f"{len(raws)} events", file=sys.stdout)


if __name__ == "__main__":
    main()
