import argparse
from futurescope.pipeline import build_backend, default_topology, default_scenarios
from futurescope.engine.runner import run_engine


def run_headless(log_paths, min_proximity: float = 0.30):
    backend = build_backend(log_paths, default_topology())
    detections = run_engine(backend, default_scenarios(), min_proximity=min_proximity)
    print("=" * 72)
    print(f"FutureScope — {len(detections)} scenario(s) matched (min_proximity={min_proximity})")
    print("=" * 72)
    for d in detections:
        matched = len(d.matched_steps)
        total = matched + len(d.missing_steps)
        pct = round(d.proximity * 100)
        print(f"[{d.severity:8}] {d.name}")
        print(f"           {d.scenario_id} — {matched}/{total} steps — {pct}% — hosts: {', '.join(d.affected_hosts)}")
        if d.missing_steps:
            print(f"           missing: {', '.join(s['name'] for s in d.missing_steps)}")
    if not detections:
        print("No scenarios matched.")
    print("=" * 72)
    return detections


def main(argv=None):
    parser = argparse.ArgumentParser(description="FutureScope demo")
    parser.add_argument("--logs", nargs="+", default=["sample_data/acceptance/demo.jsonl"])
    parser.add_argument("--min-proximity", type=float, default=0.30)
    parser.add_argument("--no-serve", action="store_true", help="print detections and exit (CI)")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    run_headless(args.logs, args.min_proximity)
    if args.no_serve:
        return
    import uvicorn
    from futurescope.api.app import create_app
    print(f"Serving dashboard at http://127.0.0.1:{args.port}  (Ctrl-C to stop)")
    uvicorn.run(create_app(log_paths=args.logs), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
