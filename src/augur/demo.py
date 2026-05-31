import argparse
from augur.pipeline import build_backend, default_topology, default_scenarios
from augur.engine.runner import run_engine


def run_headless(log_paths, min_proximity: float = 0.30):
    backend = build_backend(log_paths, default_topology())
    detections = run_engine(backend, default_scenarios(), min_proximity=min_proximity)
    print("=" * 72)
    print(f"Augur — {len(detections)} scenario(s) matched (min_proximity={min_proximity})")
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
    parser = argparse.ArgumentParser(description="Augur demo")
    parser.add_argument("--logs", nargs="+", default=["sample_data/acceptance/demo_multi_os.jsonl"])
    parser.add_argument("--min-proximity", type=float, default=0.30)
    parser.add_argument("--no-serve", action="store_true", help="print detections and exit (CI)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true",
                        help="auto-reload the API when src/augur/*.py changes (dev)")
    args = parser.parse_args(argv)

    run_headless(args.logs, args.min_proximity)
    if args.no_serve:
        return
    import uvicorn
    print(f"Serving dashboard at http://127.0.0.1:{args.port}  (Ctrl-C to stop)")
    if args.reload:
        # Reload needs an import string + factory (uvicorn re-imports the app on change). The
        # factory create_app() takes no args, so pass the corpus through AUGUR_LOGS (single path).
        import os
        os.environ["AUGUR_LOGS"] = args.logs[0]
        if len(args.logs) > 1:
            print(f"[--reload] watching only {args.logs[0]} (AUGUR_LOGS takes a single path)")
        uvicorn.run("augur.api.app:create_app", factory=True, reload=True,
                    reload_dirs=["src/augur"], host="127.0.0.1", port=args.port)
        return
    from augur.api.app import create_app
    uvicorn.run(create_app(log_paths=args.logs), host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
