"""
Maintenance CLI for FutureScope.

Usage:
    python -m futurescope.maintenance prune [--days N] [--db PATH]

Environment:
    FUTURESCOPE_RETENTION_DAYS  retention window in days (default 90)
    FUTURESCOPE_DB              path to the sqlite database (default data/futurescope.db)
"""
import argparse
import os
from datetime import datetime, timedelta, timezone


def _resolve_cutoff(days: int) -> str:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    return cutoff.isoformat()


def _do_prune(db_path: str, days: int) -> None:
    from futurescope.auth.store import connect, SessionStore, AuthEvents
    from futurescope.alerting.store import AlertStore
    from futurescope.generative.candidates import CandidateStore

    cutoff = _resolve_cutoff(days)
    conn = connect(db_path)

    sessions_deleted = SessionStore(conn).prune_expired(cutoff)
    events_deleted = AuthEvents(conn).prune(cutoff)
    alerts_deleted = AlertStore(conn).prune(cutoff)
    candidates_deleted = CandidateStore(conn).prune(cutoff)

    print(
        f"pruned: sessions={sessions_deleted} auth_events={events_deleted} "
        f"alerts={alerts_deleted} candidates={candidates_deleted}"
    )


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(prog="futurescope.maintenance",
                                     description="FutureScope maintenance tasks")
    sub = parser.add_subparsers(dest="command", required=True)

    prune_parser = sub.add_parser("prune", help="Delete old records from all stores")
    prune_parser.add_argument(
        "--days", type=int,
        default=int(os.environ.get("FUTURESCOPE_RETENTION_DAYS", "90")),
        help="Retain records newer than N days (default: 90 or FUTURESCOPE_RETENTION_DAYS)",
    )
    prune_parser.add_argument(
        "--db",
        default=os.environ.get("FUTURESCOPE_DB", "data/futurescope.db"),
        help="Path to sqlite database (default: data/futurescope.db or FUTURESCOPE_DB)",
    )

    args = parser.parse_args(argv)
    if args.command == "prune":
        _do_prune(args.db, args.days)


if __name__ == "__main__":
    main()
