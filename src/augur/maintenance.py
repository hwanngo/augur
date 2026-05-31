"""
Maintenance CLI for Augur.

Usage:
    python -m augur.maintenance prune [--days N] [--db PATH]

Environment:
    AUGUR_RETENTION_DAYS  retention window in days (default 90)
    AUGUR_DB              path to the sqlite database (default data/augur.db)
"""
import argparse
import os
from datetime import datetime, timedelta, timezone


def _resolve_cutoff(days: int) -> str:
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    return cutoff.isoformat()


def _do_prune(db_path: str, days: int) -> None:
    from augur.auth.store import connect, SessionStore, AuthEvents
    from augur.alerting.store import AlertStore
    from augur.generative.candidates import CandidateStore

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
    parser = argparse.ArgumentParser(prog="augur.maintenance",
                                     description="Augur maintenance tasks")
    sub = parser.add_subparsers(dest="command", required=True)

    prune_parser = sub.add_parser("prune", help="Delete old records from all stores")
    prune_parser.add_argument(
        "--days", type=int,
        default=int(os.environ.get("AUGUR_RETENTION_DAYS", "90")),
        help="Retain records newer than N days (default: 90 or AUGUR_RETENTION_DAYS)",
    )
    prune_parser.add_argument(
        "--db",
        default=os.environ.get("AUGUR_DB", "data/augur.db"),
        help="Path to sqlite database (default: data/augur.db or AUGUR_DB)",
    )

    args = parser.parse_args(argv)
    if args.command == "prune":
        _do_prune(args.db, args.days)


if __name__ == "__main__":
    main()
