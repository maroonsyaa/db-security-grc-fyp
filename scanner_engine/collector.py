import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import psycopg
from dotenv import load_dotenv
from psycopg.rows import dict_row


if __package__:
    from .rules.catalogue import active_queries
else:
    from rules.catalogue import active_queries

POSTGRESQL_QUERIES = active_queries("postgresql")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def collect_postgresql_evidence():

    env_path = Path(__file__).resolve().parents[1] / ".env"
    load_dotenv(env_path, override=True)

    report = {
        "run": {
            "run_id": str(uuid4()),
            "platform": "postgresql",
            "started_at_utc": utc_now(),
            "status": "INCOMPLETE"
        },
        "evidence": []
    }

    try:
        with psycopg.connect(
            connect_timeout=5,
            sslmode="require",
            autocommit=True,
            options="-c default_transaction_read_only=on",
            row_factory=dict_row
        ) as conn:

            metadata = conn.execute("""
                SELECT current_user AS inspection_account,
                       current_database() AS database,
                       current_setting('server_version')
                           AS server_version,
                       current_setting('transaction_read_only')
                           AS transaction_read_only,
                       ssl AS tls_in_use,
                       version AS tls_version
                FROM pg_stat_ssl
                WHERE pid = pg_backend_pid()
            """).fetchone()

            if metadata is None:
                raise RuntimeError("Session metadata unavailable")

            report["run"].update(metadata)

            for rule_id, query in POSTGRESQL_QUERIES.items():

                item = {
                    "rule_id": rule_id,
                    "query": query.strip()
                }

                try:
                    item["observed"] = conn.execute(query).fetchall()
                    item["collection_status"] = "COLLECTED"

                except psycopg.Error as exc:
                    state = exc.sqlstate or ""

                    if conn.closed or state.startswith("08") or state in (
                        "57P01", "57P02", "57P03", "57P04"
                    ):
                        raise

                    item["observed"] = None
                    item["collection_status"] = "UNKNOWN"
                    item["reason"] = state or type(exc).__name__

                item["collected_at_utc"] = utc_now()
                report["evidence"].append(item)

        report["run"]["status"] = "COMPLETE"

    except Exception as exc:
        report["run"]["reason"] = type(exc).__name__

    report["run"]["finished_at_utc"] = utc_now()
    return report


if __name__ == "__main__":
    result = collect_postgresql_evidence()
    print(json.dumps(result, indent=2))

    if result["run"]["status"] != "COMPLETE":
        raise SystemExit(2)