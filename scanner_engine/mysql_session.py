"""MySQL lab connection and evidence collection."""
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from uuid import uuid4

import mysql.connector
from dotenv import dotenv_values

ENV_PATH = Path(__file__).resolve().parents[1] / ".env"
TLS_VERSIONS = ("TLSv1.2", "TLSv1.3")
ACCOUNT = "dbsat_reader@127.0.0.1"


def connect_scanner():
    config = dotenv_values(ENV_PATH, interpolate=False)
    if (config.get("MYSQL_HOST"), config.get("MYSQL_PORT"), config.get("MYSQL_USER")) != (
        "127.0.0.1", "3306", "dbsat_reader"
    ):
        raise RuntimeError("Check MYSQL_HOST, MYSQL_PORT and MYSQL_USER in the project .env.")
    if not config.get("MYSQL_PASSWORD"):
        raise RuntimeError("MYSQL_PASSWORD is missing from the project .env.")

    return mysql.connector.connect(
        host=config["MYSQL_HOST"],
        port=int(config["MYSQL_PORT"]),
        user=config["MYSQL_USER"],
        password=config["MYSQL_PASSWORD"],
        connection_timeout=5,
        autocommit=True,
        ssl_disabled=False,
        tls_versions=list(TLS_VERSIONS),
    )


def now():
    return datetime.now(timezone.utc).isoformat()


def new_run():
    return dict(run_id=str(uuid4()), platform="mysql", started_at_utc=now(),
                status="INCOMPLETE")


def error_code(exc):
    if isinstance(exc, mysql.connector.Error):
        return f"MYSQL_{exc.errno}_{exc.sqlstate}"
    if isinstance(exc, RuntimeError):
        return str(exc)
    return type(exc).__name__


def save(report, kind):
    out = ENV_PATH.parent / "shared_data"
    out.mkdir(exist_ok=True)
    path = out / f"mysql_{kind}_{report['run']['run_id']}.json"
    with path.open("x", encoding="utf-8") as target:
        json.dump(report, target, indent=2)
        target.write("\n")
    print("Saved", path)


@contextmanager
def session(run):
    with connect_scanner() as conn, conn.cursor(dictionary=True) as cur:
        cur.execute("SHOW SESSION STATUS LIKE 'Ssl_version'")
        row = cur.fetchone()
        if not row or row["Value"] not in TLS_VERSIONS:
            raise RuntimeError("TLS not confirmed")
        run.update(tls_in_use=True, tls_version=row["Value"])
        cur.execute("SET SESSION TRANSACTION READ ONLY")
        conn.start_transaction(readonly=True)
        try:
            cur.execute("SELECT VERSION() AS version, CURRENT_USER() AS account, "
                        "@@session.transaction_read_only AS ro")
            info = cur.fetchone()
            if not info or info["account"] != ACCOUNT:
                raise RuntimeError("Unexpected inspection account")
            if int(info["ro"]) != 1 or not conn.in_transaction:
                raise RuntimeError("Read-only transaction not confirmed")
            run.update(server_version=info["version"], inspection_account=ACCOUNT,
                       transaction_read_only="on", database=None)
            yield cur
        finally:
            conn.rollback()

