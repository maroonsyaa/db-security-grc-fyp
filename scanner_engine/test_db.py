from pathlib import Path

import psycopg
from dotenv import load_dotenv

env_path = Path(__file__).resolve().parents[1] / ".env"
load_dotenv(env_path, override=True)

with psycopg.connect(
    connect_timeout=5,
    sslmode="require",
    options="-c default_transaction_read_only=on"
) as conn:

    result = conn.execute("""
        SELECT current_user,
               current_database(),
               current_setting('transaction_read_only'),
               ssl,
               version
        FROM pg_stat_ssl
        WHERE pid = pg_backend_pid()
    """).fetchone()

    print("Connection successful!")
    print("Connected user:", result[0])
    print("Database:", result[1])
    print("Read-only transaction:", result[2])
    print("TLS enabled:", result[3])
    print("TLS version:", result[4])