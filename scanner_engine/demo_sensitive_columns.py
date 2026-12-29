"""T26 demonstration using synthetic or exported column metadata."""

import argparse
import csv
from getpass import getpass
import json
import re
import sys


# Match whole name components. Longer aliases go first for clearer evidence.
ALIASES = {
    "email": ("email_address", "email", "e_mail"),
    "phone": ("phone_number", "phone", "telephone", "mobile"),
    "identity number": ("identity_number", "national_id", "nric", "passport", "ssn"),
    "address": ("postal_code", "postcode", "street", "address"),
    "date of birth": ("date_of_birth", "birth_date", "dob"),
    "password-related": ("password_hash", "password", "passwd", "pwd"),
}
PATTERNS = {
    category: re.compile(
        r"(?:^|_)(?P<alias>" + "|".join(map(re.escape, aliases)) + r")(?=_|$)",
        re.IGNORECASE,
    )
    for category, aliases in ALIASES.items()
}

# These tuples represent information_schema.columns results.
# Each tuple contains schema, table, column name and data type, with no row data.
SAMPLE_METADATA = [
    ("lab", "customer_demo", "customer_id", "integer"),
    ("lab", "customer_demo", "contact_email", "character varying"),
    ("lab", "customer_demo", "phone_number", "character varying"),
    ("lab", "customer_demo", "national_id", "text"),
    ("lab", "customer_demo", "street_address", "text"),
    ("lab", "customer_demo", "date_of_birth", "date"),
    ("lab", "customer_demo", "password_hash", "text"),
    ("lab", "customer_demo", "created_at", "timestamp"),
]


def identify_candidates(columns):
    candidates = []
    for schema, table, column, data_type in columns:
        for category, pattern in PATTERNS.items():
            match = pattern.search(column)
            if match:
                candidates.append(
                    {
                        "schema": schema,
                        "table": table,
                        "column": column,
                        "data_type": data_type,
                        "category": category,
                        "matched_alias": match.group("alias").lower(),
                    }
                )
    return candidates


def collect_postgresql_fixture():
    import psycopg

    password = getpass("PostgreSQL password for dbsat_reader: ")
    with psycopg.connect(
        host="127.0.0.1", port=5432, dbname="fyp_lab", user="dbsat_reader",
        password=password, sslmode="require", connect_timeout=5,
        options="-c default_transaction_read_only=on -c statement_timeout=5000",
    ) as conn:
        account, database, read_only = conn.execute(
            "SELECT current_user, current_database(), current_setting('transaction_read_only')"
        ).fetchone()
        columns = conn.execute("""
            SELECT table_schema, table_name, column_name, data_type
            FROM information_schema.columns
            WHERE table_schema = 't26_lab' AND table_name = 'customer_demo'
            ORDER BY ordinal_position
        """).fetchall()
        if not columns:
            raise ValueError(
                "No fixture columns are visible. Check the setup SQL and reader grants."
            )
        can_read_rows = conn.execute("""
            SELECT has_any_column_privilege(
                current_user, 't26_lab.customer_demo', 'SELECT'
            )
        """).fetchone()[0]
        expected_columns = {column for _, _, column, _ in SAMPLE_METADATA}
        if {column for _, _, column, _ in columns} != expected_columns:
            raise ValueError("Fixture metadata is incomplete or differs from the eight expected columns.")
        return columns, {
            "scanner_account": account,
            "database": database,
            "transaction_read_only": read_only == "on",
            "can_select_fixture_columns": can_read_rows,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument(
        "--metadata-stdin",
        action="store_true",
        help="Read a header and four columns of metadata CSV from standard input.",
    )
    sources.add_argument("--postgres-lab", action="store_true", help="Read the local PostgreSQL lab fixture.")
    args = parser.parse_args()
    columns = SAMPLE_METADATA
    source = "Synthetic column metadata fixture"
    session = {}
    if args.metadata_stdin:
        reader = csv.DictReader(sys.stdin)
        fields = ["table_schema", "table_name", "column_name", "data_type"]
        if reader.fieldnames != fields:
            parser.error("Expected CSV headers: " + ", ".join(fields))
        columns = [tuple(row[field] for field in fields) for row in reader]
        source = "Supplied column metadata CSV"
    if args.postgres_lab:
        try:
            import psycopg
        except ImportError:
            parser.exit(2, 'Install the scanner dependency with pip install "psycopg[binary]".\n')
        try:
            columns, session = collect_postgresql_fixture()
        except psycopg.Error as exc:
            parser.exit(2, f"PostgreSQL metadata unavailable (SQLSTATE {exc.sqlstate or 'unavailable'}).\n")
        except ValueError as exc:
            parser.exit(2, f"{exc}\n")
        source = "Live PostgreSQL information_schema.columns"
    candidates = identify_candidates(columns)
    print(
        json.dumps(
            {
                "evidence_source": source,
                **session,
                "result": "Informational",
                "visible_columns": len(columns),
                "matched_columns": len(
                    {(r["schema"], r["table"], r["column"]) for r in candidates}
                ),
                "candidates": candidates,
                "limitation": "Column names are indicators. No table rows were read.",
            },
            indent=2,
        )
    )
