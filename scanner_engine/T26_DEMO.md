# T26 sensitive-column demo

This prototype reports candidates based on column names. It returns an informational result with the location, data type, category and matched alias. It reads no table rows. The project catalogue still has eight active rules.

## Run with synthetic metadata

From the repository root:

```powershell
python .\scanner_engine\demo_sensitive_columns.py
```

The script should report eight visible columns and six matches. This mode needs only Python.

## Run against the local PostgreSQL 17 lab

1. In pgAdmin, open the Query Tool for the local `fyp_lab` database as `postgres`. Confirm your connection with `SELECT current_database(), current_user;`.
2. Open and run `scanner_engine/t26_postgresql_fixture.sql` once in that Query Tool. This creates the empty `t26_lab.customer_demo` table. It gives `dbsat_reader` permission to see the column metadata. If the schema already exists, the script stops instead of reusing an unknown table.
3. In PowerShell, activate the project environment or use its Python directly. Ensure `psycopg` is installed in that environment. For this demo alone, you can install it with `python -m pip install "psycopg[binary]"`.
4. From the repository root, run:

   ```powershell
   python .\scanner_engine\demo_sensitive_columns.py --postgres-lab
   ```

5. Enter your own lab password for `dbsat_reader` at the hidden prompt. The script connects to `127.0.0.1:5432/fyp_lab` over TLS and queries metadata in a read-only session.
6. Capture the account, database, `transaction_read_only`, `can_select_fixture_columns`, and match counts in your evidence screenshot. Expect eight visible columns, six matches, `transaction_read_only: true`, and `can_select_fixture_columns: false` with the scoped fixture permissions. Capture a second screenshot if the candidate list does not fit in one image.

If metadata is unavailable, the run exits with an error. If the reader can select fixture columns, check its existing inherited privileges. The demo still queries metadata only.

This demonstration uses a separate JSON format. Connect it to the shared assessment interface only after agreeing with Module B on how informational candidates will be represented.

## Module B handoff

The shared scanner contract is `scanner_engine/finding_schema.json`. With the project requirements installed and your own local laboratory databases and reader credentials configured in an ignored `.env`, run the existing Module A entry points from the repository root:

```powershell
python -m scanner_engine.run_assessment
python -m scanner_engine.run_mysql_assessment --level 1
```

The PostgreSQL entry point reads `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` and `PGPASSWORD`. The MySQL entry point expects `MYSQL_HOST=127.0.0.1`, `MYSQL_PORT=3306`, `MYSQL_USER=dbsat_reader` and your local `MYSQL_PASSWORD`. Generated findings appear under `shared_data/`. The archived local captures used by the existing offline regression commands are separate from the tracked code. For a clean checkout, the T26 synthetic run above is an independent smoke test.
