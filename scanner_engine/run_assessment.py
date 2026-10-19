import json
from dataclasses import asdict
from pathlib import Path

import psycopg
from dotenv import load_dotenv

from rules.checks import check_elevated_roles, check_setting

load_dotenv()

with psycopg.connect() as conn:
    findings = [
        check_elevated_roles(conn),
        check_setting(conn, "DB-02", "Password hashing", "password_encryption",
                      ["scram-sha-256"], "HIGH",
                      "Set password_encryption = 'scram-sha-256'"),
        check_setting(conn, "DB-03", "SSL enabled", "ssl",
                      ["on"], "HIGH",
                      "Enable ssl in postgresql.conf and restart"),
        check_setting(conn, "DB-04", "Connection logging", "log_connections",
                      ["on"], "MEDIUM",
                      "Set log_connections = on"),
        check_setting(conn, "DB-05", "Statement logging", "log_statement",
                      ["ddl", "mod", "all"], "MEDIUM",
                      "Set log_statement to at least 'ddl'"),
    ]

for f in findings:
    print(f"{f.rule_id}  {f.status:<17} {f.severity:<7} {f.evidence}")

out_path = Path(__file__).resolve().parent.parent / "shared_data" / "sample_findings.json"
out_path.write_text(json.dumps([asdict(f) for f in findings], indent=2))
print(f"\nSaved {out_path}")