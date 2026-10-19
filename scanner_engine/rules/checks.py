from dataclasses import dataclass


@dataclass
class Finding:
    rule_id: str
    title: str
    status: str      # PASS / FAIL / UNABLE_TO_ASSESS
    severity: str    # LOW / MEDIUM / HIGH
    evidence: str
    remediation: str


def check_elevated_roles(conn):
    """DB-01: roles with powerful privileges (only one admin expected)."""
    try:
        rows = conn.execute("""
            SELECT rolname FROM pg_roles
            WHERE (rolsuper OR rolcreaterole OR rolbypassrls OR rolreplication)
              AND rolname NOT LIKE 'pg\\_%'
        """).fetchall()
    except Exception as e:
        return Finding("DB-01", "Elevated roles", "UNABLE_TO_ASSESS", "HIGH",
                       str(e), "Grant read access to pg_roles")
    names = [r[0] for r in rows]
    if len(names) <= 1:
        return Finding("DB-01", "Elevated roles", "PASS", "HIGH",
                       f"Elevated roles: {names}", "-")
    return Finding("DB-01", "Elevated roles", "FAIL", "HIGH",
                   f"Elevated roles found: {names}",
                   "Review and revoke unnecessary elevated privileges")


def check_setting(conn, rule_id, title, setting, expected, severity, fix):
    """Generic rule: compare a pg_settings value to the expected baseline."""
    try:
        row = conn.execute(
            "SELECT setting FROM pg_settings WHERE name = %s", (setting,)
        ).fetchone()
    except Exception as e:
        return Finding(rule_id, title, "UNABLE_TO_ASSESS", severity, str(e), fix)
    if row is None:
        return Finding(rule_id, title, "UNABLE_TO_ASSESS", severity,
                       f"{setting} not found", fix)
    ok = row[0] in expected
    return Finding(rule_id, title, "PASS" if ok else "FAIL", severity,
                   f"{setting} = {row[0]} (expected one of {expected})",
                   "-" if ok else fix)