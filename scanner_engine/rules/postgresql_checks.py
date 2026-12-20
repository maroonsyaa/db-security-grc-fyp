"""Evaluate the five PostgreSQL FYP rule cards using collected evidence."""

import json
from pathlib import Path

from .catalogue import active_rules, benchmark_metadata

RULES = active_rules("postgresql")
if set(RULES) - {"PG-01", "PG-02", "PG-03", "PG-04", "PG-05"}:
    raise ValueError("New active rules require an implemented evaluator.")


def load_policy(path):
    """Read the lab's approved roles independently of the database."""
    try:
        policy = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None, "Approved-role file missing or unreadable"

    if not isinstance(policy, dict):
        return None, "Invalid approved-role file"

    version = policy.get("version")
    roles = policy.get("approved_roles")
    if not (
        isinstance(version, str)
        and version.strip()
        and isinstance(roles, list)
        and all(isinstance(name, str) and name.strip() for name in roles)
    ):
        return None, "Approved-role file requires a version and role-name list"

    return {"version": version.strip(), "approved_roles": roles}, None


def setting_value(evidence, setting):
    """Extract a readable single-value setting from the collector's rows."""
    if evidence is None or evidence["collection_status"] != "COLLECTED":
        return None
    rows = evidence["observed"]
    if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict):
        return rows[0].get(setting)
    return None


def evaluate_tls_floor(item, ssl_item):
    ssl = setting_value(ssl_item, "ssl")
    if ssl == "off":
        return {
            "status": "N/A",
            "reason_code": "PRECONDITION_NOT_MET",
            "reason": "Server TLS is disabled; see PG-05.",
        }
    if ssl != "on":
        return {"status": "UNKNOWN", "reason": "PG-05 TLS evidence unavailable."}
    if item["collection_status"] != "COLLECTED":
        return {
            "status": "UNKNOWN",
            "reason": item.get("reason", "TLS floor evidence unavailable"),
        }

    minimum = setting_value(item, "ssl_min_protocol_version")
    if minimum in RULES["PG-02"]["expected"]:
        preferred = minimum == "TLSv1.3"
        return {
            "status": "PASS",
            "reason": (
                "Configured TLS minimum meets the requirement (not the negotiated session TLS)."
                if preferred
                else "Configured minimum TLSv1.2 meets the requirement; TLSv1.3 is preferred. This is not the negotiated session TLS."
            ),
            "preferred_met": preferred,
        }
    if minimum in ("TLSv1", "TLSv1.1"):
        return {
            "status": "FAIL",
            "reason": "The configured minimum is below TLSv1.2.",
            "preferred_met": False,
        }
    return {"status": "UNKNOWN", "reason": "TLS minimum could not be interpreted."}


def evaluate_roles(item, policy, policy_error):
    result = {
        "approved_list_version": policy["version"] if policy else None,
    }
    if item["collection_status"] != "COLLECTED":
        return {**result, "status": "UNKNOWN", "reason": item.get("reason", "Role evidence unavailable")}
    if policy_error:
        return {**result, "status": "UNKNOWN", "reason": policy_error}

    rows = item["observed"]
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("rolname"), str)
        for row in rows
    ):
        return {**result, "status": "UNKNOWN", "reason": "Invalid role evidence"}

    approved = set(policy["approved_roles"])
    unexpected = [row["rolname"] for row in rows if row["rolname"] not in approved]
    if unexpected:
        return {
            **result,
            "status": "FAIL",
            "reason": "One or more observed roles are not approved.",
            "unapproved_roles": unexpected,
        }
    return {
        **result,
        "status": "PASS",
        "reason": "All observed roles are on the approved list.",
        "unapproved_roles": [],
    }


def evaluate_postgresql(collection, approved_path):
    """Return run metadata and a finding for each attempted evidence query."""
    run = dict(collection["run"])
    run["iso_umbrella_mapping"] = {
        "control": "A.8.9",
        "review_status": "PROPOSED",
    }

    policy, policy_error = load_policy(approved_path)
    run["approved_role_policy"] = {
        "file": Path(approved_path).name,
        "version": policy["version"] if policy else None,
    }

    evidence = {item["rule_id"]: item for item in collection["evidence"]}
    findings = []

    for rule_id, rule in RULES.items():
        if rule_id not in evidence:
            # An incomplete run may have stopped before this query.
            continue

        item = evidence[rule_id]
        finding = {
            "rule_id": rule_id,
            "title": rule["title"],
            "platform": run["platform"],
            "server_version": run.get("server_version"),
            "inspection_account": run.get("inspection_account"),
            "run_id": run["run_id"],
            "collected_at_utc": item["collected_at_utc"],
            "benchmark": benchmark_metadata(rule),
            "area": rule["area"],
            "severity": rule["severity"],
            "expected": rule["expected"],
            "evidence_source": item["query"],
            "observed": item["observed"],
            "collection_status": item["collection_status"],
        }

        if rule_id == "PG-02":
            result = evaluate_tls_floor(item, evidence.get("PG-05"))
            finding["depends_on"] = "PG-05"
        elif rule_id in ("PG-03", "PG-04"):
            result = evaluate_roles(item, policy, policy_error)
        else:
            setting = "log_connections" if rule_id == "PG-01" else "ssl"
            value = setting_value(item, setting)
            if value not in ("on", "off"):
                result = {
                    "status": "UNKNOWN",
                    "reason": item.get("reason", "Expected setting evidence unavailable."),
                }
            else:
                result = {
                    "status": "PASS" if value == rule["expected"] else "FAIL",
                    "reason": f"{setting} = {value}; expected {rule['expected']}.",
                }
            if rule_id == "PG-05":
                finding["coverage"] = "CIS 6.8 step 1 only (server TLS setting)"
        finding.update(result)
        findings.append(finding)

    return {"run": run, "findings": findings}


