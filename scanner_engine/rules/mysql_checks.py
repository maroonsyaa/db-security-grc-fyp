"""Evaluate the FYP draft v1 MySQL rules. Severity is provisional."""
from .catalogue import active_rules, benchmark_metadata

RULES = active_rules("mysql")
if set(RULES) - {"MY-01", "MY-02", "MY-03"}:
    raise ValueError("New active rules require an implemented evaluator.")


def decide(rule, item, level):
    if level < int(RULES[rule]["profile"][1:]):
        return "N/A", "PROFILE_NOT_SELECTED"
    if item.get("collection_status") != "COLLECTED":
        return "UNKNOWN", item.get("reason", "No evidence")
    try:
        row = item["observed"][0]
        if rule == "MY-01":
            value = str(row["anonymous_account_count"])
            valid = value.isdecimal()
            passed = value == RULES[rule]["expected"]
        else:
            key = "require_secure_transport" if rule == "MY-02" else "log_error_verbosity"
            if row["Variable_name"] != key:
                return "UNKNOWN", "Unexpected variable"
            value = str(row["Value"]).upper()
            if rule == "MY-02":
                valid = value in ("ON", "OFF", "1", "0")
                passed = value in RULES[rule]["expected"]
            else:
                valid = value in ("1", "2", "3")
                passed = value == RULES[rule]["expected"]
    except (TypeError, KeyError, IndexError):
        return "UNKNOWN", "Malformed evidence"
    if not valid:
        return "UNKNOWN", "Unexpected value"
    return ("PASS" if passed else "FAIL"), f"Observed {value}. Expected {RULES[rule]['expected_display']}."


def evaluate_mysql(report, level):
    if level not in (1, 2):
        raise ValueError("Select 1 or 2")
    run = dict(report["run"], selected_profile=f"Level {level}", severity_status="PROPOSED")
    items = {i["rule_id"]: i for i in report["evidence"]}
    findings = []
    for rule, definition in RULES.items():
        item = items.get(rule, {"reason": run.get("reason", "Missing evidence")})
        status, reason = decide(rule, item, level)
        findings.append(dict(
            rule_id=rule, title=definition["title"], platform="mysql", run_id=run["run_id"],
            server_version=run.get("server_version"), inspection_account=run.get("inspection_account"),
            collected_at_utc=item.get("collected_at_utc"), evidence_source=item.get("query"),
            benchmark=benchmark_metadata(definition), area=definition["area"],
            severity=definition["severity"], expected=definition["expected_display"], observed=item.get("observed"),
            collection_status=item.get("collection_status", "UNKNOWN"), status=status, reason=reason))
    return {"run": run, "findings": findings}



