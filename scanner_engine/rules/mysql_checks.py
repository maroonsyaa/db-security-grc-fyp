"""Evaluate the FYP draft v1 MySQL rules. Severity is provisional."""
RULES = {
    "MY-01": ("Anonymous accounts", "7.7", 1, "HIGH", "0"),
    "MY-02": ("Secure transport required", "8.1", 1, "HIGH", "ON or 1"),
    "MY-03": ("Error log verbosity", "6.3", 2, "LOW", "2"),
}


def decide(rule, item, level):
    if rule == "MY-03" and level == 1:
        return "N/A", "PROFILE_NOT_SELECTED"
    if item.get("collection_status") != "COLLECTED":
        return "UNKNOWN", item.get("reason", "No evidence")
    try:
        row = item["observed"][0]
        if rule == "MY-01":
            value = str(row["anonymous_account_count"])
            valid = value.isdecimal()
            passed = value == "0"
        else:
            key = "require_secure_transport" if rule == "MY-02" else "log_error_verbosity"
            if row["Variable_name"] != key:
                return "UNKNOWN", "Unexpected variable"
            value = str(row["Value"]).upper()
            if rule == "MY-02":
                valid = value in ("ON", "OFF", "1", "0")
                passed = value in ("ON", "1")
            else:
                valid = value in ("1", "2", "3")
                passed = value == "2"
    except (TypeError, KeyError, IndexError):
        return "UNKNOWN", "Malformed evidence"
    if not valid:
        return "UNKNOWN", "Unexpected value"
    return ("PASS" if passed else "FAIL"), f"Observed {value}. Expected {RULES[rule][4]}."


def evaluate_mysql(report, level):
    if level not in (1, 2):
        raise ValueError("Select 1 or 2")
    run = dict(report["run"], selected_profile=f"Level {level}", severity_status="PROPOSED")
    items = {i["rule_id"]: i for i in report["evidence"]}
    findings = []
    for rule, (title, number, minimum, severity, expected) in RULES.items():
        item = items.get(rule, {"reason": run.get("reason", "Missing evidence")})
        status, reason = decide(rule, item, level)
        findings.append(dict(
            rule_id=rule, title=title, platform="mysql", run_id=run["run_id"],
            server_version=run.get("server_version"), inspection_account=run.get("inspection_account"),
            collected_at_utc=item.get("collected_at_utc"), evidence_source=item.get("query"),
            benchmark=dict(name="CIS Oracle MySQL Community Server 8.4", version="1.1.0",
                           item=number, profile=f"Level {minimum}", cis_assessment="Automated",
                           relation="CIS-based check"),
            severity=severity, expected=expected, observed=item.get("observed"),
            collection_status=item.get("collection_status", "UNKNOWN"), status=status, reason=reason))
    return {"run": run, "findings": findings}

