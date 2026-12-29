"""Shared Module A findings contract (schema 1.1.0). No database access here."""
from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID
import json
import re

if __package__:
    from .rules.catalogue import load_catalogue, benchmark_metadata
else:
    from rules.catalogue import load_catalogue, benchmark_metadata

SCHEMA_VERSION = "1.1.0"
OUTCOMES = ("PASS", "FAIL", "UNKNOWN", "N/A")
PLATFORMS = ("postgresql", "mysql")
PROFILES = ("L1", "L2")
ORIGINS = ("LIVE", "OFFLINE_REPLAY", "SYNTHETIC")
SEVERITIES = ("LOW", "MEDIUM", "HIGH")
REQUIRED_FINDING = (
    "schema_version", "catalogue_version", "run_id", "platform", "profile",
    "rule_id", "rule_profile", "title", "cis_item", "benchmark", "area",
    "query", "evidence_source", "observed", "expected", "outcome", "status",
    "reason", "collected_at_utc", "collection_status", "severity", "severity_status",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_target_name(value):
    """Accept a simple label only: no spaces, dots or @, so no IP or email."""
    require(isinstance(value, str) and
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value) is not None,
            "Target name must use only letters, numbers, - or _")
    return value


def utc_timestamp(value):
    """Convert an offset-aware timestamp to UTC; never guess a timezone."""
    if value is None:
        return None
    require(isinstance(value, str) and bool(value), "Timestamp must be a string")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(dt.utcoffset() is not None, "Timestamp must include a timezone offset")
    return dt.astimezone(timezone.utc).isoformat()


def validate_report(report):
    """Validate required fields, supported values and cross-record consistency."""
    require(isinstance(report, dict), "Report must be an object")
    require(report.get("schema_version") == SCHEMA_VERSION, "Unsupported schema version")
    origin = report.get("data_origin")
    require(origin in ORIGINS, "Invalid data origin")
    run = report.get("run")
    findings = report.get("findings")
    require(isinstance(run, dict) and isinstance(findings, list), "Missing run or findings")
    for k in ("schema_version", "catalogue_version", "run_id", "platform",
              "profile", "selected_profile", "status", "started_at_utc", "finished_at_utc",
              "target_name"):
        require(k in run, f"Missing run field: {k}")
    check_target_name(run["target_name"])
    require(run["schema_version"] == SCHEMA_VERSION, "Run schema version mismatch")
    require(isinstance(run["catalogue_version"], str) and bool(run["catalogue_version"]),
            "Missing catalogue version")
    require(isinstance(run["run_id"], str), "Invalid run ID")
    try:
        UUID(run["run_id"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Invalid run UUID") from exc
    require(run["platform"] in PLATFORMS and run["profile"] in PROFILES, "Invalid platform/profile")
    require(run["selected_profile"] == f"Level {run['profile'][1:]}", "Profile alias mismatch")
    require(run["status"] in ("COMPLETE", "INCOMPLETE"), "Invalid run status")
    for k in ("started_at_utc", "finished_at_utc", "evaluated_at_utc"):
        if k in run:
            value = run[k]
            require(isinstance(value, str) and utc_timestamp(value) == value, f"{k} must be UTC")
    require(datetime.fromisoformat(run["started_at_utc"]) <=
            datetime.fromisoformat(run["finished_at_utc"]), "Invalid run time order")
    seen = set()
    for f in findings:
        require(isinstance(f, dict), "Finding must be an object")
        for k in REQUIRED_FINDING:
            require(k in f, f"Missing finding field: {k}")
        for k in ("schema_version", "catalogue_version", "run_id", "platform", "profile"):
            require(f[k] == run[k], f"Finding/run mismatch: {k}")
        for k in ("rule_id", "title", "area", "cis_item", "reason"):
            require(isinstance(f[k], str) and bool(f[k].strip()), f"Invalid finding field: {k}")
        require(f["rule_id"] not in seen, "Duplicate rule in one run")
        seen.add(f["rule_id"])
        prefix = "PG-" if run["platform"] == "postgresql" else "MY-"
        require(f["rule_id"].startswith(prefix), "Rule ID/platform mismatch")
        require(f["rule_profile"] in PROFILES, "Invalid rule profile")
        require(f["outcome"] in OUTCOMES and f["status"] == f["outcome"], "Outcome/status mismatch")
        require(f["collection_status"] in ("COLLECTED", "UNKNOWN"), "Invalid collection status")
        require(f["severity"] in SEVERITIES and f["severity_status"] == "PROPOSED",
                "Invalid severity metadata")
        b = f["benchmark"]
        require(isinstance(b, dict), "Missing benchmark")
        for k in ("name", "version", "item", "profile", "cis_assessment", "relation"):
            require(isinstance(b.get(k), str) and b[k], f"Missing benchmark field: {k}")
        require(b["item"] == f["cis_item"] and b["profile"] == f"Level {f['rule_profile'][1:]}",
                "Benchmark metadata mismatch")
        require(b["cis_assessment"] in ("Automated", "Manual"), "Invalid CIS assessment type")
        require(f["query"] == f["evidence_source"] and
                (f["query"] is None or isinstance(f["query"], str)), "Query alias mismatch")
        require(f["expected"] is not None, "Missing expected condition")
        require(f["observed"] is None or isinstance(f["observed"], list), "Observed must be rows or null")
        if f["collected_at_utc"] is not None:
            require(utc_timestamp(f["collected_at_utc"]) == f["collected_at_utc"], "Collection time must be UTC")
        if f["collection_status"] == "COLLECTED":
            require(isinstance(f["observed"], list) and f["collected_at_utc"] is not None,
                    "Collected evidence lacks rows or timestamp")
            require(origin == "SYNTHETIC" or bool(f["query"]), "Collected evidence lacks query")
        if f["outcome"] in ("PASS", "FAIL"):
            require(f["collection_status"] == "COLLECTED", "Decision without collected evidence")
        if int(f["rule_profile"][1:]) > int(f["profile"][1:]):
            require(f["outcome"] == "N/A", "Excluded profile must be N/A")
    require(run["status"] != "COMPLETE" or bool(findings), "Complete run lacks findings")
    # Ensure JSON-compatible values and reject non-standard NaN/Infinity.
    json.dumps(report, allow_nan=False)
    return report


def standardise_report(source, profile, data_origin="LIVE", target_name=None):
    """Normalise evaluated findings without changing any completed decision."""
    require(profile in PROFILES, "Select L1 or L2")
    require(data_origin in ("LIVE", "OFFLINE_REPLAY"), "Unsupported evaluator origin")
    source = deepcopy(source)
    run = source["run"]
    require(run.get("selected_profile", f"Level {profile[1:]}") == f"Level {profile[1:]}",
            "Selected profile differs from evaluator output")
    catalogue = load_catalogue()
    version = catalogue["catalogue_version"]
    definitions = {r["rule_id"]: r for r in catalogue["rules"]
                   if r["platform"] == run["platform"] and r["implementation_status"] == "ACTIVE"}
    items = {}
    for f in source["findings"]:
        rid = f["rule_id"]
        require(rid in definitions and rid not in items, "Unexpected or duplicate evaluator rule")
        items[rid] = f
    if run["status"] == "COMPLETE":
        require(set(items) == set(definitions), "Complete run is missing active findings")
    run.update(schema_version=SCHEMA_VERSION, catalogue_version=version, profile=profile,
               selected_profile=f"Level {profile[1:]}", severity_status="PROPOSED",
               target_name=check_target_name(target_name))
    for k in tuple(run):
        if k.endswith("_at_utc"):
            run[k] = utc_timestamp(run[k])
    result = []
    for rid, definition in definitions.items():
        f = items.get(rid)
        if f is None:
            # Incomplete PostgreSQL run may have stopped before this rule.
            excluded = int(definition["profile"][1:]) > int(profile[1:])
            f = dict(rule_id=rid, platform=run["platform"], run_id=run["run_id"],
                     title=definition["title"], area=definition["area"],
                     benchmark=benchmark_metadata(definition), severity=definition["severity"],
                     expected=definition["expected"], observed=None, evidence_source=None,
                     collected_at_utc=None, collection_status="UNKNOWN",
                     status="N/A" if excluded else "UNKNOWN",
                     reason="PROFILE_NOT_SELECTED" if excluded else "NOT_ATTEMPTED",
                     server_version=run.get("server_version"),
                     inspection_account=run.get("inspection_account"))
        # Detect stale evaluator metadata rather than silently covering up a catalogue mismatch.
        require(f["title"] == definition["title"] and f["area"] == definition["area"],
                f"Evaluator/catalogue title or area mismatch: {rid}")
        require(f["benchmark"] == benchmark_metadata(definition), f"Benchmark mismatch: {rid}")
        require(f["severity"] == definition["severity"], f"Severity mismatch: {rid}")
        expected = definition["expected"]
        require(f["expected"] == expected or f["expected"] == definition.get("expected_display"),
                f"Expected-condition mismatch: {rid}")
        require(f["run_id"] == run["run_id"] and f["platform"] == run["platform"],
                f"Run identity mismatch: {rid}")
        if f.get("evidence_source") is not None:
            require(f["evidence_source"].strip() == definition["query"].strip(), f"Query mismatch: {rid}")
        f.update(schema_version=SCHEMA_VERSION, catalogue_version=version,
                 profile=profile, rule_profile=definition["profile"], cis_item=definition["cis_item"],
                 query=f.get("evidence_source"), outcome=f["status"], severity_status="PROPOSED",
                 expected_display=definition.get("expected_display", expected),
                 expected=expected, collected_at_utc=utc_timestamp(f.get("collected_at_utc")))
        result.append(f)
    return validate_report(dict(schema_version=SCHEMA_VERSION, data_origin=data_origin,
                                run=run, findings=result))
