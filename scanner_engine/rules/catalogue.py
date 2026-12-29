"""Shared rule catalogue; only implemented entries are executable."""
import json
from pathlib import Path

CATALOGUE_PATH = Path(__file__).with_name("catalogue.json")


def load_catalogue():
    with CATALOGUE_PATH.open(encoding="utf-8") as f:
        data = json.load(f)
    seen = set()
    for rule in data["rules"]:
        rid = rule["rule_id"]
        if rid in seen:
            raise ValueError(f"Duplicate rule ID: {rid}")
        seen.add(rid)
        if rule["platform"] not in ("postgresql", "mysql"):
            raise ValueError(f"Invalid platform: {rid}")
        if rule["implementation_status"] not in ("ACTIVE", "PLANNED"):
            raise ValueError(f"Invalid implementation status: {rid}")
        if rule["implementation_status"] == "ACTIVE":
            for field in ("query", "cis_item", "profile", "assessment",
                          "area", "expected", "comparator", "severity", "relation"):
                if rule.get(field) is None or rule[field] == "":
                    raise ValueError(f"Missing {field}: {rid}")
            if rule["profile"] not in ("L1", "L2"):
                raise ValueError(f"Invalid profile: {rid}")
    return data


def active_rules(platform):
    """Return the active rule definitions for a database platform."""
    return {r["rule_id"]: r for r in load_catalogue()["rules"]
            if r["platform"] == platform and r["implementation_status"] == "ACTIVE"}


def active_queries(platform):
    """Use the catalogue as the source of the SQL queries."""
    return {rid: rule["query"] for rid, rule in active_rules(platform).items()}


def benchmark_metadata(rule):
    return {
        **rule["cis_benchmark"],
        "item": rule["cis_item"],
        "profile": f"Level {rule['profile'][1:]}",
        "cis_assessment": rule["assessment"],
        "relation": rule["relation"],
    }
