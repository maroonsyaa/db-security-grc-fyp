"""Step 14 offline regression: no database connection and no configuration changes."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner_engine"))

from rules.catalogue import load_catalogue, active_queries
from rules.postgresql_checks import evaluate_postgresql
from rules.mysql_checks import evaluate_mysql
from collector import POSTGRESQL_QUERIES
from mysql_collector import QUERIES

def verify():
    rules = load_catalogue()["rules"]
    assert len(rules) == 25
    assert sum(r["platform"] == "postgresql" for r in rules) == 12
    assert sum(r["platform"] == "mysql" for r in rules) == 13
    assert sum(r["implementation_status"] == "ACTIVE" for r in rules) == 8
    assert len(POSTGRESQL_QUERIES) == 5 and len(QUERIES) == 3
    assert POSTGRESQL_QUERIES == active_queries("postgresql")
    assert QUERIES == active_queries("mysql")
    print("Catalogue: 25 planned total, 8 active, 17 inactive - PASS")

    pg = json.loads((ROOT / "shared_data/postgresql_findings_f4d200f6-3e11-4ae9-afa9-cbe5bf3a0a2b.json").read_text(encoding="utf-8-sig"))
    # Reconstruct evidence from the previously saved PostgreSQL findings.
    evidence = [{"rule_id": f["rule_id"], "query": f["evidence_source"],
                 "observed": f["observed"], "collection_status": f["collection_status"],
                 "collected_at_utc": f["collected_at_utc"]} for f in pg["findings"]]
    for item in evidence:
        assert item["query"].strip() == POSTGRESQL_QUERIES[item["rule_id"]].strip()
    result = evaluate_postgresql({"run": pg["run"], "evidence": evidence}, ROOT / "approved_roles.json")
    assert [f["status"] for f in result["findings"]] == ["FAIL","PASS","PASS","PASS","PASS"]
    print("PostgreSQL saved-evidence replay: FAIL PASS PASS PASS PASS - PASS")

    for level, rid, expected in [
        (1,"d422bebc-df01-4e4c-89eb-2a7f9b99ee28",["PASS","FAIL","N/A"]),
        (2,"1846d354-714b-4eb4-8ff3-d586ad030b95",["PASS","FAIL","PASS"])
    ]:
        report = json.loads((ROOT / f"shared_data/mysql_evidence_{rid}.json").read_text(encoding="utf-8-sig"))
        for item in report["evidence"]:
            assert item["query"] == QUERIES[item["rule_id"]]
        result = evaluate_mysql(report, level)
        assert [f["status"] for f in result["findings"]] == expected
        print(f"MySQL Level {level} saved-evidence replay: {' '.join(expected)} - PASS")
    print("OFFLINE REGRESSION: PASS (not a live database scan)")

if __name__ == "__main__":
    verify()

