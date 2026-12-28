"""Step 15 offline regression. Uses archived evidence, never a database connection."""
from copy import deepcopy
from datetime import datetime
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scanner_engine"))

from schema import standardise_report, validate_report, SCHEMA_VERSION, utc_timestamp, REQUIRED_FINDING
from rules.catalogue import load_catalogue
from rules.postgresql_checks import evaluate_postgresql
from rules.mysql_checks import evaluate_mysql


def read(name):
    return json.loads((ROOT / "shared_data" / name).read_text(encoding="utf-8-sig"))


def reject(report, message):
    try:
        validate_report(report)
    except ValueError:
        return
    raise AssertionError(f"Invalid report accepted: {message}")


def verify():
    contract = json.loads((ROOT / "scanner_engine/finding_schema.json").read_text(encoding="utf-8"))
    assert set(contract["$defs"]["finding"]["required"]) == set(REQUIRED_FINDING)
    assert contract["properties"]["schema_version"]["const"] == SCHEMA_VERSION
    print("JSON Schema contract and runtime required fields agree - PASS")
    pg = read("postgresql_findings_38500fac-99c9-4a78-9c99-21134ebe90fe.json")
    evidence = [{"rule_id": f["rule_id"], "query": f["evidence_source"],
                 "observed": f["observed"], "collection_status": f["collection_status"],
                 "collected_at_utc": f["collected_at_utc"]} for f in pg["findings"]]
    pg_eval = evaluate_postgresql({"run": pg["run"], "evidence": evidence}, ROOT / "approved_roles.json")
    outputs = [("PostgreSQL L1", standardise_report(pg_eval, "L1", "OFFLINE_REPLAY", "Offline-Replay"),
                ["FAIL","PASS","PASS","PASS","PASS"])]
    for level, rid, expected in [
        (1,"1b8a1b65-8f3f-4b7d-ac93-2cd80c4ae3ba",["PASS","FAIL","N/A"]),
        (2,"cacc5171-bf96-44db-932f-89b1ae1260e0",["PASS","FAIL","PASS"])
    ]:
        evidence_report = read(f"mysql_evidence_{rid}.json")
        evaluated = evaluate_mysql(evidence_report, level)
        outputs.append((f"MySQL L{level}", standardise_report(evaluated, f"L{level}", "OFFLINE_REPLAY", "Offline-Replay"), expected))
    catalogue = load_catalogue()
    rules = {r["rule_id"]:r for r in catalogue["rules"]}
    for label, report, expected in outputs:
        assert report["schema_version"] == SCHEMA_VERSION
        assert report["data_origin"] == "OFFLINE_REPLAY"
        assert report["run"]["target_name"] == "Offline-Replay"
        assert report["run"]["catalogue_version"] == catalogue["catalogue_version"]
        assert [f["outcome"] for f in report["findings"]] == expected
        for f in report["findings"]:
            r = rules[f["rule_id"]]
            assert f["status"] == f["outcome"] and f["area"] == r["area"]
            assert f["cis_item"] == r["cis_item"] and f["rule_profile"] == r["profile"]
            assert f["expected"] == r["expected"] and f["query"].strip() == r["query"].strip()
            assert f["collected_at_utc"].endswith("+00:00")
        assert report["run"]["started_at_utc"].endswith("+00:00")
        print(f"{label}: schema, catalogue metadata, UTC, outcomes - PASS")

    assert utc_timestamp("2026-12-20T19:17:29+08:00") == "2026-12-20T11:17:29+00:00"
    try:
        utc_timestamp("2026-12-20T19:17:29")
    except ValueError:
        pass
    else:
        raise AssertionError("Naive timestamp accepted")
    print("Timezone conversion and missing-offset rejection - PASS")

    incomplete = deepcopy(pg["run"])
    incomplete["status"] = "INCOMPLETE"
    result = evaluate_postgresql({"run": incomplete, "evidence": []}, ROOT / "approved_roles.json")
    converted = standardise_report(result, "L1", "OFFLINE_REPLAY", "Offline-Replay")
    assert len(converted["findings"]) == 5
    assert all(f["outcome"] == "UNKNOWN" and f["collected_at_utc"] is None
               and f["query"] is None for f in converted["findings"])
    print("Incomplete run: unattempted rules UNKNOWN, no invented evidence - PASS")

    sample = outputs[0][1]
    bad = deepcopy(sample); bad["findings"][0].pop("reason"); reject(bad,"missing reason")
    bad = deepcopy(sample); bad["findings"][0]["outcome"] = "PASS"; reject(bad,"alias mismatch")
    bad = deepcopy(sample); bad["findings"].append(deepcopy(bad["findings"][0])); reject(bad,"duplicate")
    bad = deepcopy(sample); bad["findings"][0]["collection_status"] = "UNKNOWN"; reject(bad,"uncollected FAIL")
    bad = deepcopy(sample); bad["findings"][0]["run_id"] = "different"; reject(bad,"run mismatch")
    bad = deepcopy(outputs[1][1]); bad["findings"][2].update(outcome="PASS",status="PASS"); reject(bad,"L2 under L1")
    bad = deepcopy(sample); bad["run"].pop("target_name"); reject(bad,"missing target name")
    bad = deepcopy(sample); bad["run"]["target_name"] = "192.168.1.10"; reject(bad,"IP as target name")
    print("Eight malformed or inconsistent reports rejected - PASS")
    print("STEP 15 OFFLINE VERIFICATION: PASS (no live scan; archived JSON unchanged)")


if __name__ == "__main__":
    verify()
