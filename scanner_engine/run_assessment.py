"""Collect and evaluate PostgreSQL security evidence."""

import argparse
import json
from pathlib import Path

if __package__:
    from .schema import check_target_name, standardise_report
    from .collector import collect_postgresql_evidence
    from .rules.postgresql_checks import evaluate_postgresql
else:
    from schema import check_target_name, standardise_report
    from collector import collect_postgresql_evidence
    from rules.postgresql_checks import evaluate_postgresql


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-name", type=check_target_name, required=True)
    args = parser.parse_args()
    return run(args.target_name)


def run(target_name):
    project_root = Path(__file__).resolve().parents[1]
    policy_path = project_root / "approved_roles.json"

    collection = collect_postgresql_evidence()
    report = evaluate_postgresql(collection, policy_path)

    report = standardise_report(report, "L1", target_name=target_name)
    run_id = report["run"]["run_id"]
    output = project_root / "shared_data" / f"postgresql_findings_{run_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)

    payload = json.dumps(report, indent=2, allow_nan=False)
    with output.open("x", encoding="utf-8") as f:
        f.write(payload + "\n")

    for item in report["findings"]:
        print(f"{item['rule_id']}  {item['status']:<8} {item['reason']}")

    print(f"\nRun status: {report['run']['status']}")
    print(f"Saved: {output}")

    return 0 if report["run"]["status"] == "COMPLETE" else 2


if __name__ == "__main__":
    raise SystemExit(main())