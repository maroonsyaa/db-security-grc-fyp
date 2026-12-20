"""Collect and evaluate PostgreSQL security evidence."""

import json
from pathlib import Path

if __package__:
    from .collector import collect_postgresql_evidence
    from .rules.postgresql_checks import evaluate_postgresql
else:
    from collector import collect_postgresql_evidence
    from rules.postgresql_checks import evaluate_postgresql


def main():
    project_root = Path(__file__).resolve().parents[1]
    policy_path = project_root / "approved_roles.json"

    collection = collect_postgresql_evidence()
    report = evaluate_postgresql(collection, policy_path)

    run_id = report["run"]["run_id"]
    output = project_root / "shared_data" / f"postgresql_findings_{run_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)

    payload = json.dumps(report, indent=2)
    output.write_text(payload + "\n", encoding="utf-8")

    for item in report["findings"]:
        print(f"{item['rule_id']}  {item['status']:<8} {item['reason']}")

    print(f"\nRun status: {report['run']['status']}")
    print(f"Saved: {output}")

    return 0 if report["run"]["status"] == "COMPLETE" else 2


if __name__ == "__main__":
    raise SystemExit(main())

