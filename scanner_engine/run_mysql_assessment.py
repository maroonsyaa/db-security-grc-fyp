"""Step 13. Save raw evidence and findings with a shared ID."""
import argparse
if __package__:
    from .schema import check_target_name, standardise_report
    from . import mysql_session as lab
    from .mysql_collector import collect_mysql_evidence
    from .rules.mysql_checks import evaluate_mysql
else:
    from schema import check_target_name, standardise_report
    import mysql_session as lab
    from mysql_collector import collect_mysql_evidence
    from rules.mysql_checks import evaluate_mysql


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--level", type=int, choices=(1, 2), required=True)
    parser.add_argument("--target-name", type=check_target_name, required=True)
    args = parser.parse_args()
    return run(args.level, args.target_name)


def run(level, target_name):
    evidence = collect_mysql_evidence()
    evidence["run"]["selected_profile"] = f"Level {level}"
    lab.save(evidence, "evidence")
    result = evaluate_mysql(evidence, level)
    result["run"]["evaluated_at_utc"] = lab.now()  # record evaluation timestamp for tracking
    result = standardise_report(result, f"L{level}", target_name=target_name)
    for f in result["findings"]:
        print(f"{f['rule_id']}  {f['status']:<8} {f['reason']}")
    print("Run status:", result["run"]["status"])
    lab.save(result, "findings")
    return 0 if result["run"]["status"] == "COMPLETE" else 2


if __name__ == "__main__":
    raise SystemExit(main())