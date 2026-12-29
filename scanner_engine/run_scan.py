"""Run a database security assessment for PostgreSQL or MySQL."""
import argparse

from .schema import check_target_name


def main():
    parser = argparse.ArgumentParser(description="Run a database security assessment.")
    parser.add_argument("--platform", required=True, choices=("postgresql", "mysql"))
    parser.add_argument("--level", type=int, choices=(1, 2), default=1)
    parser.add_argument("--target-name", type=check_target_name, required=True)
    args = parser.parse_args()

    if args.platform == "postgresql":
        if args.level != 1:
            parser.error("The current PostgreSQL catalogue supports Level 1 only.")
        from .run_assessment import run as run_postgresql

        return run_postgresql(args.target_name)

    from .run_mysql_assessment import run as run_mysql

    return run_mysql(args.level, args.target_name)


if __name__ == "__main__":
    raise SystemExit(main())