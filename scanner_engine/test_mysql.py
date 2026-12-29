"""Step 11. Run with the project virtual environment."""
if __package__:
    from . import mysql_session as lab
else:
    import mysql_session as lab


def main():
    run = lab.new_run()
    run["test"] = "MY-CONNECT"
    try:
        with lab.session(run):
            pass
        run.update(status="COMPLETE", result="PASS")
    except Exception as exc:
        run.update(reason=lab.error_code(exc), result="UNVERIFIED")
    run["finished_at_utc"] = lab.now()
    print(lab.json.dumps(run, indent=2))
    lab.save({"run": run}, "connection")
    return 0 if run["status"] == "COMPLETE" else 2


if __name__ == "__main__":
    raise SystemExit(main())

