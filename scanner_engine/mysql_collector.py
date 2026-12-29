"""Step 12. Collect the three manually verified MySQL observations."""
import mysql.connector
if __package__:
    from . import mysql_session as lab
else:
    import mysql_session as lab

if __package__:
    from .rules.catalogue import active_queries
else:
    from rules.catalogue import active_queries

QUERIES = active_queries("mysql")


def collect_mysql_evidence():
    run = lab.new_run()
    evidence = []
    try:
        with lab.session(run) as cur:
            for rule, sql in QUERIES.items():
                item = dict(rule_id=rule, query=sql, observed=None, collection_status="UNKNOWN")
                try:
                    cur.execute(sql)
                    rows = cur.fetchall()
                    if len(rows) == 1:
                        item.update(observed=rows, collection_status="COLLECTED")
                    else:
                        item["reason"] = "Unexpected row count"
                except mysql.connector.Error as exc:
                    item["reason"] = lab.error_code(exc)
                    if exc.errno in (2006, 2013, 2055) or (exc.sqlstate or "").startswith("08"):
                        raise
                finally:
                    item["collected_at_utc"] = lab.now()
                    evidence.append(item)
        run["status"] = "COMPLETE"
    except Exception as exc:
        run["reason"] = lab.error_code(exc)
    run["finished_at_utc"] = lab.now()
    return {"run": run, "evidence": evidence}


if __name__ == "__main__":
    report = collect_mysql_evidence()
    print(lab.json.dumps(report, indent=2))
    lab.save(report, "evidence")
    raise SystemExit(0 if report["run"]["status"] == "COMPLETE" else 2)

