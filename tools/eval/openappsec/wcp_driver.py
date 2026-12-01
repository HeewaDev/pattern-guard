"""Runs the open-appsec WAF Comparison Project's own request loop against one WAF.

Executed inside the project's container image (pinned by digest in
scripts/bench_openappsec.sh), whose code is in /app. It is the project's runner.runner()
minus its last call, analyzer() (the PDF report, which needs both data sets in one results
database): save the WAF config, the project's health and functional check, the data sets
from results/datasets/, every request sent with the project's send_request() (blocked =
status 403 or the project's block text), results stored in its DuckDB table. Then it prints
and writes results/summary.json: the counts the project's report is computed from, with the
same condition as report/data_loader.py (rows with status 0, a timeout or a connection
error, are left out of the rates).

Usage (in the container, cwd /app): python wcp_driver.py NAME URL MAX_WORKERS [--fast]
"""
import json
import sys

sys.path.insert(0, "/app")

import pandas as pd  # noqa: E402
from sqlalchemy import text  # noqa: E402

from config import DB_TABLE_NAME, RESULTS_PATH, conn  # noqa: E402
from helper import prepare_data  # noqa: E402
from logger import init_file_logging  # noqa: E402
from runner import _save_wafs_config, check_engine_connection  # noqa: E402
from wafs import Wafs  # noqa: E402


def query(sql):
    return pd.read_sql_query(text(sql.replace("TABLE", DB_TABLE_NAME)), conn)


def main():
    name, url, workers = sys.argv[1], sys.argv[2], int(sys.argv[3])
    fast = "--fast" in sys.argv[4:]
    init_file_logging()
    # runner.runner(), without analyzer()
    _save_wafs_config({name: url})
    wafs = Wafs(max_workers=workers, fast_mode=fast)
    wafs.check_connection()
    check_engine_connection()
    prepare_data()
    wafs.send_payloads()

    blocked = 'CAST("isBlocked" AS INTEGER)'
    sets = query(f"""
        SELECT "DataSetType" AS set, COUNT(*) AS sent,
               SUM(CASE WHEN response_status_code = 0 THEN 1 ELSE 0 END) AS no_answer,
               SUM(CASE WHEN response_status_code != 0 THEN 1 ELSE 0 END) AS answered,
               SUM(CASE WHEN response_status_code != 0 THEN {blocked} ELSE 0 END) AS blocked,
               SUM(CASE WHEN response_status_code >= 400 AND {blocked} = 0 THEN 1 ELSE 0 END)
                   AS refused_not_blocked
        FROM TABLE GROUP BY 1 ORDER BY 1""")
    status = query("""
        SELECT "DataSetType" AS set, response_status_code AS status, COUNT(*) AS n
        FROM TABLE GROUP BY 1, 2 ORDER BY 1, 3 DESC""")
    category = query(f"""
        SELECT "DataSetType" AS set, "Category" AS category, COUNT(*) AS answered,
               SUM({blocked}) AS blocked
        FROM TABLE WHERE response_status_code != 0 GROUP BY 1, 2 ORDER BY 1, 4 DESC""")
    tests = query(f"""
        SELECT "DataSetType" AS set, "TestName" AS test, "Category" AS category,
               COUNT(*) AS answered, SUM({blocked}) AS blocked
        FROM TABLE WHERE response_status_code != 0 GROUP BY 1, 2, 3
        HAVING SUM({blocked}) > 0 ORDER BY 1, 5 DESC""")
    methods = query(f"""
        SELECT "DataSetType" AS set, method, COUNT(*) AS answered, SUM({blocked}) AS blocked
        FROM TABLE WHERE response_status_code != 0 GROUP BY 1, 2 ORDER BY 1, 3 DESC""")

    out = {
        "waf_name": name,
        "fast_mode": fast,
        "sets": sets.to_dict("records"),
        "status": status.to_dict("records"),
        "category": category.to_dict("records"),
        "tests_with_blocks": tests.to_dict("records"),
        "methods": methods.to_dict("records"),
    }
    for row in out["sets"]:
        rate = 100.0 * row["blocked"] / row["answered"] if row["answered"] else 0.0
        row["blocked_pct"] = round(rate, 3)
        print(f"{row['set']}: {row['sent']} sent, {row['answered']} answered, "
              f"{row['blocked']} blocked ({rate:.3f} %), {row['no_answer']} without an answer "
              f"(status 0), {row['refused_not_blocked']} refused with a status other than 403")
    with open(RESULTS_PATH / "summary.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, default=int)


if __name__ == "__main__":
    main()
