import sys
import time
import boto3

AWS_REGION = "ap-southeast-1"
ATHENA_CATALOG = "AwsDataCatalog"
ATHENA_DATABASE = "kalo_data_shopee"
ATHENA_WORKGROUP = "local_query"


def query_athena(sql: str, database: str = ATHENA_DATABASE) -> list[dict]:
    """直接走 Managed Query Results 执行 Athena 查询并返回字典列表，不依赖任何 S3 桶。"""
    athena = boto3.client("athena", region_name=AWS_REGION)
    qid = athena.start_query_execution(
        QueryString=sql,
        QueryExecutionContext={"Catalog": ATHENA_CATALOG, "Database": database},
        WorkGroup=ATHENA_WORKGROUP,
    )["QueryExecutionId"]

    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        state = status["State"]
        if state == "SUCCEEDED":
            break
        if state in ("FAILED", "CANCELLED"):
            raise RuntimeError(f"Athena {state}: {status.get('StateChangeReason', '')}")
        time.sleep(1)

    paginator = athena.get_paginator("get_query_results")
    headers = None
    rows = []
    for page in paginator.paginate(QueryExecutionId=qid):
        for r in page["ResultSet"]["Rows"]:
            vals = [c.get("VarCharValue") for c in r["Data"]]
            if headers is None:
                headers = vals
            else:
                rows.append(dict(zip(headers, vals)))
    return rows


if __name__ == "__main__":
    sql = sys.argv[1] if len(sys.argv) > 1 else "SELECT 1 AS ok"
    for row in query_athena(sql):
        print(row)
