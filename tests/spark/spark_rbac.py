"""Spark client check: the official Unity Catalog Spark connector against
this server, with authorization on.

As a user with access, Spark creates an external Delta table, writes to it and
reads it back. As a user with no grants, reading it, writing it and CREATE
TABLE IF NOT EXISTS on it must all fail with 403 PERMISSION_DENIED -- not 404,
which the connector reads as "no such table" and would answer by trying to
create it.

The managed table is made twice: through the catalog API (staging tables and
the commits API), and through the Delta REST API, the connector's default.

Expects uc-server, its OIDC issuer (oidc_stub.py) and the object store to be
running already; run.sh starts them. Configuration comes from the
environment: UC_URI, OIDC_ISSUER, UC_ADMIN_SUB, WAREHOUSE, SPARK_PACKAGES.
"""

import os
import sys

import requests
from pyspark.sql import SparkSession

from oidc_stub import mint

UC_URI = os.environ["UC_URI"]
API = f"{UC_URI}/api/2.1/unity-catalog"
ADMIN = os.environ["UC_ADMIN_SUB"]
WAREHOUSE = os.environ["WAREHOUSE"]
PACKAGES = os.environ["SPARK_PACKAGES"]

CATALOG, SCHEMA, TABLE = "spark_ci", "rbac", "events"
FULL = f"{CATALOG}.{SCHEMA}.{TABLE}"
WRITER, OUTSIDER = "spark-writer", "spark-outsider"


def rest(sub, method, path, body=None):
    r = requests.request(
        method,
        f"{API}{path}",
        json=body,
        headers={"Authorization": f"Bearer {mint(sub)}"},
        timeout=30,
    )
    try:
        data = r.json() if r.content else None
    except ValueError:
        data = r.text
    return r.status_code, data


def must(sub, method, path, body=None):
    status, data = rest(sub, method, path, body)
    assert 200 <= status < 300, f"{method} {path} as {sub}: {status} {data}"
    return data


def session(sub, delta_rest=False):
    """A Spark session whose UC catalog authenticates as `sub`. By default
    through the catalog API (staging tables and the commits API); with
    `delta_rest`, through the Delta REST API, the connector's default."""
    active = SparkSession.getActiveSession()
    if active is not None:
        active.stop()
    return (
        SparkSession.builder.master("local[1]")
        .appName(f"uc-rbac-{sub}")
        .config("spark.jars.packages", PACKAGES)
        .config("spark.sql.extensions", "io.delta.sql.DeltaSparkSessionExtension")
        .config(
            "spark.sql.catalog.spark_catalog",
            "org.apache.spark.sql.delta.catalog.DeltaCatalog",
        )
        .config(f"spark.sql.catalog.{CATALOG}", "io.unitycatalog.spark.UCSingleCatalog")
        .config(f"spark.sql.catalog.{CATALOG}.uri", UC_URI)
        .config(f"spark.sql.catalog.{CATALOG}.token", mint(sub))
        .config(f"spark.sql.catalog.{CATALOG}.deltaRestApi.enabled", str(delta_rest).lower())
        .config("spark.ui.enabled", "false")
        .getOrCreate()
    )


def expect_denied(what, fn):
    """`fn` must fail, and the failure must be the server's 403
    PERMISSION_DENIED (not some other error that happens to mention 403)."""
    try:
        fn()
    except Exception as e:  # noqa: BLE001 -- Spark wraps the client error variously
        text = str(e)
        assert "PERMISSION_DENIED" in text, f"{what}: not PERMISSION_DENIED: {text[:2000]}"
        print(f"ok   {what}: denied with 403 PERMISSION_DENIED")
        return
    raise AssertionError(f"{what}: succeeded, expected 403")


def setup():
    """As the metastore admin: a catalog with a local storage root, a schema,
    and grants for the writer only."""
    status, _ = rest(ADMIN, "GET", f"/catalogs/{CATALOG}")
    if status == 200:
        rest(ADMIN, "DELETE", f"/catalogs/{CATALOG}?force=true")
    # A storage root, and an external table, must sit under an external
    # location; the writer needs CREATE_EXTERNAL_TABLE on it.
    if rest(ADMIN, "GET", "/external-locations/warehouse")[0] != 200:
        must(
            ADMIN,
            "POST",
            "/credentials",
            {
                "name": "warehouse",
                "purpose": "AWS_IAM_ROLE",
                "aws_iam_role": {"role_arn": "arn:aws:iam::000000000000:role/none"},
            },
        )
        must(
            ADMIN,
            "POST",
            "/external-locations",
            {"name": "warehouse", "url": f"file://{WAREHOUSE}", "credential_name": "warehouse"},
        )
    must(
        ADMIN,
        "PATCH",
        "/permissions/external_location/warehouse",
        {"changes": [{"principal": WRITER, "add": ["CREATE_EXTERNAL_TABLE"], "remove": []}]},
    )
    must(ADMIN, "POST", "/catalogs", {"name": CATALOG, "storage_root": f"file://{WAREHOUSE}/{CATALOG}"})
    must(ADMIN, "POST", "/schemas", {"name": SCHEMA, "catalog_name": CATALOG})
    # USE_* are what the upstream authorization model asks above the
    # writer's tables (#21); CI runs this check under both models.
    must(
        ADMIN,
        "PATCH",
        f"/permissions/catalog/{CATALOG}",
        {"changes": [{"principal": WRITER, "add": ["USE_CATALOG"], "remove": []}]},
    )
    must(
        ADMIN,
        "PATCH",
        f"/permissions/schema/{CATALOG}.{SCHEMA}",
        {"changes": [{"principal": WRITER, "add": ["USE_SCHEMA", "CREATE_TABLE"], "remove": []}]},
    )


def as_writer():
    spark = session(WRITER)
    spark.sql(
        f"CREATE TABLE {FULL} (id INT, name STRING) USING delta "
        f"LOCATION 'file://{WAREHOUSE}/{TABLE}'"
    )
    print(f"ok   writer: created external table {FULL}")
    spark.sql(f"INSERT INTO {FULL} VALUES (1, 'a'), (2, 'b')")
    spark.sql(f"INSERT INTO {FULL} VALUES (3, 'c')")
    rows = sorted(tuple(r) for r in spark.sql(f"SELECT id, name FROM {FULL}").collect())
    assert rows == [(1, "a"), (2, "b"), (3, "c")], rows
    print(f"ok   writer: wrote and read back {len(rows)} rows")
    # The table exists and the writer can see it: a no-op, not an error.
    spark.sql(f"CREATE TABLE IF NOT EXISTS {FULL} (id INT, name STRING) USING delta")
    print("ok   writer: CREATE TABLE IF NOT EXISTS on the existing table is a no-op")

    table = must(WRITER, "GET", f"/tables/{FULL}")
    assert table["table_type"] == "EXTERNAL", table
    assert table["owner"] == WRITER, table


def as_outsider():
    status, body = rest(OUTSIDER, "GET", f"/tables/{FULL}")
    assert status == 403 and body["error_code"] == "PERMISSION_DENIED", (status, body)
    print("ok   outsider: REST get is 403 PERMISSION_DENIED")

    spark = session(OUTSIDER)
    expect_denied("outsider: SELECT", lambda: spark.sql(f"SELECT * FROM {FULL}").collect())
    expect_denied(
        "outsider: CREATE TABLE IF NOT EXISTS",
        lambda: spark.sql(f"CREATE TABLE IF NOT EXISTS {FULL} (id INT, name STRING) USING delta"),
    )
    expect_denied(
        "outsider: INSERT", lambda: spark.sql(f"INSERT INTO {FULL} VALUES (9, 'x')")
    )

    # The outsider changed nothing: same owner, and the writer still reads
    # exactly its own rows (the refused INSERT didn't land).
    table = must(ADMIN, "GET", f"/tables/{FULL}")
    assert table["owner"] == WRITER, table
    spark = session(WRITER)
    rows = sorted(tuple(r) for r in spark.sql(f"SELECT id, name FROM {FULL}").collect())
    assert rows == [(1, "a"), (2, "b"), (3, "c")], rows
    print("ok   outsider: the table is unchanged (owner, and the writer's 3 rows)")


MANAGED = f"{CATALOG}.{SCHEMA}.managed_events"


def managed():
    """A managed Delta table: created through a staging table, written and
    read back through the commits API, as the connector does by default."""
    spark = session(WRITER)
    spark.sql(f"CREATE TABLE {MANAGED} (id INT, name STRING) USING delta")
    print(f"ok   writer: created managed table {MANAGED}")
    spark.sql(f"INSERT INTO {MANAGED} VALUES (1, 'a'), (2, 'b')")
    spark.sql(f"INSERT INTO {MANAGED} VALUES (3, 'c')")
    spark = session(WRITER)
    rows = sorted(tuple(r) for r in spark.sql(f"SELECT id, name FROM {MANAGED}").collect())
    assert rows == [(1, "a"), (2, "b"), (3, "c")], rows
    print("ok   writer: two inserts into the managed table, read back 3 rows in a new session")
    table = must(WRITER, "GET", f"/tables/{MANAGED}")
    assert table["table_type"] == "MANAGED", table
    assert table["owner"] == WRITER, table

    spark = session(OUTSIDER)
    expect_denied("outsider: managed SELECT", lambda: spark.sql(f"SELECT * FROM {MANAGED}").collect())
    expect_denied(
        "outsider: managed INSERT", lambda: spark.sql(f"INSERT INTO {MANAGED} VALUES (9, 'x')")
    )


DELTA_MANAGED = f"{CATALOG}.{SCHEMA}.delta_managed_events"


def managed_delta_rest():
    """The same managed table through the Delta REST API, with the
    connector's default settings: staging table, create, commits, load and
    schema changes, all as the writer; none of it open to the outsider."""
    spark = session(WRITER, delta_rest=True)
    spark.sql(f"CREATE TABLE {DELTA_MANAGED} (id INT, name STRING) USING delta")
    print(f"ok   delta rest: created managed table {DELTA_MANAGED}")
    spark.sql(f"INSERT INTO {DELTA_MANAGED} VALUES (1, 'a'), (2, 'b')")
    spark.sql(f"INSERT INTO {DELTA_MANAGED} VALUES (3, 'c')")
    spark = session(WRITER, delta_rest=True)
    rows = sorted(tuple(r) for r in spark.sql(f"SELECT id, name FROM {DELTA_MANAGED}").collect())
    assert rows == [(1, "a"), (2, "b"), (3, "c")], rows
    print("ok   delta rest: two inserts, read back 3 rows in a new session")

    spark.sql(f"ALTER TABLE {DELTA_MANAGED} ADD COLUMNS (note STRING)")
    spark.sql(f"INSERT INTO {DELTA_MANAGED} VALUES (4, 'd', 'n')")
    spark = session(WRITER, delta_rest=True)
    cols = [r[0] for r in spark.sql(f"DESCRIBE {DELTA_MANAGED}").collect()]
    assert cols[:3] == ["id", "name", "note"], cols
    assert spark.sql(f"SELECT count(*) FROM {DELTA_MANAGED}").collect()[0][0] == 4
    print("ok   delta rest: added a column, wrote with it, read it back")

    # The catalog API sees the same table: its schema and type.
    table = must(WRITER, "GET", f"/tables/{DELTA_MANAGED}")
    assert table["table_type"] == "MANAGED" and table["owner"] == WRITER, table
    names = [c["name"] for c in table["columns"]]
    assert names == ["id", "name", "note"], names
    print("ok   delta rest: the catalog API lists the table with its columns")

    spark = session(OUTSIDER, delta_rest=True)
    expect_denied(
        "outsider: delta rest SELECT", lambda: spark.sql(f"SELECT * FROM {DELTA_MANAGED}").collect()
    )
    expect_denied(
        "outsider: delta rest INSERT",
        lambda: spark.sql(f"INSERT INTO {DELTA_MANAGED} VALUES (9, 'x')"),
    )

    # DROP TABLE goes through the catalog API's delete, whose reply the
    # connector reads as JSON: an empty body failed it (#47).
    spark = session(WRITER, delta_rest=True)
    spark.sql(f"DROP TABLE {DELTA_MANAGED}")
    assert rest(WRITER, "GET", f"/tables/{DELTA_MANAGED}")[0] == 404
    print("ok   delta rest: DROP TABLE removed the table")


def main():
    setup()
    as_writer()
    as_outsider()
    managed()
    managed_delta_rest()
    spark = SparkSession.getActiveSession()
    if spark is not None:
        spark.stop()
    print("PASS spark client check")


if __name__ == "__main__":
    sys.exit(main())
