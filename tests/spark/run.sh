#!/usr/bin/env bash
# Spark client check: start an object store (MinIO), a stand-in OIDC issuer
# and uc-server with authorization on, then run spark_rbac.py against them.
# CI runs exactly this; locally it needs docker, Java 17 or 21, and a Python
# with pyspark + requests (tests/spark/requirements.txt).
#
#   cargo build -p uc-server && tests/spark/run.sh
#
# Ports, the binary and the Python are overridable through the environment.
# UC_AUTHZ_MODEL (cascade or upstream) reaches uc-server as its
# --authz-model; CI runs the check under each.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

UC_SERVER_BIN="${UC_SERVER_BIN:-$ROOT/target/debug/uc-server}"
PYTHON="${PYTHON:-python3}"
UC_PORT="${UC_PORT:-18080}"
OIDC_PORT="${OIDC_PORT:-18999}"
S3_PORT="${S3_PORT:-19000}"
MINIO_IMAGE="${MINIO_IMAGE:-cgr.dev/chainguard/minio:latest}"
MC_IMAGE="${MC_IMAGE:-cgr.dev/chainguard/minio-client:latest}"
BUCKET=uc-spark-ci
WORK="$(mktemp -d)"
MINIO_NAME="uc-spark-minio-$$"

export SPARK_PACKAGES="${SPARK_PACKAGES:-io.delta:delta-spark_4.2_2.13:4.4.1,io.unitycatalog:unitycatalog-spark_4.2_2.13:0.7.0}"
export OIDC_ISSUER="http://127.0.0.1:$OIDC_PORT"
export UC_URI="http://127.0.0.1:$UC_PORT"
export UC_ADMIN_SUB="spark-ci-admin"
export WAREHOUSE="$WORK/warehouse"
mkdir -p "$WAREHOUSE"

PIDS=()
cleanup() {
    local status=$?
    for pid in "${PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
    docker rm -f "$MINIO_NAME" >/dev/null 2>&1 || true
    if [ "$status" -ne 0 ] && [ -f "$WORK/uc-server.log" ]; then
        echo "--- uc-server log (last 80 lines) ---"
        tail -n 80 "$WORK/uc-server.log"
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() { # url, what
    for _ in $(seq 1 60); do
        if curl -fs -o /dev/null "$1"; then return 0; fi
        sleep 1
    done
    echo "timed out waiting for $2 ($1)" >&2
    return 1
}

echo "== object store"
docker run -d --name "$MINIO_NAME" -p "127.0.0.1:$S3_PORT:9000" \
    -e MINIO_ROOT_USER=ucspark -e MINIO_ROOT_PASSWORD=ucspark-secret \
    "$MINIO_IMAGE" server /data >/dev/null
wait_for "http://127.0.0.1:$S3_PORT/minio/health/live" "MinIO"
docker run --rm --network host \
    -e "MC_HOST_local=http://ucspark:ucspark-secret@127.0.0.1:$S3_PORT" \
    "$MC_IMAGE" mb "local/$BUCKET"

echo "== OIDC issuer"
(cd "$HERE" && exec "$PYTHON" oidc_stub.py "$OIDC_PORT") &
PIDS+=($!)
wait_for "$OIDC_ISSUER/.well-known/openid-configuration" "OIDC stub"

echo "== uc-server"
AWS_ENDPOINT_URL="http://127.0.0.1:$S3_PORT" \
AWS_ACCESS_KEY_ID=ucspark AWS_SECRET_ACCESS_KEY=ucspark-secret AWS_REGION=us-east-1 \
    "$UC_SERVER_BIN" --port "$UC_PORT" --config-dir "$WORK/conf" \
    --storage-root "s3://$BUCKET/meta" \
    --oidc-issuer "$OIDC_ISSUER" \
    --operator-external-id "$UC_ADMIN_SUB" \
    >"$WORK/uc-server.log" 2>&1 &
PIDS+=($!)
wait_for "$UC_URI/health" "uc-server"

echo "== Spark"
cd "$HERE"
"$PYTHON" spark_rbac.py
