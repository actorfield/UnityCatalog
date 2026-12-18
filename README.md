# Unity Catalog — Rust Server

A full Rust port of the [Unity Catalog](https://github.com/unitycatalog/unitycatalog) Java server.
Full API parity with the Java server, excluding the Iceberg REST catalog.

## Architecture

```
unitycatalog-rs/
├── crates/
│   ├── uc-errors/       ErrorCode enum, UcError, UC/Delta wire error shapes
│   ├── uc-types/        Privilege, UriScheme, TokenType, SecurableType
│   ├── uc-openapi/      Serde types from all.yaml + control.yaml + delta.yaml
│   ├── uc-db/           row structs, repositories, log-structured store
│   ├── uc-auth/         JWT (RS512) + Casbin RBAC
│   ├── uc-credentials/  AWS/Azure/GCP credential vending
│   ├── uc-api/          Axum routers — catalog, control, delta APIs
│   └── uc-server/       Binary: startup wiring, CLI args, serve
├── tests/python/        Pytest integration tests
├── scripts/
│   └── seed.py          Seeds sample data (unity catalog + default schema)
```

## Stack

| Concern | Crate |
|---|---|
| HTTP server | `axum 0.7` + `tower-http` |
| Storage | log-structured object store (S3 / MinIO), materialised in memory |
| Auth | `jsonwebtoken 9` (RS512 JWT) + `casbin` (RBAC) |
| Serialization | `serde` + `serde_json` |
| Cloud credentials | `aws-sdk-sts` (always compiled in; vending toggled at runtime via `--enable-aws-credentials`, default on) |

## Quick Start

### 1. Build

```bash
cargo build
```

There is one backend and no feature flags to choose it.

### 2. Run the server

Key material comes from a secret store, so generate some once:

```bash
./target/debug/uc-server --generate-key-file ./etc/conf/keys.json
```

Then point it at an object store (`AWS_ENDPOINT_URL` redirects to MinIO):

```bash
AWS_ENDPOINT_URL=http://localhost:9000 \
./target/debug/uc-server \
  --port 8080 \
  --storage-root s3://my-bucket/my-org \
  --key-file ./etc/conf/keys.json \
  --no-auth
```

Key material is never written to the object store, and there is no option to do
so. Credentials vended by this server are bucket-scoped, so a private key in
that bucket would be readable by anything holding one. A missing key file is a
startup error, never a cue to generate: silently minting a new keypair
invalidates every token already issued.

### 3. Seed sample data

```bash
python3 scripts/seed.py
# or against a different host:
python3 scripts/seed.py http://localhost:8080
```

This creates: catalog `unity`, schema `default`, tables (marksheet, numbers, user_countries), volumes (txt_files, json_files), functions (sum, lowercase).

### 4. Run integration tests

```bash
pip install unitycatalog-client pytest pytest-asyncio
cd tests/python
python3 -m pytest -v
```

Requires the server to be running and seeded first.

## API Coverage

### Catalog API — `/api/2.1/unity-catalog/*`

| Resource | Ops |
|---|---|
| Catalogs | list, create, get, update, delete |
| Schemas | list, create, get, update, delete |
| Tables | list, create, get, delete. A list entry carries its `properties`, as `get` does |
| Volumes | list, create, get, update, delete |
| Volume files | register, list, get, delete |
| Functions | list, create, get, update, delete. A list entry carries its `properties`, as `get` does |
| Registered Models | list, create, get, update, delete |
| Model Versions | list, create, get, update, finalize, delete |
| Credentials | list, create, get, update, delete |
| External Locations | list, create, get, update, delete |
| Permissions | get, update. The name is the rest of the path, since a `FILE` securable's name (`<volume full name>/<path>`) contains `/`. `get` lists every grant to those who manage the securable (its owner, or an owner above it; a metastore admin; MANAGE), and to anyone else only the grants held by themselves and their groups |
| Metastore | summary |
| Staging Tables | create |
| Delta Commits | list, commit |
| Temp Credentials | table, volume, model-version, function, path |

### Delta REST API — `/api/2.1/unity-catalog/delta/v1/*`

The API Delta clients use by default, including Spark's Unity Catalog
connector, as the upstream spec defines it. Every route authorizes the caller on
the rules of its catalog-API counterpart.

| Route | Does |
|---|---|
| `GET /config?catalog=` | The catalog's protocol version and the endpoints served |
| `POST .../staging-tables` | A staging table for a managed table: its location under the storage root, credentials for its first commit, and the protocol and properties a managed table must declare |
| `POST .../tables` | Registers a table: a managed one from its staging table (once, by its creator, checked against that contract), or an external one at a location the caller may use |
| `GET`, `HEAD .../tables/{table}` | The table's schema, partition columns, properties, unbackfilled commits (newest first) and latest version |
| `POST .../tables/{table}` | Updates it: `add-commit`, `set-latest-backfilled-version`, schema, partition columns, properties, protocol, domain metadata, comment. `requirements` assert its uuid or etag |
| `POST .../tables/{table}/rename`, `DELETE`, `POST .../metrics` | As their names say |
| `GET .../tables/{table}/credentials`, `GET /staging-tables/{table_id}/credentials`, `GET /temporary-path-credentials` | Storage credentials, on the rules of the matching `temporary-*-credentials` |

An update takes the Delta commits API's rules (the next version only, a replay
of the accepted commit changes nothing, at most ten commits not yet backfilled)
and is checked as a whole before anything is written. A managed table's
protocol, domain metadata and last commit are kept as table properties
(`delta.minReaderVersion`, `delta.feature.*`, `delta.lastUpdateVersion`, ...):
the server derives them, so `set-properties` can't change them. On an external
table a `SELECT` and `MODIFY` holder may change the comment, columns and
properties without a commit, as the commits API allows.

A staging table becomes a table once, in the schema it was made for; its
credentials are refused from then on.

Not implemented: UniForm (Iceberg) metadata, and upstream's checks on column
mapping identities in `set-columns`.

### Control API — `/api/1.0/unity-control/*`

OAuth2 token exchange (RFC 8693), JWKS endpoint, SCIM2 user and group
management. `GET /scim2/Users` takes `filter=externalId eq "<value>"` or
`filter=userName eq "<value>"` to find one user (an empty list when none
matches); any other filter is refused with 400.

### Not implemented

Iceberg REST catalog (`/api/2.1/unity-catalog/iceberg/*`).

## Authentication

**Disabled (development):** pass `--no-auth` — all requests allowed, dummy claims injected.

**Enabled (default):** JWT bearer token required. RS512 RSA-2048 keys auto-generated on startup. Token exchange via `POST /api/1.0/unity-control/auth/tokens`.

RBAC uses [Casbin](https://casbin.org/) with a hierarchical model: Metastore → Catalog → Schema → Table/Volume/Function/Model.

### Authorization models

`--authz-model` (env `UC_AUTHZ_MODEL`) picks how grants are checked.

- `cascade`, the default, is this server's own model: every grant, OWNER
  included, covers everything below the object, and no usage grants are needed.
  Catalog, schema and external location metadata is visible to every caller.
- `upstream` checks as upstream Unity Catalog does (`AuthorizeExpressions` and
  each service's `@AuthorizeExpression`), on top of this server's own checks,
  so it never allows what `cascade` denies:
  - OWNER covers its own object only. Other grants still cover what is below.
  - A privilege held on a catalog or schema counts below it only with
    `USE_CATALOG` on the catalog and `USE_SCHEMA` on the schema in between. A
    table's `SELECT` needs both; a schema's `MANAGE` needs `USE_CATALOG`; a
    catalog's OWNER or `MANAGE` needs nothing more.
  - Get and list need that for catalogs, schemas, tables, volumes, functions
    and models, and lists show only what the caller could get. External
    locations need OWNER, `MANAGE` or a privilege on their files.
  - Update, delete and grant changes need OWNER or `MANAGE` with the usage
    between. A metastore admin who holds nothing in the catalog may only change
    an object's owner.
  - Create needs usage and the create privilege on the parent (`CREATE_TABLE`
    and `USE_SCHEMA` on the schema, and `USE_CATALOG`).
  - Credentials and other data access (table, volume, path, model version and
    function credentials, Delta commits, file objects) need usage on the
    object's catalog and schema (`USE_CATALOG` and `USE_SCHEMA`, each held
    there or above) and a privilege on the object: reading a table needs
    `SELECT`, writing needs `SELECT` and `MODIFY`, or OWNER of the table. Like
    any privilege but OWNER, these count where they are held on the object or
    above it, on its schema or catalog, so `SELECT` on a schema reads its
    tables. OWNER counts only on the object itself: owning its schema or
    catalog is not enough. A function's content is the one exception: upstream
    has no function credentials, so reading needs `EXECUTE` and writing
    `MANAGE`, held in the same way.

Before switching a deployment to `upstream`, grant every principal that works
inside a catalog `USE_CATALOG` on it and `USE_SCHEMA` on its schemas. Replace
access that relied on owning a parent with explicit privileges on the objects.
To see what is still missing, a metastore admin can call:

```
GET /api/1.0/unity-control/authz/upstream-check
```

It evaluates the live grants under both models, as the handlers check them, and
lists, per user, each `(securable_type, full_name, action)` that `cascade`
allows and `upstream` would deny. An empty `principals` list means nobody loses
access. The actions are:

- catalogs: `GET`, `UPDATE`, `CREATE_SCHEMA`
- schemas: `GET`, `UPDATE`, `RENAME`, `CREATE_TABLE` (staging tables too),
  `CREATE_VOLUME`, `CREATE_FUNCTION`, `CREATE_MODEL`
- tables, volumes, functions and registered models: `GET`, `DELETE`,
  `READ_DATA`, `WRITE_DATA`, `MANAGE_VERSIONS` (`PATH_MANAGE_VERSIONS`), and
  for volumes and registered models `RENAME` (which under `upstream` also
  needs the create privilege on the schema)
- file objects (`FILE`, named `<volume>/<path>`): `GET`, `DELETE`,
  `READ_DATA`, `WRITE_DATA` through a grant on the object
- external locations: `GET`

Catalog, schema and external location `GET` are open to every caller under
`cascade`, so a user with no grant there is listed as losing them.
Changing grants is not listed separately: under `upstream` it asks the same as
`UPDATE` on a catalog or schema, `DELETE` on an object, and usage on a file
object, as every file action does.

## Groups

Flat groups of users, managed through SCIM at
`/api/1.0/unity-control/scim2/Groups` (create, list, get, `PUT`, `PATCH`,
delete).

- **A grant to a group authorizes its members** while they are members. A
  removed member loses access on the next check.
- **Groups are flat:** members are users, never other groups.
- **Who may do what:**
  - A metastore admin creates groups and becomes the owner.
  - The owner or an admin changes a group's name and members, or deletes it.
    Ownership stays if the owner later stops being an admin; an admin can
    still change or delete the group.
  - Members can see their group; others get 403.
- **Names:** a group's name is unique, and is never a user's email or
  `external_id`.
  - Requests name a group by its name: `PATCH /permissions`,
    `GET /permissions?principal=`.
  - Responses list a group's grants under its name.
  - `GET /permissions?principal=X` lists X's own grants, then those of each
    group X belongs to, under the group's name: everything X holds on the
    object, each under the principal to revoke it from.
  - A user can still sign in with a group's name. While both have it, a
    request naming it is refused with 400, and listings show the group as
    `<name> (group)`. Rename the group to grant to or revoke from either.
- **Owners are users:** an object's `owner` field can't be a group. A group
  can still be granted `OWNER` through `PATCH /permissions`, so a team can
  hold an object's owner rights; transferring the owner replaces direct
  `OWNER` grants, the group's included.
- **Deleting:**
  - Deleting a group removes its grants and memberships.
  - Deleting a user removes their memberships.

## Storage

Metadata is an append-only JSONL commit log with periodic checkpoints, laid out
like Delta's `_delta_log`, materialised in memory at startup. There is no
database, no driver, no migrations and no local state.

Concurrency rests on conditional writes (`If-None-Match: *`), so it needs S3
(August 2024 or later) or MinIO. Delta commits are partitioned into a log per
table, matching Delta's own layout.

Multiple replicas may share one log. Writes are safe — a stale replica loses the
conditional write, replays and retries — but reads are only eventually
consistent, bounded by `--refresh-interval-secs`.

See [docs/log-structured-metadata.md](docs/log-structured-metadata.md) for the
design and its limits.

## File objects inside a volume

`READ_VOLUME` and `WRITE_VOLUME` cover every key in a volume. To grant one key
on its own, register it as a **file object**:

- **Register.** `POST /volumes/{volume}/files` with `{"path": "<key>"}`, the
  key relative to the volume's location. It needs `READ_VOLUME` and
  `WRITE_VOLUME` (or `OWNER`) on the volume, and the caller owns the object.
  The path is one exact key: no leading or trailing `/`, no empty, `.` or `..`
  segments, and nothing a storage location refuses (`*`, `$`,
  percent-escapes, ...).
- **Grant.** The securable type is `FILE`, named `<volume full name>/<path>`:
  `PATCH /permissions/FILE/c.s.v/a/b.txt`. The object is linked under its
  volume, so an owner of the volume, schema or catalog owns it too, and grants
  on it as on any securable.
- **Credentials.** Path credentials for a key inside a volume are authorized
  by the volume privilege, as before, or by the file object registered at
  exactly that key: `READ_FILES` to read, `READ_FILES` and `WRITE_FILES` to
  write. They are vended for that key only, with their own actions: read is
  `GetObject` and `GetObjectVersion`; write adds `PutObject` and multipart
  uploads, and never `DeleteObject`, so a holder can't hide the object
  behind a delete marker. Credentials through the volume privilege keep the
  volume's actions. The volume root, a parent, a
  prefix (`<key>/`) and unregistered keys match no object. A revoke applies to
  the next request.
- **See.** `GET /volumes/{volume}/files` and `GET /volumes/{volume}/files/{path}`
  show an object to holders of `READ_FILES` or `MANAGE` on it, or `READ_VOLUME`
  on the volume.
- **Delete.** `DELETE /volumes/{volume}/files/{path}` (`OWNER` or `MANAGE`)
  removes the object and its grants. Deleting the volume, or force-deleting
  its schema or catalog, removes its objects too. Stored bytes are never
  touched.

## Object versions (versioned buckets)

- **Reading.** Every read set, `READ` and `READ_WRITE` included, has
  `GetObjectVersion`: a holder can read an older version by `versionId`.
- **Presigned URLs for a version.** `POST /temporary-path-credentials` takes
  an optional `version_id` with `READ` or `PATH_READ`: the presigned URL is
  signed for that version, since a `versionId` added to a signed URL breaks
  its signature. Access is checked as for the object itself. Writes refuse it
  (400), as does an id that isn't 1 to 1024 printable ASCII characters.
- **Removing history** is a separate path operation, `PATH_MANAGE_VERSIONS`
  on `POST /temporary-path-credentials`. It needs `OWNER` of the table,
  volume, model or function holding the path: direct, or from its schema,
  catalog or the metastore. Write privileges, `MANAGE`, `ALL_PRIVILEGES` and
  file object grants aren't enough. The path must be one object key strictly
  inside that securable: not its location, not a prefix (`<key>/`), and not a
  path no securable holds.
- **What it vends,** for exactly that key: `GetObject`, `GetObjectVersion`,
  `PutObject`, `DeleteObject`, `DeleteObjectVersion` and multipart uploads,
  plus `ListBucketVersions` with the key as the exact `s3:prefix`. That
  listing can name other keys that start with the same name, all inside the
  same securable.
- **Only when asked for.** `READ_WRITE` never includes
  `DeleteObjectVersion`, so Delta and volume writers can't remove history.
  Other credential endpoints refuse `PATH_MANAGE_VERSIONS`.

## Functions

A function is stored and governed like a table or volume.

- **Storage.** A function gets a managed `storage_location`,
  `<storage root>/schemas/<schema_id>/functions/<function_id>`, from its
  schema's storage root, else its catalog's. A caller can't choose it. With
  no storage root, the function has none.
- **Credentials.** `POST /temporary-function-credentials` with `function_id`
  and `operation` vends for that location only. `READ` needs `EXECUTE` or
  `MANAGE`; `READ_WRITE` needs `OWNER` or `MANAGE`. Path credentials inside
  the location follow the same rules.
- **Delete** removes the function, its grants and its link under the schema,
  as for tables, volumes and models. The server deletes no stored files: a
  client that wants the content gone deletes it first with `READ_WRITE`
  credentials.

**Who runs a function.** The server stores and authorizes functions; it
never executes one. An executor:

1. runs as the caller, with the caller's token;
2. reads the definition with `GET /functions/{full_name}`, which needs
   `EXECUTE` and is refused with 403 otherwise;
3. reads any stored content with `READ` function credentials, which need
   `EXECUTE` too;
4. runs the function in its own process, under its own sandbox, time and
   memory limits.

A function names its runtime in `external_language`. `--function-runtimes`
limits the names accepted besides `SQL`; unset, any name is accepted, as
upstream.

## Observability

Traces are exported over OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set, and the
whole stack is inert otherwise — no exporter, no batch processor, no span layer.
Configured through the standard `OTEL_*` variables rather than bespoke flags.

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4317 \
OTEL_SERVICE_NAME=uc-server \
./target/release/uc-server --storage-root s3://bucket/org --oidc-issuer https://...
```

All three signals go over the same OTLP pipeline.

**Traces.** `http.request` wraps each request, with `store.commit` (carrying
`uc.operation`, the version that landed, and how many attempts contention cost),
`store.catch_up`, and the individual `s3.*` object operations nested beneath it.
Enough to see whether a slow request was spent in the object store or waiting on
a conditional-write retry.

**Logs.** Exported over OTLP rather than scraped from stdout, so each record
carries the trace and span id of the request that produced it — a log you cannot
pivot to its trace is not much better than a log on its own. stdout keeps its
human-readable output for when the collector itself is the problem.

**Metrics.** Deliberately only resident state:

| Metric | Why |
|---|---|
| `uc.store.entities` (by `uc.kind`) | The whole catalog is in memory, so entity count decides whether the process fits its limit |
| `uc.store.version` | Replay position of the in-memory snapshot |

Everything event-shaped — request rate, latency, commit contention — is already
on the spans, and the collector's spanmetrics connector derives RED metrics from
those. Emitting both would be double instrumentation that can disagree with
itself.

`SIGTERM` drains in-flight requests, then flushes all three signals before exit.

## CLI Options

```
--port                    Port to listen on (default: 8080)
--storage-root            Object-store root, as s3://bucket/prefix
--key-file PATH           JWT signing key material, the path a mounted secret
                          arrives at. Required. A missing file is an error,
                          never a cue to generate.
--generate-key-file PATH  Write fresh key material to PATH and exit, for loading
                          into a secret store. Refuses to overwrite an existing
                          file.
--config-dir              Config directory — holds the dev admin token
                          (default: ./etc/conf)
--refresh-interval-secs   Refresh the in-memory snapshot from the log every N
                          seconds (default 0, off). Only useful with more than
                          one replica on the same log.
--no-auth                 Disable JWT/RBAC enforcement
--function-runtimes       Runtimes a function may name as external_language,
                          besides SQL (comma-separated; env
                          UC_FUNCTION_RUNTIMES). Unset: any.
--authz-model             cascade (default) or upstream; see Authentication
                          (env UC_AUTHZ_MODEL)
--manage-without-owner-powers
                          MANAGE still maintains an object, but its grants can
                          be changed, and it can be deleted, only by an OWNER
                          (of it or above it) or a metastore admin. Off by
                          default, as upstream (env
                          UC_MANAGE_WITHOUT_OWNER_POWERS).
```

## Development

```bash
cargo check                                  # fast type check
cargo test --lib                             # unit tests across the workspace
cargo build                                  # full build

cargo test -p uc-db --test test_repos          # repo layer, end to end
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for
attribution to the upstream [Unity Catalog](https://github.com/unitycatalog/unitycatalog)
Java project this is ported from.
