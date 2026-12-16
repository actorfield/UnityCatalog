use anyhow::Context;
use clap::Parser;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
mod telemetry;

use tracing::info;
use uc_api::{limits::Limits, state::AppState};
use uc_auth::{AllowingAuthorizer, AuthzModel, JwkSet, OidcConfig, UcAuthorizer};
use uc_credentials::CloudCredentialVendor;
use uc_db::{
    repos::{metastore, user},
    AnyPool,
};
use uuid::Uuid;

// ── CLI args ──────────────────────────────────────────────────────────────────

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum MigratePrincipals {
    Report,
    Apply,
}

#[derive(Parser, Debug)]
#[command(name = "uc-server", about = "Unity Catalog server (Rust)")]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,

    #[arg(long, default_value = "./etc/conf")]
    config_dir: PathBuf,

    /// Seconds between background refreshes of the in-memory snapshot from the
    /// log. 0 disables it.
    ///
    /// Only matters with more than one uc-server on the same log. A replica
    /// learns about another's commits when it next writes (the conditional PUT
    /// forces a replay on conflict), but a read-only replica would otherwise
    /// serve stale metadata indefinitely. This bounds that staleness at the
    /// cost of one LIST per interval.
    ///
    /// It does not make reads linearizable — a request can still land in the
    /// window between another replica's commit and the next refresh. It turns
    /// unbounded staleness into bounded staleness, which is a different and
    /// weaker claim.
    #[arg(long, default_value_t = 0)]
    refresh_interval_secs: u64,

    /// Object-store root for the log-structured metadata store, as
    /// `s3://bucket/prefix`. There is no database, no migrations and no volume
    /// to lose.
    #[arg(long, default_value = "")]
    storage_root: String,

    /// OIDC issuer URL. Bearer tokens from this issuer are accepted, validated
    /// against its JWKS.
    ///
    /// This single flag decides authentication: set, and auth and RBAC are
    /// enforced; unset, and every request is allowed. They were two flags, and
    /// "auth enabled with no issuer" was a startup that accepted nothing --
    /// UC signs no tokens of its own, so the issuer is the only trust root.
    #[arg(long)]
    oidc_issuer: Option<String>,

    /// Vend real AWS STS-assumed credentials for S3-scheme storage
    /// credentials (temporary-table/path-credentials APIs), instead of
    /// returning Unimplemented for the S3 scheme. Requires UC-server's own
    /// AWS identity to have sts:AssumeRole permission on each
    /// StorageCredential's role_arn.
    ///
    /// On by default: S3-scheme credentials are the common case, so vending is
    /// the normal path rather than an opt-in. Pass
    /// --enable-aws-credentials=false to disable.
    // A bool flag is a switch by default, which refuses `=false`; take a value,
    // and treat the bare flag as true.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set,
          num_args = 0..=1, default_missing_value = "true")]
    enable_aws_credentials: bool,

    /// Deterministic OIDC `sub` of a "bootstrap operator" principal to grant
    /// OWNER on the metastore at startup (mirrors the admin@unitycatalog.io
    /// bootstrap below, but keyed by external_id instead of email). Useful
    /// when uc-server is deployed alongside automation that bootstraps catalogs
    /// using K8s SA projected tokens. Each automating service authenticates
    /// with a projected K8s SA token carrying a deterministic `sub` of the form
    /// `system:serviceaccount:<namespace>:<service-account-name>` — passing
    /// that string here lets those bootstrap calls succeed instead of
    /// failing with 403, since brand-new OIDC principals otherwise get zero
    /// grants. Repeatable (comma-separated or multiple flags) to cover more
    /// than one bootstrapping identity. Can also be set via the
    /// OPERATOR_EXTERNAL_ID env var (comma-separated for multiple values).
    /// Unset by default — zero behavior change for any deployment that
    /// doesn't pass it (local dev, tests, --no-auth setups).
    #[arg(long, env = "OPERATOR_EXTERNAL_ID", value_delimiter = ',')]
    operator_external_id: Vec<String>,

    /// How grants are checked: `cascade` (default), where every grant, OWNER
    /// included, covers the object's descendants and no usage grants are
    /// needed; or `upstream`, as upstream Unity Catalog, which denies more:
    /// USE_CATALOG / USE_SCHEMA above any object privilege, OWNER on its own
    /// object only, and credentials only with a privilege on the object
    /// itself. Before switching, have a metastore admin call
    /// `GET /api/1.0/unity-control/authz/upstream-check`, which lists who
    /// would lose access, and grant what it names.
    #[arg(long, env = "UC_AUTHZ_MODEL", default_value = "cascade")]
    authz_model: AuthzModel,

    /// Write one JSON line to stdout for each request that vends credentials,
    /// changes grants, or is refused: time, caller, action, object, result and
    /// request id. Off by default; it changes nothing until something reads
    /// the lines. A record, not a gate: a failed write never fails a request.
    #[arg(long, env = "UC_AUDIT_LOG", default_value_t = false)]
    audit_log: bool,

    /// Keep maintaining apart from deciding: MANAGE on a securable still
    /// changes it, but its grants can be changed, and it can be deleted, only
    /// by an OWNER (of it or something above it) or a metastore admin. Off by
    /// default: as upstream Unity Catalog, MANAGE does both.
    #[arg(long, env = "UC_MANAGE_WITHOUT_OWNER_POWERS", default_value_t = false)]
    manage_without_owner_powers: bool,

    #[arg(long, default_value = "info")]
    log_level: String,

    /// Rewrite securables' owner, created_by and updated_by from names to user
    /// ids (actorfield/UnityCatalog#25), print what changed or would, and
    /// exit. `report` writes nothing; `apply` writes it in one commit.
    #[arg(long, value_enum)]
    migrate_principals: Option<MigratePrincipals>,

    /// Runtimes a function may name as its `external_language`, besides SQL
    /// (comma-separated or repeated). Unset: any, as upstream. The server
    /// never runs a function; an executor does, as the caller.
    #[arg(long, env = "UC_FUNCTION_RUNTIMES", value_delimiter = ',')]
    function_runtimes: Vec<String>,

    #[command(flatten)]
    limits: LimitArgs,
}

/// Caps on the metadata a caller can store on a table, volume or function.
/// A request over one is rejected with 400 naming the setting to raise.
#[derive(clap::Args, Debug)]
#[command(next_help_heading = "Metadata limits")]
struct LimitArgs {
    /// Bytes in a comment, on a securable, column or function parameter.
    #[arg(long, env = "UC_MAX_COMMENT_BYTES", default_value_t = Limits::default().max_comment_bytes)]
    max_comment_bytes: usize,
    /// Properties on one securable.
    #[arg(long, env = "UC_MAX_PROPERTIES", default_value_t = Limits::default().max_properties)]
    max_properties: usize,
    /// Bytes in all of one securable's property keys and values together.
    #[arg(long, env = "UC_MAX_PROPERTIES_BYTES", default_value_t = Limits::default().max_properties_bytes)]
    max_properties_bytes: usize,
    /// Columns in one table.
    #[arg(long, env = "UC_MAX_COLUMNS", default_value_t = Limits::default().max_columns)]
    max_columns: usize,
    /// Bytes in a column or function parameter name.
    #[arg(long, env = "UC_MAX_COLUMN_NAME_BYTES", default_value_t = Limits::default().max_column_name_bytes)]
    max_column_name_bytes: usize,
    /// Bytes in a column's or parameter's type_text or type_json.
    #[arg(long, env = "UC_MAX_TYPE_BYTES", default_value_t = Limits::default().max_type_bytes)]
    max_type_bytes: usize,
    /// A whole table schema: every column's name, types and comment, or the
    /// serialized Delta schema.
    #[arg(long, env = "UC_MAX_SCHEMA_BYTES", default_value_t = Limits::default().max_schema_bytes)]
    max_schema_bytes: usize,
    /// Partition columns in one table.
    #[arg(long, env = "UC_MAX_PARTITION_COLUMNS", default_value_t = Limits::default().max_partition_columns)]
    max_partition_columns: usize,
    /// Bytes in a table's or volume's storage_location.
    #[arg(long, env = "UC_MAX_STORAGE_LOCATION_BYTES", default_value_t = Limits::default().max_storage_location_bytes)]
    max_storage_location_bytes: usize,
    /// Bytes in a function's routine_definition.
    #[arg(long, env = "UC_MAX_ROUTINE_DEFINITION_BYTES", default_value_t = Limits::default().max_routine_definition_bytes)]
    max_routine_definition_bytes: usize,
    /// A function's input parameters, and its return parameters, each.
    #[arg(long, env = "UC_MAX_FUNCTION_PARAMETERS", default_value_t = Limits::default().max_function_parameters)]
    max_function_parameters: usize,
    /// A function's specific_name, external_language, parameter_style,
    /// sql_data_access and security_type, each.
    #[arg(long, env = "UC_MAX_FUNCTION_FIELD_BYTES", default_value_t = Limits::default().max_function_field_bytes)]
    max_function_field_bytes: usize,
}

impl From<LimitArgs> for Limits {
    fn from(a: LimitArgs) -> Self {
        Self {
            max_comment_bytes: a.max_comment_bytes,
            max_properties: a.max_properties,
            max_properties_bytes: a.max_properties_bytes,
            max_columns: a.max_columns,
            max_column_name_bytes: a.max_column_name_bytes,
            max_type_bytes: a.max_type_bytes,
            max_schema_bytes: a.max_schema_bytes,
            max_partition_columns: a.max_partition_columns,
            max_storage_location_bytes: a.max_storage_location_bytes,
            max_routine_definition_bytes: a.max_routine_definition_bytes,
            max_function_parameters: a.max_function_parameters,
            max_function_field_bytes: a.max_function_field_bytes,
        }
    }
}

fn build_credential_vendor(enable_aws: bool) -> CloudCredentialVendor {
    if enable_aws {
        CloudCredentialVendor::with_aws()
    } else {
        CloudCredentialVendor::new()
    }
}

/// Grant each deterministic-`sub` operator principal OWNER on the metastore
/// at startup, mirroring the admin@unitycatalog.io bootstrap above but keyed
/// by OIDC `external_id` rather than email (OIDC principals created via
/// `find_or_create_by_external_id` have `email: None` and can never match
/// the admin-by-email lookup). No-op when `external_ids` is empty (the
/// default) — existing deployments that don't pass
/// `--operator-external-id`/`OPERATOR_EXTERNAL_ID` are unaffected.
///
/// Once granted OWNER on the metastore, each principal's own catalog/schema/
/// table creation calls succeed: `authorize_any(.., [CreateCatalog, Owner])`
/// passes, and each creation handler explicitly grants the creator OWNER on
/// the newly created object (see uc-api's catalogs/schemas/tables `create`
/// handlers), so no further per-object grants are needed here.
async fn bootstrap_operator_principal(
    pool: &AnyPool,
    authorizer: &dyn uc_auth::Authorizer,
    metastore_id: Uuid,
    external_ids: &[String],
) -> anyhow::Result<()> {
    for external_id in external_ids {
        let user = user::find_or_create_by_external_id(pool, external_id)
            .await
            .context("Failed to find_or_create operator principal")?;

        let already_owner = authorizer
            .authorize(user.id, metastore_id, uc_types::Privilege::Owner)
            .await
            .context("Failed to check operator principal's existing grants")?;

        if !already_owner {
            authorizer
                .grant(user.id, metastore_id, uc_types::Privilege::Owner)
                .await
                .context("Failed to grant operator principal OWNER on metastore")?;
            info!(
                external_id,
                "Granted OWNER on metastore to operator principal"
            );
        }
    }

    Ok(())
}

// ── Entry point ───────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    let telemetry = telemetry::init(&args.log_level)?;

    info!("Starting Unity Catalog server on port {}", args.port);
    info!("Config dir: {}", args.config_dir.display());
    info!("Metadata:   {}", args.storage_root);
    info!(
        "Auth:       {}",
        if args.oidc_issuer.is_some() {
            "enabled"
        } else {
            "disabled"
        }
    );

    // ── 1. Store ──────────────────────────────────────────────────────────────
    let pool = {
        let pool = open_log_store(&args.storage_root)
            .await
            .context("Failed to open the metadata log")?;
        info!(
            "Log store replayed to version {}",
            pool.snapshot().await.version
        );
        pool
    };

    if let Some(mode) = args.migrate_principals {
        return migrate_principals(&pool, mode).await;
    }

    // ── 3. Metastore initialization ───────────────────────────────────────────
    let metastore = metastore::get_or_init(&pool, "unity-catalog")
        .await
        .context("Failed to initialize metastore")?;
    let metastore_id = metastore.id;
    info!("Metastore ID: {}", metastore_id);

    // ── 4. Authorization ──────────────────────────────────────────────────────
    let authorizer: Arc<dyn uc_auth::Authorizer> = if args.oidc_issuer.is_none() {
        info!("Authorization disabled — all requests allowed");
        Arc::new(AllowingAuthorizer)
    } else {
        info!(
            "Authorization enabled ({:?} model) — loading casbin policies from DB",
            args.authz_model
        );
        let uc_auth = UcAuthorizer::new_with_db(pool.clone(), args.authz_model)
            .await
            .context("Failed to initialize casbin authorizer")?;
        Arc::new(uc_auth)
    };

    // ── 5. Admin user initialization ──────────────────────────────────────────
    let admin_email = "admin@unitycatalog.io";
    if args.oidc_issuer.is_some() && user::get_by_email(&pool, admin_email).await?.is_none() {
        // UUIDv7: time-ordered — encodes when this admin user was created
        let admin_id = Uuid::now_v7();
        let now = chrono::Utc::now().timestamp_millis();
        user::create(
            &pool,
            admin_id,
            admin_email,
            Some(admin_email),
            None,
            "ENABLED",
            now,
        )
        .await
        .context("Failed to create admin user")?;
        authorizer
            .grant(admin_id, metastore_id, uc_types::Privilege::Owner)
            .await
            .context("Failed to grant admin OWNER on metastore")?;
        info!("Created admin user: {}", admin_email);
    }

    // ── 5b. Operator bootstrap principal (Tier 2 auto-provisioning) ───────────
    if args.oidc_issuer.is_some() {
        bootstrap_operator_principal(
            &pool,
            authorizer.as_ref(),
            metastore_id,
            &args.operator_external_id,
        )
        .await
        .context("Failed to bootstrap operator principal")?;
    }

    // ── 7. OIDC setup (optional; skipped when --no-auth) ─────────────────────
    let oidc_config = {
        if let Some(ref issuer) = args.oidc_issuer {
            let jwks = fetch_oidc_jwks(issuer)
                .await
                .context("Failed to fetch OIDC JWKS")?;
            info!("OIDC auth enabled, issuer: {}", issuer);
            Some(Arc::new(OidcConfig {
                issuer: issuer.clone(),
                jwks,
            }))
        } else {
            None
        }
    };

    telemetry::register_store_metrics(pool.clone());

    // ── 8b. Snapshot refresh ──────────────────────────────────────────────────
    if args.refresh_interval_secs > 0 {
        let refresher = pool.clone();
        let period = std::time::Duration::from_secs(args.refresh_interval_secs);
        info!("Refreshing snapshot every {}s", args.refresh_interval_secs);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.tick().await; // the first tick fires immediately
            loop {
                ticker.tick().await;
                // A failed refresh is not fatal: the snapshot simply stays
                // where it was, and a write will force a replay anyway.
                if let Err(e) = refresher.catch_up().await {
                    tracing::warn!(error = %e, "snapshot refresh failed");
                }
            }
        });
    }

    // ── 8. App state ──────────────────────────────────────────────────────────
    let state = AppState::new(
        pool,
        authorizer,
        build_credential_vendor(args.enable_aws_credentials),
        metastore_id,
        args.oidc_issuer.is_some(),
        args.config_dir.clone(),
        oidc_config,
    )
    .with_limits(args.limits.into())
    .with_function_runtimes(args.function_runtimes)
    .with_authz_model(args.authz_model)
    .with_manage_without_owner_powers(args.manage_without_owner_powers);
    let state = if args.audit_log {
        state.with_audit(Arc::new(uc_api::audit::StdoutSink))
    } else {
        state
    };

    // ── 9. Router assembly ────────────────────────────────────────────────────
    let app = uc_api::api_router(state.clone())
        // Outermost, so every request gets a span that the store and S3 spans
        // hang off. Without a parent span the store timings arrive orphaned and
        // cannot be attributed to a request.
        .layer(
            tower_http::trace::TraceLayer::new_for_http()
                .make_span_with(|req: &axum::http::Request<_>| {
                    tracing::info_span!(
                        "http.request",
                        http.method = %req.method(),
                        http.route = %req.uri().path(),
                    )
                })
                // Emitted inside the span above, so the log record carries the
                // trace and span ids. Without this there was no per-request
                // logging at all, and nothing to pivot from a trace to a log.
                .on_response(
                    tower_http::trace::DefaultOnResponse::new().level(tracing::Level::INFO),
                ),
        )
        // Registered after the auth layer so it is *not* wrapped by it: an
        // unauthenticated liveness/readiness endpoint that validates the HTTP
        // stack is up (unlike a tcpSocket probe). Returns 200 OK, no auth.
        .route("/health", axum::routing::get(|| async { "OK" }));

    // ── 10. Bind and serve ────────────────────────────────────────────────────
    let addr = SocketAddr::from(([0, 0, 0, 0], args.port));
    info!("Listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .context("Failed to bind to port")?;

    // No metadata needs flushing at exit: a commit is durable in the object
    // store before the handler that made it returns, so nothing acknowledged
    // can be lost. What draining buys is that in-flight requests get their
    // response instead of a connection reset -- on a rolling deploy that is the
    // difference between clean 200s and a burst of client errors, including for
    // writes that actually succeeded.
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("Server error")?;

    // Export whatever spans the batch processor still holds. These are the last
    // seconds before exit -- the ones describing why the process is going away.
    telemetry.shutdown();
    Ok(())
}

/// Resolves on SIGTERM (what a kubelet sends) or Ctrl-C.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            // Without a handler the default disposition kills the process, so
            // failing to install one must not leave this future pending
            // forever -- that would hang shutdown entirely.
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM; shutdown will be abrupt");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => info!("interrupt received, draining"),
        () = terminate => info!("SIGTERM received, draining"),
    }
}

/// Run the #25 migration and print its report.
async fn migrate_principals(pool: &AnyPool, mode: MigratePrincipals) -> anyhow::Result<()> {
    let apply = mode == MigratePrincipals::Apply;
    let report = uc_db::repos::principals::migrate(pool, apply).await?;
    let verb = if apply { "rewrote" } else { "would rewrite" };
    for (f, user) in &report.rewritten {
        println!(
            "{verb}\t{:?} {}\t{}\t{} -> {user}",
            f.kind, f.id, f.field, f.name
        );
    }
    for f in &report.unresolved {
        println!("unresolved\t{:?} {}\t{}\t{}", f.kind, f.id, f.field, f.name);
    }
    for u in &report.without_external_id {
        let email = u.email.as_deref().unwrap_or("-");
        println!("no external_id\tuser {}\t{}\t{email}", u.id, u.name);
    }
    println!(
        "{verb} {}, unresolved {}, users without external_id {}",
        report.rewritten.len(),
        report.unresolved.len(),
        report.without_external_id.len()
    );
    Ok(())
}

// ── Log-structured store ────────────────────────────────────────────────────────

/// Open the metadata log at `s3://bucket/prefix`.
///
/// `AWS_ENDPOINT_URL` points at an S3-compatible store other than AWS, and
/// forces path-style addressing with it: virtual-host style turns the bucket
/// into a hostname prefix, which will not resolve for most self-hosted
/// endpoints.
async fn open_log_store(storage_root: &str) -> anyhow::Result<AnyPool> {
    use std::sync::Arc;

    let rest = storage_root.strip_prefix("s3://").ok_or_else(|| {
        anyhow::anyhow!("--storage-root must be s3://bucket[/prefix], got {storage_root:?}")
    })?;
    let (bucket, prefix) = match rest.split_once('/') {
        Some((b, p)) => (b, p),
        None => (rest, ""),
    };
    if bucket.is_empty() {
        anyhow::bail!("--storage-root has no bucket: {storage_root:?}");
    }

    let sdk = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let mut builder = aws_sdk_s3::config::Builder::from(&sdk);
    if let Ok(endpoint) = std::env::var("AWS_ENDPOINT_URL") {
        if !endpoint.is_empty() {
            builder = builder.endpoint_url(endpoint).force_path_style(true);
        }
    }
    let client = aws_sdk_s3::Client::from_conf(builder.build());

    info!("Metadata log: s3://{bucket}/{prefix}");
    let log = Arc::new(uc_db::store::s3::S3Log::new(client, bucket, prefix));
    uc_db::store::Store::open(log)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
}

// ── OIDC JWKS discovery ───────────────────────────────────────────────────────

async fn fetch_oidc_jwks(issuer: &str) -> anyhow::Result<JwkSet> {
    let issuer = issuer.trim_end_matches('/');
    let discovery_url = format!("{issuer}/.well-known/openid-configuration");

    // In-cluster: load the k8s CA cert and SA bearer token from the automounted SA volume.
    // - CA cert: lets reqwest/rustls verify the k3s API server's self-signed cert.
    // - Bearer token: k3s requires auth on /.well-known/openid-configuration (returns 401 otherwise).
    let mut builder = reqwest::Client::builder();
    if let Ok(pem) = tokio::fs::read("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt").await {
        if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
            builder = builder.add_root_certificate(cert);
        }
    }
    let client = builder.build().context("Failed to build HTTP client")?;

    let sa_token = tokio::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token")
        .await
        .unwrap_or_default();
    let sa_token = sa_token.trim();

    let mut discovery_req = client.get(&discovery_url);
    if !sa_token.is_empty() {
        discovery_req = discovery_req.bearer_auth(sa_token);
    }
    let discovery: serde_json::Value = discovery_req
        .send()
        .await
        .context("OIDC discovery request failed")?
        .json()
        .await
        .context("OIDC discovery response not valid JSON")?;

    // The response is whatever the issuer returned; `.get` rather than `[]` so a
    // non-object body is an error instead of a panic.
    let jwks_uri = discovery
        .get("jwks_uri")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("OIDC discovery response missing 'jwks_uri'"))?;

    let mut jwks_req = client.get(jwks_uri);
    if !sa_token.is_empty() {
        jwks_req = jwks_req.bearer_auth(sa_token);
    }
    let jwks: JwkSet = jwks_req
        .send()
        .await
        .context("JWKS fetch failed")?
        .json()
        .await
        .context("JWKS response not valid JSON")?;
    Ok(jwks)
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    fn aws(flags: &[&str]) -> bool {
        let argv = ["uc-server"].iter().chain(flags);
        Args::try_parse_from(argv)
            .map(|a| a.enable_aws_credentials)
            .unwrap_or_else(|e| panic!("{flags:?}: {e}"))
    }

    #[test]
    fn aws_credentials_flag_takes_true_or_false() {
        assert!(aws(&[]));
        assert!(aws(&["--enable-aws-credentials"]));
        assert!(aws(&["--enable-aws-credentials=true"]));
        assert!(!aws(&["--enable-aws-credentials=false"]));
        assert!(!aws(&["--enable-aws-credentials", "false"]));
    }
}
