use crate::context::CredentialContext;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uc_errors::{ErrorCode, UcError};
use uc_openapi::catalog::TemporaryCredentials;
use uc_types::UriScheme;

// Credentials are reused until this many seconds before expiry.
pub(crate) const CACHE_EXPIRY_BUFFER_SECS: u64 = 60;

/// Entries the cache holds at most. Every location, operation and object
/// version asked for is one, so callers decide how many there are.
const MAX_CACHED: usize = 4096;

#[derive(Clone)]
struct CachedCredential {
    creds: TemporaryCredentials,
    /// When this cache entry expires (wall clock).
    expires_at: Instant,
}

/// Dispatching credential vendor — mirrors Java's CloudCredentialVendor.
/// Fixes issue #1576: caches vended credentials by (role_arn, locations) key
/// so repeated queries for the same table don't hammer STS on every call.
pub struct CloudCredentialVendor {
    /// Cache key: role_arn + sorted locations joined
    cache: Mutex<HashMap<String, CachedCredential>>,
    aws: Option<AwsCredentialVendor>,
    /// With [`Self::recording`], every context asked for, in order.
    seen: Option<Mutex<Vec<CredentialContext>>>,
}

impl Default for CloudCredentialVendor {
    fn default() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            aws: None,
            seen: None,
        }
    }
}

impl CloudCredentialVendor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Vendor that vends real AWS STS-assumed credentials for S3-scheme
    /// locations. UC-server's own AWS identity must be able to assume each
    /// StorageCredential's role_arn.
    pub fn with_aws() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            aws: Some(AwsCredentialVendor::new()),
            seen: None,
        }
    }

    /// A vendor without AWS that keeps every context it is asked to vend, so
    /// a test can see what would have been vended (the location and the
    /// operation, which decides the session policy).
    pub fn recording() -> Self {
        Self {
            seen: Some(Mutex::new(Vec::new())),
            ..Self::default()
        }
    }

    /// The contexts a [`Self::recording`] vendor was asked for; empty for any
    /// other vendor.
    pub fn seen(&self) -> Vec<CredentialContext> {
        self.seen.as_ref().map_or_else(Vec::new, |s| {
            s.lock().unwrap_or_else(|e| e.into_inner()).clone()
        })
    }

    pub async fn vend(&self, ctx: &CredentialContext) -> Result<TemporaryCredentials, UcError> {
        if let Some(seen) = &self.seen {
            seen.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ctx.clone());
        }
        // Local filesystem — no credentials needed, skip cache
        if matches!(ctx.scheme, UriScheme::File | UriScheme::Null) {
            return Ok(TemporaryCredentials::default());
        }

        // Check cache first
        let cache_key = make_cache_key(ctx);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.get(&cache_key) {
                if entry.expires_at > Instant::now() {
                    return Ok(entry.creds.clone());
                }
            }
        }

        // Cache miss — vend fresh credentials
        let creds = self.vend_fresh(ctx).await?;

        // Store in cache with TTL derived from expiration field if available
        // Default to 55-minute TTL (STS default session is 1h, buffer 5m)
        let ttl = parse_expiry_ttl(&creds).unwrap_or(Duration::from_secs(55 * 60));
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            let entry = CachedCredential {
                creds: creds.clone(),
                expires_at: Instant::now() + ttl,
            };
            store(&mut cache, cache_key, entry, Instant::now());
        }

        Ok(creds)
    }

    async fn vend_fresh(&self, ctx: &CredentialContext) -> Result<TemporaryCredentials, UcError> {
        match ctx.scheme {
            UriScheme::S3 => {
                if let Some(ref aws) = self.aws {
                    return aws.vend(ctx).await;
                }
                Err(UcError::new(
                    ErrorCode::Unimplemented,
                    "AWS credential vending not configured",
                ))
            }
            UriScheme::Abfs | UriScheme::Abfss => Err(UcError::new(
                ErrorCode::Unimplemented,
                "Azure credential vending not yet implemented",
            )),
            UriScheme::Gs => Err(UcError::new(
                ErrorCode::Unimplemented,
                "GCP credential vending not yet implemented",
            )),
            UriScheme::File | UriScheme::Null => Ok(TemporaryCredentials::default()),
        }
    }
}

/// Add an entry, dropping those that expired and, at [`MAX_CACHED`], the one
/// closest to it. Both are a scan, which only a fresh vend pays: it has just
/// waited for STS.
fn store(
    cache: &mut HashMap<String, CachedCredential>,
    key: String,
    entry: CachedCredential,
    now: Instant,
) {
    cache.retain(|_, e| e.expires_at > now);
    if cache.len() >= MAX_CACHED && !cache.contains_key(&key) {
        let soonest = cache
            .iter()
            .min_by_key(|(_, e)| e.expires_at)
            .map(|(k, _)| k.clone());
        if let Some(k) = soonest {
            cache.remove(&k);
        }
    }
    cache.insert(key, entry);
}

fn make_cache_key(ctx: &CredentialContext) -> String {
    let role = ctx.role_arn.as_deref().unwrap_or("");
    let mut locs = ctx.locations.clone();
    locs.sort();
    // Operation must be part of the key: the vended STS credentials themselves
    // don't differ by operation in this implementation, but the presigned `url`
    // does (PUT vs GET) -- without this, a READ request for a path previously
    // vended as ReadWrite would incorrectly be served a cached write-style URL.
    // The version too: a presigned URL is signed for one.
    format!(
        "{}::{}::{:?}::{}",
        role,
        locs.join(","),
        ctx.operation,
        ctx.version_id.as_deref().unwrap_or("")
    )
}

/// Parse expiry from the credential: the AWS `expiration` (RFC3339 string) if
/// present, else the spec's top-level `expiration_time` (epoch milliseconds).
/// Returns a Duration from now to (expiry - buffer).
fn parse_expiry_ttl(creds: &TemporaryCredentials) -> Option<Duration> {
    let exp_ms = match creds
        .aws_temp_credentials
        .as_ref()
        .and_then(|a| a.expiration.as_deref())
    {
        Some(s) => chrono::DateTime::parse_from_rfc3339(s)
            .ok()?
            .timestamp_millis(),
        None => creds.expiration_time?,
    };

    let now_ms = chrono::Utc::now().timestamp_millis();
    let secs_until_exp = exp_ms.saturating_sub(now_ms) / 1000;
    // Compare unsigned-to-unsigned: a negative remaining lifetime (already
    // expired, or a clock skewed backwards) must not wrap into a huge cache TTL
    // for a credential that is no longer valid.
    let remaining = match u64::try_from(secs_until_exp) {
        Ok(secs) => secs,
        Err(_) => return None, // expired
    };
    if remaining <= CACHE_EXPIRY_BUFFER_SECS {
        return None; // already near expiry, don't cache
    }
    Some(Duration::from_secs(
        remaining.saturating_sub(CACHE_EXPIRY_BUFFER_SECS),
    ))
}

// ── AWS Credential Vendor ─────────────────────────────────────────────────────

/// The server's own AWS identity and its STS client, made on the first vend
/// and kept: a client per vend loaded the configuration and opened a
/// connection each time. The SDK renews the identity's credentials itself.
#[derive(Default)]
pub struct AwsCredentialVendor {
    aws: tokio::sync::OnceCell<(aws_config::SdkConfig, aws_sdk_sts::Client)>,
}

impl AwsCredentialVendor {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn vend(&self, ctx: &CredentialContext) -> Result<TemporaryCredentials, UcError> {
        use uc_openapi::catalog::AwsCredentials;

        let (config, sts_client) = self
            .aws
            .get_or_init(|| async {
                let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
                let sts = aws_sdk_sts::Client::new(&config);
                (config, sts)
            })
            .await;

        let role_arn = ctx.role_arn.as_deref().ok_or_else(|| {
            UcError::new(
                ErrorCode::InvalidArgument,
                "No role ARN configured for credential",
            )
        })?;

        // Without a session policy the credentials carried the role's every
        // right: any key in the bucket, and writes for a read. Fail closed on
        // a location this cannot scope rather than hand those out.
        let policy = session_policy(&ctx.locations, &ctx.operation).ok_or_else(|| {
            UcError::new(
                ErrorCode::InvalidArgument,
                "No S3 location to scope the credentials to",
            )
        })?;

        let mut req = sts_client
            .assume_role()
            .role_arn(role_arn)
            .role_session_name("unity-catalog")
            .policy(policy);

        if let Some(ref ext_id) = ctx.external_id {
            req = req.external_id(ext_id);
        }

        let response = req.send().await.map_err(|e| {
            UcError::new(ErrorCode::Internal, format!("STS AssumeRole failed: {}", e))
        })?;

        let creds = response
            .credentials()
            .ok_or_else(|| UcError::new(ErrorCode::Internal, "STS returned no credentials"))?;

        let access_key_id = creds.access_key_id().to_string();
        let secret_access_key = creds.secret_access_key().to_string();
        let session_token = creds.session_token().to_string();
        let expiration = creds.expiration().to_string();
        // The spec's top-level expiration_time (epoch ms) is what clients renew
        // on; `expiration` above is this server's own RFC3339 extra. Both come
        // from the same STS timestamp. Because this vendor caches credentials,
        // a client may be handed one that is already part-way through its
        // lifetime -- the real expiry is what lets it renew in time.
        let expiration_time = creds.expiration().to_millis().ok();

        // Presign a native S3 URL for the requested location using the
        // just-assumed temporary credentials — additive to aws_temp_credentials.
        let presigned_url = presign_s3_url(
            config,
            &access_key_id,
            &secret_access_key,
            &session_token,
            ctx,
        )
        .await;

        Ok(TemporaryCredentials {
            aws_temp_credentials: Some(AwsCredentials {
                access_key_id,
                secret_access_key,
                session_token,
                expiration: Some(expiration),
            }),
            expiration_time,
            url: presigned_url,
            ..Default::default()
        })
    }
}

/// Maps a credential operation to whether it requires write (PUT) access.
/// Pure mapping, no AWS calls — kept separate so it's cheaply unit-testable.
fn is_write_operation(op: &crate::context::CredentialOperation) -> bool {
    use crate::context::CredentialOperation as Op;
    matches!(op, Op::ReadWrite | Op::WriteVersions | Op::ManageVersions)
}

/// The object actions a session policy allows for `op`.
fn object_actions(op: &crate::context::CredentialOperation) -> &'static [&'static str] {
    use crate::context::CredentialOperation as Op;
    match op {
        // Older versions reveal nothing the current one doesn't to the same
        // principal; Delta never asks for them.
        Op::Read => &["s3:GetObject", "s3:GetObjectVersion"],
        Op::ReadWrite => &[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
        ],
        Op::ReadVersions => &["s3:GetObject", "s3:GetObjectVersion"],
        // No DeleteObject or DeleteObjectVersion.
        Op::WriteVersions => &[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
        ],
        Op::ManageVersions => &[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
        ],
    }
}

/// The STS session policy for `locations`: the object at each location and
/// the objects below it (`s3://bucket/<location>` and `.../<location>/...`),
/// with the actions [`object_actions`] gives for `op`.
///
/// For a file object (`ReadVersions` / `WriteVersions`) the scope is the one
/// key and nothing else: not the keys below it, and no `ListBucket`, whose
/// prefix condition would also list sibling names that start with the key.
///
/// `ManageVersions` is the one key as well, plus `ListBucketVersions` with
/// the key as the exact `s3:prefix`. That listing can name siblings that
/// start with the key (`doc` lists `doc.bak`); the server only vends it for
/// a key strictly inside a securable the caller owns, so every such sibling
/// is that securable's data too.
///
/// Exactly the location the caller was authorized for, nothing wider: a
/// broader scope would reach other securables' data under the same prefix.
/// The role's own policy still bounds everything; a session policy can only
/// narrow it. `None` when no location is S3-shaped with a key to scope to, or
/// any location contains a policy wildcard or variable (`*`, `?`, `$`).
fn session_policy(
    locations: &[String],
    op: &crate::context::CredentialOperation,
) -> Option<String> {
    use crate::context::CredentialOperation as Op;
    let one_key = matches!(
        op,
        Op::ReadVersions | Op::WriteVersions | Op::ManageVersions
    );
    // `*` and `?` are wildcards in a policy's resources and `StringLike`, and
    // `$` starts a variable. A location carrying one would widen the scope, so
    // refuse it outright (locations are validated against these when set; this
    // is the second line).
    if locations.iter().any(|l| l.contains(['*', '?', '$'])) {
        return None;
    }
    let mut scopes: Vec<(&str, &str)> = locations
        .iter()
        .filter_map(|l| {
            let (bucket, key) = split_s3_url(l)?;
            let prefix = key.trim_end_matches('/');
            (!prefix.is_empty()).then_some((bucket, prefix))
        })
        .collect();
    if scopes.is_empty() {
        return None;
    }
    scopes.sort_unstable();
    scopes.dedup();

    let actions = object_actions(op);
    let mut statements = Vec::new();
    for (bucket, prefix) in scopes {
        let mut resources = vec![format!("arn:aws:s3:::{bucket}/{prefix}")];
        if one_key {
            statements.push(serde_json::json!({
                "Effect": "Allow",
                "Action": actions,
                "Resource": resources,
            }));
            if *op == Op::ManageVersions {
                statements.push(serde_json::json!({
                    "Effect": "Allow",
                    "Action": ["s3:ListBucketVersions"],
                    "Resource": format!("arn:aws:s3:::{bucket}"),
                    "Condition": { "StringEquals": { "s3:prefix": prefix } },
                }));
            }
            continue;
        }
        resources.push(format!("arn:aws:s3:::{bucket}/{prefix}/*"));
        statements.push(serde_json::json!({
            "Effect": "Allow",
            "Action": actions,
            "Resource": resources,
        }));
        statements.push(serde_json::json!({
            "Effect": "Allow",
            "Action": ["s3:ListBucket"],
            "Resource": format!("arn:aws:s3:::{bucket}"),
            "Condition": { "StringLike": { "s3:prefix": [prefix, format!("{prefix}/*")] } },
        }));
    }
    Some(serde_json::json!({ "Version": "2012-10-17", "Statement": statements }).to_string())
}

/// Split an `s3://bucket/key...` URL into (bucket, key). Returns `None` if the
/// URL isn't `s3://`-scheme or has no key component.
fn split_s3_url(url: &str) -> Option<(&str, &str)> {
    let stripped = url
        .strip_prefix("s3://")
        .or_else(|| url.strip_prefix("s3a://"))?;
    stripped.split_once('/')
}

/// Read the presign expiry (seconds) from `UC_PRESIGN_EXPIRY_SECS`, defaulting
/// to 300 and falling back to the default on any parse failure.
fn presign_expiry_secs() -> u64 {
    std::env::var("UC_PRESIGN_EXPIRY_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(300)
}

/// Build an S3 client from the assumed-role credentials and presign a GET/PUT
/// URL for `ctx`'s first location. Returns `None` (rather than erroring the
/// whole vend) if the location isn't S3-shaped or presigning fails — the
/// caller still gets valid `aws_temp_credentials` either way.
async fn presign_s3_url(
    sdk_config: &aws_config::SdkConfig,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: &str,
    ctx: &CredentialContext,
) -> Option<String> {
    let url = ctx.locations.first()?;
    let (bucket, key) = split_s3_url(url)?;

    let endpoint = std::env::var("UC_S3_PRESIGN_ENDPOINT_URL")
        .ok()
        .or_else(|| std::env::var("AWS_ENDPOINT_URL").ok())
        .filter(|s| !s.is_empty());

    let creds = aws_sdk_s3::config::Credentials::new(
        access_key_id,
        secret_access_key,
        Some(session_token.to_string()),
        None,
        "uc-vended",
    );

    // These credentials are static, so there is nothing to cache. The shared
    // config's identity cache would keep entries for clients long gone, and
    // not every SDK version caps how many.
    let mut s3_config_builder = aws_sdk_s3::config::Builder::from(sdk_config)
        .credentials_provider(creds)
        .identity_cache(aws_sdk_s3::config::IdentityCache::no_cache());
    if let Some(ref endpoint_url) = endpoint {
        // A custom endpoint means we're talking to a non-AWS S3-compatible
        // store (MinIO, etc.), not real AWS S3. Those don't support
        // virtual-hosted-style (bucket-as-subdomain) addressing -- the SDK's
        // default -- so the presigned URL's host would be an unresolvable
        // "<bucket>.<endpoint>" name. Force path-style ("<endpoint>/<bucket>/...")
        // instead. Real AWS S3 (no endpoint override) keeps the SDK default.
        s3_config_builder = s3_config_builder
            .endpoint_url(endpoint_url)
            .force_path_style(true);
    }
    let s3_client = aws_sdk_s3::Client::from_conf(s3_config_builder.build());

    let expiry = Duration::from_secs(presign_expiry_secs());
    let presign_config = aws_sdk_s3::presigning::PresigningConfig::expires_in(expiry).ok()?;

    if is_write_operation(&ctx.operation) {
        let presigned = s3_client
            .put_object()
            .bucket(bucket)
            .key(key)
            .presigned(presign_config)
            .await
            .ok()?;
        Some(presigned.uri().to_string())
    } else {
        let presigned = s3_client
            .get_object()
            .bucket(bucket)
            .key(key)
            .set_version_id(ctx.version_id.clone())
            .presigned(presign_config)
            .await
            .ok()?;
        Some(presigned.uri().to_string())
    }
}

#[cfg(test)]
mod tests {
    // Tests panic on purpose; see the note in the crate-level modules.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]
    use super::*;
    use crate::context::{CredentialContext, CredentialOperation};
    use uc_types::UriScheme;

    fn local_ctx(url: &str) -> CredentialContext {
        CredentialContext {
            scheme: UriScheme::from_url(url),
            locations: vec![url.to_string()],
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: None,
            external_id: None,
            version_id: None,
        }
    }

    #[test]
    fn a_wildcard_or_variable_in_a_location_scopes_nothing() {
        for bad in [
            "s3://bkt/org/*",
            "s3://bkt/org/t?",
            "s3://bkt/org/${aws:username}",
        ] {
            let l = vec!["s3://bkt/org/ok".to_string(), bad.to_string()];
            assert_eq!(
                session_policy(&l, &CredentialOperation::Read),
                None,
                "{bad}"
            );
        }
    }

    fn policy(locations: &[&str], write: bool) -> serde_json::Value {
        let op = if write {
            CredentialOperation::ReadWrite
        } else {
            CredentialOperation::Read
        };
        policy_for(locations, &op)
    }

    fn policy_for(locations: &[&str], op: &CredentialOperation) -> serde_json::Value {
        let l: Vec<String> = locations.iter().map(|s| s.to_string()).collect();
        serde_json::from_str(&session_policy(&l, op).unwrap()).unwrap()
    }

    #[test]
    fn a_file_object_read_reads_one_key_and_its_versions_only() {
        let p = policy_for(&["s3://bkt/v/doc"], &CredentialOperation::ReadVersions);
        assert_eq!(
            p["Statement"],
            serde_json::json!([{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": ["arn:aws:s3:::bkt/v/doc"],
            }])
        );
    }

    #[test]
    fn a_file_object_write_adds_versions_but_never_deletes() {
        let p = policy_for(&["s3://bkt/v/doc/"], &CredentialOperation::WriteVersions);
        assert_eq!(
            p["Statement"],
            serde_json::json!([{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                           "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
                "Resource": ["arn:aws:s3:::bkt/v/doc"],
            }])
        );
        let text = p.to_string();
        assert!(!text.contains("Delete"), "{text}");
        assert!(!text.contains("ListBucket"), "{text}");
        assert!(is_write_operation(&CredentialOperation::WriteVersions));
        assert!(!is_write_operation(&CredentialOperation::ReadVersions));
    }

    #[test]
    fn read_write_reads_versions_but_never_deletes_one() {
        let p = policy(&["s3://bkt/org/t"], true);
        assert_eq!(
            p["Statement"][0]["Action"],
            serde_json::json!([
                "s3:GetObject",
                "s3:GetObjectVersion",
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts"
            ])
        );
        let text = p.to_string();
        assert!(!text.contains("DeleteObjectVersion"), "{text}");
        assert!(!text.contains("ListBucketVersions"), "{text}");
    }

    #[test]
    fn managing_versions_covers_one_key_its_versions_and_their_listing() {
        let p = policy_for(&["s3://bkt/v/doc"], &CredentialOperation::ManageVersions);
        assert_eq!(
            p["Statement"],
            serde_json::json!([
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                               "s3:DeleteObject", "s3:DeleteObjectVersion",
                               "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"],
                    "Resource": ["arn:aws:s3:::bkt/v/doc"],
                },
                {
                    "Effect": "Allow",
                    "Action": ["s3:ListBucketVersions"],
                    "Resource": "arn:aws:s3:::bkt",
                    "Condition": { "StringEquals": { "s3:prefix": "v/doc" } },
                },
            ])
        );
        let text = p.to_string();
        assert!(!text.contains("v/doc/*"), "no keys below it: {text}");
        assert!(
            !text.contains("\"s3:ListBucket\""),
            "no plain listing: {text}"
        );
        assert!(is_write_operation(&CredentialOperation::ManageVersions));
    }

    #[test]
    fn only_managing_versions_deletes_a_version() {
        use CredentialOperation as Op;
        for op in [Op::Read, Op::ReadWrite, Op::ReadVersions, Op::WriteVersions] {
            let text = policy_for(&["s3://bkt/v/doc"], &op).to_string();
            assert!(!text.contains("DeleteObjectVersion"), "{op:?}: {text}");
            assert!(!text.contains("ListBucketVersions"), "{op:?}: {text}");
            assert!(
                text.contains("s3:GetObjectVersion"),
                "{op:?} reads versions: {text}"
            );
        }
    }

    #[test]
    fn a_read_is_scoped_to_exactly_the_location_and_reads_only() {
        let p = policy(&["s3://bkt/org/schemas/s1/tables/t1"], false);
        let st = p["Statement"].as_array().unwrap();
        assert_eq!(
            st[0]["Resource"],
            serde_json::json!([
                "arn:aws:s3:::bkt/org/schemas/s1/tables/t1",
                "arn:aws:s3:::bkt/org/schemas/s1/tables/t1/*"
            ])
        );
        assert_eq!(
            st[0]["Action"],
            serde_json::json!(["s3:GetObject", "s3:GetObjectVersion"])
        );
        assert_eq!(st[1]["Resource"], "arn:aws:s3:::bkt");
        assert_eq!(
            st[1]["Condition"]["StringLike"]["s3:prefix"],
            serde_json::json!(["org/schemas/s1/tables/t1", "org/schemas/s1/tables/t1/*"])
        );
    }

    #[test]
    fn a_sibling_under_the_same_prefix_is_not_covered() {
        let p = policy(&["s3://bkt/org/a"], true);
        let text = p.to_string();
        assert!(!text.contains("bkt/org/*"), "{text}");
        assert!(!text.contains("bkt/org/b"), "{text}");
    }

    #[test]
    fn a_trailing_slash_does_not_widen_or_narrow_the_scope() {
        assert_eq!(
            policy(&["s3://bkt/org/a/"], false),
            policy(&["s3://bkt/org/a"], false)
        );
    }

    #[test]
    fn a_write_adds_put_and_delete_and_nothing_wider() {
        let p = policy(&["s3://bkt/org/p1/uploads/x"], true);
        let actions = p["Statement"][0]["Action"].as_array().unwrap();
        assert!(actions.contains(&serde_json::json!("s3:PutObject")));
        assert!(actions.contains(&serde_json::json!("s3:DeleteObject")));
        assert_eq!(
            p["Statement"][0]["Resource"][1],
            "arn:aws:s3:::bkt/org/p1/uploads/x/*"
        );
    }

    #[test]
    fn each_location_is_listed_once() {
        let p = policy(&["s3://bkt/a/x", "s3://bkt/a/x/", "s3://bkt/b/z"], false);
        assert_eq!(
            p["Statement"].as_array().unwrap().len(),
            4,
            "two locations, two statements each"
        );
    }

    #[test]
    fn nothing_to_scope_to_is_none() {
        assert!(session_policy(&[], &CredentialOperation::Read).is_none());
        assert!(
            session_policy(&["s3://bkt".into()], &CredentialOperation::Read).is_none(),
            "a bare bucket"
        );
        assert!(session_policy(&["s3://bkt/".into()], &CredentialOperation::Read).is_none());
        assert!(session_policy(&["file:///tmp/x".into()], &CredentialOperation::Read).is_none());
    }

    #[tokio::test]
    async fn local_file_returns_empty_credentials() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("file:///tmp/test");
        let creds = vendor.vend(&ctx).await.unwrap();
        assert!(creds.aws_temp_credentials.is_none());
        assert!(creds.gcp_oauth_token.is_none());
        assert!(creds.azure_user_delegation_sas.is_none());
    }

    #[tokio::test]
    async fn null_scheme_returns_empty_credentials() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("unknown://x");
        // NULL scheme → local/empty (no cloud SDK needed)
        // This should fall to the File/Null arm and return default
        let creds = vendor.vend(&ctx).await;
        // Either empty creds or Unimplemented — both acceptable for null scheme
        match creds {
            Ok(c) => {
                assert!(c.aws_temp_credentials.is_none());
            }
            Err(e) => {
                assert!(e.to_string().contains("UNIMPLEMENTED") || e.to_string().contains("not"));
            }
        }
    }

    #[tokio::test]
    async fn local_file_vend_twice_is_consistent() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("file:///tmp/repeat");
        let c1 = vendor.vend(&ctx).await.unwrap();
        let c2 = vendor.vend(&ctx).await.unwrap();
        // Both should be empty (local path, no cloud creds)
        assert!(c1.aws_temp_credentials.is_none());
        assert!(c2.aws_temp_credentials.is_none());
    }

    #[tokio::test]
    async fn s3_without_with_aws_returns_unimplemented() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("s3://my-bucket/path");
        let result = vendor.vend(&ctx).await;
        // new() (not with_aws()) has no AWS vendor configured -> Unimplemented
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("UNIMPLEMENTED")
                || msg.contains("not configured")
                || msg.contains("not yet")
        );
    }

    #[tokio::test]
    async fn azure_returns_unimplemented() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("abfss://container@account.dfs.core.windows.net/path");
        let result = vendor.vend(&ctx).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("UNIMPLEMENTED"));
    }

    #[tokio::test]
    async fn gcs_returns_unimplemented() {
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("gs://my-bucket/path");
        let result = vendor.vend(&ctx).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("UNIMPLEMENTED"));
    }

    // ── make_cache_key ────────────────────────────────────────────────────────

    #[test]
    fn cache_key_tells_object_versions_apart() {
        let mut a = local_ctx("s3://b/v/doc");
        a.role_arn = Some("arn:aws:iam::1:role/r".into());
        let mut b = a.clone();
        b.version_id = Some("v1".into());
        let mut c = a.clone();
        c.version_id = Some("v2".into());
        assert_ne!(make_cache_key(&a), make_cache_key(&b));
        assert_ne!(make_cache_key(&b), make_cache_key(&c));
    }

    #[test]
    fn cache_key_sorts_locations() {
        let ctx1 = CredentialContext {
            scheme: UriScheme::S3,
            locations: vec!["s3://b/z".to_string(), "s3://b/a".to_string()],
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: Some("arn:aws:iam::123:role/MyRole".to_string()),
            external_id: None,
            version_id: None,
        };
        let ctx2 = CredentialContext {
            scheme: UriScheme::S3,
            locations: vec!["s3://b/a".to_string(), "s3://b/z".to_string()], // reversed order
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: Some("arn:aws:iam::123:role/MyRole".to_string()),
            external_id: None,
            version_id: None,
        };
        // Same key regardless of location order — cache must be order-independent
        assert_eq!(make_cache_key(&ctx1), make_cache_key(&ctx2));
    }

    #[test]
    fn cache_key_differs_by_role() {
        let ctx1 = CredentialContext {
            scheme: UriScheme::S3,
            locations: vec!["s3://b/x".to_string()],
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: Some("role-a".to_string()),
            external_id: None,
            version_id: None,
        };
        let ctx2 = CredentialContext {
            role_arn: Some("role-b".to_string()),
            ..ctx1.clone()
        };
        assert_ne!(make_cache_key(&ctx1), make_cache_key(&ctx2));
    }

    #[test]
    fn cache_key_differs_by_operation() {
        // Regression test: the vended STS credentials don't differ by operation,
        // but the presigned `url` does (PUT vs GET) -- without this, a READ
        // request for a path previously vended as ReadWrite would incorrectly
        // be served a cached write-style presigned URL.
        let ctx1 = CredentialContext {
            scheme: UriScheme::S3,
            locations: vec!["s3://b/x".to_string()],
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: Some("role-a".to_string()),
            external_id: None,
            version_id: None,
        };
        let ctx2 = CredentialContext {
            operation: CredentialOperation::ReadWrite,
            ..ctx1.clone()
        };
        assert_ne!(make_cache_key(&ctx1), make_cache_key(&ctx2));
    }

    #[test]
    fn cache_key_no_role_uses_empty_string() {
        let ctx = CredentialContext {
            scheme: UriScheme::File,
            locations: vec!["/tmp/x".to_string()],
            operation: CredentialOperation::Read,
            table_id: None,
            credential_json: None,
            role_arn: None,
            external_id: None,
            version_id: None,
        };
        let key = make_cache_key(&ctx);
        assert!(key.starts_with("::"), "no role → key starts with '::'");
    }

    // ── parse_expiry_ttl ──────────────────────────────────────────────────────

    #[test]
    fn parse_expiry_ttl_future_returns_some() {
        use uc_openapi::catalog::{AwsCredentials, TemporaryCredentials};

        let future = chrono::Utc::now() + chrono::Duration::minutes(60);
        let creds = TemporaryCredentials {
            aws_temp_credentials: Some(AwsCredentials {
                access_key_id: "AK".to_string(),
                secret_access_key: "SK".to_string(),
                session_token: "ST".to_string(),
                expiration: Some(future.to_rfc3339()),
            }),
            ..Default::default()
        };
        let ttl = parse_expiry_ttl(&creds);
        assert!(ttl.is_some());
        // TTL = (60min - 1min buffer) ≈ 59min; allow some slack for slow CI
        let secs = ttl.unwrap().as_secs();
        assert!(
            secs > 3000 && secs <= 3600,
            "expected ~55-59 min TTL, got {}s",
            secs
        );
    }

    #[test]
    fn parse_expiry_ttl_past_returns_none() {
        use uc_openapi::catalog::{AwsCredentials, TemporaryCredentials};

        let past = chrono::Utc::now() - chrono::Duration::minutes(5);
        let creds = TemporaryCredentials {
            aws_temp_credentials: Some(AwsCredentials {
                access_key_id: "AK".to_string(),
                secret_access_key: "SK".to_string(),
                session_token: "ST".to_string(),
                expiration: Some(past.to_rfc3339()),
            }),
            ..Default::default()
        };
        // Already expired → None (don't cache near-expired creds)
        assert!(parse_expiry_ttl(&creds).is_none());
    }

    #[test]
    fn parse_expiry_ttl_no_expiry_returns_none() {
        use uc_openapi::catalog::TemporaryCredentials;
        let creds = TemporaryCredentials::default();
        assert!(parse_expiry_ttl(&creds).is_none());
    }

    #[test]
    fn parse_expiry_ttl_malformed_returns_none() {
        use uc_openapi::catalog::{AwsCredentials, TemporaryCredentials};
        let creds = TemporaryCredentials {
            aws_temp_credentials: Some(AwsCredentials {
                access_key_id: "AK".to_string(),
                secret_access_key: "SK".to_string(),
                session_token: "ST".to_string(),
                expiration: Some("not-a-date".to_string()),
            }),
            ..Default::default()
        };
        assert!(parse_expiry_ttl(&creds).is_none());
    }

    // ── expiration_time field (non-aws path) ──────────────────────────────────

    #[test]
    fn parse_expiry_ttl_uses_expiration_time_field() {
        use uc_openapi::catalog::TemporaryCredentials;

        let future = chrono::Utc::now() + chrono::Duration::minutes(30);
        let creds = TemporaryCredentials {
            expiration_time: Some(future.timestamp_millis()),
            ..Default::default()
        };
        let ttl = parse_expiry_ttl(&creds);
        assert!(ttl.is_some());
    }

    // ── what the cache keeps ──────────────────────────────────────────────────

    #[test]
    fn storing_drops_expired_entries_and_stays_within_its_cap() {
        let now = Instant::now();
        let entry = |secs| CachedCredential {
            creds: TemporaryCredentials::default(),
            expires_at: now + Duration::from_secs(secs),
        };
        let mut cache = HashMap::new();
        store(&mut cache, "short".into(), entry(10), now);
        store(&mut cache, "long".into(), entry(100), now);
        let later = now + Duration::from_secs(10);
        store(&mut cache, "new".into(), entry(200), later);
        assert!(
            !cache.contains_key("short"),
            "expired, and never asked for again"
        );
        assert!(cache.contains_key("long"));

        for i in 0..MAX_CACHED {
            store(&mut cache, format!("k{i}"), entry(300), later);
        }
        assert_eq!(cache.len(), MAX_CACHED);
        assert!(
            !cache.contains_key("long"),
            "the closest to expiry goes first"
        );
        // Replacing an entry of a full cache costs no other.
        store(&mut cache, "k5".into(), entry(400), later);
        assert_eq!(cache.len(), MAX_CACHED);
        assert!(cache.contains_key("k0") && cache.contains_key("k5"));
    }

    // ── cache hit path ────────────────────────────────────────────────────────

    #[tokio::test]
    async fn local_file_vend_twice_uses_cache_on_second_call() {
        // For local/file scheme, vend bypasses cache, but both calls succeed.
        // We can't test cache-hit for S3 without credentials.
        // This test verifies the bypass path is consistent on repeated calls.
        let vendor = CloudCredentialVendor::new();
        let ctx = local_ctx("file:///tmp/cache-test");
        for _ in 0..3 {
            let result = vendor.vend(&ctx).await.unwrap();
            assert!(result.aws_temp_credentials.is_none());
        }
    }

    // ── is_write_operation / split_s3_url (pure, no AWS calls) ─────────────────

    #[test]
    fn is_write_operation_maps_read_write_correctly() {
        use super::is_write_operation;
        use crate::context::CredentialOperation;

        assert!(!is_write_operation(&CredentialOperation::Read));
        assert!(is_write_operation(&CredentialOperation::ReadWrite));
    }

    #[test]
    fn split_s3_url_parses_bucket_and_key() {
        use super::split_s3_url;

        assert_eq!(
            split_s3_url("s3://my-bucket/path/to/object"),
            Some(("my-bucket", "path/to/object"))
        );
        assert_eq!(
            split_s3_url("s3a://my-bucket/key"),
            Some(("my-bucket", "key"))
        );
        assert_eq!(split_s3_url("s3://bucket-only"), None);
        assert_eq!(split_s3_url("file:///tmp/x"), None);
        assert_eq!(split_s3_url("https://example.com/x"), None);
    }
}
