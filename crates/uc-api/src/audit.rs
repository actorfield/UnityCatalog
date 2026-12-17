//! An audit record of what a caller was given or refused.
//!
//! Off unless the server is given a sink (`AppState::with_audit`). When on,
//! each request that vends credentials, changes grants, or is refused (401 or
//! 403 once authenticated) leaves one record with the time, the caller, the
//! action, the object, the result and a request id. Handlers add what only
//! they know (the object, the privileges) with [`note`]; the middleware writes
//! the record once the response status is known, so a refusal and a success
//! look alike. A sink decides where the record goes: [`StdoutSink`] writes one
//! JSON line.
//!
//! This is a record, not a gate: a sink that fails or is slow never changes
//! the response.

use std::cell::RefCell;
use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use serde_json::{json, Map, Value};
use uc_auth::UcClaims;

use crate::state::AppState;

/// Where audit records go.
pub trait AuditSink: Send + Sync {
    fn record(&self, event: Value);
}

/// One JSON object per line on stdout.
pub struct StdoutSink;

impl AuditSink for StdoutSink {
    fn record(&self, event: Value) {
        let mut out = std::io::stdout().lock();
        // A closed stdout must not fail the request it describes.
        let _ = writeln!(out, "{event}");
    }
}

/// Keeps records in memory, for tests.
#[derive(Default)]
pub struct MemorySink(Mutex<Vec<Value>>);

impl MemorySink {
    pub fn events(&self) -> Vec<Value> {
        self.0.lock().map(|e| e.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemorySink {
    fn record(&self, event: Value) {
        if let Ok(mut e) = self.0.lock() {
            e.push(event);
        }
    }
}

tokio::task_local! {
    static NOTES: RefCell<Map<String, Value>>;
}

/// Add `key: value` to the record of the request being handled. Does nothing
/// outside a request, or when audit is off.
pub fn note(key: &str, value: impl Into<Value>) {
    let _ = NOTES.try_with(|n| n.borrow_mut().insert(key.to_string(), value.into()));
}

/// What kind of record a request makes, by the route it matched, not by its
/// text: a catalog or schema named `temporary-x` is an ordinary read. `route`
/// is the router's template (`/catalogs/:name`), or the path itself when none
/// matched.
fn action(method: &str, route: &str) -> Option<&'static str> {
    // The temporary-*-credentials routes take no path parameter, and the Delta
    // API's credentials routes end in `/credentials`.
    let vend = route
        .strip_prefix("/api/2.1/unity-catalog/")
        .is_some_and(|r| {
            r.starts_with("temporary-") && r.ends_with("-credentials") && !r.contains(['/', ':'])
        })
        || (route.starts_with("/api/2.1/unity-catalog/delta/v1/")
            && (route.ends_with("/credentials") || route.ends_with("/temporary-path-credentials")));
    if vend {
        Some("credentials.vend")
    } else if method == "PATCH" && route.starts_with("/api/2.1/unity-catalog/permissions/") {
        Some("grants.update")
    } else {
        None
    }
}

/// What a handler noted, with the core fields over it: a note named `actor` or
/// `result` cannot overwrite them.
fn merge(notes: Map<String, Value>, core: Map<String, Value>) -> Map<String, Value> {
    let mut event = notes;
    event.extend(core);
    event
}

/// Runs inside the auth middleware, so the caller is known. Writes the record
/// after the handler has run.
pub async fn audit_middleware(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(sink) = state.audit.clone() else {
        return next.run(req).await;
    };
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    // The matched template, so the kind of a request never depends on what a
    // caller put in a name. Absent only for a path no route matched.
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
        .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
    let actor = req
        .extensions()
        .get::<Arc<UcClaims>>()
        .map(|c| c.sub.clone());

    let (response, notes) = NOTES
        .scope(RefCell::new(Map::new()), async {
            let response = next.run(req).await;
            let notes = NOTES.with(|n| std::mem::take(&mut *n.borrow_mut()));
            (response, notes)
        })
        .await;

    let status = response.status().as_u16();
    let refused = status == 401 || status == 403;
    let Some(action) = action(&method, &route).or(refused.then_some("request")) else {
        return response;
    };
    let result = match status {
        200..=299 => "ok",
        401 | 403 => "denied",
        _ => "error",
    };
    let mut core = Map::new();
    core.insert("event".into(), json!("audit"));
    core.insert("time".into(), json!(chrono::Utc::now().to_rfc3339()));
    core.insert("actor".into(), json!(actor));
    core.insert("action".into(), json!(action));
    core.insert("method".into(), json!(method));
    core.insert("route".into(), json!(path));
    core.insert("result".into(), json!(result));
    core.insert("status".into(), json!(status));
    core.insert("request_id".into(), json!(request_id));
    // A grant change that changed nothing is no event: catch-up passes that
    // re-grant what is already held would otherwise write a line per call.
    // Only a success is dropped; a refusal or an error is always a record.
    if action == "grants.update" && result == "ok" && notes.get("changed") == Some(&json!(false)) {
        return response;
    }
    let event = merge(notes, core);
    sink.record(Value::Object(event));
    response
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // asserting on JSON, as the integration tests do
mod tests {
    use super::*;

    #[test]
    fn only_the_vend_and_grant_routes_make_a_record_by_their_template() {
        let uc = "/api/2.1/unity-catalog";
        for r in [
            "temporary-table-credentials",
            "temporary-volume-credentials",
            "temporary-path-credentials",
            "temporary-function-credentials",
            "temporary-model-version-credentials",
        ] {
            assert_eq!(
                action("POST", &format!("{uc}/{r}")),
                Some("credentials.vend"),
                "{r}"
            );
        }
        for r in [
            "/delta/v1/catalogs/:catalog/schemas/:schema/tables/:table/credentials",
            "/delta/v1/staging-tables/:table_id/credentials",
            "/delta/v1/temporary-path-credentials",
        ] {
            assert_eq!(
                action("GET", &format!("{uc}{r}")),
                Some("credentials.vend"),
                "{r}"
            );
        }
        assert_eq!(
            action(
                "PATCH",
                &format!("{uc}/permissions/:securable_type/:full_name")
            ),
            Some("grants.update")
        );
        // A catalog, schema or volume named `temporary-x` matches its own template, not a vend.
        for r in [
            "/catalogs/:name",
            "/schemas/:full_name",
            "/volumes/:name",
            "/credentials",
            "/credentials/:name",
            "/tables/:full_name",
        ] {
            assert_eq!(action("GET", &format!("{uc}{r}")), None, "{r}");
        }
        // Reading grants, or a path that is not a template at all, is no record.
        assert_eq!(
            action(
                "GET",
                &format!("{uc}/permissions/:securable_type/:full_name")
            ),
            None
        );
        assert_eq!(
            action("GET", &format!("{uc}/catalogs/temporary-x-credentials")),
            None
        );
    }

    #[test]
    fn a_note_cannot_overwrite_a_core_field() {
        let mut notes = Map::new();
        notes.insert("actor".into(), json!("someone else"));
        notes.insert("result".into(), json!("ok"));
        notes.insert("object".into(), json!("table:1"));
        let mut core = Map::new();
        core.insert("actor".into(), json!("real"));
        core.insert("result".into(), json!("denied"));
        let e = merge(notes, core);
        assert_eq!(
            (
                e["actor"].as_str(),
                e["result"].as_str(),
                e["object"].as_str()
            ),
            (Some("real"), Some("denied"), Some("table:1"))
        );
    }
}
