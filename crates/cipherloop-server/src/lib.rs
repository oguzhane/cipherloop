//! cipherloop server: stores public material only and performs proxy re-encryption on reads.
//!
//! The server never holds a secret key. It verifies root-signed updates, authenticates
//! machines by Ed25519-signed requests, enforces membership and the history policy, and
//! re-encrypts blob capsules with the requesting member's kfrag.

pub mod db;
pub mod tls;

use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as UrlPath, Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use cipherloop_core::{
    blob::{Blob, BlobExport, BlobMeta, GetBlobResponse, valid_blob_id},
    cert::MeResponse,
    crypto,
    leave::LeaveRequest,
    manifest::{KfragReissue, MachineEntry, MachineStatus, UpdatePackage},
    now_unix,
    request::{self, MAX_SKEW_SECS, NONCE_TTL_SECS, RequestAuth},
};
use serde::{Deserialize, Serialize};

use db::MembershipState;
pub use db::{Db, DbInfo, DbOptions, default_kfrag_path, default_nonce_path, lock_path};
pub use tls::{Tls, serve_tls};

/// Server configuration.
#[derive(Clone, Debug)]
pub struct Config {
    /// Pinned root public key (Ed25519).
    pub root_pk: [u8; 32],
    /// Maximum encrypted payload size in bytes.
    pub max_payload: usize,
}

pub struct AppState {
    db: Mutex<Db>,
    cfg: Config,
}

impl AppState {
    pub fn new(db: Db, cfg: Config) -> Arc<Self> {
        Arc::new(AppState {
            db: Mutex::new(db),
            cfg,
        })
    }

    fn db(&self) -> MutexGuard<'_, Db> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    // JSON + base64 adds about a third on top of the payload.
    let body_limit = state.cfg.max_payload / 3 * 4 + 1024 * 1024;
    Router::new()
        .route("/v1/health", get(|| async { "ok" }))
        .route("/v1/admin/update", post(admin_update))
        .route("/v1/me", get(get_me))
        .route("/v1/blobs", post(put_blob))
        .route("/v1/groups/{group}/blobs/{*id}", get(get_blob))
        .route("/v1/groups/{group}/blobs", get(list_blobs))
        .route("/v1/groups/{group}/leave", post(leave))
        .layer(DefaultBodyLimit::max(body_limit))
        .with_state(state)
}

/// Reads blobs from the database for disaster recovery (no keys are exported).
pub fn export_blobs(
    db_path: &Path,
    group: Option<&str>,
    since: u64,
    ids: &[String],
) -> anyhow::Result<BlobExport> {
    let db = Db::open(db_path)?;
    Ok(BlobExport {
        exported_at: now_unix(),
        blobs: db.export_blobs(group, since, ids)?,
    })
}

/// Operator summary of a database (manifest version and counts). Kfrag counts are included
/// when the kfrag database exists.
pub fn db_info(db_path: &Path, kfrag_db: &Path) -> anyhow::Result<DbInfo> {
    Db::open_with_kfrags(db_path, kfrag_db)?.info()
}

/// Result of importing a root kfrag reissue.
#[derive(Debug, PartialEq, Eq)]
pub struct ImportResult {
    pub version: u64,
    /// kfrags stored (active memberships).
    pub stored: usize,
    /// kfrags skipped because the membership isn't active on this server (for example left).
    pub skipped: usize,
}

/// Stores root-reissued kfrags (`cipherloop-root reissue-kfrags`) after the local kfrag
/// database was lost. Runs on the server host while the server is stopped (enforced by the
/// serving lock). The reissue must be signed by the pinned root and bound to the current
/// manifest; only memberships active on this server get a kfrag.
pub fn import_kfrags(
    db_path: &Path,
    kfrag_db: &Path,
    root_pk: &[u8; 32],
    reissue: &KfragReissue,
) -> anyhow::Result<ImportResult> {
    let mut db = Db::open_for_import(db_path, kfrag_db)?;
    let current = db
        .current_manifest()?
        .ok_or_else(|| anyhow::anyhow!("no manifest applied yet: nothing to import kfrags for"))?;
    if reissue.manifest_version != current.version {
        let hint = if reissue.manifest_version > current.version {
            "upload the missing update packages first"
        } else {
            "run `cipherloop-root reissue-kfrags` again"
        };
        anyhow::bail!(
            "the reissue is for manifest version {}, but the server is at version {}: {hint}",
            reissue.manifest_version,
            current.version
        );
    }
    reissue
        .verify(root_pk, &current)
        .map_err(|e| anyhow::anyhow!("invalid kfrag reissue: {e}"))?;
    let stored = db.store_kfrags(&reissue.kfrags)?;
    Ok(ImportResult {
        version: current.version,
        stored,
        skipped: reissue.kfrags.len() - stored,
    })
}

/// Reads pending leave requests for the root (`cipherloop-root group apply-leaves`).
/// Operator-only: there is no HTTP endpoint, so machines cannot list who left which group.
pub fn export_leaves(db_path: &Path) -> anyhow::Result<Vec<LeaveRequest>> {
    Db::open(db_path)?.leaves()
}

// ---------- errors ----------

#[derive(Debug)]
pub struct ApiError(StatusCode, String);

#[derive(Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ErrorBody { error: self.1 })).into_response()
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

fn bad_request(e: impl std::fmt::Display) -> ApiError {
    err(StatusCode::BAD_REQUEST, e.to_string())
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    tracing::error!("internal error: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

fn unauthorized() -> ApiError {
    err(StatusCode::UNAUTHORIZED, "authentication failed")
}

fn not_found() -> ApiError {
    err(StatusCode::NOT_FOUND, "not found")
}

type ApiResult<T> = Result<T, ApiError>;

// ---------- authentication ----------

fn header<'a>(h: &'a HeaderMap, name: &str) -> ApiResult<&'a str> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauthorized)
}

/// Verifies the signed-request headers and returns the authenticated, active machine.
fn authenticate(
    st: &AppState,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<MachineEntry> {
    let auth = RequestAuth::parse(
        header(headers, request::H_MACHINE)?,
        header(headers, request::H_TS)?,
        header(headers, request::H_NONCE)?,
        header(headers, request::H_SIG)?,
    )
    .map_err(|_| unauthorized())?;
    let now = now_unix();
    if auth.ts.abs_diff(now) > MAX_SKEW_SECS {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "request timestamp outside allowed skew",
        ));
    }
    let db = st.db();
    let machine = db
        .machine(&auth.machine_id)
        .map_err(internal)?
        .ok_or_else(unauthorized)?;
    if machine.status != MachineStatus::Active {
        return Err(unauthorized());
    }
    let pq = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
    auth.verify(&machine.ed25519_pk, method.as_str(), pq, body)
        .map_err(|_| unauthorized())?;
    let fresh = db
        .use_nonce(
            &machine.id,
            &auth.nonce,
            auth.ts,
            now.saturating_sub(NONCE_TTL_SECS),
        )
        .map_err(internal)?;
    if !fresh {
        return Err(err(StatusCode::UNAUTHORIZED, "replayed request"));
    }
    Ok(machine)
}

fn active_membership(db: &Db, group: &str, machine: &str) -> ApiResult<Option<db::Membership>> {
    Ok(db
        .membership(group, machine)
        .map_err(internal)?
        .filter(|m| m.state == MembershipState::Active))
}

// ---------- handlers ----------

#[derive(Serialize, Deserialize)]
pub struct UpdateResponse {
    pub version: u64,
}

async fn admin_update(
    State(st): State<Arc<AppState>>,
    body: Bytes,
) -> ApiResult<Json<UpdateResponse>> {
    let pkg: UpdatePackage = serde_json::from_slice(&body).map_err(bad_request)?;
    let mut db = st.db();
    let current = db.current_manifest().map_err(internal)?;
    // Re-uploading the current package completes its kfrag step if the server crashed between
    // committing the membership state and storing the kfrags.
    if let Some(c) = &current
        && pkg.manifest.version == c.version
        && pkg.manifest.hash() == c.hash()
    {
        let prev = match c.version {
            1 => None,
            v => db.manifest(v - 1).map_err(internal)?,
        };
        pkg.verify(&st.cfg.root_pk, prev.as_ref())
            .map_err(bad_request)?;
        let stored = db.store_kfrags(&pkg.kfrags).map_err(internal)?;
        tracing::info!(
            version = c.version,
            stored,
            "re-applied kfrags of the current update"
        );
        return Ok(Json(UpdateResponse { version: c.version }));
    }
    pkg.verify(&st.cfg.root_pk, current.as_ref()).map_err(|e| {
        let code = match &current {
            Some(c) if pkg.manifest.version <= c.version => StatusCode::CONFLICT,
            _ => StatusCode::BAD_REQUEST,
        };
        err(code, e.to_string())
    })?;
    db.apply_update(&pkg, now_unix()).map_err(bad_request)?;
    tracing::info!(
        version = pkg.manifest.version,
        kfrags = pkg.kfrags.len(),
        "applied update"
    );
    Ok(Json(UpdateResponse {
        version: pkg.manifest.version,
    }))
}

/// The caller's own groups only: no other machines, groups or member lists.
async fn get_me(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult<Json<MeResponse>> {
    let machine = authenticate(&st, &method, &uri, &headers, &[])?;
    let groups = st.db().my_groups(&machine.id).map_err(internal)?;
    Ok(Json(MeResponse {
        machine_id: machine.id,
        groups,
    }))
}

#[derive(Serialize, Deserialize)]
pub struct PutBlobResponse {
    pub blob_id: String,
    pub seq: u64,
}

async fn put_blob(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<PutBlobResponse>)> {
    let machine = authenticate(&st, &method, &uri, &headers, &body)?;
    let blob: Blob = serde_json::from_slice(&body).map_err(bad_request)?;
    if blob.sender_id != machine.id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "sender_id must be the authenticated machine",
        ));
    }
    if !valid_blob_id(&blob.blob_id) {
        return Err(bad_request("malformed blob id"));
    }
    if blob.payload.len() > st.cfg.max_payload {
        return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"));
    }
    blob.verify_sender(&machine.ed25519_pk)
        .map_err(bad_request)?;
    let cert = &blob.sender_cert;
    cert.verify(&st.cfg.root_pk).map_err(bad_request)?;
    if cert.group != blob.group
        || cert.machine_id != machine.id
        || cert.ed25519_pk != machine.ed25519_pk
    {
        return Err(err(
            StatusCode::FORBIDDEN,
            "sender certificate does not match",
        ));
    }
    crypto::from_umbral_bytes::<crypto::Capsule>(&blob.capsule, "capsule").map_err(bad_request)?;
    let db = st.db();
    if active_membership(&db, &blob.group, &machine.id)?.is_none() {
        return Err(err(StatusCode::FORBIDDEN, "not a member of this group"));
    }
    let seq = db
        .insert_blob(&blob, now_unix())
        .map_err(internal)?
        .ok_or_else(|| err(StatusCode::CONFLICT, "blob id already exists in this group"))?;
    Ok((
        StatusCode::CREATED,
        Json(PutBlobResponse {
            blob_id: blob.blob_id,
            seq,
        }),
    ))
}

async fn get_blob(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    UrlPath((group, id)): UrlPath<(String, String)>,
) -> ApiResult<Json<GetBlobResponse>> {
    let machine = authenticate(&st, &method, &uri, &headers, &[])?;
    let (stored, kfrag, gpk, kfrag_signing_pk) = {
        let db = st.db();
        let group = &group;
        // Membership is checked before the lookup, so non-members get the same answer whether
        // or not the id exists in this group.
        let membership = active_membership(&db, group, &machine.id)?.ok_or_else(not_found)?;
        if !valid_blob_id(&id) {
            return Err(not_found());
        }
        let stored = db
            .blob(group, &id)
            .map_err(internal)?
            .ok_or_else(not_found)?;
        let grp = db.group(group).map_err(internal)?.ok_or_else(not_found)?;
        if !grp.share_history && stored.seq < membership.access_from_seq {
            return Err(not_found());
        }
        let kfrag = db
            .kfrag(group, &machine.id)
            .map_err(internal)?
            .ok_or_else(not_found)?;
        let manifest = db
            .current_manifest()
            .map_err(internal)?
            .ok_or_else(not_found)?;
        (stored, kfrag, grp.gpk, manifest.kfrag_signing_pk)
    };
    let to_pk = |b: &[u8]| crypto::umbral_pk_from(b).map_err(internal);
    let vkfrag = crypto::verify_kfrag(
        &kfrag,
        &to_pk(&kfrag_signing_pk)?,
        &to_pk(&gpk)?,
        &to_pk(&machine.umbral_pk)?,
    )
    .map_err(internal)?;
    let cfrag = crypto::reencrypt(&stored.blob.capsule, vkfrag).map_err(internal)?;
    Ok(Json(GetBlobResponse {
        blob: stored.blob,
        seq: stored.seq,
        stored_at: stored.stored_at,
        cfrag,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    after: Option<u64>,
    limit: Option<u64>,
}

async fn list_blobs(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    UrlPath(group): UrlPath<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<BlobMeta>>> {
    let machine = authenticate(&st, &method, &uri, &headers, &[])?;
    let db = st.db();
    let membership = active_membership(&db, &group, &machine.id)?.ok_or_else(not_found)?;
    let grp = db.group(&group).map_err(internal)?.ok_or_else(not_found)?;
    let min_seq = if grp.share_history {
        0
    } else {
        membership.access_from_seq
    };
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    Ok(Json(
        db.list_blobs(&group, q.after.unwrap_or(0), min_seq, limit)
            .map_err(internal)?,
    ))
}

async fn leave(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    UrlPath(group): UrlPath<String>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let machine = authenticate(&st, &method, &uri, &headers, &body)?;
    let req: LeaveRequest = serde_json::from_slice(&body).map_err(bad_request)?;
    if req.machine_id != machine.id || req.group != group {
        return Err(bad_request(
            "leave request does not match the caller or group",
        ));
    }
    if req.ts.abs_diff(now_unix()) > MAX_SKEW_SECS {
        return Err(bad_request("leave request timestamp outside allowed skew"));
    }
    req.verify(&machine.ed25519_pk).map_err(bad_request)?;
    let mut db = st.db();
    if active_membership(&db, &group, &machine.id)?.is_none() {
        return Err(not_found());
    }
    db.leave(&req, now_unix()).map_err(internal)?;
    tracing::info!(group, machine = machine.id, "member left group");
    Ok(StatusCode::NO_CONTENT)
}
