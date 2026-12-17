//! End-to-end scenarios: in-process server on a random port, temporary SQLite database, the
//! root library acting as the air-gapped authority, and agents talking HTTP.

use std::{collections::BTreeMap, path::PathBuf};

use cipherloop_agent::{Agent, Identity, http_status, upload_update};
use cipherloop_core::{
    blob::Blob,
    crypto::{self, Capsule, CapsuleFrag, KeyFrag, UmbralPublicKey},
    manifest::UpdatePackage,
    now_unix, request,
};
use cipherloop_root::RootState;
use cipherloop_server::{AppState, Config, Db, router};
use reqwest::StatusCode;

struct Server {
    url: String,
    db_path: PathBuf,
    _dir: tempfile::TempDir,
}

async fn start_server(root_pk: [u8; 32]) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("server.db");
    let state = AppState::new(
        Db::open(&db_path).unwrap(),
        Config {
            root_pk,
            max_payload: 1024 * 1024,
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(state)).await.unwrap() });
    Server {
        url,
        db_path,
        _dir: dir,
    }
}

struct World {
    root: RootState,
    server: Server,
    ids: BTreeMap<String, Identity>,
    packages: Vec<UpdatePackage>,
    homes: tempfile::TempDir,
}

impl World {
    async fn new() -> Self {
        let root = RootState::init();
        let server = start_server(root.root_public_key()).await;
        let mut w = World {
            root,
            server,
            ids: BTreeMap::new(),
            packages: vec![],
            homes: tempfile::tempdir().unwrap(),
        };
        w.publish().await;
        w
    }

    fn enroll(&mut self, id: &str) {
        let ident = Identity::generate(id).unwrap();
        self.root.enroll(&ident.enroll_request()).unwrap();
        self.ids.insert(id.to_owned(), ident);
    }

    /// Root exports the next package and the admin uploads it.
    async fn publish(&mut self) -> UpdatePackage {
        let pkg = self.root.export().unwrap();
        let v = upload_update(&self.server.url, &pkg).await.unwrap();
        assert_eq!(v, pkg.manifest.version);
        self.packages.push(pkg.clone());
        pkg
    }

    /// Agent with a persistent home directory per machine (rollback state survives).
    fn agent(&self, id: &str) -> Agent {
        let home = self.homes.path().join(id);
        if home.join("keys.json").exists() {
            return Agent::load(&home, None).unwrap();
        }
        std::fs::create_dir_all(&home).unwrap();
        cipherloop_agent::write_private(
            &home.join("keys.json"),
            &serde_json::to_vec(&self.ids[id]).unwrap(),
        )
        .unwrap();
        let st = cipherloop_agent::LocalState {
            server: self.server.url.clone(),
            root_pk: self.root.root_public_key(),
            groups: Default::default(),
        };
        cipherloop_agent::write_private(
            &home.join("state.json"),
            &serde_json::to_vec(&st).unwrap(),
        )
        .unwrap();
        Agent::load(&home, None).unwrap()
    }
}

fn ids(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn status(r: anyhow::Result<impl Sized>) -> StatusCode {
    match r {
        Ok(_) => StatusCode::OK,
        Err(e) => http_status(&e).unwrap_or_else(|| panic!("expected an HTTP error, got: {e:#}")),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn full_lifecycle() {
    let mut w = World::new().await;
    for id in ["m1", "m2", "m3", "m4", "m5", "m6", "m7"] {
        w.enroll(id);
    }
    w.root.group_create("ops", true).unwrap();
    w.root.group_create("billing", false).unwrap();
    w.root.group_add("ops", &ids(&["m1", "m2", "m5"])).unwrap();
    w.root
        .group_add("billing", &ids(&["m2", "m3", "m4"]))
        .unwrap();
    let pkg = w.publish().await;
    let m3_billing_kfrag = pkg
        .kfrags
        .iter()
        .find(|k| k.group == "billing" && k.machine_id == "m3")
        .unwrap()
        .kfrag
        .clone();

    let (m1, m2, m3, m4, m5) = (
        w.agent("m1"),
        w.agent("m2"),
        w.agent("m3"),
        w.agent("m4"),
        w.agent("m5"),
    );

    // --- 1. cross-member reads, non-members denied ---
    let a = m1
        .put("ops", "reports/2026/q4", b"ops report")
        .await
        .unwrap();
    let b1 = m2
        .put("billing", "invoices/2026/01", b"invoice 1")
        .await
        .unwrap();
    let b2 = m3
        .put("billing", "invoices/2026/02", b"invoice 2 from m3")
        .await
        .unwrap();
    let b4 = m4
        .put("billing", "invoices/2026/04", b"invoice from m4")
        .await
        .unwrap();
    assert_eq!(*m5.get("ops", &a).await.unwrap().data, b"ops report");
    assert_eq!(*m2.get("ops", &a).await.unwrap().data, b"ops report");
    assert_eq!(
        *m1.get("ops", &a).await.unwrap().data,
        b"ops report",
        "sender reads its own blob"
    );
    assert_eq!(
        *m4.get("billing", &b2).await.unwrap().data,
        b"invoice 2 from m3"
    );
    assert_eq!(*m3.get("billing", &b1).await.unwrap().data, b"invoice 1");
    assert_eq!(
        status(m3.get("ops", &a).await),
        StatusCode::NOT_FOUND,
        "m3 is not in ops"
    );
    assert_eq!(
        status(m1.get("billing", &b1).await),
        StatusCode::NOT_FOUND,
        "m1 is not in billing"
    );
    assert!(
        m1.put("billing", "x", b"x").await.is_err(),
        "agent refuses non-member put"
    );
    assert_eq!(
        status(raw_get(&w, "m1", "/v1/groups/ops/blobs/does/not/exist").await),
        StatusCode::NOT_FOUND
    );

    // --- sender-chosen ids: unique per group ---
    assert_eq!(
        status(m2.put("ops", "reports/2026/q4", b"dup").await),
        StatusCode::CONFLICT,
        "same id in the same group"
    );
    assert_eq!(
        *m5.get("ops", &a).await.unwrap().data,
        b"ops report",
        "not overwritten"
    );
    let same_id = m2
        .put("billing", "reports/2026/q4", b"billing copy")
        .await
        .unwrap();
    assert_eq!(same_id, a, "the same id is free in another group");
    assert_eq!(*m4.get("billing", &a).await.unwrap().data, b"billing copy");
    assert!(
        m2.put("ops", "a//b", b"x").await.is_err(),
        "agent rejects invalid ids"
    );
    // A member bypassing the agent with an invalid id is rejected by the server.
    let m2_ops_cert = pkg
        .membership_certs
        .iter()
        .find(|c| c.group == "ops" && c.machine_id == "m2")
        .unwrap()
        .clone();
    let mut bad_id = Blob::seal(
        "ok",
        &m2_ops_cert,
        &w.ids["m2"].ed_sk(),
        &gpk_of(&w, "ops"),
        b"x",
    )
    .unwrap();
    bad_id.blob_id = "../escape".into();
    bad_id.sender_sig = crypto::ed25519_sign(&w.ids["m2"].ed_sk(), &bad_id.signing_bytes());
    assert_eq!(
        status(raw_post(&w, "m2", "/v1/blobs", &bad_id).await),
        StatusCode::BAD_REQUEST
    );
    // A non-member gets the same 404 for an existing and a missing id in another group.
    assert_eq!(
        status(raw_get(&w, "m1", &format!("/v1/groups/billing/blobs/{b1}")).await),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(raw_get(&w, "m1", "/v1/groups/billing/blobs/nope").await),
        StatusCode::NOT_FOUND
    );

    // A non-member forging a put directly against the API is rejected by the server: m1 reuses
    // its (valid) ops certificate for a billing blob and re-signs it.
    let m1_ops_cert = pkg
        .membership_certs
        .iter()
        .find(|c| c.group == "ops" && c.machine_id == "m1")
        .unwrap()
        .clone();
    // The id already exists in billing: a non-member still gets 403, never 409.
    let mut forged = Blob::seal(
        &b1,
        &m1_ops_cert,
        &w.ids["m1"].ed_sk(),
        &gpk_of(&w, "billing"),
        b"x",
    )
    .unwrap();
    forged.group = "billing".into();
    forged.sender_sig = crypto::ed25519_sign(&w.ids["m1"].ed_sk(), &forged.signing_bytes());
    assert_eq!(
        status(raw_post(&w, "m1", "/v1/blobs", &forged).await),
        StatusCode::FORBIDDEN
    );

    // --- minimal disclosure: a machine only learns about its own groups ---
    let m1_groups: Vec<_> = m1
        .groups()
        .await
        .unwrap()
        .into_iter()
        .map(|g| g.group_cert.group)
        .collect();
    assert_eq!(m1_groups, ["ops"]);
    let m2_groups: Vec<_> = m2
        .groups()
        .await
        .unwrap()
        .into_iter()
        .map(|g| g.group_cert.group)
        .collect();
    assert_eq!(m2_groups, ["billing", "ops"]);
    let me_body = raw_get(&w, "m1", "/v1/me")
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for other in ["billing", "\"m2\"", "\"m3\"", "\"m5\""] {
        assert!(!me_body.contains(other), "/v1/me leaks {other}: {me_body}");
    }
    assert_eq!(
        status(raw_get(&w, "m1", "/v1/manifest").await),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        status(raw_get(&w, "m1", "/v1/leaves").await),
        StatusCode::NOT_FOUND
    );

    let raw_before = db_bytes(&w);
    assert!(
        contains(&raw_before, &m3_billing_kfrag),
        "control: kfrag is on disk before removal"
    );

    // --- 2. remove m3 from billing ---
    w.root.group_remove("billing", &ids(&["m3"])).unwrap();
    let pkg = w.publish().await;
    assert!(pkg.kfrags.is_empty(), "removal needs no new key material");
    assert_eq!(status(m3.get("billing", &b1).await), StatusCode::NOT_FOUND);
    assert_eq!(
        status(m3.get("billing", &b2).await),
        StatusCode::NOT_FOUND,
        "even its own old blob"
    );
    assert!(m3.put("billing", "x", b"x").await.is_err());
    assert!(
        m3.groups().await.unwrap().is_empty(),
        "removed member no longer sees billing"
    );
    assert_eq!(
        *m2.get("billing", &b2).await.unwrap().data,
        b"invoice 2 from m3"
    );
    assert_eq!(*m4.get("billing", &b1).await.unwrap().data, b"invoice 1");

    // m3's kfrag bytes are physically gone from the database files (secure_delete + checkpoint).
    assert!(
        !contains(&db_bytes(&w), &m3_billing_kfrag),
        "removed kfrag must not remain on disk"
    );

    // Attacker = m3's secret key + a raw copy of the DB taken after removal: still no plaintext.
    let copy = w.homes.path().join("stolen.db");
    snapshot(&w.server.db_path, &copy);
    assert_eq!(
        attempt_decrypt_with_stolen_db(&w, &copy, "m3", &[&b1, &b2]),
        0
    );
    // Control: the same attack with a current member's key does work, so the check is meaningful.
    assert_eq!(
        attempt_decrypt_with_stolen_db(&w, &copy, "m2", &[&b1, &b2]),
        2
    );

    // --- 3. joining: history on (ops) vs off (billing) ---
    w.root.group_add("ops", &ids(&["m6"])).unwrap();
    w.root.group_add("billing", &ids(&["m7"])).unwrap();
    w.publish().await;
    let (m6, m7) = (w.agent("m6"), w.agent("m7"));
    assert_eq!(
        *m6.get("ops", &a).await.unwrap().data,
        b"ops report",
        "ops shares history"
    );
    assert_eq!(
        status(m7.get("billing", &b1).await),
        StatusCode::NOT_FOUND,
        "billing hides history"
    );
    let b3 = m2
        .put("billing", "invoices/2026/03", b"invoice 3")
        .await
        .unwrap();
    assert_eq!(*m7.get("billing", &b3).await.unwrap().data, b"invoice 3");
    let visible: Vec<_> = m7
        .list("billing", 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.blob_id)
        .collect();
    assert_eq!(visible, vec![b3.clone()]);
    assert_eq!(m2.list("billing", 0, 100).await.unwrap().len(), 5);

    // --- 4. leave: immediate, and sticky until the root applies it ---
    m5.leave("ops").await.unwrap();
    assert_eq!(status(m5.get("ops", &a).await), StatusCode::NOT_FOUND);
    w.root.group_create("misc", false).unwrap();
    w.publish().await; // manifest still lists m5 in ops
    assert_eq!(
        status(m5.get("ops", &a).await),
        StatusCode::NOT_FOUND,
        "left stays left"
    );
    let leaves = cipherloop_server::export_leaves(&w.server.db_path).unwrap();
    assert_eq!(leaves.len(), 1);
    let outcome = w.root.apply_leaves(&leaves);
    assert_eq!(outcome[0].status, "removed");
    let pkg = w.publish().await;
    assert!(!pkg.manifest.is_member("ops", "m5"));
    assert_eq!(status(m5.get("ops", &a).await), StatusCode::NOT_FOUND);

    // --- 5. revoked machine cannot even authenticate ---
    w.root.revoke("m4").unwrap();
    w.publish().await;
    assert_eq!(
        status(m4.get("billing", &b1).await),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        *m2.get("billing", &b4).await.unwrap().data,
        b"invoice from m4",
        "its blobs stay readable"
    );

    // --- 6. manifest integrity ---
    // Replayed old package.
    let old = w.packages[1].clone();
    assert_eq!(
        status(upload_update(&w.server.url, &old).await),
        StatusCode::CONFLICT
    );
    // Next version, tampered after signing (adds m3 back to billing).
    w.root.group_set_history("misc", true).unwrap();
    let next = w.root.export().unwrap();
    let mut tampered = next.clone();
    tampered
        .manifest
        .groups
        .iter_mut()
        .find(|g| g.name == "billing")
        .unwrap()
        .members
        .push("m9".into());
    assert_eq!(
        status(upload_update(&w.server.url, &tampered).await),
        StatusCode::BAD_REQUEST
    );
    let v = upload_update(&w.server.url, &next).await.unwrap();
    assert_eq!(v, next.manifest.version);
    w.packages.push(next);

    // Rollback: a server that only has an older manifest is rejected by agents that saw newer.
    m1.groups().await.unwrap();
    let stale = start_server(w.root.root_public_key()).await;
    for p in &w.packages[..3] {
        upload_update(&stale.url, p).await.unwrap();
    }
    let mut st: cipherloop_agent::LocalState =
        serde_json::from_slice(&std::fs::read(w.homes.path().join("m1/state.json")).unwrap())
            .unwrap();
    st.server = stale.url.clone();
    cipherloop_agent::write_private(
        &w.homes.path().join("m1/state.json"),
        &serde_json::to_vec(&st).unwrap(),
    )
    .unwrap();
    let m1_stale = Agent::load(&w.homes.path().join("m1"), None).unwrap();
    let e = m1_stale.groups().await.unwrap_err();
    assert!(format!("{e:#}").contains("rollback"), "{e:#}");

    // --- 7. disaster recovery: the root decrypts everything offline ---
    let export = cipherloop_server::export_blobs(&w.server.db_path, None, 0, &[]).unwrap();
    assert_eq!(export.blobs.len(), 6);
    let expected: BTreeMap<_, &[u8]> = [
        (("ops", a.clone()), &b"ops report"[..]),
        (("billing", a.clone()), b"billing copy"),
        (("billing", b1.clone()), b"invoice 1"),
        (("billing", b2.clone()), b"invoice 2 from m3"),
        (("billing", b4.clone()), b"invoice from m4"),
        (("billing", b3.clone()), b"invoice 3"),
    ]
    .into_iter()
    .collect();
    let mut blobs = export.blobs.clone();
    let mut tampered_blob = blobs[0].clone();
    tampered_blob.payload[0] ^= 1;
    blobs.push(tampered_blob);
    let results = w.root.recover(&blobs);
    for r in &results[..6] {
        assert_eq!(r.status, "ok", "{r:?}");
        assert_eq!(
            r.plaintext.as_deref().unwrap().as_slice(),
            expected[&(r.group.as_str(), r.blob_id.clone())]
        );
    }
    assert_eq!(results[6].status, "bad_signature");

    // Recovery straight from a raw database copy.
    let from_db = cipherloop_root::read_blobs_from_db(
        &copy,
        &cipherloop_root::BlobFilter {
            group: Some("billing".into()),
            ids: vec![],
        },
    )
    .unwrap();
    let rec = w.root.recover(&from_db);
    assert_eq!(rec.len(), 4);
    assert!(rec.iter().all(|r| r.status == "ok"));
}

#[tokio::test(flavor = "multi_thread")]
async fn request_authentication() {
    let mut w = World::new().await;
    w.enroll("m1");
    w.publish().await;
    let id = &w.ids["m1"];
    let client = reqwest::Client::new();
    let send = |ts: u64, nonce: Option<String>| {
        let mut h = request::sign("m1", &id.ed_sk(), "GET", "/v1/me", &[], ts);
        if let Some(n) = nonce {
            let sig = request::signing_bytes("GET", "/v1/me", &[], ts, &n);
            h[2].1 = n;
            h[3].1 =
                cipherloop_core::encoding::b64_encode(&crypto::ed25519_sign(&id.ed_sk(), &sig));
        }
        let mut rb = client.get(format!("{}/v1/me", w.server.url));
        for (k, v) in h {
            rb = rb.header(k, v);
        }
        rb.send()
    };
    assert_eq!(
        send(now_unix(), None).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        send(now_unix() - 1000, None).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let nonce = "ab".repeat(16);
    assert_eq!(
        send(now_unix(), Some(nonce.clone()))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(now_unix(), Some(nonce)).await.unwrap().status(),
        StatusCode::UNAUTHORIZED,
        "replayed nonce"
    );
    // Unknown machine and missing headers.
    let r = client
        .get(format!("{}/v1/me", w.server.url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let other = Identity::generate("m9").unwrap();
    let agent = Agent::new(other, &w.server.url, w.root.root_public_key());
    assert_eq!(status(agent.groups().await), StatusCode::UNAUTHORIZED);
}

// ---------- helpers ----------

fn gpk_of(w: &World, group: &str) -> UmbralPublicKey {
    let m = w.root.current.as_ref().unwrap();
    crypto::umbral_pk_from(&m.group(group).unwrap().gpk).unwrap()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn snapshot(src: &std::path::Path, dst: &std::path::Path) {
    let conn = rusqlite::Connection::open(src).unwrap();
    conn.execute("VACUUM INTO ?1", [dst.to_str().unwrap()])
        .unwrap();
}

fn db_bytes(w: &World) -> Vec<u8> {
    let mut raw = std::fs::read(&w.server.db_path).unwrap();
    raw.extend(std::fs::read(w.server.db_path.with_extension("db-wal")).unwrap_or_default());
    raw
}

/// Tries every kfrag in a stolen database against the blobs with `who`'s secret key, skipping
/// all of the library's verification checks. Returns how many blobs were decrypted.
fn attempt_decrypt_with_stolen_db(
    w: &World,
    db: &std::path::Path,
    who: &str,
    blob_ids: &[&String],
) -> usize {
    let my_sk = w.ids[who].umbral_sk();
    let conn = rusqlite::Connection::open(db).unwrap();
    let kfrags: Vec<Vec<u8>> = conn
        .prepare("SELECT kfrag FROM kfrags")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(!kfrags.is_empty());
    let blobs = cipherloop_root::read_blobs_from_db(db, &Default::default()).unwrap();
    let mut decrypted = 0;
    for id in blob_ids {
        let blob = blobs
            .iter()
            .find(|b| &&b.blob_id == id && b.group == "billing")
            .unwrap();
        let gpk = gpk_of(w, &blob.group);
        let capsule: Capsule = crypto::from_umbral_bytes(&blob.capsule, "capsule").unwrap();
        // Direct decryption with the member key fails: capsules are under the group key.
        assert!(umbral_pre::decrypt_original(&my_sk, &capsule, &blob.enc_dek).is_err());
        let mut opened = false;
        for kf in &kfrags {
            let kf: KeyFrag = crypto::from_umbral_bytes(kf, "kfrag").unwrap();
            let cfrag = umbral_pre::reencrypt(&capsule, kf.skip_verification());
            let cfrag: CapsuleFrag =
                crypto::from_umbral_bytes(&crypto::to_umbral_bytes(&cfrag.unverify()), "cfrag")
                    .unwrap();
            let r = umbral_pre::decrypt_reencrypted(
                &my_sk,
                &gpk,
                &capsule,
                [cfrag.skip_verification()],
                &blob.enc_dek,
            );
            opened |= r.is_ok();
        }
        decrypted += usize::from(opened);
    }
    decrypted
}

async fn raw_get(w: &World, id: &str, path: &str) -> anyhow::Result<reqwest::Response> {
    raw(w, id, reqwest::Method::GET, path, vec![]).await
}

async fn raw_post(
    w: &World,
    id: &str,
    path: &str,
    body: &Blob,
) -> anyhow::Result<reqwest::Response> {
    raw(
        w,
        id,
        reqwest::Method::POST,
        path,
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

async fn raw(
    w: &World,
    id: &str,
    method: reqwest::Method,
    path: &str,
    body: Vec<u8>,
) -> anyhow::Result<reqwest::Response> {
    let h = request::sign(
        id,
        &w.ids[id].ed_sk(),
        method.as_str(),
        path,
        &body,
        now_unix(),
    );
    let mut rb = reqwest::Client::new().request(method, format!("{}{}", w.server.url, path));
    for (k, v) in h {
        rb = rb.header(k, v);
    }
    let resp = rb.body(body).send().await?;
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(cipherloop_agent::HttpError {
            status: resp.status(),
            message: String::new(),
        }
        .into())
    }
}
