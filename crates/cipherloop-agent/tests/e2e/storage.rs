//! Storage layout for backups: replicated main database, local nonce database, Litestream mode.

use cipherloop_core::{now_unix, request};
use reqwest::StatusCode;

use cipherloop_agent::upload_update;

use crate::{assert_http, harness::*};

fn wal_len(w: &World) -> u64 {
    std::fs::metadata(w.server.db_path.with_extension("db-wal")).map_or(0, |m| m.len())
}

fn has_table(c: &rusqlite::Connection, name: &str) -> bool {
    c.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .unwrap()
        == 1
}

#[tokio::test(flavor = "multi_thread")]
async fn nonces_stay_out_of_the_replicated_database() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    w.agent("m1").groups().await.unwrap();
    assert!(
        !has_table(&w.db(), "nonces"),
        "server.db must not hold nonces"
    );
    let nonces = rusqlite::Connection::open(w.nonce_db_path()).unwrap();
    let used: i64 = nonces
        .query_row("SELECT count(*) FROM nonces", [], |r| r.get(0))
        .unwrap();
    assert!(
        used >= 1,
        "requests are recorded in the local nonce database"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replayed_requests_are_rejected_via_the_nonce_database() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let headers = request::sign("m1", &w.ids["m1"].ed_sk(), "GET", "/v1/me", &[], now_unix());
    let send = || {
        let mut rb = reqwest::Client::new().get(format!("{}/v1/me", w.server.url));
        for (k, v) in &headers {
            rb = rb.header(*k, v);
        }
        rb.send()
    };
    assert_eq!(send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(send().await.unwrap().status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn default_mode_checkpoints_after_removal() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.remove("ops", &["m2"]).await;
    assert_eq!(wal_len(&w), 0, "the server truncates the WAL itself");
}

#[tokio::test(flavor = "multi_thread")]
async fn litestream_mode_leaves_checkpointing_to_litestream() {
    let mut w = World::litestream().await;
    w.enroll("m1");
    w.enroll("m2");
    w.root.group_create("ops", false).unwrap();
    w.add("ops", &["m1", "m2"]).await;
    let id = w.agent("m1").put("ops", "doc", b"x").await.unwrap();

    w.remove("ops", &["m2"]).await;
    assert!(
        wal_len(&w) > 0,
        "no application checkpoint in Litestream mode"
    );

    // Removal still takes effect: the kfrag row is gone and access is denied.
    let rows: i64 = w
        .kfrag_db()
        .query_row(
            "SELECT count(*) FROM kfrags WHERE machine = 'm2'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rows, 0);
    assert_http!(w.agent("m2").get("ops", &id).await, StatusCode::NOT_FOUND);
    assert_eq!(*w.agent("m1").get("ops", &id).await.unwrap().data, b"x");
}

#[tokio::test(flavor = "multi_thread")]
async fn info_reports_what_an_operator_needs_after_a_restore() {
    let mut w =
        World::with_groups(&[("ops", false, &["m1", "m2"]), ("billing", false, &["m2"])]).await;
    w.agent("m1").put("ops", "a", b"a").await.unwrap();
    w.remove("ops", &["m2"]).await;
    let info = cipherloop_server::db_info(&w.server.db_path, &w.kfrag_db_path()).unwrap();
    assert_eq!(
        info.manifest_version,
        Some(w.packages.last().unwrap().manifest.version)
    );
    assert_eq!(
        (info.groups, info.active_memberships, info.blobs),
        (2, 2, 1)
    );
    assert_eq!((info.kfrags, info.missing_kfrags), (Some(2), Some(0)));
    w.lose_kfrags();
    let info = cipherloop_server::db_info(&w.server.db_path, &w.kfrag_db_path()).unwrap();
    assert_eq!((info.kfrags, info.missing_kfrags), (Some(0), Some(2)));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_backed_up_database_never_contains_kfrags() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.add("ops", &["m3"]).await;
    let kfrags: Vec<Vec<u8>> = w
        .packages
        .iter()
        .flat_map(|p| &p.kfrags)
        .map(|k| k.kfrag.clone())
        .collect();
    assert_eq!(kfrags.len(), 3);
    assert!(!has_table(&w.db(), "kfrags"));
    let (main, local) = (w.db_bytes(), w.kfrag_db_bytes());
    for k in &kfrags {
        assert!(!contains(&main, k), "kfrag found in the backed-up database");
        assert!(
            contains(&local, k),
            "control: kfrag is in the local kfrag database"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn root_reissue_restores_access_for_current_members_only() {
    let mut w = World::with_groups(&[("ops", true, &["m1", "m2", "m3", "m4"])]).await;
    let id = w.agent("m1").put("ops", "doc", b"doc").await.unwrap();
    w.remove("ops", &["m3"]).await;
    w.agent("m4").leave("ops").await.unwrap(); // server-side state; the root still lists m4

    // Disaster: the local kfrag database is gone. Nobody can read.
    w.lose_kfrags();
    assert_http!(w.agent("m1").get("ops", &id).await, StatusCode::NOT_FOUND);

    let reissue = w.root.reissue_kfrags().unwrap();
    let r = w.import_kfrags(&reissue).await.unwrap();
    assert_eq!(
        (r.stored, r.skipped),
        (2, 1),
        "m1, m2 stored; m4 left, so skipped"
    );
    for m in ["m1", "m2"] {
        assert_eq!(
            *w.agent(m).get("ops", &id).await.unwrap().data,
            b"doc",
            "{m}"
        );
    }
    assert_http!(
        w.agent("m3").get("ops", &id).await,
        StatusCode::NOT_FOUND,
        "removed"
    );
    assert_http!(
        w.agent("m4").get("ops", &id).await,
        StatusCode::NOT_FOUND,
        "left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reissue_is_bound_to_the_current_manifest_and_root() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let old = w.root.reissue_kfrags().unwrap();
    w.remove("ops", &["m2"]).await;
    // Replaying an older reissue would hand m2 a kfrag again: refused.
    let e = w.import_kfrags(&old).await.unwrap_err().to_string();
    assert!(e.contains("reissue-kfrags` again"), "{e}");

    let mut forged = w.root.reissue_kfrags().unwrap();
    forged.kfrags.clear();
    let e = w.import_kfrags(&forged).await.unwrap_err().to_string();
    assert!(e.contains("invalid kfrag reissue"), "{e}");

    let mut unsigned = w.root.reissue_kfrags().unwrap();
    unsigned.root_sig = [0; 64];
    let e = w.import_kfrags(&unsigned).await.unwrap_err().to_string();
    assert!(e.contains("invalid kfrag reissue"), "{e}");

    // Positive control: the current reissue imports.
    let r = w.import_kfrags(&w.root.reissue_kfrags().unwrap()).await;
    assert_eq!((r.unwrap().stored), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn import_refuses_while_the_server_is_running() {
    let mut w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let id = w.agent("m1").put("ops", "doc", b"doc").await.unwrap();
    w.lose_kfrags();
    let reissue = w.root.reissue_kfrags().unwrap();
    let e = w.import_kfrags_offline(&reissue).unwrap_err().to_string();
    assert!(e.contains("stop the server first"), "{e}");
    assert_http!(w.agent("m1").get("ops", &id).await, StatusCode::NOT_FOUND);

    w.import_kfrags(&reissue).await.unwrap();
    assert_eq!(*w.agent("m1").get("ops", &id).await.unwrap().data, b"doc");
}

#[tokio::test(flavor = "multi_thread")]
async fn reuploading_the_current_package_completes_a_failed_kfrag_step() {
    let mut w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let id = w.agent("m1").put("ops", "doc", b"doc").await.unwrap();
    w.root.group_set_history("ops", true).unwrap();
    let pkg = w.add("ops", &["m2"]).await;
    // Simulate a crash after the membership commit but before storing m2's kfrag.
    w.kfrag_db()
        .execute("DELETE FROM kfrags WHERE machine = 'm2'", [])
        .unwrap();
    assert_http!(w.agent("m2").get("ops", &id).await, StatusCode::NOT_FOUND);

    assert_eq!(
        upload_update(&w.server.url, &pkg).await.unwrap(),
        pkg.manifest.version
    );
    assert_eq!(*w.agent("m2").get("ops", &id).await.unwrap().data, b"doc");
    // An older package is still refused.
    assert_http!(
        upload_update(&w.server.url, &w.packages[1]).await,
        StatusCode::CONFLICT
    );
}
