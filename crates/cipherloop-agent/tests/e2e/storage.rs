//! Storage layout for backups: replicated main database, local nonce database, Litestream mode.

use cipherloop_core::{now_unix, request};
use reqwest::StatusCode;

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
        .db()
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
    let info = cipherloop_server::db_info(&w.server.db_path).unwrap();
    assert_eq!(
        info.manifest_version,
        Some(w.packages.last().unwrap().manifest.version)
    );
    assert_eq!(
        (info.groups, info.active_memberships, info.blobs),
        (2, 2, 1)
    );
}
