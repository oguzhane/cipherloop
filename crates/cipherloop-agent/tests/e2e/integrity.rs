//! A malicious server can withhold data, but anything it alters or forges is detected.

use reqwest::StatusCode;

use cipherloop_agent::upload_update;

use crate::{assert_http, harness::*};

/// Writes directly to the server's database, as a compromised server could, then checks that
/// the reader refuses the result.
async fn tamper_and_read(sql: &str) -> anyhow::Result<()> {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.agent("m1").put("ops", "doc", b"original").await.unwrap();
    w.db().execute(sql, []).unwrap();
    w.agent("m2").get("ops", "doc").await.map(|_| ())
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_detects_a_modified_payload() {
    let e = client_rejected(
        tamper_and_read("UPDATE blobs SET payload = randomblob(length(payload))").await,
    );
    assert!(e.contains("payload hash"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_detects_a_swapped_capsule() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.agent("m1").put("ops", "a", b"a").await.unwrap();
    w.agent("m1").put("ops", "b", b"b").await.unwrap();
    w.db()
        .execute("UPDATE blobs SET capsule = (SELECT capsule FROM blobs WHERE blob_id = 'b') WHERE blob_id = 'a'", [])
        .unwrap();
    let e = client_rejected(w.agent("m2").get("ops", "a").await);
    assert!(e.contains("signature"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_detects_a_renamed_blob() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.agent("m1").put("ops", "doc", b"x").await.unwrap();
    w.db()
        .execute("UPDATE blobs SET blob_id = 'renamed'", [])
        .unwrap();
    let e = client_rejected(w.agent("m2").get("ops", "renamed").await);
    assert!(e.contains("signature"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_rejects_a_blob_whose_sender_certificate_was_swapped() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"]), ("billing", false, &["m1"])]).await;
    w.agent("m1").put("ops", "doc", b"x").await.unwrap();
    let billing_cert = serde_json::to_string(&w.membership_cert("billing", "m1")).unwrap();
    w.db()
        .execute("UPDATE blobs SET sender_cert = ?1", [billing_cert])
        .unwrap();
    client_rejected(w.agent("m2").get("ops", "doc").await);
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_and_tampered_update_packages_are_refused() {
    let mut w = World::with_groups(&[("ops", false, &["m1"])]).await;
    // packages[1] is current (re-uploading it is allowed and idempotent); packages[0] is older.
    let old = w.packages[0].clone();
    assert_http!(
        upload_update(&w.server.url, &old).await,
        StatusCode::CONFLICT,
        "replayed package"
    );

    w.enroll("m2");
    w.root.group_add("ops", &owned(&["m2"])).unwrap();
    let next = w.root.export().unwrap();

    let mut extra_member = next.clone();
    extra_member.manifest.groups[0].members.push("m9".into());
    assert_http!(
        upload_update(&w.server.url, &extra_member).await,
        StatusCode::BAD_REQUEST
    );

    let mut dropped_kfrag = next.clone();
    dropped_kfrag.kfrags.clear();
    assert_http!(
        upload_update(&w.server.url, &dropped_kfrag).await,
        StatusCode::BAD_REQUEST
    );

    let mut dropped_cert = next.clone();
    dropped_cert.membership_certs.clear();
    assert_http!(
        upload_update(&w.server.url, &dropped_cert).await,
        StatusCode::BAD_REQUEST
    );

    // The untampered package still applies afterwards.
    assert_eq!(
        upload_update(&w.server.url, &next).await.unwrap(),
        next.manifest.version
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_rejects_a_server_that_rolls_a_group_back() {
    let mut w = World::with_groups(&[("ops", false, &["m1"])]).await;
    w.add("ops", &["m2"]).await;
    w.agent("m1").groups().await.unwrap(); // m1 has now seen ops at gversion 2

    // A second server that only received the older packages.
    let stale = Server::start(w.root_pk(), DEFAULT_MAX_PAYLOAD).await;
    for p in &w.packages[..2] {
        upload_update(&stale.url, p).await.unwrap();
    }
    w.set_agent_server("m1", &stale.url);
    let e = client_rejected(w.agent("m1").groups().await);
    assert!(e.contains("rollback"), "{e}");
}
