//! Group sharing: members read each other's blobs; non-members can't; history and listing rules.

use reqwest::StatusCode;

use crate::{assert_http, harness::*};

#[tokio::test(flavor = "multi_thread")]
async fn members_read_each_others_blobs() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2", "m3"])]).await;
    let id = w
        .agent("m1")
        .put("ops", "reports/q4", b"ops report")
        .await
        .unwrap();
    for reader in ["m1", "m2", "m3"] {
        let opened = w.agent(reader).get("ops", &id).await.unwrap();
        assert_eq!(*opened.data, b"ops report", "{reader}");
        assert_eq!(
            (opened.group.as_str(), opened.sender_id.as_str()),
            ("ops", "m1")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn non_members_cannot_read_or_write() {
    let w = World::with_groups(&[("ops", false, &["m1"]), ("billing", false, &["m2"])]).await;
    let id = w.agent("m1").put("ops", "secret", b"x").await.unwrap();
    let m2 = w.agent("m2");

    assert_http!(m2.get("ops", &id).await, StatusCode::NOT_FOUND);
    assert!(
        m2.put("ops", "y", b"y").await.is_err(),
        "the agent refuses locally"
    );

    // Bypassing the agent: m2 reuses its valid billing certificate for an ops blob.
    let mut forged = w.seal_as("m2", "billing", "y", b"y");
    forged.group = "ops".into();
    w.resign("m2", &mut forged);
    assert_eq!(w.raw_put_blob("m2", &forged).await, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_and_binary_payloads_round_trip() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let binary: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
    for (id, data) in [("empty", Vec::new()), ("binary", binary)] {
        w.agent("m1").put("ops", id, &data).await.unwrap();
        assert_eq!(
            *w.agent("m2").get("ops", id).await.unwrap().data,
            data,
            "{id}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn payload_size_limit_is_enforced() {
    let limit = 4096;
    let mut w = World::with_max_payload(limit).await;
    w.enroll("m1");
    w.root.group_create("ops", false).unwrap();
    w.add("ops", &["m1"]).await;
    let m1 = w.agent("m1");
    // AES-GCM adds a 16-byte tag, so the largest accepted plaintext is limit - 16.
    m1.put("ops", "fits", &vec![7; limit - 16]).await.unwrap();
    assert_http!(
        m1.put("ops", "too-big", &vec![7; limit - 15]).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn newcomers_see_history_only_when_the_group_shares_it() {
    let mut w = World::with_groups(&[("shared", true, &["m1"]), ("private", false, &["m1"])]).await;
    let m1 = w.agent("m1");
    let old_shared = m1.put("shared", "old", b"old shared").await.unwrap();
    let old_private = m1.put("private", "old", b"old private").await.unwrap();
    w.add("shared", &["m2"]).await;
    w.add("private", &["m2"]).await;
    let m2 = w.agent("m2");

    assert_eq!(
        *m2.get("shared", &old_shared).await.unwrap().data,
        b"old shared"
    );
    assert_http!(m2.get("private", &old_private).await, StatusCode::NOT_FOUND);
    let new_private = m1.put("private", "new", b"new private").await.unwrap();
    assert_eq!(
        *m2.get("private", &new_private).await.unwrap().data,
        b"new private"
    );

    let listed: Vec<_> = m2
        .list("private", 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|b| b.blob_id)
        .collect();
    assert_eq!(listed, ["new"], "listing applies the same history rule");
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_history_sharing_on_reveals_older_blobs_to_newcomers() {
    let mut w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let old = w.agent("m1").put("ops", "old", b"old").await.unwrap();
    w.add("ops", &["m2"]).await;
    let m2 = w.agent("m2");
    assert_http!(m2.get("ops", &old).await, StatusCode::NOT_FOUND);

    w.root.group_set_history("ops", true).unwrap();
    w.publish().await;
    assert_eq!(*m2.get("ops", &old).await.unwrap().data, b"old");
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_pages_through_blobs_in_upload_order() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let m1 = w.agent("m1");
    let ids: Vec<String> = (0..5).map(|i| format!("doc-{i}")).collect();
    for id in &ids {
        m1.put("ops", id, id.as_bytes()).await.unwrap();
    }
    let m2 = w.agent("m2");
    let mut seen = Vec::new();
    let mut after = 0;
    loop {
        let page = m2.list("ops", after, 2).await.unwrap();
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 2);
        after = page.last().unwrap().seq;
        seen.extend(page.into_iter().map(|b| (b.blob_id, b.sender_id)));
    }
    let expected: Vec<_> = ids.iter().map(|id| (id.clone(), "m1".to_owned())).collect();
    assert_eq!(seen, expected);
}
