//! Sender-chosen blob ids: unique per group, validated, never overwritten, not probeable.

use reqwest::StatusCode;

use crate::{assert_http, harness::*};

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_id_in_a_group_conflicts_and_never_overwrites() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.agent("m1")
        .put("ops", "reports/q4", b"first")
        .await
        .unwrap();
    assert_http!(
        w.agent("m2").put("ops", "reports/q4", b"second").await,
        StatusCode::CONFLICT
    );
    assert_http!(
        w.agent("m1").put("ops", "reports/q4", b"again").await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        *w.agent("m2").get("ops", "reports/q4").await.unwrap().data,
        b"first"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_id_can_be_used_in_different_groups() {
    let w = World::with_groups(&[("ops", false, &["m1"]), ("billing", false, &["m1"])]).await;
    let m1 = w.agent("m1");
    m1.put("ops", "shared/name", b"ops").await.unwrap();
    m1.put("billing", "shared/name", b"billing").await.unwrap();
    assert_eq!(*m1.get("ops", "shared/name").await.unwrap().data, b"ops");
    assert_eq!(
        *m1.get("billing", "shared/name").await.unwrap().data,
        b"billing"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn path_like_ids_round_trip() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let ids = ["a", "Reports/2026/Q4.final.pdf", "x_y-z", &"n".repeat(200)];
    for id in ids {
        w.agent("m1").put("ops", id, id.as_bytes()).await.unwrap();
        assert_eq!(
            *w.agent("m2").get("ops", id).await.unwrap().data,
            id.as_bytes(),
            "{id}"
        );
    }
    assert_http!(
        w.agent("m2").get("ops", "reports/2026/q4.final.pdf").await,
        StatusCode::NOT_FOUND,
        "ids are case-sensitive"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_ids_are_rejected_by_agent_and_server() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let m1 = w.agent("m1");
    let too_long = "n".repeat(201);
    for bad in [
        "",
        "/a",
        "a/",
        "a//b",
        "../x",
        "a/./b",
        "a b",
        "a?b",
        "é",
        too_long.as_str(),
    ] {
        assert!(
            m1.put("ops", bad, b"x").await.is_err(),
            "agent accepted {bad:?}"
        );
    }
    // A machine bypassing the agent with a signed but invalid id gets 400.
    let mut blob = w.seal_as("m1", "ops", "ok", b"x");
    blob.blob_id = "../escape".into();
    w.resign("m1", &mut blob);
    assert_eq!(w.raw_put_blob("m1", &blob).await, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn non_members_cannot_probe_which_ids_exist() {
    let w = World::with_groups(&[("billing", false, &["m1"]), ("ops", false, &["m2"])]).await;
    w.agent("m1")
        .put("billing", "invoices/01", b"x")
        .await
        .unwrap();

    // Read: the same 404 and body for an existing and a missing id.
    let existing = w
        .raw(
            "m2",
            reqwest::Method::GET,
            "/v1/groups/billing/blobs/invoices/01",
            vec![],
        )
        .await;
    let missing = w
        .raw(
            "m2",
            reqwest::Method::GET,
            "/v1/groups/billing/blobs/invoices/99",
            vec![],
        )
        .await;
    assert_eq!(existing.0, StatusCode::NOT_FOUND);
    assert_eq!(existing, missing);

    // Write: 403 before any conflict check, so 409 never reveals the id.
    let mut forged = w.seal_as("m2", "ops", "invoices/01", b"y");
    forged.group = "billing".into();
    w.resign("m2", &mut forged);
    assert_eq!(w.raw_put_blob("m2", &forged).await, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_uploads_of_one_id_have_exactly_one_winner() {
    let members = ["m1", "m2", "m3", "m4"];
    let w = World::with_groups(&[("ops", false, &members)]).await;
    for m in members {
        w.agent(m).groups().await.unwrap();
    }
    let attempts = members.iter().flat_map(|m| (0..3).map(move |i| (*m, i)));
    let results = futures_join(attempts.map(|(m, i)| {
        let agent = w.agent(m);
        async move {
            (
                m,
                i,
                agent
                    .put("ops", "race", format!("{m}-{i}").as_bytes())
                    .await,
            )
        }
    }))
    .await;
    let winners: Vec<_> = results.iter().filter(|(_, _, r)| r.is_ok()).collect();
    assert_eq!(winners.len(), 1, "exactly one upload wins");
    for (_, _, r) in results.iter().filter(|(_, _, r)| r.is_err()) {
        assert_eq!(http_code(r), Some(StatusCode::CONFLICT));
    }
    let (m, i, _) = winners[0];
    let stored = w.agent("m1").get("ops", "race").await.unwrap();
    assert_eq!(*stored.data, format!("{m}-{i}").as_bytes());
    assert_eq!(stored.sender_id, *m);
}

fn http_code<T>(r: &anyhow::Result<T>) -> Option<StatusCode> {
    r.as_ref().err().and_then(cipherloop_agent::http_status)
}

/// Runs futures concurrently on the multi-threaded runtime and collects their results in order.
async fn futures_join<F, T>(futs: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}
