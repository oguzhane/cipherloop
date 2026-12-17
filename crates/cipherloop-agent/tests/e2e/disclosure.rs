//! Minimal disclosure: a machine learns only about its own groups.

use reqwest::StatusCode;

use crate::harness::*;

#[tokio::test(flavor = "multi_thread")]
async fn machines_see_only_their_own_groups() {
    let w = World::with_groups(&[
        ("ops", false, &["m1", "m2"]),
        ("billing", false, &["m2", "m3"]),
    ])
    .await;
    let groups = |id: &'static str| {
        let a = w.agent(id);
        async move {
            a.groups()
                .await
                .unwrap()
                .into_iter()
                .map(|g| g.group_cert.group)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(groups("m1").await, ["ops"]);
    assert_eq!(groups("m2").await, ["billing", "ops"]);
    assert_eq!(groups("m3").await, ["billing"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn me_response_contains_no_other_groups_or_members() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"]), ("billing", false, &["m3"])]).await;
    let (code, body) = w.raw("m1", reqwest::Method::GET, "/v1/me", vec![]).await;
    assert_eq!(code, StatusCode::OK);
    for leaked in ["billing", "\"m2\"", "\"m3\"", "\"members\""] {
        assert!(!body.contains(leaked), "/v1/me leaks {leaked}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn there_is_no_endpoint_for_the_manifest_or_leave_requests() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    for path in ["/v1/manifest", "/v1/manifest?version=1", "/v1/leaves"] {
        assert_eq!(w.raw_get("m1", path).await, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_members_get_an_empty_group_list() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.remove("ops", &["m2"]).await;
    assert!(w.agent("m2").groups().await.unwrap().is_empty());
}
