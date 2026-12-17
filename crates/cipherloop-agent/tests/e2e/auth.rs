//! Signed-request authentication: freshness, replay protection and request binding.

use cipherloop_agent::{Agent, Identity};
use cipherloop_core::{crypto, encoding::b64_encode, now_unix, request};
use reqwest::{Method, StatusCode};

use crate::{assert_http, harness::*};

/// Sends `GET /v1/me` as m1 with full control over timestamp, nonce and what is signed.
async fn send(w: &World, ts: u64, nonce: &str, signed_path: &str, sent_path: &str) -> StatusCode {
    let sk = w.ids["m1"].ed_sk();
    let sig = crypto::ed25519_sign(
        &sk,
        &request::signing_bytes("GET", signed_path, &[], ts, nonce),
    );
    reqwest::Client::new()
        .get(format!("{}{sent_path}", w.server.url))
        .header(request::H_MACHINE, "m1")
        .header(request::H_TS, ts.to_string())
        .header(request::H_NONCE, nonce)
        .header(request::H_SIG, b64_encode(&sig))
        .send()
        .await
        .unwrap()
        .status()
}

fn nonce(b: u8) -> String {
    hex::encode([b; 16])
}

#[tokio::test(flavor = "multi_thread")]
async fn valid_requests_are_accepted() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    assert_eq!(
        send(&w, now_unix(), &nonce(1), "/v1/me", "/v1/me").await,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn timestamps_outside_the_skew_window_are_rejected() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let skew = request::MAX_SKEW_SECS;
    assert_eq!(
        send(&w, now_unix() - skew - 60, &nonce(1), "/v1/me", "/v1/me").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&w, now_unix() + skew + 60, &nonce(2), "/v1/me", "/v1/me").await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_nonce_is_rejected() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let ts = now_unix();
    assert_eq!(
        send(&w, ts, &nonce(7), "/v1/me", "/v1/me").await,
        StatusCode::OK
    );
    assert_eq!(
        send(&w, ts, &nonce(7), "/v1/me", "/v1/me").await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signature_for_another_path_is_rejected() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let status = send(&w, now_unix(), &nonce(1), "/v1/groups/ops/blobs", "/v1/me").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_modified_body_is_rejected() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let blob = serde_json::to_vec(&w.seal_as("m1", "ops", "doc", b"x")).unwrap();
    let headers = request::sign(
        "m1",
        &w.ids["m1"].ed_sk(),
        "POST",
        "/v1/blobs",
        &blob,
        now_unix(),
    );
    let mut other = w.seal_as("m1", "ops", "other", b"y");
    w.resign("m1", &mut other);
    let mut rb = reqwest::Client::new().request(Method::POST, format!("{}/v1/blobs", w.server.url));
    for (k, v) in headers {
        rb = rb.header(k, v);
    }
    let resp = rb
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&other).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn unsigned_and_unknown_machines_are_rejected() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    let bare = reqwest::Client::new()
        .get(format!("{}/v1/me", w.server.url))
        .send()
        .await
        .unwrap();
    assert_eq!(bare.status(), StatusCode::UNAUTHORIZED);
    let stranger = Agent::new(
        Identity::generate("m9").unwrap(),
        &w.server.url,
        w.root_pk(),
    );
    assert_http!(stranger.groups().await, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn health_needs_no_authentication() {
    let w = World::new().await;
    let r = reqwest::get(format!("{}/v1/health", w.server.url))
        .await
        .unwrap();
    assert_eq!(
        (r.status(), r.text().await.unwrap()),
        (StatusCode::OK, "ok".to_owned())
    );
}
