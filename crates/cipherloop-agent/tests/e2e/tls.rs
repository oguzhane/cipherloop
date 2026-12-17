//! Built-in HTTPS: the agent over TLS with and without certificate verification, and
//! certificate reload on the server.

use std::path::{Path, PathBuf};

use cipherloop_agent::{Agent, LocalState, http_client, http_status, upload_update};
use cipherloop_server::Tls;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};

use crate::harness::World;

type Ca = CertifiedIssuer<'static, KeyPair>;

fn ca() -> Ca {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// Writes `dir/cert.pem` and `dir/key.pem`: a certificate for 127.0.0.1 signed by `ca`, or
/// self-signed.
fn write_cert(dir: &Path, ca: Option<&Ca>) -> (PathBuf, PathBuf) {
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = match ca {
        Some(ca) => params.signed_by(&key, ca).unwrap(),
        None => params.self_signed(&key).unwrap(),
    };
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

/// HTTPS world (agents skip verification) with machine m1 in group "ops".
async fn tls_world(dir: &Path, ca: Option<&Ca>) -> World {
    let (cert, key) = write_cert(dir, ca);
    let mut w = World::tls(Tls::load(&cert, &key).await.unwrap()).await;
    w.enroll("m1");
    w.root.group_create("ops", false).unwrap();
    w.add("ops", &["m1"]).await;
    w
}

/// `GET /v1/health` on a fresh connection.
async fn health(url: &str, client: reqwest::Client) -> Result<(), String> {
    match client.get(format!("{url}/v1/health")).send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("status {}", r.status())),
        Err(e) => Err(format!("{:?}", anyhow::Error::from(e))),
    }
}

/// A client that only accepts certificates issued by `ca`.
fn trusting(ca: &Ca) -> reqwest::Client {
    let cert = reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap();
    reqwest::Client::builder()
        .tls_certs_only([cert])
        .build()
        .unwrap()
}

fn assert_cert_refused(r: Result<(), String>) {
    let e = r.expect_err("the certificate was accepted");
    assert!(e.contains("certificate"), "not a certificate error: {e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn insecure_agent_works_with_a_self_signed_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let w = tls_world(dir.path(), None).await;
    assert!(w.server.url.starts_with("https://"));

    // The setting is persisted in the agent's state and used after a reload.
    let a = w.agent("m1");
    a.put("ops", "doc", b"over tls").await.unwrap();
    assert_eq!(&*a.get("ops", "doc").await.unwrap().data, b"over tls");

    // Without the option the self-signed certificate is refused: agent, upload, any client.
    let verifying = Agent::new(w.ids["m1"].clone(), &w.server.url, w.root_pk());
    let e = verifying.groups().await.unwrap_err();
    assert!(http_status(&e).is_none(), "{e:#}");
    assert_cert_refused(
        upload_update(&w.server.url, &w.packages[0])
            .await
            .map(drop)
            .map_err(|e| format!("{e:?}")),
    );
    assert_cert_refused(health(&w.server.url, http_client(false).unwrap()).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn init_stores_the_insecure_setting() {
    let homes = tempfile::tempdir().unwrap();
    for insecure in [false, true] {
        let home = homes.path().join(insecure.to_string());
        Agent::init(
            &home,
            "m1",
            "https://server",
            [7; 32],
            &Default::default(),
            None,
            insecure,
        )
        .unwrap();
        let raw = std::fs::read(home.join("state.json")).unwrap();
        let st: LocalState = serde_json::from_slice(&raw).unwrap();
        assert_eq!(st.insecure_skip_tls_verify, insecure);
        // The default is left out, so state files stay as before.
        let text = String::from_utf8(raw).unwrap();
        assert_eq!(text.contains("insecure_skip_tls_verify"), insecure);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_serves_the_new_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let (old_ca, new_ca) = (ca(), ca());
    let w = tls_world(dir.path(), Some(&old_ca)).await;
    let tls = w.server.tls.as_ref().unwrap();
    health(&w.server.url, trusting(&old_ca)).await.unwrap();
    assert_cert_refused(health(&w.server.url, trusting(&new_ca)).await);

    write_cert(dir.path(), Some(&new_ca));
    tls.reload().await.unwrap();
    health(&w.server.url, trusting(&new_ca)).await.unwrap();
    assert_cert_refused(health(&w.server.url, trusting(&old_ca)).await);

    // A broken file fails the reload and the current certificate stays in use.
    std::fs::write(dir.path().join("cert.pem"), "garbage").unwrap();
    assert!(tls.reload().await.is_err());
    health(&w.server.url, trusting(&new_ca)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn load_rejects_bad_certificate_files() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = write_cert(dir.path(), None);
    let err = |r: anyhow::Result<Tls>| format!("{:#}", r.err().expect("loaded"));

    let missing = dir.path().join("missing.pem");
    assert!(err(Tls::load(&missing, &key).await).contains("missing.pem"));
    assert!(err(Tls::load(&key, &key).await).contains("no PEM certificate"));

    // A key that does not belong to the certificate.
    let other = tempfile::tempdir().unwrap();
    let (_, other_key) = write_cert(other.path(), None);
    assert!(Tls::load(&cert, &other_key).await.is_err());
    Tls::load(&cert, &key).await.unwrap();
}
