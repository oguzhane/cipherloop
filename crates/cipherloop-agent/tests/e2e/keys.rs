//! Machine keys protected at rest with age (a YubiKey in production, a native key here).

use age::secrecy::ExposeSecret;
use cipherloop_agent::{AgeWrap, Agent, KeyOptions, protect_keys};

use crate::harness::*;

#[tokio::test(flavor = "multi_thread")]
async fn age_protected_machine_reads_and_writes() {
    let w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    w.agent("m2");
    let home = w.home("m2");
    let keydir = tempfile::tempdir().unwrap();
    let key = keydir.path().join("key.txt");
    let id = age::pq::Identity::generate();
    std::fs::write(&key, id.to_string().expose_secret()).unwrap();
    let wrap = AgeWrap {
        identity_files: vec![key.clone()],
        recipients: vec![],
    };
    protect_keys(&home, &KeyOptions::default(), &wrap).unwrap();

    assert!(
        Agent::load(&home, &KeyOptions::default()).is_err(),
        "the identity is needed now"
    );
    let unlock = KeyOptions {
        age_identity_files: vec![key],
        ..Default::default()
    };
    let m2 = Agent::load(&home, &unlock).unwrap();
    let from_m1 = w.agent("m1").put("ops", "a", b"from m1").await.unwrap();
    assert_eq!(*m2.get("ops", &from_m1).await.unwrap().data, b"from m1");
    let from_m2 = m2.put("ops", "b", b"from m2").await.unwrap();
    assert_eq!(
        *w.agent("m1").get("ops", &from_m2).await.unwrap().data,
        b"from m2"
    );
}
