//! Disaster recovery: the root decrypts any blob offline with the group secret keys, and a lost
//! root state is rebuilt from the master root seed.

use std::collections::BTreeMap;

use cipherloop_root::{
    BlobFilter, RootState, parse_master_seed, read_blobs_from_db, read_manifests_from_db,
    recovered_path,
};

use crate::harness::*;

#[tokio::test(flavor = "multi_thread")]
async fn root_recovers_every_blob_offline() {
    let mut w = World::with_groups(&[
        ("ops", true, &["m1", "m2"]),
        ("billing", false, &["m2", "m3"]),
    ])
    .await;
    let mut expected = BTreeMap::new();
    for (who, group, id, data) in [
        ("m1", "ops", "shared/name", "ops copy"),
        ("m2", "billing", "shared/name", "billing copy"),
        ("m3", "billing", "invoices/01", "by m3"),
    ] {
        w.agent(who).put(group, id, data.as_bytes()).await.unwrap();
        expected.insert((group.to_owned(), id.to_owned()), data.as_bytes().to_vec());
    }
    // Senders that were later removed or revoked are still recoverable.
    w.remove("billing", &["m3"]).await;
    w.revoke("m1").await;

    let export = cipherloop_server::export_blobs(&w.server.db_path, None, 0, &[]).unwrap();
    let results = w.root.recover(&export.blobs);
    assert_eq!(results.len(), expected.len());
    for r in &results {
        assert_eq!(r.status, "ok", "{r:?}");
        let want = &expected[&(r.group.clone(), r.blob_id.clone())];
        assert_eq!(r.plaintext.as_deref().unwrap().as_slice(), want.as_slice());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_blobs_are_reported_not_recovered() {
    let w = World::with_groups(&[("ops", false, &["m1"])]).await;
    w.agent("m1").put("ops", "doc", b"x").await.unwrap();
    let mut blobs = cipherloop_server::export_blobs(&w.server.db_path, None, 0, &[])
        .unwrap()
        .blobs;
    blobs[0].payload[0] ^= 1;
    let r = &w.root.recover(&blobs)[0];
    assert_eq!(r.status, "bad_signature");
    assert!(r.plaintext.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_works_from_a_raw_database_copy_with_filters() {
    let w = World::with_groups(&[("ops", false, &["m1"]), ("billing", false, &["m1"])]).await;
    let m1 = w.agent("m1");
    for (g, id) in [("ops", "a"), ("ops", "b"), ("billing", "a")] {
        m1.put(g, id, format!("{g}/{id}").as_bytes()).await.unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.db");
    w.snapshot_db(&copy);

    let ops = read_blobs_from_db(
        &copy,
        &BlobFilter {
            group: Some("ops".into()),
            ids: vec![],
        },
    )
    .unwrap();
    assert_eq!(ops.len(), 2);
    let one = read_blobs_from_db(
        &copy,
        &BlobFilter {
            group: Some("billing".into()),
            ids: vec!["a".into()],
        },
    )
    .unwrap();
    let r = &w.root.recover(&one)[0];
    assert_eq!(r.plaintext.as_deref().unwrap().as_slice(), b"billing/a");
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_root_state_is_rebuilt_from_the_master_seed() {
    let mut w = World::with_groups(&[("ops", true, &["m1", "m2"])]).await;
    // The seed is written down once, at init. A group created afterwards is still covered.
    let seed = parse_master_seed(&w.root.master_seed_text()).unwrap();
    w.root.group_create("late", true).unwrap();
    w.root.group_add("late", &["m1".into()]).unwrap();
    w.publish().await;
    let m1 = w.agent("m1");
    m1.put("ops", "a", b"ops data").await.unwrap();
    m1.put("late", "b", b"late data").await.unwrap();
    w.remove("ops", &["m2"]).await;

    // root.clr is gone. Rebuild it from the seed and a copy of the server database.
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("copy.db");
    w.snapshot_db(&copy);
    let manifests = read_manifests_from_db(&copy).unwrap();
    let wrong = parse_master_seed(&"ab".repeat(32)).unwrap();
    assert!(RootState::restore(&wrong, &manifests).is_err());
    let restored = RootState::restore(&seed, &manifests).unwrap();
    assert_eq!(restored.root_public_key(), w.root_pk());
    assert_eq!(restored.current, w.root.current);

    // Offline recovery works for every group, including the one created after the backup.
    let blobs = read_blobs_from_db(&copy, &BlobFilter::default()).unwrap();
    let results = restored.recover(&blobs);
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| r.status == "ok"), "{results:?}");

    // The restored root carries on: the server accepts its next manifest, and a new member
    // reads the history of the late group.
    w.root = restored;
    w.add("late", &["m3"]).await;
    assert_eq!(
        *w.agent("m3").get("late", "b").await.unwrap().data,
        b"late data"
    );

    // It can also reissue kfrags for a server that lost its kfrag database.
    w.lose_kfrags();
    let r = w
        .import_kfrags(&w.root.reissue_kfrags().unwrap())
        .await
        .unwrap();
    assert_eq!(r.stored, 3, "m1 in ops and late, m3 in late");
    assert_eq!(
        *w.agent("m1").get("ops", "a").await.unwrap().data,
        b"ops data"
    );
}

#[test]
fn recovered_files_cannot_escape_the_output_directory() {
    let out = std::path::Path::new("/recovered");
    assert!(
        recovered_path(out, "ops", "reports/q4")
            .unwrap()
            .starts_with(out)
    );
    for (g, id) in [
        ("ops", "../x"),
        ("ops", "/etc/passwd"),
        ("..", "x"),
        ("ops", "a/../../b"),
    ] {
        assert!(recovered_path(out, g, id).is_err(), "{g} {id}");
    }
}
