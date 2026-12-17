//! Removal, leave and revocation: access ends immediately, also for blobs stored earlier.

use cipherloop_core::crypto::{self, Capsule, CapsuleFrag, KeyFrag};
use reqwest::StatusCode;

use crate::{assert_http, harness::*};

#[tokio::test(flavor = "multi_thread")]
async fn removed_member_loses_access_to_old_and_new_blobs() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2", "m3"])]).await;
    let (m1, m3) = (w.agent("m1"), w.agent("m3"));
    let mine = m3.put("ops", "by-m3", b"written by m3").await.unwrap();
    let old = m1.put("ops", "old", b"old").await.unwrap();

    let pkg = w.remove("ops", &["m3"]).await;
    assert!(pkg.kfrags.is_empty(), "removal needs no new key material");

    assert_http!(m3.get("ops", &old).await, StatusCode::NOT_FOUND);
    assert_http!(
        m3.get("ops", &mine).await,
        StatusCode::NOT_FOUND,
        "not even its own blob"
    );
    assert!(m3.put("ops", "x", b"x").await.is_err());
    assert!(m3.groups().await.unwrap().is_empty());
    let new = m1.put("ops", "new", b"new").await.unwrap();
    assert_http!(m3.get("ops", &new).await, StatusCode::NOT_FOUND);

    // Remaining members, and blobs the removed member wrote, are unaffected.
    assert_eq!(
        *w.agent("m2").get("ops", &mine).await.unwrap().data,
        b"written by m3"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_members_kfrag_is_erased_from_disk() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m3"])]).await;
    let kfrag = w
        .packages
        .last()
        .unwrap()
        .kfrags
        .iter()
        .find(|k| k.machine_id == "m3")
        .unwrap()
        .kfrag
        .clone();
    assert!(
        contains(&w.kfrag_db_bytes(), &kfrag),
        "control: present in the kfrag database before removal"
    );
    assert!(
        !contains(&w.db_bytes(), &kfrag),
        "never in the backed-up database"
    );
    w.remove("ops", &["m3"]).await;
    assert!(
        !contains(&w.kfrag_db_bytes(), &kfrag),
        "secure_delete + WAL checkpoint erase it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stolen_database_plus_removed_members_key_decrypts_nothing() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2", "m3"])]).await;
    let m1 = w.agent("m1");
    let ids = [
        m1.put("ops", "a", b"a").await.unwrap(),
        m1.put("ops", "b", b"b").await.unwrap(),
    ];
    w.remove("ops", &["m3"]).await;

    // The attacker steals the whole server: the main database and the local kfrag database.
    let dir = tempfile::tempdir().unwrap();
    let (blobs, kfrags) = (
        dir.path().join("stolen.db"),
        dir.path().join("stolen-kfrags.db"),
    );
    w.snapshot_db(&blobs);
    w.snapshot_kfrag_db(&kfrags);
    assert_eq!(decrypt_with_stolen_db(&w, &blobs, &kfrags, "m3", &ids), 0);
    // Control: the same attack with a current member's key works, so the check is meaningful.
    assert_eq!(
        decrypt_with_stolen_db(&w, &blobs, &kfrags, "m2", &ids),
        ids.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn leave_is_immediate_and_sticky_until_the_root_applies_it() {
    let mut w = World::with_groups(&[("ops", true, &["m1", "m2"])]).await;
    let id = w.agent("m1").put("ops", "doc", b"doc").await.unwrap();
    let m2 = w.agent("m2");
    assert!(m2.get("ops", &id).await.is_ok());

    m2.leave("ops").await.unwrap();
    assert_http!(m2.get("ops", &id).await, StatusCode::NOT_FOUND);

    // An unrelated update still lists m2 in ops, but carries no new kfrag: m2 stays out.
    w.root.group_create("misc", false).unwrap();
    w.publish().await;
    assert_http!(
        m2.get("ops", &id).await,
        StatusCode::NOT_FOUND,
        "left stays left"
    );

    let leaves = cipherloop_server::export_leaves(&w.server.db_path).unwrap();
    assert_eq!(leaves.len(), 1);
    assert_eq!(w.root.apply_leaves(&leaves)[0].status, "removed");
    let pkg = w.publish().await;
    assert!(!pkg.manifest.is_member("ops", "m2"));
    assert_http!(m2.get("ops", &id).await, StatusCode::NOT_FOUND);
    // Applying the same leave file again is harmless.
    assert_eq!(w.root.apply_leaves(&leaves)[0].status, "not_a_member");
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_machine_cannot_authenticate_but_its_blobs_stay_readable() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let id = w
        .agent("m2")
        .put("ops", "from-m2", b"from m2")
        .await
        .unwrap();
    w.revoke("m2").await;
    assert_http!(w.agent("m2").groups().await, StatusCode::UNAUTHORIZED);
    assert_http!(
        w.agent("m2").get("ops", &id).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        *w.agent("m1").get("ops", &id).await.unwrap().data,
        b"from m2"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn readded_member_gets_a_fresh_kfrag_and_a_new_history_boundary() {
    let mut w = World::with_groups(&[("ops", false, &["m1", "m2"])]).await;
    let m1 = w.agent("m1");
    let before = m1.put("ops", "before", b"before").await.unwrap();
    w.remove("ops", &["m2"]).await;
    let during = m1.put("ops", "during", b"during removal").await.unwrap();

    let pkg = w.add("ops", &["m2"]).await;
    assert_eq!(pkg.kfrags.len(), 1, "a fresh kfrag is issued on re-add");
    let m2 = w.agent("m2");
    // History is off, so the boundary moves to the re-add: neither older blob is visible.
    assert_http!(m2.get("ops", &before).await, StatusCode::NOT_FOUND);
    assert_http!(m2.get("ops", &during).await, StatusCode::NOT_FOUND);
    let after = m1.put("ops", "after", b"after").await.unwrap();
    assert_eq!(*m2.get("ops", &after).await.unwrap().data, b"after");
}

/// Tries every kfrag in a stolen database against the blobs with `who`'s secret key, skipping
/// all of the library's verification checks. Returns how many blobs were decrypted.
fn decrypt_with_stolen_db(
    w: &World,
    db: &std::path::Path,
    kfrag_db: &std::path::Path,
    who: &str,
    ids: &[String],
) -> usize {
    let my_sk = w.ids[who].umbral_sk();
    let conn = rusqlite::Connection::open(kfrag_db).unwrap();
    let kfrags: Vec<Vec<u8>> = conn
        .prepare("SELECT kfrag FROM kfrags")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(!kfrags.is_empty());
    let blobs = cipherloop_root::read_blobs_from_db(db, &Default::default()).unwrap();
    ids.iter()
        .filter(|id| {
            let blob = blobs.iter().find(|b| &b.blob_id == *id).unwrap();
            let gpk = w.gpk(&blob.group);
            let capsule: Capsule = crypto::from_umbral_bytes(&blob.capsule, "capsule").unwrap();
            // The member key alone can't open a capsule made under the group key.
            assert!(umbral_pre::decrypt_original(&my_sk, &capsule, &blob.enc_dek).is_err());
            kfrags.iter().any(|kf| {
                let kf: KeyFrag = crypto::from_umbral_bytes(kf, "kfrag").unwrap();
                let cfrag = umbral_pre::reencrypt(&capsule, kf.skip_verification());
                let cfrag: CapsuleFrag =
                    crypto::from_umbral_bytes(&crypto::to_umbral_bytes(&cfrag.unverify()), "cfrag")
                        .unwrap();
                umbral_pre::decrypt_reencrypted(
                    &my_sk,
                    &gpk,
                    &capsule,
                    [cfrag.skip_verification()],
                    &blob.enc_dek,
                )
                .is_ok()
            })
        })
        .count()
}
