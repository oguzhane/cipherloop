//! End-to-end suite: real HTTP between agents and an in-process server, with the root library as
//! the air-gapped authority. One binary, one module per area; every test builds its own world.
//!
//! Run with `cargo test -p cipherloop-agent --test e2e` (add a test name to filter).

mod harness;

mod auth;
mod blob_ids;
mod disclosure;
mod integrity;
mod keys;
mod recovery;
mod revocation;
mod sharing;
mod storage;
mod tls;
