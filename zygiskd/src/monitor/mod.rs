#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

//! Single-threaded `init` lifecycle monitor submodules.

#[allow(dead_code)]
pub mod init_bridge;
#[allow(dead_code)]
pub mod recovery;
#[allow(dead_code)]
pub mod status;
