//! Static `musl` guest agent running inside Kevin Firecracker microVMs.

#![warn(missing_docs)]

pub mod exec;
pub mod keys;
pub mod vsock;
pub mod x11;
