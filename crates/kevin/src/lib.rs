//! Async Rust SDK for spinning up, driving, snapshotting, and tearing down Kevin Firecracker desktop microVMs.
//!
//! `kevin` is a thin gRPC client that communicates with the local `kevind` host daemon over a Unix domain socket.

#![warn(missing_docs)]

pub mod action;
pub mod client;
pub mod error;
pub mod session;
pub mod spec;

#[cfg(any(test, feature = "test-util"))]
pub mod testing;

pub use action::Action;
pub use client::{Client, DEFAULT_SOCKET_PATH, ProfilesClient, SessionsClient, WarmPoolClient};
pub use error::{Error, ErrorCode, Result};
pub use kevin_proto::{ImageTag, ProfileId, Resolution, SessionId, SnapshotId};
pub use session::{
    ActionOutcome, BrowserHandle, EventStream, ExecOutput, FilesHandle, LiveView, LiveViewBuilder,
    OperationHandle, Screenshot, Session, SessionArtifacts,
};
pub use spec::{
    ExecCommand, ImageFormat, ProxyConfig, ProxyScheme, Recording, Rect, ScreenshotOptions,
    SessionSpec, WarmPoolTarget,
};
