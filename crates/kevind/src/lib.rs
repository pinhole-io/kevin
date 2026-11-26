//! Host daemon library for Kevin Firecracker desktop microVMs.
//!
//! The binary crate wires CLI flags and starts the Unix-socket gRPC server; this library
//! exposes the session manager, network isolation, gateways, and observability for tests.

#![warn(missing_docs)]

pub mod artifacts;
pub mod gateway;
pub mod images;
pub mod network;
pub mod observability;
pub mod pool;
pub mod profiles;
mod rfb;
pub mod server;
pub mod sessions;
pub mod store;
mod viewer;
pub mod vsock_client;

pub use artifacts::{ArtifactStore, LocalArtifactStore};
pub use gateway::{
    GatewayState, RfbClientFilter, ViewTokenStore, is_rfb_input_message, start_gateway,
};
pub use images::ImageCatalog;
pub use network::{UpstreamProxy, VmNetns, is_blocked_destination, render_nftables_ruleset};
pub use observability::MetricsRegistry;
pub use pool::{NoopReadyCheck, PoolReadyCheck, PoolTargetConfig, VsockReadyCheck, WarmPool};
pub use profiles::ProfileStore;
pub use server::DaemonService;
pub use sessions::{SessionError, SessionManager};
pub use store::StateStore;
