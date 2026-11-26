//! Protobuf definitions, validated domain identifiers, and bounded vsock RPC framing for Kevin.

pub mod frame;
pub mod ids;

/// Generated `kevin.v1` Protobuf messages and tonic gRPC client/server traits.
pub mod v1 {
    tonic::include_proto!("kevin.v1");
}

pub use ids::{IdError, ImageTag, ProfileId, Resolution, SessionId, SnapshotId, VmId};

/// Dedicated vsock port for length-prefixed Protobuf agent RPC.
pub const VSOCK_RPC_PORT: u32 = 5000;
/// Dedicated vsock port for Chromium DevTools Protocol forwarding (`127.0.0.1:9222`).
pub const VSOCK_CDP_PORT: u32 = 5001;
/// Dedicated vsock port for Xvnc RFB forwarding (`127.0.0.1:5900`).
pub const VSOCK_VNC_PORT: u32 = 5002;
/// Host-side vsock callback port for guest boot and post-restore ready notifications.
pub const VSOCK_CALLBACK_PORT: u32 = 5003;
