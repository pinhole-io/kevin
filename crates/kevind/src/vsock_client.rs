//! Host vsock RPC client. The implementation lives in `kevin-vmm` so image
//! capture and the daemon share one Ping and CDP wait.

pub use kevin_vmm::vsock_client::{VsockError, VsockRpcClient, connect_vsock};
