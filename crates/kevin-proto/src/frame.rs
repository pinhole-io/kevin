//! Bounded length-prefixed Protobuf framing over host-guest vsock streams.

use std::io;

use prost::Message;
use thiserror::Error;

/// Maximum Protobuf RPC frame size allowed across the untrusted guest boundary (16 MiB).
pub const MAX_RPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Framing error encountered when encoding or decoding a vsock RPC message.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Frame exceeded [`MAX_RPC_FRAME_BYTES`].
    #[error("frame length {len} exceeds maximum of {MAX_RPC_FRAME_BYTES} bytes")]
    TooLarge {
        /// Encoded or declared frame length.
        len: usize,
    },
    /// Underlying I/O error.
    #[error("frame I/O error: {0}")]
    Io(#[from] io::Error),
    /// Protobuf decode failure.
    #[error("protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
}

/// Encodes a Protobuf message into a 4-byte big-endian length-prefixed buffer.
pub fn encode_frame<M: Message>(msg: &M) -> Result<Vec<u8>, FrameError> {
    let encoded_len = msg.encoded_len();
    if encoded_len > MAX_RPC_FRAME_BYTES {
        return Err(FrameError::TooLarge { len: encoded_len });
    }
    let len_u32 =
        u32::try_from(encoded_len).map_err(|_| FrameError::TooLarge { len: encoded_len })?;
    let mut buf = Vec::with_capacity(4 + encoded_len);
    buf.extend_from_slice(&len_u32.to_be_bytes());
    msg.encode(&mut buf)
        .map_err(|e| FrameError::Io(io::Error::other(e.to_string())))?;
    Ok(buf)
}

/// Decodes a 4-byte big-endian length header and checks [`MAX_RPC_FRAME_BYTES`].
pub fn decode_frame_len(header: [u8; 4]) -> Result<usize, FrameError> {
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_RPC_FRAME_BYTES {
        return Err(FrameError::TooLarge { len });
    }
    Ok(len)
}

/// Decodes a Protobuf message from a framed payload slice (without the 4-byte header).
pub fn decode_payload<M: Message + Default>(payload: &[u8]) -> Result<M, FrameError> {
    if payload.len() > MAX_RPC_FRAME_BYTES {
        return Err(FrameError::TooLarge { len: payload.len() });
    }
    M::decode(payload).map_err(FrameError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{AgentRequest, PingRequest, agent_request};

    #[test]
    fn round_trip_agent_request_frame() {
        let req = AgentRequest {
            request_id: 42,
            payload: Some(agent_request::Payload::Ping(PingRequest {})),
        };
        let bytes = encode_frame(&req).expect("encode");
        let len = decode_frame_len([bytes[0], bytes[1], bytes[2], bytes[3]]).expect("len");
        assert_eq!(len, bytes.len() - 4);
        let decoded: AgentRequest = decode_payload(&bytes[4..]).expect("decode");
        assert_eq!(decoded.request_id, 42);
    }

    #[test]
    fn rejects_oversized_frame_header() {
        let oversized = ((MAX_RPC_FRAME_BYTES as u32) + 1).to_be_bytes();
        let err = decode_frame_len(oversized).expect_err("must reject");
        assert!(matches!(err, FrameError::TooLarge { .. }));
    }
}
