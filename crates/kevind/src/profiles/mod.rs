//! Encrypted persistent Chromium profile storage with single-session leasing (`ST-1..ST-3`).
//!
//! Each profile is encrypted at rest with a per-profile 256-bit ChaCha20-Poly1305 key derived
//! from the host master key. Plaintext staging volumes are wiped from disk on lease release.
//!
//! New volumes are stored in sparse chunked `KVP2` format so zero holes in ext4 images are not
//! encrypted or written to disk. Legacy `KVP1` blobs remain readable.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use kevin_proto::{ProfileId, SessionId};
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;

mod lease;

const PROFILE_MAGIC_V1: &[u8; 4] = b"KVP1";
const PROFILE_MAGIC_V2: &[u8; 4] = b"KVP2";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const KVP2_CHUNK_SIZE: usize = 64 * 1024;
const KVP2_MAX_TOTAL_LEN: u64 = 16 * 1024 * 1024 * 1024;
static ZERO_CHUNK: [u8; KVP2_CHUNK_SIZE] = [0_u8; KVP2_CHUNK_SIZE];

/// Error returned by [`ProfileStore`] operations.
#[derive(Debug, Error)]
pub enum ProfileError {
    /// Profile is already leased by another active session (`ST-2`).
    #[error("profile '{profile_id}' is already leased by session '{holder}'")]
    AlreadyLeased {
        /// Contested profile identifier.
        profile_id: String,
        /// Session currently holding the lease.
        holder: String,
    },
    /// Requested profile does not exist.
    #[error("profile '{0}' not found")]
    NotFound(String),
    /// Encryption or decryption failed (corrupt ciphertext or wrong host key).
    #[error("profile cryptographic failure: {0}")]
    Crypto(String),
    /// Filesystem I/O error.
    #[error("profile storage I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Metadata returned when listing profiles.
#[derive(Debug, Clone)]
pub struct ProfileRecord {
    /// Validated profile identifier.
    pub profile_id: ProfileId,
    /// Encrypted size on disk in bytes.
    pub size_bytes: u64,
    /// Always `true` in v1 (profiles are encrypted at rest).
    pub encrypted: bool,
    /// Currently leasing session, if any.
    pub leased_by: Option<SessionId>,
    /// Last modification timestamp in Unix seconds.
    pub updated_unix_secs: i64,
}

/// Host store managing encrypted Chromium profile images and single-session leases.
pub struct ProfileStore {
    root_dir: PathBuf,
    cache_dir: PathBuf,
    master_key: SecretBox<[u8; 32]>,
    leases: Arc<Mutex<HashMap<ProfileId, SessionId>>>,
}

async fn sparse_copy(src: &Path, dst: &Path) -> Result<(), ProfileError> {
    let status = tokio::process::Command::new("cp")
        .args(["--reflink=auto", "--sparse=always"])
        .arg(src)
        .arg(dst)
        .status()
        .await?;
    if !status.success() {
        return Err(ProfileError::Io(io::Error::other(format!(
            "cp profile disk exited with {status}"
        ))));
    }
    Ok(())
}

fn chunk_nonce(base: &[u8; NONCE_LEN], counter: u64) -> [u8; NONCE_LEN] {
    let mut out = *base;
    for (slot, byte) in out[4..12].iter_mut().zip(counter.to_le_bytes()) {
        *slot ^= byte;
    }
    out
}

fn header_aad(profile_id: &ProfileId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(9 + profile_id.as_str().len());
    aad.extend_from_slice(b"KVP2:hdr:");
    aad.extend_from_slice(profile_id.as_str().as_bytes());
    aad
}

fn chunk_aad(profile_id: &ProfileId, chunk_idx: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18 + profile_id.as_str().len());
    aad.extend_from_slice(b"KVP2:chk:");
    aad.extend_from_slice(profile_id.as_str().as_bytes());
    aad.push(b':');
    aad.extend_from_slice(&chunk_idx.to_le_bytes());
    aad
}

/// Streams `src_path` in 64 KiB chunks into sparse chunked `KVP2` ciphertext at `dst_path`.
///
/// Only non-zero chunks are encrypted and stored; the authenticated header records `total_len`
/// and the allocation bitmap so holes are restored without tampering.
fn encrypt_file_kvp2(
    key: &[u8; 32],
    profile_id: &ProfileId,
    src_path: &Path,
    dst_path: &Path,
) -> Result<(), ProfileError> {
    let src_file = File::open(src_path)?;
    let total_len = src_file.metadata()?.len();
    if total_len > KVP2_MAX_TOTAL_LEN {
        return Err(ProfileError::Crypto(format!(
            "profile volume exceeds maximum supported size ({total_len} bytes)"
        )));
    }

    let chunk_count = total_len.div_ceil(KVP2_CHUNK_SIZE as u64) as usize;
    let bitmap_len = chunk_count.div_ceil(8);
    let mut bitmap = vec![0_u8; bitmap_len];

    let mut base_nonce = [0_u8; NONCE_LEN];
    getrandom::fill(&mut base_nonce).map_err(|e| ProfileError::Crypto(e.to_string()))?;
    let cipher = ChaCha20Poly1305::new(key.into());

    let hdr_plain_len = 8 + 4 + bitmap_len;
    let hdr_ct_len = hdr_plain_len + TAG_LEN;
    let hdr_offset = (PROFILE_MAGIC_V2.len() + NONCE_LEN + 4 + hdr_ct_len) as u64;

    let mut dst_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(dst_path)?;
    dst_file.seek(SeekFrom::Start(hdr_offset))?;
    let mut writer = BufWriter::with_capacity(256 * 1024, dst_file);

    let mut reader = BufReader::with_capacity(256 * 1024, src_file);
    let mut buf = vec![0_u8; KVP2_CHUNK_SIZE];
    let mut remaining = total_len;
    let mut chunk_idx: u64 = 0;

    while remaining > 0 {
        let want = remaining.min(KVP2_CHUNK_SIZE as u64) as usize;
        reader.read_exact(&mut buf[..want])?;
        if buf[..want] != ZERO_CHUNK[..want] {
            let idx = chunk_idx as usize;
            bitmap[idx / 8] |= 1 << (idx % 8);
            let nonce = chunk_nonce(&base_nonce, chunk_idx + 1);
            let aad = chunk_aad(profile_id, chunk_idx);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &buf[..want],
                        aad: &aad,
                    },
                )
                .map_err(|e| ProfileError::Crypto(e.to_string()))?;
            let ct_len = u32::try_from(ct.len())
                .map_err(|_| ProfileError::Crypto("chunk ciphertext overflow".to_owned()))?;
            writer.write_all(&ct_len.to_le_bytes())?;
            writer.write_all(&ct)?;
        }
        remaining -= want as u64;
        chunk_idx += 1;
    }

    let mut hdr_plain = Vec::with_capacity(hdr_plain_len);
    hdr_plain.extend_from_slice(&total_len.to_le_bytes());
    hdr_plain.extend_from_slice(&(KVP2_CHUNK_SIZE as u32).to_le_bytes());
    hdr_plain.extend_from_slice(&bitmap);
    let hdr_aad = header_aad(profile_id);
    let hdr_ct = cipher
        .encrypt(
            Nonce::from_slice(&base_nonce),
            Payload {
                msg: &hdr_plain,
                aad: &hdr_aad,
            },
        )
        .map_err(|e| ProfileError::Crypto(e.to_string()))?;

    let mut dst_file = writer
        .into_inner()
        .map_err(|e| ProfileError::Io(e.into_error()))?;
    dst_file.seek(SeekFrom::Start(0))?;
    dst_file.write_all(PROFILE_MAGIC_V2)?;
    dst_file.write_all(&base_nonce)?;
    let hdr_ct_u32 = u32::try_from(hdr_ct.len())
        .map_err(|_| ProfileError::Crypto("header ciphertext overflow".to_owned()))?;
    dst_file.write_all(&hdr_ct_u32.to_le_bytes())?;
    dst_file.write_all(&hdr_ct)?;
    dst_file.flush()?;
    Ok(())
}

struct Kvp2Header {
    base_nonce: [u8; NONCE_LEN],
    total_len: u64,
    chunk_size: usize,
    chunk_count: u64,
    bitmap: Vec<u8>,
}

fn read_kvp2_header(
    reader: &mut BufReader<File>,
    cipher: &ChaCha20Poly1305,
    profile_id: &ProfileId,
) -> Result<Kvp2Header, ProfileError> {
    let mut base_nonce = [0_u8; NONCE_LEN];
    reader
        .read_exact(&mut base_nonce)
        .map_err(|_| ProfileError::Crypto("invalid encrypted profile header".to_owned()))?;
    let mut len_buf = [0_u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| ProfileError::Crypto("invalid encrypted profile header".to_owned()))?;
    let hdr_ct_len = u32::from_le_bytes(len_buf) as usize;
    let max_chunks = KVP2_MAX_TOTAL_LEN.div_ceil(KVP2_CHUNK_SIZE as u64) as usize;
    let max_hdr_len = 8 + 4 + max_chunks.div_ceil(8) + TAG_LEN;
    if hdr_ct_len < 8 + 4 + TAG_LEN || hdr_ct_len > max_hdr_len {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }
    let mut hdr_ct = vec![0_u8; hdr_ct_len];
    reader
        .read_exact(&mut hdr_ct)
        .map_err(|_| ProfileError::Crypto("truncated encrypted profile header".to_owned()))?;

    let aad = header_aad(profile_id);
    let hdr_plain = cipher
        .decrypt(
            Nonce::from_slice(&base_nonce),
            Payload {
                msg: &hdr_ct,
                aad: &aad,
            },
        )
        .map_err(|_| ProfileError::Crypto("profile authentication tag mismatch".to_owned()))?;
    if hdr_plain.len() < 12 {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }
    let total_len = u64::from_le_bytes(hdr_plain[0..8].try_into().unwrap_or([0; 8]));
    let chunk_size = u32::from_le_bytes(hdr_plain[8..12].try_into().unwrap_or([0; 4])) as usize;
    if chunk_size != KVP2_CHUNK_SIZE || total_len > KVP2_MAX_TOTAL_LEN {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }
    let chunk_count = total_len.div_ceil(chunk_size as u64);
    let expected_bitmap_len = (chunk_count as usize).div_ceil(8);
    let bitmap = hdr_plain[12..].to_vec();
    if bitmap.len() != expected_bitmap_len {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }
    let rem_bits = (chunk_count as usize) % 8;
    if rem_bits != 0 {
        let unused_mask = !((1_u8 << rem_bits) - 1);
        if bitmap.last().copied().unwrap_or(0) & unused_mask != 0 {
            return Err(ProfileError::Crypto(
                "invalid encrypted profile header".to_owned(),
            ));
        }
    }

    Ok(Kvp2Header {
        base_nonce,
        total_len,
        chunk_size,
        chunk_count,
        bitmap,
    })
}

fn decrypt_kvp2_chunks<F>(
    reader: &mut BufReader<File>,
    cipher: &ChaCha20Poly1305,
    profile_id: &ProfileId,
    hdr: &Kvp2Header,
    mut on_chunk: F,
) -> Result<(), ProfileError>
where
    F: FnMut(u64, &[u8]) -> Result<(), ProfileError>,
{
    let mut len_buf = [0_u8; 4];
    let mut ct_buf = Vec::with_capacity(hdr.chunk_size + TAG_LEN);

    for chunk_idx in 0..hdr.chunk_count {
        let idx = chunk_idx as usize;
        if (hdr.bitmap[idx / 8] & (1 << (idx % 8))) == 0 {
            continue;
        }
        let offset = chunk_idx * hdr.chunk_size as u64;
        let expected_plain = (hdr.total_len - offset).min(hdr.chunk_size as u64) as usize;
        let expected_ct = expected_plain + TAG_LEN;

        reader
            .read_exact(&mut len_buf)
            .map_err(|_| ProfileError::Crypto("truncated encrypted profile chunk".to_owned()))?;
        let ct_len = u32::from_le_bytes(len_buf) as usize;
        if ct_len != expected_ct {
            return Err(ProfileError::Crypto(
                "invalid encrypted profile chunk length".to_owned(),
            ));
        }
        ct_buf.resize(ct_len, 0);
        reader
            .read_exact(&mut ct_buf)
            .map_err(|_| ProfileError::Crypto("truncated encrypted profile chunk".to_owned()))?;

        let nonce = chunk_nonce(&hdr.base_nonce, chunk_idx + 1);
        let aad = chunk_aad(profile_id, chunk_idx);
        let plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct_buf,
                    aad: &aad,
                },
            )
            .map_err(|_| ProfileError::Crypto("profile authentication tag mismatch".to_owned()))?;
        on_chunk(offset, &plain)?;
    }

    let mut trailing = [0_u8; 1];
    if reader.read(&mut trailing)? != 0 {
        return Err(ProfileError::Crypto(
            "unexpected trailing bytes in encrypted profile".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
