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

impl ProfileStore {
    /// Opens or initializes the profile store under `<data_dir>/profiles`.
    ///
    /// Reads a 64-hex-char master key from `KEVIN_PROFILE_MASTER_KEY` if set, otherwise loads
    /// or generates a `0600` key file at `<data_dir>/keys/master.key`.
    pub fn open(data_dir: &Path) -> Result<Self, ProfileError> {
        let root_dir = data_dir.join("profiles");
        let cache_dir = data_dir.join("profile-cache");
        let keys_dir = data_dir.join("keys");
        std::fs::create_dir_all(&root_dir)?;
        std::fs::create_dir_all(&cache_dir)?;
        std::fs::create_dir_all(&keys_dir)?;

        let master_key = load_or_create_master_key(&keys_dir.join("master.key"))?;
        Ok(Self {
            root_dir,
            cache_dir,
            master_key,
            leases: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Restores active profile leases recovered from SQLite after a daemon restart (`LC-8`).
    pub async fn restore_leases(&self, active: Vec<(ProfileId, SessionId)>) {
        let mut guard = self.leases.lock().await;
        for (pid, sid) in active {
            guard.insert(pid, sid);
        }
    }

    /// Acquires an exclusive lease for `profile_id` and materializes its decrypted volume into `cache_dir`.
    ///
    /// If the profile does not yet exist, initializes it from `blank_template` (or an empty placeholder).
    pub async fn acquire_lease(
        &self,
        profile_id: &ProfileId,
        session_id: &SessionId,
        blank_template: Option<&Path>,
    ) -> Result<PathBuf, ProfileError> {
        let mut leases = self.leases.lock().await;
        if let Some(holder) = leases.get(profile_id)
            && holder != session_id
        {
            return Err(ProfileError::AlreadyLeased {
                profile_id: profile_id.as_str().to_owned(),
                holder: holder.as_str().to_owned(),
            });
        }
        leases.insert(profile_id.clone(), session_id.clone());
        drop(leases);

        let staged_path = self.staged_path(profile_id, session_id);
        let enc_path = self.encrypted_path(profile_id);
        let stage_res: Result<(), ProfileError> = if enc_path.is_file() {
            let key = self.derive_profile_key(profile_id);
            let pid = profile_id.clone();
            let enc = enc_path.clone();
            let dst = staged_path.clone();
            tokio::task::spawn_blocking(move || decrypt_file_to_sparse(&key, &pid, &enc, &dst))
                .await
                .map_err(|e| ProfileError::Io(io::Error::other(e.to_string())))?
        } else if let Some(template) = blank_template
            && template.is_file()
        {
            sparse_copy(template, &staged_path).await
        } else {
            tokio::fs::write(&staged_path, Vec::<u8>::new())
                .await
                .map_err(ProfileError::from)
        };

        if let Err(err) = stage_res {
            let mut leases = self.leases.lock().await;
            if leases.get(profile_id) == Some(session_id) {
                leases.remove(profile_id);
            }
            return Err(err);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                tokio::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o600))
                    .await;
        }
        Ok(staged_path)
    }

    /// Copies the guest profile disk over the staged plaintext volume.
    ///
    /// Firecracker writes `/dev/vdc` to its own file. The staged volume is the
    /// file `release_lease` encrypts, so the guest disk must replace it first.
    pub async fn capture_guest_disk(
        &self,
        profile_id: &ProfileId,
        session_id: &SessionId,
        guest_disk: &Path,
    ) -> Result<(), ProfileError> {
        if !guest_disk.is_file() {
            return Ok(());
        }
        let staged = self.staged_path(profile_id, session_id);
        if let Some(parent) = staged.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        sparse_copy(guest_disk, &staged).await
    }

    /// Re-encrypts the staged profile volume back to disk, wipes the plaintext cache, and releases the lease.
    pub async fn release_lease(
        &self,
        profile_id: &ProfileId,
        session_id: &SessionId,
    ) -> Result<(), ProfileError> {
        let staged_path = self.staged_path(profile_id, session_id);
        if staged_path.is_file() {
            let enc_path = self.encrypted_path(profile_id);
            let tmp = enc_path.with_extension("enc.tmp");
            let key = self.derive_profile_key(profile_id);
            let pid = profile_id.clone();
            let src = staged_path.clone();
            let dst_tmp = tmp.clone();
            tokio::task::spawn_blocking(move || encrypt_file_kvp2(&key, &pid, &src, &dst_tmp))
                .await
                .map_err(|e| ProfileError::Io(io::Error::other(e.to_string())))??;
            tokio::fs::rename(&tmp, &enc_path).await?;
            wipe_and_remove(&staged_path).await;
        }

        let mut leases = self.leases.lock().await;
        if leases.get(profile_id) == Some(session_id) {
            leases.remove(profile_id);
        }
        Ok(())
    }

    /// Lists all persisted or currently leased profiles (`ST-3`).
    pub async fn list(&self) -> Result<Vec<ProfileRecord>, ProfileError> {
        let leases = self.leases.lock().await.clone();
        let mut records: HashMap<ProfileId, ProfileRecord> = HashMap::new();

        let mut rd = tokio::fs::read_dir(&self.root_dir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("enc") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(pid) = ProfileId::parse(stem) else {
                continue;
            };
            let meta = entry.metadata().await?;
            let updated = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs() as i64);
            records.insert(
                pid.clone(),
                ProfileRecord {
                    leased_by: leases.get(&pid).cloned(),
                    profile_id: pid,
                    size_bytes: meta.len(),
                    encrypted: true,
                    updated_unix_secs: updated,
                },
            );
        }

        // Include newly created profiles currently leased that have not been flushed yet.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        for (pid, sid) in leases {
            records.entry(pid.clone()).or_insert(ProfileRecord {
                profile_id: pid,
                size_bytes: 0,
                encrypted: true,
                leased_by: Some(sid),
                updated_unix_secs: now,
            });
        }

        let mut out: Vec<ProfileRecord> = records.into_values().collect();
        out.sort_by(|a, b| a.profile_id.cmp(&b.profile_id));
        Ok(out)
    }

    /// Exports a decrypted unleased profile blob (`ST-3`).
    pub async fn export(&self, profile_id: &ProfileId) -> Result<Vec<u8>, ProfileError> {
        let leases = self.leases.lock().await;
        if let Some(holder) = leases.get(profile_id) {
            return Err(ProfileError::AlreadyLeased {
                profile_id: profile_id.as_str().to_owned(),
                holder: holder.as_str().to_owned(),
            });
        }
        drop(leases);

        let enc_path = self.encrypted_path(profile_id);
        if !enc_path.is_file() {
            return Err(ProfileError::NotFound(profile_id.as_str().to_owned()));
        }
        let key = self.derive_profile_key(profile_id);
        let pid = profile_id.clone();
        tokio::task::spawn_blocking(move || decrypt_file_to_vec(&key, &pid, &enc_path))
            .await
            .map_err(|e| ProfileError::Io(io::Error::other(e.to_string())))?
    }

    /// Deletes an unleased encrypted profile volume (`ST-3`).
    pub async fn delete(&self, profile_id: &ProfileId) -> Result<(), ProfileError> {
        let leases = self.leases.lock().await;
        if let Some(holder) = leases.get(profile_id) {
            return Err(ProfileError::AlreadyLeased {
                profile_id: profile_id.as_str().to_owned(),
                holder: holder.as_str().to_owned(),
            });
        }
        drop(leases);

        let enc_path = self.encrypted_path(profile_id);
        if !enc_path.is_file() {
            return Err(ProfileError::NotFound(profile_id.as_str().to_owned()));
        }
        wipe_and_remove(&enc_path).await;
        Ok(())
    }

    fn encrypted_path(&self, profile_id: &ProfileId) -> PathBuf {
        self.root_dir.join(format!("{}.enc", profile_id.as_str()))
    }

    fn staged_path(&self, profile_id: &ProfileId, session_id: &SessionId) -> PathBuf {
        self.cache_dir.join(format!(
            "{}_{}.ext4",
            profile_id.as_str(),
            session_id.as_str()
        ))
    }

    fn derive_profile_key(&self, profile_id: &ProfileId) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"kevin-profile-key-v1:");
        hasher.update(self.master_key.expose_secret());
        hasher.update(profile_id.as_str().as_bytes());
        hasher.finalize().into()
    }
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

fn decrypt_kvp1_blob(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, ProfileError> {
    if blob.len() < PROFILE_MAGIC_V1.len() + NONCE_LEN || &blob[..4] != PROFILE_MAGIC_V1 {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }
    let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce, &blob[4 + NONCE_LEN..])
        .map_err(|_| ProfileError::Crypto("profile authentication tag mismatch".to_owned()))
}

fn decrypt_file_to_sparse(
    key: &[u8; 32],
    profile_id: &ProfileId,
    enc_path: &Path,
    dst_path: &Path,
) -> Result<(), ProfileError> {
    let mut file = File::open(enc_path)?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| ProfileError::Crypto("invalid encrypted profile header".to_owned()))?;

    if &magic == PROFILE_MAGIC_V1 {
        file.seek(SeekFrom::Start(0))?;
        let mut blob = Vec::new();
        file.read_to_end(&mut blob)?;
        let plaintext = decrypt_kvp1_blob(key, &blob)?;
        std::fs::write(dst_path, plaintext)?;
        return Ok(());
    }
    if &magic != PROFILE_MAGIC_V2 {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }

    let cipher = ChaCha20Poly1305::new(key.into());
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let hdr = read_kvp2_header(&mut reader, &cipher, profile_id)?;

    let mut dst = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(dst_path)?;
    dst.set_len(hdr.total_len)?;

    let res = decrypt_kvp2_chunks(&mut reader, &cipher, profile_id, &hdr, |offset, plain| {
        dst.seek(SeekFrom::Start(offset))?;
        dst.write_all(plain)?;
        Ok(())
    });
    if let Err(err) = res {
        drop(dst);
        let _ = std::fs::remove_file(dst_path);
        return Err(err);
    }
    dst.flush()?;
    Ok(())
}

fn decrypt_file_to_vec(
    key: &[u8; 32],
    profile_id: &ProfileId,
    enc_path: &Path,
) -> Result<Vec<u8>, ProfileError> {
    let mut file = File::open(enc_path)?;
    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| ProfileError::Crypto("invalid encrypted profile header".to_owned()))?;

    if &magic == PROFILE_MAGIC_V1 {
        file.seek(SeekFrom::Start(0))?;
        let mut blob = Vec::new();
        file.read_to_end(&mut blob)?;
        return decrypt_kvp1_blob(key, &blob);
    }
    if &magic != PROFILE_MAGIC_V2 {
        return Err(ProfileError::Crypto(
            "invalid encrypted profile header".to_owned(),
        ));
    }

    let cipher = ChaCha20Poly1305::new(key.into());
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let hdr = read_kvp2_header(&mut reader, &cipher, profile_id)?;
    let total = usize::try_from(hdr.total_len)
        .map_err(|_| ProfileError::Crypto("profile exceeds addressable memory".to_owned()))?;
    let mut out = vec![0_u8; total];
    decrypt_kvp2_chunks(&mut reader, &cipher, profile_id, &hdr, |offset, plain| {
        let start = offset as usize;
        out[start..start + plain.len()].copy_from_slice(plain);
        Ok(())
    })?;
    Ok(out)
}

fn load_or_create_master_key(key_path: &Path) -> Result<SecretBox<[u8; 32]>, ProfileError> {
    if let Ok(env_hex) = std::env::var("KEVIN_PROFILE_MASTER_KEY")
        && !env_hex.trim().is_empty()
    {
        let raw = hex::decode(env_hex.trim()).map_err(|e| {
            ProfileError::Crypto(format!("invalid KEVIN_PROFILE_MASTER_KEY hex: {e}"))
        })?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            ProfileError::Crypto("KEVIN_PROFILE_MASTER_KEY must be 32 bytes".to_owned())
        })?;
        return Ok(SecretBox::new(Box::new(arr)));
    }

    if key_path.is_file() {
        let raw = std::fs::read(key_path)?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| {
            ProfileError::Crypto("master.key file must be exactly 32 bytes".to_owned())
        })?;
        return Ok(SecretBox::new(Box::new(arr)));
    }

    let mut fresh = [0_u8; 32];
    getrandom::fill(&mut fresh).map_err(|e| ProfileError::Crypto(e.to_string()))?;
    std::fs::write(key_path, fresh)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(SecretBox::new(Box::new(fresh)))
}

async fn wipe_and_remove(path: &Path) {
    if let Ok(meta) = tokio::fs::metadata(path).await {
        let len = meta.len().min(64 * 1024 * 1024) as usize;
        if len > 0 {
            let _ = tokio::fs::write(path, vec![0_u8; len]).await;
        }
    }
    let _ = tokio::fs::remove_file(path).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn profile_encryption_round_trip_and_single_lease_enforcement() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ProfileStore::open(tmp.path()).expect("open store");
        let pid = ProfileId::parse("acct-42").expect("pid");
        let s1 = SessionId::generate();
        let s2 = SessionId::generate();

        let staged = store
            .acquire_lease(&pid, &s1, None)
            .await
            .expect("lease s1");
        tokio::fs::write(&staged, b"chromium-cookies-sqlite")
            .await
            .expect("write staged");

        // Second session cannot lease the same profile concurrently.
        let err = store
            .acquire_lease(&pid, &s2, None)
            .await
            .expect_err("must reject concurrent lease");
        assert!(matches!(err, ProfileError::AlreadyLeased { .. }));

        // Release re-encrypts and wipes plaintext cache.
        store.release_lease(&pid, &s1).await.expect("release s1");
        assert!(!staged.exists());

        // Ciphertext on disk must not contain plaintext cookies and uses KVP2.
        let enc_bytes = tokio::fs::read(tmp.path().join("profiles/acct-42.enc"))
            .await
            .expect("read enc");
        assert_eq!(&enc_bytes[..4], PROFILE_MAGIC_V2);
        assert!(!enc_bytes.windows(7).any(|w| w == b"cookies"));

        // Export returns original decrypted bytes.
        let exported = store.export(&pid).await.expect("export");
        assert_eq!(exported, b"chromium-cookies-sqlite");

        // Second session can now acquire and see persisted data.
        let staged2 = store
            .acquire_lease(&pid, &s2, None)
            .await
            .expect("lease s2");
        assert_eq!(
            tokio::fs::read(&staged2).await.expect("read staged2"),
            b"chromium-cookies-sqlite"
        );
        store.release_lease(&pid, &s2).await.expect("release s2");
        store.delete(&pid).await.expect("delete");
        assert!(store.export(&pid).await.is_err());
    }

    #[tokio::test]
    async fn kvp2_skips_sparse_holes_and_preserves_size() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ProfileStore::open(tmp.path()).expect("open store");
        let pid = ProfileId::parse("sparse-1").expect("pid");
        let s1 = SessionId::generate();
        let s2 = SessionId::generate();

        let staged = store.acquire_lease(&pid, &s1, None).await.expect("lease");
        // Write a 4 MiB sparse file with two non-zero 64 KiB chunks.
        let total = 4 * 1024 * 1024_u64;
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&staged)
                .expect("open staged");
            f.set_len(total).expect("set_len");
            f.seek(SeekFrom::Start(0)).expect("seek 0");
            f.write_all(b"head-marker").expect("write head");
            f.seek(SeekFrom::Start(3 * 1024 * 1024)).expect("seek tail");
            f.write_all(b"tail-marker").expect("write tail");
        }
        store.release_lease(&pid, &s1).await.expect("release");

        let enc_path = tmp.path().join("profiles/sparse-1.enc");
        let enc_len = std::fs::metadata(&enc_path).expect("meta").len();
        assert!(
            enc_len < 256 * 1024,
            "sparse ciphertext should skip zero holes, got {enc_len} bytes"
        );

        let staged2 = store.acquire_lease(&pid, &s2, None).await.expect("lease 2");
        let meta = std::fs::metadata(&staged2).expect("staged2 meta");
        assert_eq!(meta.len(), total);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert!(
                meta.blocks() * 512 < total / 2,
                "restored staged file should stay sparse on disk"
            );
        }

        let mut f = File::open(&staged2).expect("open staged2");
        let mut head = [0_u8; 11];
        f.read_exact(&mut head).expect("read head");
        assert_eq!(&head, b"head-marker");
        f.seek(SeekFrom::Start(1024 * 1024)).expect("seek hole");
        let mut hole = [1_u8; 16];
        f.read_exact(&mut hole).expect("read hole");
        assert_eq!(hole, [0_u8; 16]);
        f.seek(SeekFrom::Start(3 * 1024 * 1024)).expect("seek tail");
        let mut tail = [0_u8; 11];
        f.read_exact(&mut tail).expect("read tail");
        assert_eq!(&tail, b"tail-marker");

        store.release_lease(&pid, &s2).await.expect("release 2");
    }

    #[tokio::test]
    async fn kvp1_legacy_blobs_still_decrypt() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ProfileStore::open(tmp.path()).expect("open store");
        let pid = ProfileId::parse("legacy-v1").expect("pid");
        let key = store.derive_profile_key(&pid);
        let cipher = ChaCha20Poly1305::new((&key).into());
        let nonce = [7_u8; NONCE_LEN];
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), b"legacy-payload".as_slice())
            .expect("encrypt v1");
        let mut blob = Vec::new();
        blob.extend_from_slice(PROFILE_MAGIC_V1);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        std::fs::write(tmp.path().join("profiles/legacy-v1.enc"), &blob).expect("write v1");

        let exported = store.export(&pid).await.expect("export v1");
        assert_eq!(exported, b"legacy-payload");

        let s1 = SessionId::generate();
        let staged = store
            .acquire_lease(&pid, &s1, None)
            .await
            .expect("lease v1");
        assert_eq!(
            std::fs::read(&staged).expect("read staged"),
            b"legacy-payload"
        );
        store.release_lease(&pid, &s1).await.expect("release v1");
    }

    #[tokio::test]
    async fn kvp2_rejects_tampered_header_truncated_and_swapped_chunks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = ProfileStore::open(tmp.path()).expect("open store");
        let pid = ProfileId::parse("tamper-1").expect("pid");
        let s1 = SessionId::generate();

        let staged = store.acquire_lease(&pid, &s1, None).await.expect("lease");
        let mut data = vec![0_u8; 2 * KVP2_CHUNK_SIZE];
        data[0] = 0xAA;
        data[KVP2_CHUNK_SIZE] = 0xBB;
        std::fs::write(&staged, &data).expect("write");
        store.release_lease(&pid, &s1).await.expect("release");

        let enc_path = tmp.path().join("profiles/tamper-1.enc");
        let orig = std::fs::read(&enc_path).expect("read enc");

        // 1. Flip a byte inside the encrypted header (covers bitmap / total_len).
        let mut bad_hdr = orig.clone();
        bad_hdr[22] ^= 0x01;
        std::fs::write(&enc_path, &bad_hdr).expect("write bad hdr");
        assert!(matches!(
            store.export(&pid).await,
            Err(ProfileError::Crypto(_))
        ));

        // 2. Truncate the last chunk.
        let truncated = &orig[..orig.len() - 10];
        std::fs::write(&enc_path, truncated).expect("write truncated");
        assert!(matches!(
            store.export(&pid).await,
            Err(ProfileError::Crypto(_))
        ));

        // 3. Swap the two encrypted chunks (AAD/nonce bind chunk index).
        let hdr_ct_len = u32::from_le_bytes(orig[16..20].try_into().unwrap()) as usize;
        let chunks_start = 20 + hdr_ct_len;
        let chunk_record_len = 4 + KVP2_CHUNK_SIZE + TAG_LEN;
        assert_eq!(orig.len(), chunks_start + 2 * chunk_record_len);
        let mut swapped = orig[..chunks_start].to_vec();
        swapped.extend_from_slice(&orig[chunks_start + chunk_record_len..]);
        swapped.extend_from_slice(&orig[chunks_start..chunks_start + chunk_record_len]);
        std::fs::write(&enc_path, &swapped).expect("write swapped");
        assert!(matches!(
            store.export(&pid).await,
            Err(ProfileError::Crypto(_))
        ));
    }
}
