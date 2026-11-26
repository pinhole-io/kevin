//! Encrypted persistent Chromium profile storage with single-session leasing (`ST-1..ST-3`).
//!
//! Each profile is encrypted at rest with a per-profile 256-bit ChaCha20-Poly1305 key derived
//! from the host master key. Plaintext staging volumes are wiped from disk on lease release.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use kevin_proto::{ProfileId, SessionId};
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Mutex;

const PROFILE_MAGIC: &[u8; 4] = b"KVP1";
const NONCE_LEN: usize = 12;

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
        if enc_path.is_file() {
            let ciphertext = tokio::fs::read(&enc_path).await?;
            let plaintext = self.decrypt_profile(profile_id, &ciphertext)?;
            tokio::fs::write(&staged_path, plaintext).await?;
        } else if let Some(template) = blank_template
            && template.is_file()
        {
            tokio::fs::copy(template, &staged_path).await?;
        } else {
            tokio::fs::write(&staged_path, Vec::<u8>::new()).await?;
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
        let status = tokio::process::Command::new("cp")
            .args(["--reflink=auto", "--sparse=always"])
            .arg(guest_disk)
            .arg(&staged)
            .status()
            .await?;
        if !status.success() {
            return Err(ProfileError::Io(io::Error::other(format!(
                "cp profile disk exited with {status}"
            ))));
        }
        Ok(())
    }

    /// Re-encrypts the staged profile volume back to disk, wipes the plaintext cache, and releases the lease.
    pub async fn release_lease(
        &self,
        profile_id: &ProfileId,
        session_id: &SessionId,
    ) -> Result<(), ProfileError> {
        let staged_path = self.staged_path(profile_id, session_id);
        if staged_path.is_file() {
            let plaintext = tokio::fs::read(&staged_path).await?;
            let ciphertext = self.encrypt_profile(profile_id, &plaintext)?;
            let enc_path = self.encrypted_path(profile_id);
            let tmp = enc_path.with_extension("enc.tmp");
            tokio::fs::write(&tmp, ciphertext).await?;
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
        let ciphertext = tokio::fs::read(&enc_path).await?;
        self.decrypt_profile(profile_id, &ciphertext)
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

    fn encrypt_profile(
        &self,
        profile_id: &ProfileId,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProfileError> {
        let key = self.derive_profile_key(profile_id);
        let cipher = ChaCha20Poly1305::new((&key).into());
        let mut nonce_bytes = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|e| ProfileError::Crypto(e.to_string()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|e| ProfileError::Crypto(e.to_string()))?;

        let mut out = Vec::with_capacity(PROFILE_MAGIC.len() + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(PROFILE_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn decrypt_profile(
        &self,
        profile_id: &ProfileId,
        blob: &[u8],
    ) -> Result<Vec<u8>, ProfileError> {
        if blob.len() < PROFILE_MAGIC.len() + NONCE_LEN || &blob[..4] != PROFILE_MAGIC {
            return Err(ProfileError::Crypto(
                "invalid encrypted profile header".to_owned(),
            ));
        }
        let nonce = Nonce::from_slice(&blob[4..4 + NONCE_LEN]);
        let key = self.derive_profile_key(profile_id);
        let cipher = ChaCha20Poly1305::new((&key).into());
        cipher
            .decrypt(nonce, &blob[4 + NONCE_LEN..])
            .map_err(|_| ProfileError::Crypto("profile authentication tag mismatch".to_owned()))
    }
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

        // Ciphertext on disk must not contain plaintext cookies.
        let enc_bytes = tokio::fs::read(tmp.path().join("profiles/acct-42.enc"))
            .await
            .expect("read enc");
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
}
