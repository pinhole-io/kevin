use super::*;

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

    pub(super) fn encrypted_path(&self, profile_id: &ProfileId) -> PathBuf {
        self.root_dir.join(format!("{}.enc", profile_id.as_str()))
    }

    pub(super) fn staged_path(&self, profile_id: &ProfileId, session_id: &SessionId) -> PathBuf {
        self.cache_dir.join(format!(
            "{}_{}.ext4",
            profile_id.as_str(),
            session_id.as_str()
        ))
    }

    pub(super) fn derive_profile_key(&self, profile_id: &ProfileId) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"kevin-profile-key-v1:");
        hasher.update(self.master_key.expose_secret());
        hasher.update(profile_id.as_str().as_bytes());
        hasher.finalize().into()
    }
}

pub(super) fn decrypt_kvp1_blob(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, ProfileError> {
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

pub(super) fn decrypt_file_to_sparse(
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

pub(super) fn decrypt_file_to_vec(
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

pub(super) fn load_or_create_master_key(
    key_path: &Path,
) -> Result<SecretBox<[u8; 32]>, ProfileError> {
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

pub(super) async fn wipe_and_remove(path: &Path) {
    if let Ok(meta) = tokio::fs::metadata(path).await {
        let len = meta.len().min(64 * 1024 * 1024) as usize;
        if len > 0 {
            let _ = tokio::fs::write(path, vec![0_u8; len]).await;
        }
    }
    let _ = tokio::fs::remove_file(path).await;
}
