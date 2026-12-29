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
