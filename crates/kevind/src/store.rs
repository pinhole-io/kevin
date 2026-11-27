//! SQLite WAL state store for crash-safe daemon reattach (`LC-8`).

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use kevin_proto::v1::SessionState;
use kevin_proto::{ImageTag, ProfileId, SessionId, SnapshotId, VmId};
use kevin_vmm::{SnapshotFiles, SnapshotType, VmHandle, VmState};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Persistent state error.
#[derive(Debug, Error)]
pub enum StoreError {
    /// SQLite failure.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// JSON (de)serialization failure for embedded blobs.
    #[error("state JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Poisoned mutex around the SQLite connection.
    #[error("state store lock poisoned")]
    LockPoisoned,
}

/// Durable row describing one active or recently terminated session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRow {
    /// Session identifier.
    pub session_id: SessionId,
    /// Underlying VM identifier.
    pub vm_id: VmId,
    /// Image tag.
    pub image: ImageTag,
    /// Kernel label.
    pub kernel: String,
    /// Session lifecycle state.
    pub state: i32,
    /// vCPU count.
    pub vcpus: u32,
    /// Guest RAM in MiB.
    pub memory_mib: u32,
    /// Display width.
    pub width: u32,
    /// Display height.
    pub height: u32,
    /// Optional leased profile.
    pub profile_id: Option<ProfileId>,
    /// Whether the session came from the warm pool.
    pub from_warm_pool: bool,
    /// Whether a human currently holds interactive control.
    pub human_in_control: bool,
    /// Serialized [`VmHandle`].
    pub vm_handle_json: String,
    /// Network namespace name (`kevin-...`).
    pub netns_name: String,
    /// Path to the vsock Unix socket.
    pub vsock_socket: PathBuf,
    /// Unix expiry timestamp (0 = no TTL).
    pub expires_unix: i64,
    /// Creation timestamp.
    pub created_unix: i64,
    /// Whether video recording was requested.
    pub record_video: bool,
    /// Whether post-action screenshots were requested.
    pub screenshot_per_action: bool,
    /// Redacted proxy host (credentials never stored).
    pub proxy_host: Option<String>,
    /// Proxy port.
    pub proxy_port: Option<u16>,
    /// Proxy scheme as proto enum integer.
    pub proxy_scheme: Option<i32>,
}

/// Durable snapshot catalog entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRow {
    /// Snapshot identifier.
    pub snapshot_id: SnapshotId,
    /// Source session (may already be terminated).
    pub source_session_id: SessionId,
    /// Image tag.
    pub image: ImageTag,
    /// Kernel label.
    pub kernel: String,
    /// vCPU count.
    pub vcpus: u32,
    /// Guest RAM in MiB.
    pub memory_mib: u32,
    /// Display width.
    pub width: u32,
    /// Display height.
    pub height: u32,
    /// Serialized [`SnapshotFiles`].
    pub files_json: String,
    /// Optional operator label.
    pub label: String,
    /// Creation timestamp.
    pub created_unix: i64,
}

/// SQLite-backed daemon state used for crash reattach and snapshot catalog lookups.
pub struct StateStore {
    conn: Mutex<Connection>,
}

impl StateStore {
    /// Opens or creates `<data_dir>/kevin.db` in WAL mode.
    pub fn open(data_dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(data_dir).map_err(|e| {
            StoreError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })?;
        let path = data_dir.join("kevin.db");
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                vm_id TEXT NOT NULL,
                image TEXT NOT NULL,
                kernel TEXT NOT NULL,
                state INTEGER NOT NULL,
                vcpus INTEGER NOT NULL,
                memory_mib INTEGER NOT NULL,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                profile_id TEXT,
                from_warm_pool INTEGER NOT NULL,
                human_in_control INTEGER NOT NULL,
                vm_handle_json TEXT NOT NULL,
                netns_name TEXT NOT NULL,
                vsock_socket TEXT NOT NULL,
                expires_unix INTEGER NOT NULL,
                created_unix INTEGER NOT NULL,
                record_video INTEGER NOT NULL,
                screenshot_per_action INTEGER NOT NULL,
                proxy_host TEXT,
                proxy_port INTEGER,
                proxy_scheme INTEGER
            );

            CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY,
                source_session_id TEXT NOT NULL,
                image TEXT NOT NULL,
                kernel TEXT NOT NULL,
                vcpus INTEGER NOT NULL,
                memory_mib INTEGER NOT NULL,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                files_json TEXT NOT NULL,
                label TEXT NOT NULL,
                created_unix INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS profile_leases (
                profile_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, StoreError> {
        self.conn.lock().map_err(|_| StoreError::LockPoisoned)
    }

    /// Upserts a session row.
    pub fn upsert_session(&self, row: &SessionRow) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO sessions (
                session_id, vm_id, image, kernel, state, vcpus, memory_mib, width, height,
                profile_id, from_warm_pool, human_in_control, vm_handle_json, netns_name,
                vsock_socket, expires_unix, created_unix, record_video, screenshot_per_action,
                proxy_host, proxy_port, proxy_scheme
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
            ON CONFLICT(session_id) DO UPDATE SET
                state=excluded.state,
                human_in_control=excluded.human_in_control,
                vm_handle_json=excluded.vm_handle_json,
                expires_unix=excluded.expires_unix,
                profile_id=excluded.profile_id",
            params![
                row.session_id.as_str(),
                row.vm_id.as_str(),
                row.image.as_str(),
                row.kernel,
                row.state,
                row.vcpus,
                row.memory_mib,
                row.width,
                row.height,
                row.profile_id.as_ref().map(ProfileId::as_str),
                i64::from(row.from_warm_pool),
                i64::from(row.human_in_control),
                row.vm_handle_json,
                row.netns_name,
                row.vsock_socket.display().to_string(),
                row.expires_unix,
                row.created_unix,
                i64::from(row.record_video),
                i64::from(row.screenshot_per_action),
                row.proxy_host,
                row.proxy_port.map(i64::from),
                row.proxy_scheme,
            ],
        )?;
        Ok(())
    }

    /// Loads one session by ID.
    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionRow>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT session_id, vm_id, image, kernel, state, vcpus, memory_mib, width, height,
                    profile_id, from_warm_pool, human_in_control, vm_handle_json, netns_name,
                    vsock_socket, expires_unix, created_unix, record_video, screenshot_per_action,
                    proxy_host, proxy_port, proxy_scheme
             FROM sessions WHERE session_id = ?1",
            params![session_id],
            map_session_row,
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Lists sessions, optionally including terminated ones.
    pub fn list_sessions(&self, include_terminated: bool) -> Result<Vec<SessionRow>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = if include_terminated {
            conn.prepare(
                "SELECT session_id, vm_id, image, kernel, state, vcpus, memory_mib, width, height,
                        profile_id, from_warm_pool, human_in_control, vm_handle_json, netns_name,
                        vsock_socket, expires_unix, created_unix, record_video, screenshot_per_action,
                        proxy_host, proxy_port, proxy_scheme
                 FROM sessions ORDER BY created_unix ASC",
            )?
        } else {
            conn.prepare(
                "SELECT session_id, vm_id, image, kernel, state, vcpus, memory_mib, width, height,
                        profile_id, from_warm_pool, human_in_control, vm_handle_json, netns_name,
                        vsock_socket, expires_unix, created_unix, record_video, screenshot_per_action,
                        proxy_host, proxy_port, proxy_scheme
                 FROM sessions WHERE state != ?1 ORDER BY created_unix ASC",
            )?
        };
        let terminated = SessionState::Terminated as i32;
        let rows = if include_terminated {
            stmt.query_map([], map_session_row)?
        } else {
            stmt.query_map(params![terminated], map_session_row)?
        };
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Marks a session terminated and clears its profile lease row.
    pub fn mark_terminated(&self, session_id: &str) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE sessions SET state = ?1 WHERE session_id = ?2",
            params![SessionState::Terminated as i32, session_id],
        )?;
        conn.execute(
            "DELETE FROM profile_leases WHERE session_id = ?1",
            params![session_id],
        )?;
        Ok(())
    }

    /// Updates human-in-control flag.
    pub fn set_human_in_control(&self, session_id: &str, value: bool) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE sessions SET human_in_control = ?1 WHERE session_id = ?2",
            params![i64::from(value), session_id],
        )?;
        Ok(())
    }

    /// Updates session lifecycle state.
    pub fn set_state(&self, session_id: &str, state: SessionState) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE sessions SET state = ?1 WHERE session_id = ?2",
            params![state as i32, session_id],
        )?;
        Ok(())
    }

    /// Inserts a snapshot catalog entry.
    pub fn insert_snapshot(&self, row: &SnapshotRow) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO snapshots (
                snapshot_id, source_session_id, image, kernel, vcpus, memory_mib, width, height,
                files_json, label, created_unix
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                row.snapshot_id.as_str(),
                row.source_session_id.as_str(),
                row.image.as_str(),
                row.kernel,
                row.vcpus,
                row.memory_mib,
                row.width,
                row.height,
                row.files_json,
                row.label,
                row.created_unix,
            ],
        )?;
        Ok(())
    }

    /// Loads a snapshot by ID.
    pub fn get_snapshot(&self, snapshot_id: &str) -> Result<Option<SnapshotRow>, StoreError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT snapshot_id, source_session_id, image, kernel, vcpus, memory_mib, width, height,
                    files_json, label, created_unix
             FROM snapshots WHERE snapshot_id = ?1",
            params![snapshot_id],
            |r| {
                Ok(SnapshotRow {
                    snapshot_id: SnapshotId::parse(r.get::<_, String>(0)?)
                        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                    source_session_id: SessionId::parse(r.get::<_, String>(1)?)
                        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                    image: ImageTag::parse(r.get::<_, String>(2)?)
                        .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                    kernel: r.get(3)?,
                    vcpus: r.get::<_, i64>(4)? as u32,
                    memory_mib: r.get::<_, i64>(5)? as u32,
                    width: r.get::<_, i64>(6)? as u32,
                    height: r.get::<_, i64>(7)? as u32,
                    files_json: r.get(8)?,
                    label: r.get(9)?,
                    created_unix: r.get(10)?,
                })
            },
        )
        .optional()
        .map_err(StoreError::from)
    }

    /// Replaces the profile lease map (used on startup restore).
    pub fn list_profile_leases(&self) -> Result<Vec<(ProfileId, SessionId)>, StoreError> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT profile_id, session_id FROM profile_leases")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                ProfileId::parse(r.get::<_, String>(0)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
                SessionId::parse(r.get::<_, String>(1)?)
                    .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Records an exclusive profile lease.
    pub fn set_profile_lease(
        &self,
        profile_id: &ProfileId,
        session_id: &SessionId,
    ) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO profile_leases (profile_id, session_id) VALUES (?1, ?2)
             ON CONFLICT(profile_id) DO UPDATE SET session_id = excluded.session_id",
            params![profile_id.as_str(), session_id.as_str()],
        )?;
        Ok(())
    }

    /// Clears a profile lease.
    pub fn clear_profile_lease(&self, profile_id: &ProfileId) -> Result<(), StoreError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM profile_leases WHERE profile_id = ?1",
            params![profile_id.as_str()],
        )?;
        Ok(())
    }
}

fn map_session_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    Ok(SessionRow {
        session_id: SessionId::parse(r.get::<_, String>(0)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        vm_id: VmId::parse(r.get::<_, String>(1)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        image: ImageTag::parse(r.get::<_, String>(2)?)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        kernel: r.get(3)?,
        state: r.get(4)?,
        vcpus: r.get::<_, i64>(5)? as u32,
        memory_mib: r.get::<_, i64>(6)? as u32,
        width: r.get::<_, i64>(7)? as u32,
        height: r.get::<_, i64>(8)? as u32,
        profile_id: r
            .get::<_, Option<String>>(9)?
            .map(ProfileId::parse)
            .transpose()
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?,
        from_warm_pool: r.get::<_, i64>(10)? != 0,
        human_in_control: r.get::<_, i64>(11)? != 0,
        vm_handle_json: r.get(12)?,
        netns_name: r.get(13)?,
        vsock_socket: PathBuf::from(r.get::<_, String>(14)?),
        expires_unix: r.get(15)?,
        created_unix: r.get(16)?,
        record_video: r.get::<_, i64>(17)? != 0,
        screenshot_per_action: r.get::<_, i64>(18)? != 0,
        proxy_host: r.get(19)?,
        proxy_port: r.get::<_, Option<i64>>(20)?.map(|p| p as u16),
        proxy_scheme: r.get(21)?,
    })
}

/// Serializes a [`VmHandle`] for SQLite persistence.
pub fn encode_vm_handle(handle: &VmHandle) -> Result<String, StoreError> {
    Ok(serde_json::to_string(handle)?)
}

/// Deserializes a [`VmHandle`] from SQLite.
pub fn decode_vm_handle(json: &str) -> Result<VmHandle, StoreError> {
    Ok(serde_json::from_str(json)?)
}

/// Serializes [`SnapshotFiles`].
pub fn encode_snapshot_files(files: &SnapshotFiles) -> Result<String, StoreError> {
    Ok(serde_json::to_string(files)?)
}

/// Deserializes [`SnapshotFiles`].
pub fn decode_snapshot_files(json: &str) -> Result<SnapshotFiles, StoreError> {
    Ok(serde_json::from_str(json)?)
}

/// Maps [`VmState`] into the protobuf [`SessionState`] for non-terminated sessions.
#[must_use]
pub fn session_state_from_vm(state: VmState) -> SessionState {
    match state {
        VmState::Running => SessionState::Running,
        VmState::Paused => SessionState::Paused,
        VmState::Stopped => SessionState::Terminated,
    }
}

/// Current Unix timestamp in seconds.
#[must_use]
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Helper for snapshot type labels in logs.
#[must_use]
pub fn snapshot_type_label(kind: SnapshotType) -> &'static str {
    match kind {
        SnapshotType::Full => "full",
        SnapshotType::Diff => "diff",
    }
}

#[cfg(test)]
mod tests {
    use kevin_proto::Resolution;
    use kevin_vmm::VmHandle;

    use super::*;

    #[test]
    fn session_round_trip_and_lease_persistence() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = StateStore::open(tmp.path()).expect("open");
        let sid = SessionId::generate();
        let vid = VmId::generate();
        let handle = VmHandle {
            vm_id: vid.clone(),
            pid: 42,
            chroot_root: tmp.path().join("chroot"),
            api_socket: tmp.path().join("api.sock"),
            vsock_socket: tmp.path().join("vsock.sock"),
            snapshotted_vsock_path: None,
            has_network: false,
            state: VmState::Running,
        };
        let row = SessionRow {
            session_id: sid.clone(),
            vm_id: vid,
            image: ImageTag::parse("debian-xfce-chromium:2026.12").expect("tag"),
            kernel: "6.1.102".to_owned(),
            state: SessionState::Running as i32,
            vcpus: 2,
            memory_mib: 2048,
            width: Resolution::WXGA.width,
            height: Resolution::WXGA.height,
            profile_id: Some(ProfileId::parse("acct-42").expect("pid")),
            from_warm_pool: true,
            human_in_control: false,
            vm_handle_json: encode_vm_handle(&handle).expect("enc"),
            netns_name: "kevin-test".to_owned(),
            vsock_socket: handle.vsock_socket.clone(),
            expires_unix: unix_now() + 3600,
            created_unix: unix_now(),
            record_video: true,
            screenshot_per_action: true,
            proxy_host: Some("proxy.internal".to_owned()),
            proxy_port: Some(1080),
            proxy_scheme: Some(2),
        };
        store.upsert_session(&row).expect("upsert");
        store
            .set_profile_lease(row.profile_id.as_ref().expect("pid"), &sid)
            .expect("lease");

        let loaded = store.get_session(sid.as_str()).expect("get").expect("row");
        assert_eq!(loaded.vcpus, 2);
        assert!(loaded.from_warm_pool);
        assert_eq!(
            store.list_profile_leases().expect("leases")[0].0.as_str(),
            "acct-42"
        );

        store.mark_terminated(sid.as_str()).expect("term");
        assert!(store.list_profile_leases().expect("leases").is_empty());
        assert_eq!(store.list_sessions(false).expect("list").len(), 0);
        assert_eq!(store.list_sessions(true).expect("list all").len(), 1);
    }
}
