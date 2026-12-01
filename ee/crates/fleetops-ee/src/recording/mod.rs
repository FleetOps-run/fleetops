//! Terminal session recording (session recording spec, Enterprise).

pub mod cast;
pub mod db;
pub mod routes;
pub mod text;
pub mod writer;

pub use writer::EeRecorder;

use fleetops_core::Result;
use fleetops_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

pub const MAX_BYTES_KEY: &str = "recording.max_bytes";
pub const TRANSCRIPT_MAX_BYTES_KEY: &str = "recording.transcript_max_bytes";
pub const DEFAULT_MAX_BYTES: u64 = 52_428_800;
pub const DEFAULT_TRANSCRIPT_MAX_BYTES: u64 = 209_715_200;

/// A recorded session, one field per `ee_exec_sessions` column.
#[derive(Debug, Clone, PartialEq)]
pub struct Session {
    pub id: i64,
    pub audit_id: i64,
    pub user_id: Option<i64>,
    pub environment_id: Option<i64>,
    pub target_type: String,
    pub target_id: String,
    pub container: Option<String>,
    pub command: Vec<String>,
    pub cols: i64,
    pub rows: i64,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub exit_code: Option<i64>,
    pub out_bytes: i64,
    pub text_bytes: i64,
    pub chunks: i64,
    pub status: Option<String>,
    pub transcript_status: Option<String>,
}

/// Per-session size caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[schema(as = RecordingSettings)]
pub struct Settings {
    /// Output bytes kept for replay.
    pub max_bytes: u64,
    /// Transcript text bytes sent to the audit log.
    pub transcript_max_bytes: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            max_bytes: DEFAULT_MAX_BYTES,
            transcript_max_bytes: DEFAULT_TRANSCRIPT_MAX_BYTES,
        }
    }
}

impl Settings {
    pub async fn load(store: &Store) -> Result<Settings> {
        let get = |v: Option<serde_json::Value>, d: u64| {
            v.and_then(|v| v.as_u64()).filter(|n| *n > 0).unwrap_or(d)
        };
        Ok(Settings {
            max_bytes: get(store.get_setting(MAX_BYTES_KEY).await?, DEFAULT_MAX_BYTES),
            transcript_max_bytes: get(
                store.get_setting(TRANSCRIPT_MAX_BYTES_KEY).await?,
                DEFAULT_TRANSCRIPT_MAX_BYTES,
            ),
        })
    }

    pub async fn save(&self, store: &Store) -> Result<()> {
        store
            .set_setting(MAX_BYTES_KEY, &json!(self.max_bytes))
            .await?;
        store
            .set_setting(TRANSCRIPT_MAX_BYTES_KEY, &json!(self.transcript_max_bytes))
            .await
    }
}
