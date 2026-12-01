//! Terminal session recording (Enterprise). Community only defines the
//! hook: an exec asks [`SessionRecorder::start`] for a [`RecordingHandle`]
//! and copies its output and resizes into it. The handle never blocks the
//! shell; when its channel is full the bytes are counted as dropped.

use crate::AppState;
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::sync::mpsc;

/// Events one session's channel holds before output counts as dropped.
pub const CHANNEL: usize = 1024;

/// How long the end of a session waits for room in a full channel.
const END_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a recording knows about its session when it starts.
#[derive(Debug, Clone)]
pub struct SessionStart {
    /// The `container.exec` or `k8s.exec` audit row.
    pub audit_id: i64,
    pub user_id: i64,
    pub environment_id: i64,
    /// `container` or `k8s`, as on the start audit row.
    pub target_type: &'static str,
    pub target_id: String,
    pub container: Option<String>,
    pub command: Vec<String>,
    pub cols: u16,
    pub rows: u16,
    pub started_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecEvent {
    Output(Bytes),
    Resize {
        cols: u16,
        rows: u16,
    },
    /// The process exited. A channel that closes without it means the
    /// client went away.
    End {
        exit_code: Option<i64>,
    },
}

/// The shell's side of a recording. Cheap to clone; never blocks.
#[derive(Clone)]
pub struct RecordingHandle {
    tx: mpsc::Sender<(Instant, RecEvent)>,
    dropped: Arc<AtomicU64>,
}

impl RecordingHandle {
    /// A handle, the receiver the recorder reads, and the dropped-bytes
    /// counter both share.
    pub fn new(capacity: usize) -> (Self, mpsc::Receiver<(Instant, RecEvent)>, Arc<AtomicU64>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        (
            RecordingHandle {
                tx,
                dropped: dropped.clone(),
            },
            rx,
            dropped,
        )
    }

    fn send(&self, ev: RecEvent, bytes: u64) {
        if self.tx.try_send((Instant::now(), ev)).is_err() {
            // Full or closed: count it so the recording shows a gap.
            self.dropped.fetch_add(bytes.max(1), Ordering::SeqCst);
        }
    }

    pub fn output(&self, b: &[u8]) {
        self.send(RecEvent::Output(Bytes::copy_from_slice(b)), b.len() as u64);
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        self.send(RecEvent::Resize { cols, rows }, 0);
    }

    /// The process exited. The shell is done, so unlike output this may wait
    /// for room (in the background, briefly): a busy recorder still learns
    /// the exit code, and nothing is counted as lost.
    pub fn end(&self, exit_code: Option<i64>) {
        let ev = (Instant::now(), RecEvent::End { exit_code });
        if let Err(mpsc::error::TrySendError::Full(ev)) = self.tx.try_send(ev) {
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(END_WAIT, tx.send(ev)).await;
            });
        }
    }
}

#[async_trait]
pub trait SessionRecorder: Send + Sync {
    /// A handle when this session is recorded, `None` when it is not.
    async fn start(&self, s: &AppState, start: SessionStart) -> Option<RecordingHandle>;
}

/// Community: nothing is recorded.
pub struct NoRecorder;

#[async_trait]
impl SessionRecorder for NoRecorder {
    async fn start(&self, _: &AppState, _: SessionStart) -> Option<RecordingHandle> {
        None
    }
}
