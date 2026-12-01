//! One task per recorded session: reads the shell's events, stores the
//! asciicast in chunks, and writes `exec.transcript` and `exec.session.end`
//! audit rows. A failure here never reaches the shell; it shows as a gap.

use super::{cast::Encoder, db, text::Transcript, Session, Settings};
use async_trait::async_trait;
use fleetops_api::{
    recording::{RecEvent, RecordingHandle, SessionRecorder, SessionStart, CHANNEL},
    AppState,
};
use fleetops_core::{edition::Feature, now_unix, Result};
use fleetops_store::{NewAudit, Store};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

/// Buffered event bytes that trigger a flush before the timer does.
const FLUSH_BYTES: usize = 64 * 1024;

/// Records exec sessions while the license has [`Feature::SessionRecording`].
/// The license is checked once, when a session starts.
pub struct EeRecorder {
    flush: Duration,
}

impl EeRecorder {
    pub fn new(flush: Duration) -> Self {
        EeRecorder { flush }
    }
}

impl Default for EeRecorder {
    fn default() -> Self {
        Self::new(Duration::from_secs(1))
    }
}

#[async_trait]
impl SessionRecorder for EeRecorder {
    async fn start(&self, s: &AppState, start: SessionStart) -> Option<RecordingHandle> {
        if !s.entitlements.has(Feature::SessionRecording) {
            return None;
        }
        let settings = Settings::load(&s.store).await.unwrap_or_default();
        let id = match db::create(&s.store, &start).await {
            Ok(id) => id,
            Err(e) => {
                tracing::error!(error = %e, "could not start a session recording");
                return None;
            }
        };
        let session = db::get(&s.store, id).await.ok().flatten()?;
        let (h, rx, dropped) = RecordingHandle::new(CHANNEL);
        tokio::spawn(run(
            s.store.clone(),
            s.config.public_url.clone(),
            session,
            rx,
            dropped,
            settings,
            self.flush,
        ));
        Some(h)
    }
}

fn replay_url(public_url: Option<&str>, session: i64) -> Value {
    match public_url {
        Some(u) => json!(format!(
            "{}/admin/recordings/{session}",
            u.trim_end_matches('/')
        )),
        None => Value::Null,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    Complete,
    Gap,
    Capped,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Complete => "complete",
            Status::Gap => "gap",
            Status::Capped => "capped",
        }
    }
    /// Keeps the more telling of the two: capped over gap over complete.
    fn worsen(&mut self, to: Status) {
        *self = (*self).max(to);
    }
}

struct Writer {
    store: Store,
    session: Session,
    settings: Settings,
    started: Instant,
    dropped: Arc<AtomicU64>,
    seen_dropped: u64,
    // Recording.
    enc: Encoder,
    events: String,
    out_pending: u64,
    out_total: u64,
    chunk_seq: i64,
    rec_capped: bool,
    status: Status,
    // Transcript.
    text: Transcript,
    pieces: Vec<String>,
    text_pending: u64,
    text_total: u64,
    text_seq: i64,
    text_capped: bool,
    text_status: Status,
}

impl Writer {
    fn t(&self, at: Instant) -> f64 {
        at.saturating_duration_since(self.started).as_secs_f64()
    }

    fn push_event(&mut self, line: String) {
        if !self.events.is_empty() {
            self.events.push('\n');
        }
        self.events.push_str(&line);
    }

    fn check_dropped(&mut self, at: Instant) {
        let d = self.dropped.load(Ordering::SeqCst);
        if d > self.seen_dropped {
            self.seen_dropped = d;
            self.status.worsen(Status::Gap);
            self.text_status.worsen(Status::Gap);
            if !self.rec_capped {
                let m = self.enc.marker(self.t(at), "gap");
                self.push_event(m);
            }
        }
    }

    fn event(&mut self, at: Instant, ev: RecEvent) {
        self.check_dropped(at);
        match ev {
            RecEvent::Output(bytes) => {
                if !self.rec_capped {
                    let room = self.settings.max_bytes.saturating_sub(self.out_total);
                    let take = (bytes.len() as u64).min(room) as usize;
                    if let Some(line) = self.enc.output(self.t(at), &bytes[..take]) {
                        self.push_event(line);
                    }
                    self.out_total += take as u64;
                    self.out_pending += take as u64;
                    if self.out_total >= self.settings.max_bytes {
                        self.rec_capped = true;
                        self.status.worsen(Status::Capped);
                        let m = self.enc.marker(self.t(at), "capped");
                        self.push_event(m);
                    }
                }
                if !self.text_capped {
                    let pieces = self.text.feed(&bytes);
                    self.pieces.extend(pieces);
                }
            }
            RecEvent::Resize { cols, rows } => {
                if !self.rec_capped {
                    let r = self.enc.resize(self.t(at), cols, rows);
                    self.push_event(r);
                }
            }
            RecEvent::End { .. } => {}
        }
    }

    fn row<'a>(&'a self, action: &'a str, detail: Value) -> NewAudit<'a> {
        NewAudit {
            ts: now_unix(),
            user_id: self.session.user_id,
            environment_id: self.session.environment_id,
            action,
            target_type: Some(&self.session.target_type),
            target_id: Some(&self.session.target_id),
            result: "success",
            detail: Some(detail),
        }
    }

    /// Writes the waiting pieces as `exec.transcript` rows, in one
    /// transaction, so a busy session commits once per flush, not per row.
    async fn write_pieces(&mut self) {
        let mut details = Vec::new();
        let mut added = 0u64;
        for piece in std::mem::take(&mut self.pieces) {
            if self.text_capped {
                break;
            }
            let seq = self.text_seq + details.len() as i64;
            let len = piece.len() as u64;
            if self.text_total + added + len > self.settings.transcript_max_bytes {
                self.text_capped = true;
                self.text_status.worsen(Status::Capped);
                details.push(json!({ "session": self.session.id, "seq": seq, "capped": true }));
            } else {
                added += len;
                details.push(json!({ "session": self.session.id, "seq": seq, "text": piece }));
            }
        }
        if details.is_empty() {
            return;
        }
        let rows: Vec<NewAudit> = details
            .into_iter()
            .map(|d| self.row("exec.transcript", d))
            .collect();
        match self.store.insert_audit_batch(&rows).await {
            Ok(ids) => {
                self.text_seq += ids.len() as i64;
                self.text_total += added;
                self.text_pending += added;
            }
            Err(e) => {
                tracing::warn!(error = %e, session = self.session.id, "transcript rows lost");
                self.text_status.worsen(Status::Gap);
            }
        }
    }

    async fn flush(&mut self) {
        if !self.text_capped {
            while let Some(p) = self.text.flush() {
                self.pieces.push(p);
            }
        }
        self.write_pieces().await;
        let events = std::mem::take(&mut self.events);
        if events.is_empty() && self.out_pending == 0 && self.text_pending == 0 {
            return;
        }
        let r = db::append_chunk(
            &self.store,
            self.session.id,
            self.chunk_seq,
            &events,
            self.out_pending as i64,
            self.text_pending as i64,
        )
        .await;
        match r {
            Ok(()) => {
                if !events.is_empty() {
                    self.chunk_seq += 1;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, session = self.session.id, "recording chunk lost");
                self.status.worsen(Status::Gap);
            }
        }
        self.out_pending = 0;
        self.text_pending = 0;
    }

    async fn finish(mut self, exit_code: Option<i64>, public_url: Option<&str>) {
        self.check_dropped(Instant::now());
        if !self.text_capped {
            let rest = self.text.finish();
            self.pieces.extend(rest);
        }
        self.flush().await;
        let ended = now_unix();
        let (status, text_status) = (self.status.as_str(), self.text_status.as_str());
        if let Err(e) = db::finish(
            &self.store,
            self.session.id,
            ended,
            exit_code,
            status,
            text_status,
        )
        .await
        {
            tracing::error!(error = %e, session = self.session.id, "could not close a recording");
        }
        let s = db::get(&self.store, self.session.id)
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| self.session.clone());
        let detail = end_detail(&s, ended, exit_code, status, text_status, public_url);
        if let Err(e) = self
            .store
            .insert_audit(&self.row("exec.session.end", detail))
            .await
        {
            tracing::error!(error = %e, "failed to write audit log");
        }
    }
}

fn end_detail(
    s: &Session,
    ended: i64,
    exit_code: Option<i64>,
    status: &str,
    transcript_status: &str,
    public_url: Option<&str>,
) -> Value {
    json!({
        "session": s.id,
        "start_audit_id": s.audit_id,
        "duration_secs": (ended - s.started_at).max(0),
        "out_bytes": s.out_bytes,
        "text_bytes": s.text_bytes,
        "chunks": s.chunks,
        "status": status,
        "transcript_status": transcript_status,
        "exit_code": exit_code,
        "replay_url": replay_url(public_url, s.id),
    })
}

/// Runs one session's recording until the shell ends or goes away.
pub async fn run(
    store: Store,
    public_url: Option<String>,
    session: Session,
    mut rx: mpsc::Receiver<(Instant, RecEvent)>,
    dropped: Arc<AtomicU64>,
    settings: Settings,
    flush: Duration,
) {
    let mut w = Writer {
        store,
        session,
        settings,
        started: Instant::now(),
        dropped,
        seen_dropped: 0,
        enc: Encoder::new(),
        events: String::new(),
        out_pending: 0,
        out_total: 0,
        chunk_seq: 0,
        rec_capped: false,
        status: Status::Complete,
        text: Transcript::new(),
        pieces: Vec::new(),
        text_pending: 0,
        text_total: 0,
        text_seq: 0,
        text_capped: false,
        text_status: Status::Complete,
    };
    let mut tick = tokio::time::interval(flush);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let exit_code = loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some((_, RecEvent::End { exit_code })) => break exit_code,
                Some((at, ev)) => {
                    w.event(at, ev);
                    if w.events.len() >= FLUSH_BYTES {
                        w.flush().await;
                    }
                }
                // Every handle is gone: the client left.
                None => break None,
            },
            _ = tick.tick() => w.flush().await,
        }
    };
    w.finish(exit_code, public_url.as_deref()).await;
}

/// Closes sessions a stopped server left open, as `interrupted`.
pub async fn close_interrupted(store: &Store, public_url: Option<&str>) -> Result<u64> {
    let open = db::open_sessions(store).await?;
    let mut closed = 0;
    // One session that cannot be closed does not keep the rest open.
    for s in &open {
        let ended = now_unix();
        if let Err(e) = db::finish(store, s.id, ended, None, "interrupted", "interrupted").await {
            tracing::error!(error = %e, session = s.id, "could not close an interrupted recording");
            continue;
        }
        let detail = end_detail(s, ended, None, "interrupted", "interrupted", public_url);
        let row = NewAudit {
            ts: ended,
            user_id: s.user_id,
            environment_id: s.environment_id,
            action: "exec.session.end",
            target_type: Some(&s.target_type),
            target_id: Some(&s.target_id),
            result: "success",
            detail: Some(detail),
        };
        if let Err(e) = store.insert_audit(&row).await {
            tracing::error!(error = %e, session = s.id, "failed to write audit log");
        }
        closed += 1;
    }
    Ok(closed)
}
