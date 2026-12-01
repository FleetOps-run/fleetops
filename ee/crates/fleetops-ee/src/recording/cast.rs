//! asciicast v2 (<https://docs.asciinema.org/manual/asciicast/v2/>): what a
//! recording is stored and downloaded as.

use super::{text::Utf8Carry, Session};
use serde_json::json;

fn line(t: f64, kind: &str, data: &str) -> String {
    let t = (t * 1e6).round() / 1e6;
    json!([t, kind, data]).to_string()
}

/// The file's first line.
pub fn header(s: &Session) -> String {
    json!({
        "version": 2,
        "width": s.cols,
        "height": s.rows,
        "timestamp": s.started_at,
        "title": s.target_id,
        "idle_time_limit": 2,
    })
    .to_string()
}

/// Event lines for one session.
#[derive(Default)]
pub struct Encoder {
    utf8: Utf8Carry,
}

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// An `o` event; `None` while the bytes so far are only part of a
    /// character.
    pub fn output(&mut self, t: f64, bytes: &[u8]) -> Option<String> {
        let s = self.utf8.decode(bytes, Some('\u{FFFD}'));
        (!s.is_empty()).then(|| line(t, "o", &s))
    }

    pub fn resize(&mut self, t: f64, cols: u16, rows: u16) -> String {
        line(t, "r", &format!("{cols}x{rows}"))
    }

    pub fn marker(&mut self, t: f64, label: &str) -> String {
        line(t, "m", label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(line: &str) -> (f64, String, String) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        (
            v[0].as_f64().unwrap(),
            v[1].as_str().unwrap().to_string(),
            v[2].as_str().unwrap().to_string(),
        )
    }

    #[test]
    fn split_utf8_across_outputs() {
        let mut e = Encoder::new();
        assert_eq!(e.output(0.1, &[0xC3]), None);
        let (t, k, d) = decode(&e.output(0.2, &[0xA9]).unwrap());
        assert_eq!((t, k.as_str(), d.as_str()), (0.2, "o", "é"));
    }

    #[test]
    fn invalid_utf8_becomes_replacement() {
        let mut e = Encoder::new();
        let (_, _, d) = decode(&e.output(0.0, b"a\xffb").unwrap());
        assert_eq!(d, "a\u{FFFD}b");
    }

    #[test]
    fn escapes_are_kept_for_replay() {
        let mut e = Encoder::new();
        let (_, _, d) = decode(&e.output(1.5, b"\x1b[31mred").unwrap());
        assert_eq!(d, "\u{1b}[31mred");
    }

    #[test]
    fn resize_and_marker_lines() {
        let mut e = Encoder::new();
        assert_eq!(
            decode(&e.resize(2.0, 120, 40)),
            (2.0, "r".into(), "120x40".into())
        );
        assert_eq!(
            decode(&e.marker(3.0, "capped")),
            (3.0, "m".into(), "capped".into())
        );
    }

    #[test]
    fn header_has_idle_limit_2() {
        let s = super::super::Session {
            id: 1,
            audit_id: 9,
            user_id: Some(1),
            environment_id: Some(1),
            target_type: "container".into(),
            target_id: "web".into(),
            container: None,
            command: vec!["sh".into()],
            cols: 80,
            rows: 24,
            started_at: 1_795_800_000,
            ended_at: None,
            exit_code: None,
            out_bytes: 0,
            text_bytes: 0,
            chunks: 0,
            status: None,
            transcript_status: None,
        };
        let h: serde_json::Value = serde_json::from_str(&header(&s)).unwrap();
        assert_eq!(
            h,
            serde_json::json!({"version": 2, "width": 80, "height": 24,
                "timestamp": 1_795_800_000i64, "title": "web", "idle_time_limit": 2})
        );
    }
}
