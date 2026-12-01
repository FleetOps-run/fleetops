//! Plain text of a session for the SIEM: escape sequences removed, carriage
//! returns and backspaces applied, cut into pieces small enough for any
//! sink (syslog's 8 KB entry cap, after JSON wrapping).

/// The most bytes of text in one `exec.transcript` row, measured as JSON
/// escapes it, so a row stays under syslog's 8 KB with its envelope.
pub const PIECE: usize = 6_144;

/// A control string (OSC, DCS, ...) longer than this is not one: give up
/// on it so the text after it is not lost.
const STR_MAX: usize = 4_096;

/// Bytes `c` takes inside a JSON string.
fn cost(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// Turns a byte stream into UTF-8 text across calls: an incomplete
/// sequence at the end waits for the next call; invalid bytes become
/// `replacement`, or are dropped when it is `None`.
#[derive(Default)]
pub(crate) struct Utf8Carry {
    carry: Vec<u8>,
}

impl Utf8Carry {
    pub(crate) fn decode(&mut self, bytes: &[u8], replacement: Option<char>) -> String {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(bytes);
        let mut out = String::with_capacity(buf.len());
        let mut rest = &buf[..];
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    out.push_str(s);
                    break;
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    out.push_str(std::str::from_utf8(good).expect("valid prefix"));
                    match e.error_len() {
                        None => {
                            self.carry = bad.to_vec();
                            break;
                        }
                        Some(n) => {
                            out.extend(replacement);
                            rest = &bad[n..];
                        }
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Normal,
    /// After ESC.
    Esc,
    /// After ESC followed by an intermediate byte (0x20-0x2F).
    EscInter,
    /// ESC [ ... until a final byte (0x40-0x7E).
    Csi,
    /// OSC, DCS, SOS, PM or APC: until BEL or ESC \\ (any other ESC ends
    /// it too and starts a new sequence, as terminals do).
    Str,
    /// ESC inside a string.
    StrEsc,
}

pub struct Transcript {
    utf8: Utf8Carry,
    state: State,
    /// The current line and the cursor in it, in chars.
    line: Vec<char>,
    col: usize,
    /// Escaped size of `line` (see [`cost`]).
    line_bytes: usize,
    /// Finished lines not yet handed out, and their escaped size.
    pending: String,
    pending_cost: usize,
    /// Chars inside the current control string.
    str_len: usize,
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub fn new() -> Self {
        Transcript {
            utf8: Utf8Carry::default(),
            state: State::Normal,
            line: Vec::new(),
            col: 0,
            line_bytes: 0,
            pending: String::new(),
            pending_cost: 0,
            str_len: 0,
        }
    }

    /// Feeds output; returns the pieces that are now full.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        let text = self.utf8.decode(bytes, None);
        for c in text.chars() {
            self.char(c);
        }
        let mut out = Vec::new();
        while self.pending_cost >= PIECE {
            out.push(self.cut());
        }
        out
    }

    /// Finished lines not handed out yet, if any (at most [`PIECE`] bytes;
    /// call again while it returns `Some`).
    pub fn flush(&mut self) -> Option<String> {
        if self.pending.is_empty() {
            None
        } else {
            Some(self.cut())
        }
    }

    /// The session ended: everything left, including an unfinished line.
    pub fn finish(&mut self) -> Vec<String> {
        self.end_line(false);
        std::iter::from_fn(|| self.flush()).collect()
    }

    fn cut(&mut self) -> String {
        if self.pending_cost <= PIECE {
            self.pending_cost = 0;
            return std::mem::take(&mut self.pending);
        }
        // The longest prefix within PIECE escaped bytes, ending at a line
        // end when there is one.
        let mut at = 0;
        let mut used = 0;
        for (i, c) in self.pending.char_indices() {
            if used + cost(c) > PIECE {
                break;
            }
            used += cost(c);
            at = i + c.len_utf8();
        }
        if let Some(nl) = self.pending[..at].rfind('\n') {
            at = nl + 1;
        }
        let rest = self.pending.split_off(at);
        self.pending_cost = rest.chars().map(cost).sum();
        std::mem::replace(&mut self.pending, rest)
    }

    fn end_line(&mut self, newline: bool) {
        self.pending.extend(self.line.drain(..));
        self.pending_cost += self.line_bytes;
        if newline {
            self.pending.push('\n');
            self.pending_cost += cost('\n');
        }
        self.col = 0;
        self.line_bytes = 0;
    }

    fn put(&mut self, c: char) {
        if self.col < self.line.len() {
            self.line_bytes -= cost(self.line[self.col]);
            self.line[self.col] = c;
        } else {
            self.line.push(c);
        }
        self.line_bytes += cost(c);
        self.col += 1;
        // A line with no end in sight goes out as it is.
        if self.line_bytes >= PIECE {
            self.end_line(false);
        }
    }

    fn char(&mut self, c: char) {
        // CAN and SUB cancel any sequence.
        if matches!(c, '\x18' | '\x1a') {
            self.state = State::Normal;
            return;
        }
        // ESC in a string ends it; anything but `\\` then starts a new one.
        if self.state == State::StrEsc && c != '\\' {
            self.state = State::Esc;
        }
        self.state = match (self.state, c) {
            (State::Normal, '\x1b') => State::Esc,
            (State::Normal, '\n') => {
                self.end_line(true);
                State::Normal
            }
            (State::Normal, '\r') => {
                self.col = 0;
                State::Normal
            }
            (State::Normal, '\x08') => {
                if self.col > 0 {
                    self.col -= 1;
                    let gone = self.line.remove(self.col);
                    self.line_bytes -= cost(gone);
                }
                State::Normal
            }
            (State::Normal, '\t') => {
                self.put('\t');
                State::Normal
            }
            (State::Normal, c) if c.is_control() => State::Normal,
            (State::Normal, c) => {
                self.put(c);
                State::Normal
            }
            (State::Esc, '[') => State::Csi,
            (State::Esc, ']' | 'P' | 'X' | '^' | '_') => {
                self.str_len = 0;
                State::Str
            }
            (State::Esc, '\x20'..='\x2f') => State::EscInter,
            (State::Esc | State::EscInter, _) => State::Normal,
            (State::Csi, '\x40'..='\x7e') => State::Normal,
            (State::Csi, _) => State::Csi,
            (State::Str, '\x07') => State::Normal,
            (State::Str, '\x1b') => State::StrEsc,
            (State::Str, _) => {
                self.str_len += 1;
                if self.str_len > STR_MAX {
                    State::Normal
                } else {
                    State::Str
                }
            }
            (State::StrEsc, _) => State::Normal,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(t: &mut Transcript, parts: &[&[u8]]) -> String {
        let mut out = String::new();
        for p in parts {
            out.extend(t.feed(p));
        }
        out.extend(t.flush());
        out.extend(t.finish());
        out
    }

    #[test]
    fn split_utf8_across_feeds() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[&[0xC3], &[0xA9, b'\n']]), "é\n");
    }

    #[test]
    fn invalid_utf8_is_dropped_from_text() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"a\xffb\n"]), "ab\n");
    }

    #[test]
    fn csi_split_across_feeds_is_stripped() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"\x1b[3", b"1mred\x1b[0m\n"]), "red\n");
    }

    #[test]
    fn osc_title_stripped() {
        let mut t = Transcript::new();
        assert_eq!(
            all(
                &mut t,
                &[b"\x1b]0;user@host\x07$ ls\n", b"\x1b]2;t\x1b\\ok\n"]
            ),
            "$ ls\nok\n"
        );
    }

    #[test]
    fn carriage_return_overwrites() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"50%\r100%\r\n"]), "100%\n");
    }

    #[test]
    fn backspace_deletes() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"lss\x08 \x08\n"]), "ls\n");
    }

    #[test]
    fn other_controls_dropped_tab_kept() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"a\x07\tb\x00\n"]), "a\tb\n");
    }

    #[test]
    fn partial_line_comes_out_on_finish_only() {
        let mut t = Transcript::new();
        assert!(t.feed(b"$ ").is_empty());
        assert_eq!(t.flush(), None);
        assert_eq!(t.finish(), vec!["$ ".to_string()]);
    }

    #[test]
    fn pieces_never_exceed_6144_and_rejoin_to_input() {
        let mut input = String::new();
        for i in 0..3000 {
            input.push_str(&format!("line {i} ünïcødé {}\n", "x".repeat(i % 50)));
        }
        input.push_str(&"y".repeat(20_000)); // one long line, no newline
        let mut t = Transcript::new();
        let mut pieces = Vec::new();
        for chunk in input.as_bytes().chunks(777) {
            pieces.extend(t.feed(chunk));
        }
        pieces.extend(t.flush());
        pieces.extend(t.finish());
        assert!(
            pieces.iter().all(|p| p.len() <= PIECE),
            "a piece over {PIECE}"
        );
        assert_eq!(pieces.concat(), input);
    }

    #[test]
    fn unterminated_dcs_ends_at_the_next_escape() {
        let mut t = Transcript::new();
        assert_eq!(
            all(&mut t, &[b"\x1bP", b"\x1b[0mrm -rf /tmp/x\n"]),
            "rm -rf /tmp/x\n"
        );
    }

    #[test]
    fn can_aborts_a_string() {
        let mut t = Transcript::new();
        assert_eq!(all(&mut t, &[b"\x1b]0;title\x18after\n"]), "after\n");
    }

    #[test]
    fn a_runaway_string_gives_up() {
        let mut t = Transcript::new();
        let mut junk = b"\x1b]".to_vec();
        junk.extend(std::iter::repeat_n(b'j', 5_000));
        let text = all(&mut t, &[&junk, b"\nvisible\n"]);
        assert!(text.ends_with("visible\n"), "{text:?}");
    }

    #[test]
    fn pieces_fit_after_json_escaping() {
        let mut t = Transcript::new();
        let line = format!("{}\n", r#"{"k":"C:\\dir\\"}"#.repeat(40));
        let mut pieces = Vec::new();
        for _ in 0..50 {
            pieces.extend(t.feed(line.as_bytes()));
        }
        pieces.extend(t.finish());
        assert!(pieces.len() > 1);
        for p in &pieces {
            let escaped = serde_json::to_string(p).unwrap().len();
            assert!(escaped <= PIECE + 2, "{escaped} escaped bytes");
        }
        assert_eq!(pieces.concat(), line.repeat(50));
    }
}
