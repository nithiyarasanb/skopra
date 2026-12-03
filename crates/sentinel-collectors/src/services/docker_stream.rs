use std::collections::VecDeque;

use sentinel_core::{mask_secrets, DockerLogLine};

const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// Stateful stream decoder supporting Docker's 8-byte multiplexed header AND raw TTY streams.
#[derive(Debug)]
pub struct DockerStreamDecoder {
    tty: bool,
    redact: bool,
    raw_buf: Vec<u8>,
    stdout_line_buf: Vec<u8>,
    stderr_line_buf: Vec<u8>,
    pending_lines: VecDeque<DockerLogLine>,
}

impl DockerStreamDecoder {
    pub fn new(tty: bool, redact: bool) -> Self {
        Self {
            tty,
            redact,
            raw_buf: Vec::new(),
            stdout_line_buf: Vec::new(),
            stderr_line_buf: Vec::new(),
            pending_lines: VecDeque::new(),
        }
    }

    /// Feeds an arbitrary chunk from Docker `/logs?follow=1` and emits any completed log lines.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<DockerLogLine> {
        if chunk.is_empty() {
            return Vec::new();
        }
        if self.tty {
            self.push_text_bytes("stdout", chunk);
        } else {
            self.raw_buf.extend_from_slice(chunk);
            self.decode_multiplexed_frames();
        }
        self.pending_lines.drain(..).collect()
    }

    /// Flushes any trailing incomplete line when a log stream ends cleanly.
    pub fn finish(&mut self) -> Vec<DockerLogLine> {
        if !self.tty && !self.raw_buf.is_empty() {
            // Fallback in case stream ended mid-partial non-multiplexed message
            let leftover = std::mem::take(&mut self.raw_buf);
            self.stdout_line_buf.extend_from_slice(&leftover);
        }
        let mut out: Vec<DockerLogLine> = self.pending_lines.drain(..).collect();
        if !self.stdout_line_buf.is_empty() {
            let bytes = std::mem::take(&mut self.stdout_line_buf);
            out.push(build_log_line("stdout", &bytes, self.redact));
        }
        if !self.stderr_line_buf.is_empty() {
            let bytes = std::mem::take(&mut self.stderr_line_buf);
            out.push(build_log_line("stderr", &bytes, self.redact));
        }
        out
    }

    fn decode_multiplexed_frames(&mut self) {
        let mut offset = 0usize;
        while self.raw_buf.len().saturating_sub(offset) >= 8 {
            let header = &self.raw_buf[offset..offset + 8];
            let stream_tag = header[0];
            let payload_len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
            if self.raw_buf.len().saturating_sub(offset + 8) < payload_len {
                break;
            }
            let stream_name = match stream_tag {
                2 => "stderr",
                _ => "stdout",
            };
            let payload_start = offset + 8;
            let payload_end = payload_start + payload_len;
            let payload = self.raw_buf[payload_start..payload_end].to_vec();
            self.push_text_bytes(stream_name, &payload);
            offset = payload_end;
        }
        if offset > 0 {
            self.raw_buf.drain(..offset);
        }
    }

    fn push_text_bytes(&mut self, stream: &str, bytes: &[u8]) {
        let redact = self.redact;
        let line_buf = if stream == "stderr" {
            &mut self.stderr_line_buf
        } else {
            &mut self.stdout_line_buf
        };

        let mut start = 0usize;
        let cap = MAX_LOG_LINE_BYTES + 1;
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'\n' {
                let slice = &bytes[start..idx];
                if line_buf.len() < cap {
                    let take = (cap - line_buf.len()).min(slice.len());
                    line_buf.extend_from_slice(&slice[..take]);
                }
                let assembled = std::mem::take(line_buf);
                self.pending_lines
                    .push_back(build_log_line(stream, &assembled, redact));
                start = idx + 1;
            }
        }
        if start < bytes.len() {
            let rem = &bytes[start..];
            if line_buf.len() < cap {
                let take = (cap - line_buf.len()).min(rem.len());
                line_buf.extend_from_slice(&rem[..take]);
            }
        }
    }
}

fn build_log_line(stream: &str, raw_bytes: &[u8], redact: bool) -> DockerLogLine {
    let truncated = raw_bytes.len() > MAX_LOG_LINE_BYTES;
    let capped = if truncated {
        &raw_bytes[..MAX_LOG_LINE_BYTES]
    } else {
        raw_bytes
    };
    let decoded = String::from_utf8_lossy(capped);
    let trimmed = decoded.trim_end_matches('\r');
    let (ts, rest) = split_rfc3339_timestamp(trimmed);
    let masked = if redact {
        mask_secrets(rest).into_owned()
    } else {
        rest.to_string()
    };
    let level = classify_log_level(&masked, stream).to_string();
    let final_text = if truncated {
        format!("{masked} ... [truncated >16 KiB]")
    } else {
        masked
    };

    DockerLogLine {
        stream: stream.to_string(),
        timestamp: ts,
        text: final_text,
        level,
        truncated,
    }
}

fn split_rfc3339_timestamp(line: &str) -> (Option<String>, &str) {
    let Some((first, rest)) = line.split_once(' ') else {
        return (None, line);
    };
    if first.len() >= 20
        && first.as_bytes().get(4) == Some(&b'-')
        && first.as_bytes().get(10) == Some(&b'T')
    {
        (Some(first.to_string()), rest)
    } else {
        (None, line)
    }
}

/// Declarative table-driven log severity classifier (text cue always paired cleanly in UI).
pub fn classify_log_level(text: &str, stream: &str) -> &'static str {
    let upper = text.to_ascii_uppercase();
    const RULES: &[(&[&str], &str)] = &[
        (&["FATAL", "PANIC", "CRITICAL", "ERROR", "ERR", "OOM"], "ERROR"),
        (&["WARN", "WARNING", "TIMEOUT", "RETRY"], "WARN"),
        (&["DEBUG", "TRACE"], "DEBUG"),
    ];
    for (needles, label) in RULES {
        if needles.iter().any(|n| upper.contains(n)) {
            return label;
        }
    }
    if stream == "stderr" {
        "WARN"
    } else {
        "INFO"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mux_frame(stream: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![stream, 0, 0, 0];
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    #[test]
    fn decodes_multiplexed_split_frames_and_redacts() {
        let f1 = mux_frame(1, b"2026-12-03T12:04:11Z INFO listening on :8080\n2026-12-03T12:04:16Z ");
        let f2 = mux_frame(2, b"WARN upstream retry\n");
        let f3 = mux_frame(1, b"INFO auth ok password=secret123\n");
        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);
        combined.extend_from_slice(&f3);

        // Feed across arbitrary tiny split boundaries
        let mut dec = DockerStreamDecoder::new(false, true);
        let mut lines = Vec::new();
        for chunk in combined.chunks(5) {
            lines.extend(dec.push_chunk(chunk));
        }
        lines.extend(dec.finish());

        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].stream, "stdout");
        assert_eq!(lines[0].level, "INFO");
        assert_eq!(lines[0].timestamp.as_deref(), Some("2026-12-03T12:04:11Z"));
        assert_eq!(lines[1].stream, "stderr");
        assert_eq!(lines[1].level, "WARN");
        assert!(!lines[2].text.contains("secret123"));
        assert!(lines[2].text.contains("password=••••••••"));
    }

    #[test]
    fn handles_tty_partial_long_and_invalid_utf8() {
        let mut dec = DockerStreamDecoder::new(true, true);
        let mut raw = vec![0xFF, 0xFE, b' '];
        raw.extend(std::iter::repeat_n(b'A', 17 * 1024));
        raw.push(b'\n');

        let mid = raw.len() / 2;
        assert!(dec.push_chunk(&raw[..mid]).is_empty());
        let done = dec.push_chunk(&raw[mid..]);
        assert_eq!(done.len(), 1);
        assert!(done[0].truncated);
        assert!(done[0].text.contains("[truncated >16 KiB]"));
        assert!(done[0].text.contains('\u{FFFD}'));
    }
}
