//! The line ends of an FTP text transfer, made the platform's own
//! (`ftp_cw_lc`, `lib/ftp.c`).

use super::Sink;
use crate::error::ErrorKind;

/// Whether the platform ends its lines with a line feed alone
/// (`CURL_PREFER_LF_LINEENDS`); a text body is left as it came elsewhere.
pub(super) const PREFERS_LF: bool = !cfg!(windows);

/// Turns each CRLF, and each CR alone, into a line feed.
#[derive(Debug, Default)]
pub(super) struct LineEnds {
    /// The last byte was a CR, its line feed not written yet
    /// (`newline_pending`).
    pending: bool,
}

impl LineEnds {
    /// Write `text` to `out`, in the pieces C's does: up to each CR.
    pub(super) fn write(&mut self, mut text: &[u8], out: &mut dyn Sink) -> Result<(), ErrorKind> {
        while let Some(&first) = text.first() {
            // The CR's own line feed goes out with what follows it.
            if std::mem::take(&mut self.pending) && first != b'\n' {
                out.write(b"\n")?;
            }
            let Some(cr) = text.iter().position(|&b| b == b'\r') else {
                return out.write(text);
            };
            if cr > 0 {
                out.write(&text[..cr])?;
            }
            text = &text[cr + 1..];
            self.pending = true;
        }
        Ok(())
    }

    /// The body is over: a CR it ended with ends its line.
    pub(super) fn end(&mut self, out: &mut dyn Sink) -> Result<(), ErrorKind> {
        if std::mem::take(&mut self.pending) {
            out.write(b"\n")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Pieces(Vec<Vec<u8>>);

    impl Sink for Pieces {
        fn write(&mut self, bytes: &[u8]) -> Result<(), ErrorKind> {
            self.0.push(bytes.to_vec());
            Ok(())
        }

        fn timed_out(&self) -> bool {
            false
        }

        fn fail(&mut self, kind: ErrorKind, _: std::fmt::Arguments<'_>) -> ErrorKind {
            kind
        }
    }

    /// The pieces the write handler is given are C's (its trace of the
    /// same reads): up to each CR, whose line feed goes with what follows.
    #[test]
    fn line_ends_are_made_line_feeds_across_reads() {
        let mut lines = LineEnds::default();
        let mut out = Pieces::default();
        for read in [&b"a\r"[..], b"\nb\r", b"", b"c\r\r\n\r"] {
            lines.write(read, &mut out).unwrap();
        }
        assert_eq!(out.0, [&b"a"[..], b"\nb", b"\n", b"c", b"\n", b"\n"]);
        lines.end(&mut out).unwrap();
        lines.end(&mut out).unwrap();
        assert_eq!(out.0.concat(), b"a\nb\nc\n\n\n", "the last ended once");
    }
}
