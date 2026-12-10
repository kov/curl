//! What FTP's replies say, read from the reply's line as C reads it: the
//! peer a passive data connection goes to, the entry path, a size, a
//! file's time and the server's system. Each is the server's word, at the
//! trust boundary: a reply that does not say what it should says nothing
//! here, and the state machine decides what that fails.

use curl_alloc::TryVec as _;

/// The decimal number `s` starts with, no more than `max`, and what
/// follows it (`curlx_str_number`): none without a digit, or past `max`,
/// read no further than the first digit past it.
pub(crate) fn number(s: &[u8], max: u64) -> Option<(u64, &[u8])> {
    let mut n: u64 = 0;
    let mut digits = 0;
    for &d in s {
        step();
        if !d.is_ascii_digit() {
            break;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
        if n > max {
            return None;
        }
        digits += 1;
    }
    (digits > 0).then(|| (n, &s[digits..]))
}

/// The number `number` reads at the first offset of `s` before `limit`
/// that has one `then` takes what follows of, and what `then` made of
/// it: what reading at each offset in turn finds (C's loops over
/// `curlx_str_number`), in steps linear in `s`, where reading at each
/// offset in turn reads a run of digits once for each of its offsets.
///
/// From each offset of a run of digits, `number` reads to the run's end
/// or fails past `max`, so what follows is the same for all those it
/// reads at, and the value falls as the offset moves on: the first offset
/// it reads at is the one, and if `then` refuses what follows, no other
/// offset of the run is.
fn first_number<T>(
    s: &[u8],
    limit: usize,
    max: u64,
    then: impl Fn(&[u8]) -> Option<T>,
) -> Option<(u64, T)> {
    let mut at = 0;
    while at < limit.min(s.len()) {
        step();
        if !s[at].is_ascii_digit() {
            at += 1;
            continue;
        }
        let mut end = at;
        while end < s.len() && s[end].is_ascii_digit() {
            step();
            end += 1;
        }
        if let Some((from, n)) = fitting_tail(&s[at..end], max)
            && at + from < limit
            && let Some(t) = then(&s[end..])
        {
            return Some((n, t));
        }
        at = end;
    }
    None
}

/// Where the longest tail of the run of digits `run` whose value is no
/// more than `max` starts, and that value: none if no tail is.
fn fitting_tail(run: &[u8], max: u64) -> Option<(usize, u64)> {
    let mut value: u64 = 0;
    // The place of the digit at `i`, none once past what a u64 holds.
    let mut place = Some(1u64);
    for i in (0..run.len()).rev() {
        step();
        let d = u64::from(run[i] - b'0');
        if d != 0 {
            let more = place
                .and_then(|p| p.checked_mul(d))
                .and_then(|v| v.checked_add(value))
                .filter(|&v| v <= max);
            match more {
                Some(v) => value = v,
                None if i + 1 == run.len() => return None,
                None => return Some((i + 1, value)),
            }
        }
        place = place.and_then(|p| p.checked_mul(10));
    }
    Some((0, value))
}

/// One byte looked at by the parses here, counted by the tests that
/// bound their work.
#[inline]
fn step() {
    #[cfg(test)]
    tests::step();
}

/// The text after a reply's code and its space: from its fifth byte, as C
/// reads `recvbuf + 4`.
fn text(line: &[u8]) -> &[u8] {
    line.get(4..).unwrap_or_default()
}

/// The port an `EPSV` answer gives, `(|||port|)` with any separator
/// (229); `Err` for a port number that does not fit, `None` for a reply
/// formatted otherwise (`ftp_state_pasv_resp`).
pub(crate) fn epsv_port(line: &[u8]) -> Result<Option<u16>, ()> {
    let s = text(line);
    let Some(open) = s.iter().position(|&b| b == b'(') else {
        return Ok(None);
    };
    let p = &s[open + 1..];
    match p {
        [sep, a, b, d, ..] if *sep != 0 && a == sep && b == sep && d.is_ascii_digit() => {
            match number(&p[3..], 0xffff) {
                Some((n, [next, ..])) if next == sep => Ok(Some(n as u16)),
                _ => Err(()),
            }
        }
        _ => Ok(None),
    }
}

/// The six numbers of a `PASV` answer (227), the first run of them in its
/// text: an IPv4 address and a port's two bytes (`match_pasv_6nums`).
pub(crate) fn pasv_numbers(line: &[u8]) -> Option<[u8; 6]> {
    let s = text(line);
    let (first, rest) = first_number(s, s.len(), 0xff, five)?;
    let mut out = [0u8; 6];
    out[0] = first as u8;
    out[1..].copy_from_slice(&rest);
    Some(out)
}

/// The five numbers after a `PASV` answer's first, each after a comma.
fn five(mut p: &[u8]) -> Option<[u8; 5]> {
    let mut out = [0u8; 5];
    for slot in &mut out {
        p = p.strip_prefix(b",")?;
        let (n, rest) = number(p, 0xff)?;
        *slot = n as u8;
        p = rest;
    }
    Some(out)
}

/// What a `PWD` answer's quoted directory says (257): the name, its
/// doubled quotes undone; none if there is none, or it is empty; `Err`
/// for a control byte in it (`ftp_pwd_resp`).
pub(crate) fn entry_path(line: &[u8]) -> Result<Option<Vec<u8>>, ReplyError> {
    let s = text(line);
    // The first quote, or the line's end.
    let Some(open) = s.iter().position(|&b| b == b'"' || b == b'\n') else {
        return Ok(None);
    };
    if s[open] != b'"' {
        return Ok(None);
    }
    let mut out = Vec::new();
    let mut i = open + 1;
    while i < s.len() {
        match s[i] {
            b'"' if s.get(i + 1) == Some(&b'"') => {
                out.try_push(b'"').map_err(|_| ReplyError::OutOfMemory)?;
                i += 2;
                continue;
            }
            b'"' => return Ok((!out.is_empty()).then_some(out)),
            c if c.is_ascii_control() => return Err(ReplyError::Weird),
            c => out.try_push(c).map_err(|_| ReplyError::OutOfMemory)?,
        }
        i += 1;
    }
    // No closing quote: the name is not taken.
    Ok(None)
}

/// A reply's word that cannot be taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyError {
    /// It is malformed (`CURLE_WEIRD_SERVER_REPLY`).
    Weird,
    OutOfMemory,
}

/// The size a `SIZE` answer gives (213): the digits before the line's
/// first CR, whatever comes before them, or else its text's first
/// number; none if that is no number (`ftp_state_size_resp`).
pub(crate) fn size(line: &[u8]) -> Option<u64> {
    let s = text(line);
    let start = match s.iter().position(|&b| b == b'\r') {
        Some(cr) => {
            let mut at = cr;
            while at > 0 && s[at - 1].is_ascii_digit() {
                at -= 1;
            }
            at
        }
        None => 0,
    };
    number(&s[start..], i64::MAX as u64).map(|(n, _)| n)
}

/// The size a `RETR` answer's `(N bytes)` says, the first number in the
/// line followed by a space and `bytes` (`ftp_state_get_resp`).
pub(crate) fn transfer_size(line: &[u8]) -> Option<u64> {
    // C looks at each offset before the last seven bytes, "1 bytes"'s
    // length.
    let limit = line.len().saturating_sub(7);
    let bytes = |rest: &[u8]| rest.strip_prefix(b" ")?.starts_with(b"bytes").then_some(());
    first_number(line, limit, i64::MAX as u64, bytes).map(|(n, ())| n)
}

/// A file's time an `MDTM` answer gives (213), `YYYYMMDDHHMMSS` at its
/// text's start, each field in its range (`ftp_213_date`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileTime {
    pub(crate) year: u32,
    pub(crate) month: u32,
    pub(crate) day: u32,
    pub(crate) hour: u32,
    pub(crate) minute: u32,
    pub(crate) second: u32,
}

pub(crate) fn file_time(line: &[u8]) -> Option<FileTime> {
    let p = text(line);
    if p.len() < 14 {
        return None;
    }
    let two = |at: usize| -> Option<u32> {
        let (a, b) = (p[at], p[at + 1]);
        (a.is_ascii_digit() && b.is_ascii_digit())
            .then(|| u32::from(a - b'0') * 10 + u32::from(b - b'0'))
    };
    let t = FileTime {
        year: two(0)? * 100 + two(2)?,
        month: two(4)?,
        day: two(6)?,
        hour: two(8)?,
        minute: two(10)?,
        second: two(12)?,
    };
    (t.month <= 12 && t.day <= 31 && t.hour <= 23 && t.minute <= 59 && t.second <= 60).then_some(t)
}

/// The system a `SYST` answer names (215): its text's first word, after
/// any spaces.
pub(crate) fn system(line: &[u8]) -> &[u8] {
    let mut s = text(line);
    while let [b' ', rest @ ..] = s {
        s = rest;
    }
    let end = s
        .iter()
        .position(|&b| b == b' ' || b == 0)
        .unwrap_or(s.len());
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// The steps the parses here may take on this thread, and those
        /// they took.
        static STEPS: Cell<(u64, u64)> = const { Cell::new((u64::MAX, 0)) };
    }

    /// A step, past the budget a panic rather than a run of billions.
    pub(super) fn step() {
        STEPS.with(|s| {
            let (budget, taken) = s.get();
            assert!(taken < budget, "past the budget of {budget} steps");
            s.set((budget, taken + 1));
        });
    }

    /// What `f` makes in no more than `budget` steps.
    fn within<T>(budget: u64, f: impl FnOnce() -> T) -> T {
        STEPS.with(|s| s.set((budget, 0)));
        let out = f();
        STEPS.with(|s| s.set((u64::MAX, 0)));
        out
    }

    /// C's reading of a `PASV` answer, at each offset in turn
    /// (`match_pasv_6nums`).
    fn pasv_at_each_offset(line: &[u8]) -> Option<[u8; 6]> {
        let s = text(line);
        (0..s.len()).find_map(|at| {
            let mut p = &s[at..];
            let mut out = [0u8; 6];
            for (i, slot) in out.iter_mut().enumerate() {
                if i > 0 {
                    p = p.strip_prefix(b",")?;
                }
                let (n, rest) = number(p, 0xff)?;
                *slot = n as u8;
                p = rest;
            }
            Some(out)
        })
    }

    /// C's reading of a `RETR` answer's size, at each offset in turn
    /// (`ftp_state_get_resp`).
    fn transfer_size_at_each_offset(line: &[u8]) -> Option<u64> {
        (0..line.len().saturating_sub(7)).find_map(|i| {
            let (n, rest) = number(&line[i..], i64::MAX as u64)?;
            rest.strip_prefix(b" ")?.starts_with(b"bytes").then_some(n)
        })
    }

    /// Every line of up to five of these pieces is read as reading at
    /// each offset in turn reads it: numbers past each maximum, leading
    /// zeros, and runs a number fits the end of.
    #[test]
    fn a_reply_s_numbers_are_those_read_at_each_offset() {
        let pieces: [&[u8]; 12] = [
            b"0",
            b"1",
            b"5",
            b"25",
            b"255",
            b"256",
            b",",
            b"x",
            b" bytes",
            b"9223372036854775807",
            b"9223372036854775808",
            b"99999999999999999999",
        ];
        let mut line = Vec::new();
        let mut at = [0usize; 5];
        for len in 0..=at.len() {
            at.fill(0);
            loop {
                line.clear();
                line.extend_from_slice(b"227 ");
                for &i in &at[..len] {
                    line.extend_from_slice(pieces[i]);
                }
                let shown = String::from_utf8_lossy(&line);
                assert_eq!(pasv_numbers(&line), pasv_at_each_offset(&line), "{shown:?}");
                // Six numbers end in the line's last run, or, that
                // failing, in one after it.
                for tail in [&b",1,2,3,4,5,6,7"[..], b",1,256,3,4,5,6,7,8,9"] {
                    let mut whole = line.clone();
                    whole.extend_from_slice(tail);
                    let shown = String::from_utf8_lossy(&whole);
                    let got = pasv_numbers(&whole);
                    assert_eq!(got, pasv_at_each_offset(&whole), "{shown:?}");
                }
                assert_eq!(
                    transfer_size(&line),
                    transfer_size_at_each_offset(&line),
                    "{shown:?}"
                );
                // The next line of `len` pieces, or none.
                let Some(i) = (0..len).rev().find(|&i| at[i] + 1 < pieces.len()) else {
                    break;
                };
                at[i] += 1;
                at[i + 1..len].fill(0);
            }
        }
    }

    /// A number is found only at an offset before the limit, and only in
    /// a run with a tail that fits the maximum.
    #[test]
    fn a_number_is_found_before_the_limit_within_the_maximum() {
        let any = |_: &[u8]| Some(());
        assert_eq!(first_number(b"1234 x", 3, 9, any), None);
        assert_eq!(first_number(b"1234 x", 4, 9, any), Some((4, ())));
        assert_eq!(first_number(b"0034 x", 4, 99, any), Some((34, ())));
        assert_eq!(first_number(b"9 x", 3, 3, any), None);
        assert_eq!(first_number(b"9 2 x", 5, 3, any), Some((2, ())));
    }

    /// A reply as long as a reply may be is read in steps a small
    /// multiple of its length, whatever its digits: C's reading at each
    /// offset in turn reads a run of zeros once for each of its offsets,
    /// and a run of other digits up to the first past the maximum.
    #[test]
    fn a_reply_s_numbers_are_read_in_linear_steps() {
        use crate::proto::pingpong::BUFFER_MAX;
        let n = BUFFER_MAX - 8;
        let run = |d: u8| vec![d; n];
        // Runs of zeros, each run's four after it read again from it,
        // and never six numbers.
        let mut zeros_apart = Vec::new();
        while zeros_apart.len() < n {
            for _ in 0..4 {
                zeros_apart.extend_from_slice(&[b'0'; 1000]);
                zeros_apart.push(b',');
            }
            zeros_apart.extend_from_slice(&[b'0'; 1000]);
            zeros_apart.push(b'x');
        }
        let mut zeros_then_nines = run(b'0');
        zeros_then_nines.extend_from_slice(b"999");
        let budget = 16 * BUFFER_MAX as u64;
        for text in [
            run(b'9'),
            run(b'0'),
            run(b'1'),
            zeros_then_nines,
            zeros_apart,
        ] {
            let mut line = b"227 ".to_vec();
            line.extend_from_slice(&text);
            let mut retr = line.clone();
            retr.extend_from_slice(b"\r\n");
            within(budget, || pasv_numbers(&line));
            within(budget, || transfer_size(&retr));
        }
        // What is read stays what it was.
        let mut zeros = b"227 ".to_vec();
        zeros.extend_from_slice(&[b'0'; 6000]);
        zeros.extend_from_slice(b"1,2,3,4,5,6");
        assert_eq!(
            within(budget, || pasv_numbers(&zeros)),
            Some([1, 2, 3, 4, 5, 6])
        );
        let mut sized = b"150 (".to_vec();
        sized.extend_from_slice(&[b'9'; 6000]);
        sized.extend_from_slice(b"000123 bytes)\r\n");
        assert_eq!(
            within(budget, || transfer_size(&sized)),
            Some(999_999_999_999_000_123)
        );
    }

    #[test]
    fn numbers_are_read_as_c_reads_them() {
        assert_eq!(number(b"12x", 99), Some((12, &b"x"[..])));
        assert_eq!(number(b"100", 99), None);
        assert_eq!(number(b"x1", 99), None);
        assert_eq!(number(b"", 99), None);
        assert_eq!(number(b"007", 9), Some((7, &b""[..])));
    }

    #[test]
    fn an_epsv_answer_gives_its_port() {
        let port = |l: &[u8]| epsv_port(l);
        assert_eq!(
            port(b"229 Entering Passive Mode (|||1234|)\r\n"),
            Ok(Some(1234))
        );
        assert_eq!(port(b"229 x (!!!65535!)\r\n"), Ok(Some(65535)));
        assert_eq!(port(b"229 x (|||65536|)\r\n"), Err(()));
        // What follows the closing separator is not looked at.
        assert_eq!(port(b"229 x (|||12|x)\r\n"), Ok(Some(12)));
        assert_eq!(port(b"229 x (|||12x|)\r\n"), Err(()));
        assert_eq!(port(b"229 x (||12|)\r\n"), Ok(None));
        assert_eq!(port(b"229 x |||12|\r\n"), Ok(None));
        assert_eq!(port(b"229 x (|||x|)\r\n"), Ok(None));
    }

    #[test]
    fn a_pasv_answer_gives_six_numbers_anywhere() {
        assert_eq!(
            pasv_numbers(b"227 Entering Passive Mode (127,0,0,1,4,51)\r\n"),
            Some([127, 0, 0, 1, 4, 51])
        );
        assert_eq!(
            pasv_numbers(b"227 Data transfer will passively listen to 127,0,0,1,4,51\r\n"),
            Some([127, 0, 0, 1, 4, 51])
        );
        // A number past 255 is no part of a run: the next run counts.
        assert_eq!(
            pasv_numbers(b"227 (256,0,0,1,4,51) 1,2,3,4,5,6\r\n"),
            Some([56, 0, 0, 1, 4, 51])
        );
        assert_eq!(pasv_numbers(b"227 (1,2,3,4,5)\r\n"), None);
    }

    #[test]
    fn the_entry_path_is_the_quoted_name() {
        let path = |l: &[u8]| entry_path(l).map(|p| p.map(|p| String::from_utf8(p).unwrap()));
        assert_eq!(
            path(b"257 \"/\" is current directory\r\n"),
            Ok(Some("/".into()))
        );
        assert_eq!(
            path(b"257 rubbish \"/a\"\"b\" x\r\n"),
            Ok(Some("/a\"b".into()))
        );
        assert_eq!(path(b"257 \"\" empty\r\n"), Ok(None));
        assert_eq!(path(b"257 no quote\r\n"), Ok(None));
        assert_eq!(path(b"257 \"open\r\n"), Err(ReplyError::Weird));
        assert_eq!(path(b"257 \"open"), Ok(None));
        assert_eq!(path(b"257 \"a\tb\"\r\n"), Err(ReplyError::Weird));
    }

    #[test]
    fn a_size_is_the_digits_before_the_line_s_end() {
        assert_eq!(size(b"213 51\r\n"), Some(51));
        assert_eq!(size(b"213 rubbish 51\r\n"), Some(51));
        assert_eq!(size(b"213 51\n"), Some(51));
        assert_eq!(size(b"213 x\r\n"), None);
        assert_eq!(size(b"213 99999999999999999999\r\n"), None);
    }

    #[test]
    fn a_retrieval_s_size_is_its_bytes() {
        assert_eq!(
            transfer_size(b"150 Binary data connection for 102 () (51 bytes).\r\n"),
            Some(51)
        );
        assert_eq!(
            transfer_size(b"150 Opening (0.0.0.0,0) (545 bytes)\r\n"),
            Some(545)
        );
        assert_eq!(transfer_size(b"150 ok\r\n"), None);
        assert_eq!(transfer_size(b"150"), None);
        assert_eq!(transfer_size(b""), None);
    }

    #[test]
    fn a_file_s_time_is_read_in_range() {
        assert_eq!(
            file_time(b"213 20040912163218\r\n"),
            Some(FileTime {
                year: 2004,
                month: 9,
                day: 12,
                hour: 16,
                minute: 32,
                second: 18
            })
        );
        assert_eq!(file_time(b"213 20041312163218\r\n"), None);
        assert_eq!(file_time(b"213 2004091216321\r\n"), None);
        // The digits alone, without the line's end, are enough.
        assert!(file_time(b"213 20040912163218").is_some());
        assert_eq!(file_time(b"213 2004091216321"), None);
        assert_eq!(file_time(b"213 2004x912163218\r\n"), None);
    }

    /// unit1668's `ftp_213_date` table: each text after the reply's code,
    /// the time it gives printed as the C program prints it, or none.
    #[test]
    fn unit1668_mdtm_times() {
        let rows =
            crate::c_source::table("tests/unit/unit1668.c", "test_specs[] =", |c| panic!("{c}"));
        assert!(rows.len() > 70, "{} rows", rows.len());
        for row in rows {
            let [input, out, rc] = row.group() else {
                panic!("{row:?}")
            };
            let mut line = b"213 ".to_vec();
            line.extend_from_slice(input.str());
            let got = file_time(&line).map(|t| {
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                    t.year, t.month, t.day, t.hour, t.minute, t.second
                )
            });
            let want = match rc.word() {
                "TRUE" => Some(String::from_utf8(out.str().to_vec()).unwrap()),
                "FALSE" => None,
                other => panic!("{other}"),
            };
            assert_eq!(got, want, "{:?}", String::from_utf8_lossy(input.str()));
        }
    }

    #[test]
    fn the_system_is_the_first_word() {
        assert_eq!(system(b"215 UNIX Type: L8\r\n"), b"UNIX");
        assert_eq!(system(b"215   OS/400 is the remote\r\n"), b"OS/400");
    }
}
