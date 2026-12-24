//! Dates as servers and files write them (`lib/parsedate.c`): RFC 1123,
//! RFC 850, asctime and the many variations on them C accepts.
//!
//! The parser takes up to six parts, each a name (a weekday, a month or a
//! time zone), a time of day or a number, separated by anything that is
//! neither a letter nor a digit; a part it cannot place fails the date.

#[cfg(test)]
mod c_tests;

use std::fmt;

/// Now, for the HSTS and alt-svc caches, in seconds since 1970: the
/// debug build's `CURL_TIME` where set (`hsts_debugtime`,
/// `altsvc_debugtime`), else `clock`'s.
pub(crate) fn cache_now(clock: i64) -> i64 {
    #[cfg(feature = "debug-hooks")]
    {
        let mut buf = [0u8; 24];
        // C reads the number the whole value starts with; the one its
        // first 24 bytes start with differs only where zeros lead it
        // past them.
        if let curl_os::env::Var::Value(given) | curl_os::env::Var::TooLong { cut: given } =
            curl_os::env::var_into(b"CURL_TIME", &mut buf)
        {
            return given_time(given);
        }
    }
    clock
}

/// The time `CURL_TIME` gives: its leading digits; 0 for none, and past
/// what the time holds, as C's `curlx_str_number` leaves it.
#[cfg_attr(not(feature = "debug-hooks"), allow(dead_code))]
fn given_time(given: &[u8]) -> i64 {
    given
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .try_fold(0i64, |n, &d| {
            n.checked_mul(10)?.checked_add(i64::from(d - b'0'))
        })
        .unwrap_or(0)
}

/// A date that could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadDate;

/// The seconds since 1970-01-01 00:00:00 UTC that `date` names
/// (`Curl_getdate_capped`), negative before then. Reading stops at a zero
/// byte, as C reads a string. A date without a time zone is in UTC.
pub fn parse(date: &[u8]) -> Result<i64, BadDate> {
    let mut w = When::default();
    // What is left to read, and the byte before it.
    let (mut rest, mut before) = (date, 0);
    for _ in 0..MAX_PARTS {
        // A part runs over letters or digits alone, so no part reaches
        // past a NUL: the date ends at the first one met here.
        let first = loop {
            match rest.split_first() {
                Some((&b, after)) => match CLASS[usize::from(b)] {
                    Class::Other => (rest, before) = (after, b),
                    class => break class,
                },
                None => break Class::End,
            }
        };
        rest = match first {
            Class::Letter => name(rest, &mut w)?,
            Class::Digit => number(rest, before, &mut w)?,
            Class::End | Class::Other => break,
        };
        // No part ends in a sign, all a number asks of the byte before it.
        before = 0;
    }
    let (Some(mon), Some(mday), Some(year)) = (w.mon, w.mday, w.year) else {
        return Err(BadDate);
    };
    // The Gregorian calendar was introduced in 1582.
    if year < 1583 || mday > 31 {
        return Err(BadDate);
    }
    let seconds = to_epoch(year, mon, mday, w.dsecs.unwrap_or(0));
    // A zone ahead of UTC is subtracted. A time past the latest is the
    // latest, as C caps it, though no year of seven digits comes near.
    let zone = i64::from(w.zone.unwrap_or(0));
    Ok(seconds.saturating_add(zone))
}

/// The most parts a date is read in.
const MAX_PARTS: usize = 6;

/// What a byte is to the parser: a part starts at a letter or a digit,
/// a NUL ends the date, and anything else separates parts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Letter,
    Digit,
    End,
    Other,
}

/// Each byte's class, looked up rather than tested range by range.
static CLASS: [Class; 256] = {
    let mut class = [Class::Other; 256];
    class[0] = Class::End;
    let mut b = 0;
    while b < 256 {
        let c = b as u8;
        if c.is_ascii_alphabetic() {
            class[b] = Class::Letter;
        } else if c.is_ascii_digit() {
            class[b] = Class::Digit;
        }
        b += 1;
    }
    class
};

/// "Wednesday" is the longest name read: a run of this many letters is no
/// name.
const NAME_LEN: usize = 10;

/// What the parts read so far said, each unknown until one says it.
#[derive(Debug, Default)]
struct When {
    /// The day of the week, 0 for Monday; read and otherwise ignored.
    wday: Option<u8>,
    /// The month, 0 for January.
    mon: Option<u8>,
    /// The day of the month, 0 to 99 from a compact date.
    mday: Option<u32>,
    /// Seconds into the day.
    dsecs: Option<u32>,
    year: Option<u32>,
    /// Seconds to add to the local time for UTC.
    zone: Option<i32>,
}

/// Read the name `rest` starts with: a weekday, a month or a time zone,
/// whichever it is, not yet known (`datestring`). What follows it.
///
/// No word names two of them, so the order C asks in does not show.
fn name<'a>(rest: &'a [u8], w: &mut When) -> Result<&'a [u8], BadDate> {
    // The word's first four letters as one number, the last lowest.
    let (mut word, mut len) = (0u32, 0);
    for &b in rest {
        if CLASS[usize::from(b)] != Class::Letter {
            break;
        }
        if len == NAME_LEN - 1 {
            return Err(BadDate);
        }
        if len < 4 {
            word = word << 8 | u32::from(b);
        }
        len += 1;
    }
    let (letters, after) = rest.split_at(len);
    let three = match len {
        3 => word,
        4.. => word >> 8,
        _ => 0,
    } | 0x20_2020;
    if let Some(day) = weekday(three)
        && w.wday.is_none()
        && (len == 3 || letters[3..].eq_ignore_ascii_case(REST_OF_DAY[usize::from(day)]))
    {
        w.wday = Some(day);
    } else if len == 3
        && w.mon.is_none()
        && let Some(mon) = month(three)
    {
        w.mon = Some(mon);
    } else if len <= 4
        && w.zone.is_none()
        && let Some(minutes) = zone(word)
    {
        w.zone = Some(minutes * 60);
    } else {
        return Err(BadDate);
    }
    Ok(after)
}

/// Read the digits `rest` starts with, `before` the byte before them: a
/// time of day if none is known yet, else a zone offset after a sign, a
/// compact `YYYYMMDD`, a day of the month or a year, the first that
/// applies and is not known yet (`datenum`). What follows them.
fn number<'a>(rest: &'a [u8], before: u8, w: &mut When) -> Result<&'a [u8], BadDate> {
    // At most eight digits, leading zeros counted: a ninth fails. The
    // digits are read once, for the number and for the hour a time of
    // day starts with: a number of more digits than an hour is none.
    let mut val: u32 = 0;
    let mut digits = 0;
    let mut after = rest;
    while let Some((d, more)) = digit(after) {
        if digits == 8 {
            return Err(BadDate);
        }
        val = val * 10 + d;
        digits += 1;
        after = more;
    }
    if digits <= 2
        && w.dsecs.is_none()
        && let Some((dsecs, after)) = time_of_day(after, val)
    {
        w.dsecs = Some(dsecs);
        return Ok(after);
    }
    if digits == 4 && matches!(before, b'+' | b'-') && val <= 1400 && w.zone.is_none() {
        // An offset: hours and minutes ahead of UTC (`+`), or behind.
        let offset = i32::try_from((val / 100 * 60 + val % 100) * 60).expect("at most 14:99");
        w.zone = Some(if before == b'+' { -offset } else { offset });
    } else if digits == 8 {
        // YYYYMMDD, only before any of its parts is known. A month of 00
        // leaves the month unknown, as C's -1 does: a later name may
        // still give it.
        if w.year.is_some() || w.mon.is_some() || w.mday.is_some() {
            return Err(BadDate);
        }
        let mon = (val % 10_000) / 100;
        if mon > 12 {
            return Err(BadDate);
        }
        w.year = Some(val / 10_000);
        w.mon = mon
            .checked_sub(1)
            .map(|m| u8::try_from(m).expect("below 12"));
        w.mday = Some(val % 100);
    } else if w.mday.is_none() && (1..32).contains(&val) {
        w.mday = Some(val);
    } else if w.year.is_none() {
        w.year = Some(match val {
            70..100 => val + 1900,
            0..70 => val + 2000,
            _ => val,
        });
    } else {
        return Err(BadDate);
    }
    Ok(after)
}

/// The rest of a time of day after its hour `hh`, of one or two digits:
/// `:MM:SS` or `:MM`, each of one or two digits, and what follows it
/// (`match_time`). A leap second is allowed; a second `:` with no digit
/// after it makes no time of day.
fn time_of_day(rest: &[u8], hh: u32) -> Option<(u32, &[u8])> {
    if hh >= 24 {
        return None;
    }
    let (mm, rest) = one_or_two_digits(rest.strip_prefix(b":")?)?;
    if mm >= 60 {
        return None;
    }
    let (ss, rest) = match rest.strip_prefix(b":") {
        Some(rest) => one_or_two_digits(rest)?,
        None => (0, rest),
    };
    (ss <= 60).then_some((hh * 3600 + mm * 60 + ss, rest))
}

/// The digit `s` starts with, and what follows it.
#[inline]
fn digit(s: &[u8]) -> Option<(u32, &[u8])> {
    let (&b, rest) = s.split_first()?;
    let d = b.wrapping_sub(b'0');
    (d < 10).then_some((u32::from(d), rest))
}

/// A number of one or two digits at the start of `s`, and what follows it.
#[inline]
fn one_or_two_digits(s: &[u8]) -> Option<(u32, &[u8])> {
    let (first, rest) = digit(s)?;
    Some(match digit(rest) {
        Some((second, rest)) => (first * 10 + second, rest),
        None => (first, rest),
    })
}

/// A word of up to four letters as one number, the last one lowest: names
/// are compared a number at a time, not a byte, and branched on.
const fn packed(word: &[u8]) -> u32 {
    let mut n = 0;
    let mut i = 0;
    while i < word.len() {
        n = n << 8 | word[i] as u32;
        i += 1;
    }
    n
}

/// `Some` of the value beside the name whose number `$word` is.
macro_rules! named {
    ($word:expr, { $($name:ident => $value:expr),+ $(,)? }) => {{
        $(const $name: u32 = packed(stringify!($name).as_bytes());)+
        match $word {
            $($name => Some($value),)+
            _ => None,
        }
    }};
}

/// What follows the first three letters of each day's name, from Monday.
const REST_OF_DAY: [&[u8]; 7] = [
    b"day", b"sday", b"nesday", b"rsday", b"day", b"urday", b"day",
];

/// The day of the week whose name starts with the letters `three`, packed
/// and in lower case; 0 for Monday (`checkday`).
#[allow(non_upper_case_globals)]
fn weekday(three: u32) -> Option<u8> {
    named!(three, { mon => 0, tue => 1, wed => 2, thu => 3, fri => 4, sat => 5, sun => 6 })
}

/// The month whose name in three letters is `three`, packed and in lower
/// case; 0 for January (`checkmonth`).
#[allow(non_upper_case_globals)]
fn month(three: u32) -> Option<u8> {
    named!(three, {
        jan => 0, feb => 1, mar => 2, apr => 3, may => 4, jun => 5,
        jul => 6, aug => 7, sep => 8, oct => 9, nov => 10, dec => 11,
    })
}

/// The minutes to add to a local time in the zone `word` names, packed, in
/// capitals, for UTC (`checktz`).
fn zone(word: u32) -> Option<i32> {
    // Daylight time is an hour less.
    const DST: i32 = -60;
    named!(word, {
        NT => 11 * 60,
        UT => 0,
        ADT => 240 + DST,
        AST => 240,
        BST => DST,
        CAT => 600,
        CCT => -480,
        CDT => 360 + DST,
        CET => -60,
        CST => 360,
        EDT => 300 + DST,
        EET => -120,
        EST => 300,
        FST => -60 + DST,
        FWT => -60,
        GMT => 0,
        GST => -600,
        HDT => 600 + DST,
        HST => 600,
        JST => -540,
        MDT => 420 + DST,
        MET => -60,
        MST => 420,
        NZT => -720,
        PDT => 480 + DST,
        PST => 480,
        UTC => 0,
        WAT => 60,
        WET => 0,
        YDT => 540 + DST,
        YST => 540,
        AHST => 600,
        CEST => -60 + DST,
        EADT => -600 + DST,
        EAST => -600,
        IDLE => -720,
        IDLW => 720,
        MEST => -60 + DST,
        MESZ => -60 + DST,
        MEWT => -60,
        NZDT => -720 + DST,
        NZST => -720,
        WADT => -420 + DST,
        WAST => -420,
        // Military zones: A to Z, J not one.
        A => -60,
        B => -2 * 60,
        C => -3 * 60,
        D => -4 * 60,
        E => -5 * 60,
        F => -6 * 60,
        G => -7 * 60,
        H => -8 * 60,
        I => -9 * 60,
        K => -10 * 60,
        L => -11 * 60,
        M => -12 * 60,
        N => 60,
        O => 2 * 60,
        P => 3 * 60,
        Q => 4 * 60,
        R => 5 * 60,
        S => 6 * 60,
        T => 7 * 60,
        U => 8 * 60,
        V => 9 * 60,
        W => 10 * 60,
        X => 11 * 60,
        Y => 12 * 60,
        Z => 0,
    })
}

/// The seconds from 1970 to the start of `mday` of `mon` in `year`, plus
/// `dsecs` (`time2epoch`). Days past the month's end run into the next.
fn to_epoch(year: u32, mon: u8, mday: u32, dsecs: u32) -> i64 {
    static CUMULATIVE_DAYS: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    // Leap days are counted to the year before when the date is before
    // March.
    let y = year - u32::from(mon <= 1);
    let leap_days = y / 4 - y / 100 + y / 400;
    let days = (i64::from(year) - 1970) * 365
        + i64::from(leap_days + CUMULATIVE_DAYS[usize::from(mon)] + mday)
        - (1969 / 4 - 1969 / 100 + 1969 / 400)
        - 1;
    days * 86_400 + i64::from(dsecs)
}

/// A moment as HTTP writes it, in UTC: `Tue, 15 Nov 1994 12:45:26 GMT`
/// (C's `Curl_wkday` and `Curl_month` over `curlx_gmtime`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpDate {
    /// From Sunday.
    weekday: u8,
    day: u8,
    /// From January.
    month: u8,
    year: i64,
    secs: u32,
}

/// A moment C's `struct tm` cannot hold: `gmtime_r` fails on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutOfRange;

impl HttpDate {
    /// The moment `t` seconds after 1970-01-01 00:00:00 UTC.
    pub fn of(t: i64) -> Result<HttpDate, OutOfRange> {
        let days = t.div_euclid(86400);
        // 1970-01-01 was a Thursday.
        let weekday = (days + 4).rem_euclid(7);
        let (year, month, day) = civil(days);
        if i32::try_from(year - 1900).is_err() {
            return Err(OutOfRange);
        }
        Ok(HttpDate {
            weekday: weekday as u8,
            day: day as u8,
            month: (month - 1) as u8,
            year,
            secs: t.rem_euclid(86400) as u32,
        })
    }
}

impl HttpDate {
    /// The moment as `%Y%m%dT%H%M%SZ` writes it: `19700101T000000Z`.
    pub(crate) fn write_compact(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let s = self.secs;
        write!(
            out,
            "{}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year,
            self.month + 1,
            self.day,
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    }
}

impl HttpDate {
    /// The moment as an HSTS cache writes it: `19700101 00:00:00`.
    pub(crate) fn write_hsts(&self, out: &mut impl fmt::Write) -> fmt::Result {
        let s = self.secs;
        write!(
            out,
            "{}{:02}{:02} {:02}:{:02}:{:02}",
            self.year,
            self.month + 1,
            self.day,
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    }
}

impl fmt::Display for HttpDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let s = self.secs;
        write!(
            f,
            "{}, {:02} {} {:4} {:02}:{:02}:{:02} GMT",
            WEEKDAYS[usize::from(self.weekday)],
            self.day,
            MONTHS[usize::from(self.month)],
            self.year,
            s / 3600,
            s / 60 % 60,
            s % 60
        )
    }
}

/// The proleptic Gregorian year, month and day of `days` after
/// 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// lib517: `curl_getdate`, which is this parse with -1 given for a
    /// date it cannot read and 0 for one second before 1970.
    #[test]
    fn lib517_dates() {
        for &(input, want) in c_tests::LIB517 {
            let got = match parse(input.as_bytes()) {
                Ok(-1) => 0,
                Ok(t) => t,
                Err(BadDate) => -1,
            };
            assert_eq!(got, want, "{input}");
        }
    }

    /// What C's `curl_getdate` gives where its tests have no row: a
    /// second `:` needs its seconds, and eight digits are a whole date
    /// only before any part of one is known, else nothing.
    #[test]
    fn a_time_and_a_compact_date_are_read_as_c_reads_them() {
        for (input, want) in [
            ("Sun, 06 Nov 1994 08:49: GMT", Err(BadDate)),
            ("Sun, 06 Nov 1994 08:49 GMT", Ok(784111740)),
            ("Sun, 06 Nov 1994 08:49:3 GMT", Ok(784111743)),
            ("Nov 6 19941106", Err(BadDate)),
            ("19941106 Nov", Err(BadDate)),
            ("6 Nov 00001994", Err(BadDate)),
        ] {
            assert_eq!(parse(input.as_bytes()), want, "{input}");
        }
    }

    /// Four digits are an offset only right after a sign: one that a
    /// letter comes between is none.
    #[test]
    fn a_sign_counts_right_before_its_number() {
        assert_eq!(parse(b"6 Nov 1994 +0100"), Ok(784_076_400));
        assert_eq!(parse(b"6 Nov 1994 -0100"), Ok(784_083_600));
        assert_eq!(parse(b"6 Nov 1994 +GMT0100"), Err(BadDate));
        assert_eq!(parse(b"6 Nov 1994 +CET-0100"), Err(BadDate));
        assert_eq!(parse(b"6 1994 +Nov0100"), Err(BadDate));
    }

    /// unit4781: the names of days, months and zones.
    #[test]
    fn unit4781_names() {
        // A word the parser reads a part of alone is no name.
        let read = |word: &str| {
            let mut w = When::default();
            match name(word.as_bytes(), &mut w) {
                Ok([]) => w,
                Ok(_) | Err(BadDate) => When::default(),
            }
        };
        let index = |n: Option<u8>| n.map_or(-1, i32::from);
        for &(word, want) in c_tests::UNIT4781_DAYS {
            assert_eq!(index(read(word).wday), want, "{word}");
        }
        for &(word, want) in c_tests::UNIT4781_MONTHS {
            assert_eq!(index(read(word).mon), want, "{word}");
        }
        for &(word, want) in c_tests::UNIT4781_ZONES {
            assert_eq!(read(word).zone.unwrap_or(-1), want, "{word}");
        }
    }

    #[test]
    fn a_zero_byte_ends_the_date() {
        assert_eq!(parse(b"06 Nov 1994\0 08:49:37"), Ok(784_080_000));
        assert_eq!(parse(b"\x0006 Nov 1994"), Err(BadDate));
        // Anywhere in a part or between parts, the date is what comes
        // before the NUL.
        let whole = b"Sun, 06 Nov 1994 08:49:37 +0130";
        for cut in 0..=whole.len() {
            let mut with_nul = whole[..cut].to_vec();
            with_nul.extend_from_slice(b"\0 1 Jan 2000 01:02:03 GMT");
            assert_eq!(parse(&with_nul), parse(&whole[..cut]), "cut at {cut}");
        }
    }

    #[test]
    fn a_compact_date_with_month_00_takes_a_later_month() {
        // C's month of -1 is "unknown": a month name after it gives it.
        assert_eq!(parse(b"19940006 Nov"), parse(b"06 Nov 1994"));
    }

    #[test]
    fn a_compact_date_s_month_is_at_most_12() {
        assert_eq!(parse(b"19941206"), Ok(786_672_000));
        assert_eq!(parse(b"19941306"), Err(BadDate));
    }

    #[test]
    fn six_parts_are_read_and_the_rest_ignored() {
        assert_eq!(parse(b"Sun 06 Nov 1994 08:49:37 GMT junk"), Ok(784_111_777));
        assert_eq!(parse(b"Sun 06 Nov 1994 08:49:37 junk"), Err(BadDate));
    }

    /// Eight digits after a day are no year but a refused `YYYYMMDD`, as
    /// C's `curl_getdate` gives them.
    #[test]
    fn the_latest_year_has_seven_digits() {
        // In a zone behind UTC, and still far from the latest time.
        assert_eq!(
            parse(b"31 Dec 9999999 23:59:59 -1400"),
            Ok(315_507_352_831_199)
        );
        assert_eq!(parse(b"31 Dec 99999999 23:59:59 -1400"), Err(BadDate));
        assert_eq!(parse(b"1 Jan 999999999"), Err(BadDate));
    }

    const WORDS: &[&[u8]] = &[
        b"Tue",
        b"Tuesday",
        b"Nov",
        b"November",
        b"GMT",
        b"UTC",
        b"PST",
        b"MEZ",
        b"Z",
        b"+0100",
        b"-1200",
        b"+99999",
        b"09",
        b"9",
        b"2010",
        b"1969",
        b"99999999999999",
        b"14:49:00",
        b"14:49",
        b"25:61:61",
        b"1:2:3",
        b",",
        b" ",
        b"-",
        b"+",
        b"/",
        b".",
        b"\0",
    ];
    const DATES: &[&[u8]] = &[
        b"Tue, 09 Nov 2010 14:49:00 GMT",
        b"Sunday, 06-Nov-94 08:49:37 GMT",
        b"Sun Nov  6 08:49:37 1994",
        b"20040912 15:05:58 -0700",
        b"Thu, 01-Jan-1970 00:00:00 GMT",
    ];

    /// `CURL_TIME` is its leading digits, 0 without any or past what a
    /// time holds, as C reads it.
    #[test]
    fn a_given_time_is_read_as_c_reads_it() {
        assert_eq!(given_time(b"1728465947"), 1_728_465_947);
        assert_eq!(given_time(b"42x7"), 42);
        assert_eq!(given_time(b"x"), 0);
        assert_eq!(given_time(b"9223372036854775807"), i64::MAX);
        assert_eq!(given_time(b"9223372036854775808"), 0);
    }

    proptest::proptest! {
        #![proptest_config(crate::untrusted::config(512))]

        /// Any text is a date or not, without a panic; one that is can
        /// be written as an HTTP date or is out of its range.
        #[test]
        fn any_text_is_a_date_or_not(date in crate::untrusted::input(WORDS, DATES, 12)) {
            if let Ok(t) = parse(&date)
                && let Ok(http) = HttpDate::of(t)
            {
                http.to_string();
            }
        }
    }
}
