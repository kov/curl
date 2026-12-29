use proptest::prelude::*;

use super::*;

const NOW: i64 = 1_700_000_000;

fn server<'a>(host: &'a [u8], path: &'a [u8]) -> Source<'a> {
    Source::Server {
        host,
        path,
        secure: false,
    }
}

/// Store `value` as `host` sets it for `path`, and what the jar said.
fn set(jar: &mut Jar, host: &[u8], path: &[u8], value: &[u8]) -> Option<String> {
    let mut n = 0;
    let said = jar
        .set_by(value, server(host, path), None, NOW, &mut n)
        .unwrap();
    said.map(|s| said_text(&s))
}

/// What the jar said, its lines joined by newlines.
fn said_text(said: &Said<'_>) -> String {
    let mut lines = Vec::new();
    said.lines(|parts| lines.push(String::from_utf8_lossy(&parts.concat()).into_owned()));
    lines.join("\n")
}

fn lines(jar: &Jar) -> Vec<String> {
    jar.listed()
        .map(|co| {
            let mut out = Vec::new();
            co.netscape(&mut out).unwrap();
            String::from_utf8(out).unwrap()
        })
        .collect()
}

fn sent(jar: &Jar, host: &[u8], path: &[u8], secure: bool) -> Vec<String> {
    jar.matching(host, path, secure, 0)
        .unwrap()
        .cookies
        .iter()
        .map(|co| String::from_utf8([co.name(), b"=", co.value()].concat()).unwrap())
        .collect()
}

fn running() -> Jar {
    let mut jar = Jar::default();
    jar.start();
    jar
}

#[test]
fn hashes_as_c() {
    // From `cookie_hash_domain` and `get_top_domain`, compiled.
    for (domain, want) in [
        (&b"example.com"[..], 56),
        (b"www.example.com", 56),
        (b"a.b.EXAMPLE.com", 56),
        (b"localhost", 53),
        (b"domain..tld", 20),
        (b"www.loser.com", 27),
        (b".com", 29),
    ] {
        assert_eq!(bucket(Some(domain)), want, "{}", domain.escape_ascii());
    }
    // A byte past ASCII is C's `char`: compiled with `-fsigned-char` the C
    // hash puts `bücher.de` in 59, with `-funsigned-char` in 14. Both are
    // checked on any host, and the one a bucket takes is this target's.
    let top = "bücher.de".as_bytes();
    assert_eq!(domain_hash(top, true), 59);
    assert_eq!(domain_hash(top, false), 14);
    let signed = core::ffi::c_char::MIN != 0;
    assert_eq!(bucket(Some(top)), if signed { 59 } else { 14 });
    assert_eq!(bucket(None), 0);
    assert_eq!(bucket(Some(b"127.0.0.1")), 0);
    assert_eq!(bucket(Some(b"::1")), 0);
}

#[test]
fn takes_defaults_from_the_request() {
    let mut jar = running();
    let said = set(&mut jar, b"example.com", b"/a/b/c", b" n=v\r\n");
    assert_eq!(
        said.as_deref(),
        Some("Added cookie n=\"v\" for domain example.com, path /a/b, expire 0")
    );
    assert_eq!(lines(&jar), ["example.com\tFALSE\t/a/b\tFALSE\t0\tn\tv"]);
}

#[test]
fn reads_attributes_as_c() {
    let mut jar = running();
    let secure = Source::Server {
        host: b"www.example.com",
        path: b"/",
        secure: true,
    };
    let mut n = 0;
    jar.set_by(
        b" a = b ; Path=\"/x/\"; DOMAIN=.example.com;HttpOnly; secure; Max-Age=60\r\n",
        secure,
        None,
        NOW,
        &mut n,
    )
    .unwrap();
    assert_eq!(
        lines(&jar),
        [format!(
            "#HttpOnly_.example.com\tTRUE\t/x\tTRUE\t{}\ta\tb",
            NOW + 60
        )]
    );
    // `secure` from a host that is not secure drops it.
    let said = set(&mut jar, b"h.example.com", b"/", b"s=1; secure");
    assert_eq!(said.as_deref(), Some("skipped cookie because not 'secure'"));
}

/// A tab before an attribute is a blank, as a space is: `;\tSecure` is
/// the secure attribute (CVE-2026-80255).
#[test]
fn a_tab_before_an_attribute_is_a_blank() {
    let mut jar = running();
    let secure = Source::Server {
        host: b"example.com",
        path: b"/",
        secure: true,
    };
    jar.set_by(b"a=1;\tSecure;\tHttpOnly", secure, None, NOW, &mut 0)
        .unwrap();
    assert_eq!(
        lines(&jar),
        ["#HttpOnly_example.com\tFALSE\t/\tTRUE\t0\ta\t1"]
    );
    let said = set(&mut jar, b"h.example.com", b"/", b"s=1;\tsecure");
    assert_eq!(said.as_deref(), Some("skipped cookie because not 'secure'"));
}

/// A file's lines, sorted: the jar writes the newest first, which a
/// file read back makes the oldest.
fn sorted_lines(text: &[u8]) -> Vec<&[u8]> {
    let mut lines: Vec<&[u8]> = text.split(|&b| b == b'\n').collect();
    lines.sort_unstable();
    lines
}

/// A cookie line the reader takes for a comment: its domain starts with
/// `#`, which C writes as it is and reads back as a comment
/// (`get_netscape_format`, `parse_netscape`). Comments have no tab.
fn read_as_comment(line: &[u8]) -> bool {
    let line = line.strip_prefix(b"#HttpOnly_").unwrap_or(line);
    line.first() == Some(&b'#') && line.contains(&b'\t')
}

/// A cookie line as reading it back keeps it: a domain that still starts
/// with a dot, kept from a line whose domain had two, with no tail match,
/// is written with its dot and read back without it, one dot being all
/// the reader skips (`parse_netscape`). C's build does the same: `..x`
/// loaded is written `.x`, which loaded is written `x`.
fn as_read_back(line: &[u8]) -> Vec<u8> {
    let (http_only, rest) = match line.strip_prefix(b"#HttpOnly_") {
        Some(rest) => (&b"#HttpOnly_"[..], rest),
        None => (&b""[..], line),
    };
    let Some(tab) = rest.iter().position(|&b| b == b'\t') else {
        return line.to_vec();
    };
    let (domain, after) = rest.split_at(tab);
    let tail_match = after[1..].split(|&b| b == b'\t').next();
    let domain = match domain.strip_prefix(b".") {
        Some(rest) if tail_match == Some(b"FALSE") => rest,
        _ => domain,
    };
    [http_only, domain, after].concat()
}

/// A domain given with two dots and no tail match keeps one, is written
/// with it, and loses it when read back, as C's build does (measured
/// 2026-11-20 with `-b` and `-c`).
#[test]
fn a_domain_with_two_dots_loses_one_each_load() {
    let written = |file: &[u8]| {
        let mut jar = Jar::default();
        jar.load(file, false, true, None, NOW, &mut 0, |_| {})
            .unwrap();
        let mut out = Vec::new();
        jar.file(NOW, &mut out).unwrap();
        out
    };
    let once = written(b"..cTRUE\t/\tFALSE\t0\ta\t1\n");
    let line = b".cTRUE\tFALSE\t/\tFALSE\t0\ta\t1";
    assert!(sorted_lines(&once).contains(&&line[..]));
    let twice = written(&once);
    assert!(sorted_lines(&twice).contains(&&line[1..]));
    assert_eq!(as_read_back(line), line[1..].to_vec());
}

/// A cookie whose domain starts with `#` is written as C writes it, and
/// read back as C reads it: as a comment, that cookie alone lost.
#[test]
fn a_domain_starting_with_a_hash_is_lost_alone() {
    let mut jar = Jar::default();
    let file = b".#x.com\tFALSE\t/\tFALSE\t0\ta\t1\nexample.com\tFALSE\t/\tFALSE\t0\tb\t2\n";
    jar.load(file, false, true, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(jar.len(), 2);
    let mut out = Vec::new();
    jar.file(NOW, &mut out).unwrap();
    let text = String::from_utf8(out.clone()).unwrap();
    assert!(
        text.contains("\n#x.com\tFALSE\t/\tFALSE\t0\ta\t1"),
        "{text}"
    );
    let mut back = Jar::default();
    back.load(&out, false, true, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(back.len(), 1);
}

/// A jar written out is read back whole, a cookie as long as a cookie
/// may be among the rest (CVE-2026-92386: C's writer made a line its
/// reader stopped at, dropping every cookie after it).
#[test]
fn a_jar_written_is_read_back_whole() {
    let mut jar = running();
    let long = format!("long={}", "v".repeat(4000));
    for value in [&b"before=1"[..], long.as_bytes(), b"after=1"] {
        let said = set(&mut jar, b"example.com", b"/", value).unwrap_or_default();
        assert!(said.starts_with("Added cookie"), "{said}");
    }
    let mut out = Vec::new();
    jar.file(NOW, &mut out).unwrap();
    let mut back = Jar::default();
    back.load(&out, false, true, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(back.len(), 3);
    let mut again = Vec::new();
    back.file(NOW, &mut again).unwrap();
    assert_eq!(sorted_lines(&again), sorted_lines(&out));
}

/// The longest row there is, is read back; a cookie whose row would be
/// longer than the reader takes fails the whole file, as C's does, and
/// leaves no file whose cookies after it are lost.
#[test]
fn a_row_too_long_to_read_back_is_not_written() {
    let load = |file: &[u8]| {
        let mut jar = Jar::default();
        jar.load(file, false, false, None, NOW, &mut 0, |_| {})
            .unwrap();
        jar
    };
    let row = |len: usize| {
        let mut row = b"example.com\tFALSE\t/\tFALSE\t0\tn\t".to_vec();
        row.resize(len, b'v');
        row.push(b'\n');
        row
    };
    let after = b"example.com\tFALSE\t/\tFALSE\t0\tafter\t1\n";
    let mut out = Vec::new();
    let mut jar = load(&[&row(LONGEST_ROW)[..], after].concat());
    jar.file(NOW, &mut out).unwrap();
    assert_eq!(load(&out).len(), 2);

    // One more is read, but not written.
    let mut jar = load(&[&row(LONGEST_ROW + 1)[..], after].concat());
    assert_eq!(jar.len(), 2);
    assert_eq!(jar.file(NOW, &mut Vec::new()), Err(OutOfMemory));
}

#[test]
fn drops_what_c_drops() {
    let mut jar = running();
    for (value, says) in [
        (&b"novalue"[..], "invalid cookie, dropped"),
        (b"=v", "invalid cookie, dropped"),
        (b"a\x01=v", "invalid octets in name, cookie dropped"),
        (b"a=v\x7f", "invalid octets in value, cookie dropped"),
        (
            b"a=b; domain=other.com",
            "skipped cookie with bad tailmatch domain: other.com",
        ),
        // Without a list of public suffixes, a domain needs a dot.
        (
            b"a=b; domain=.com",
            "skipped cookie with bad tailmatch domain: com",
        ),
    ] {
        assert_eq!(
            set(&mut jar, b"www.example.com", b"/", value).as_deref(),
            Some(says),
            "{}",
            value.escape_ascii()
        );
    }
    let mut big = b"n=".to_vec();
    big.resize(2 + 4096, b'v');
    assert_eq!(
        set(&mut jar, b"example.com", b"/", &big).as_deref(),
        Some("oversized cookie dropped, name/val 1 + 4096 bytes")
    );
    big.pop();
    assert!(set(&mut jar, b"example.com", b"/", &big).is_some_and(|s| s.starts_with("Added")));
    // Past 5000 bytes, a line is passed over without a word.
    let mut long = b"n=v; path=/".to_vec();
    long.resize(5001, b'x');
    assert_eq!(set(&mut jar, b"example.com", b"/", &long), None);
    // A field with no value is too; one of a blank is said.
    for (value, says) in [
        (&b""[..], None),
        (b"\r\n", None),
        (b" \r\n", Some("invalid cookie, dropped")),
    ] {
        assert_eq!(set(&mut jar, b"example.com", b"/", value).as_deref(), says);
    }
    assert_eq!(jar.len(), 1);
}

#[test]
fn caps_expiry_at_400_days() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"a=b; max-age=99999999999");
    set(
        &mut jar,
        b"example.com",
        b"/",
        b"c=d; expires=Fri, 13-Feb-2525 11:56:27 GMT",
    );
    // `Max-Age` goes before `Expires`; a negative one expires it.
    set(
        &mut jar,
        b"example.com",
        b"/",
        b"e=f; max-age=-1; expires=Fri, 13-Feb-2525 11:56:27 GMT",
    );
    let cap = (NOW + 400 * 24 * 3600 + 30) / 60 * 60;
    let want: Vec<_> = [("a", "b", cap), ("c", "d", cap), ("e", "f", 1)]
        .iter()
        .map(|(n, v, e)| format!("example.com\tFALSE\t/\tFALSE\t{e}\t{n}\t{v}"))
        .collect();
    assert_eq!(lines(&jar), want);
}

/// `Max-Age` and `Expires` as `parse_maxage` and `parse_expires` read
/// them: the last date that can be read wins unless a `Max-Age` counted;
/// a `Max-Age` that cannot be read, with bytes after its number or one
/// quote of two, leaves the expiry as it was. One too large to read is the
/// largest, capped at 400 days as any other; one as large and negative
/// expires the cookie at once, unless an `Expires` follows.
#[test]
fn reads_max_age_and_expires_as_c() {
    let mut jar = running();
    let date = |y: &str| format!("expires=Fri, 13-Feb-{y} 11:56:27 GMT");
    // 2037 is past the 400-day cap from `NOW`.
    let soon = (NOW + MAX_AGE + 30) / 60 * 60;
    for (name, attrs) in [
        (
            "last",
            format!("{}; {}; expires=bad", date("1999"), date("2037")),
        ),
        ("quoted", "max-age=\"60\"".to_owned()),
        ("minus0", "max-age=-0".to_owned()),
        ("junk", format!("{}; max-age=60x", date("2037"))),
        ("none", format!("{}; max-age=x", date("2037"))),
        ("kept", "max-age=60; max-age=5x".to_owned()),
        ("huge", "max-age=99999999999999999999".to_owned()),
        ("hugeq", "max-age=\"99999999999999999999\"".to_owned()),
        (
            "hugewins",
            format!("max-age=99999999999999999999; {}", date("1999")),
        ),
        ("hugejunk", "max-age=99999999999999999999x".to_owned()),
        ("far", "max-age=99999999999x".to_owned()),
        ("open", "max-age=\"60".to_owned()),
        ("close", "max-age=60\"".to_owned()),
        ("quotes", "max-age=\"".to_owned()),
        ("minus", "max-age=-".to_owned()),
        ("below", "max-age=-99999999999999999999".to_owned()),
        (
            "belowdate",
            format!("max-age=-99999999999999999999; {}", date("2037")),
        ),
        ("belowjunk", "max-age=-99999999999999999999x".to_owned()),
        ("after", format!("max-age=x; {}", date("2037"))),
    ] {
        let line = format!("{name}=v; {attrs}");
        set(&mut jar, b"example.com", b"/", line.as_bytes());
    }
    let mut got = lines(&jar);
    got.sort();
    let mut want: Vec<_> = [
        ("after", soon),
        // Only a cookie that has expired is swept out as others are stored,
        // `below` and `minus0` among them.
        ("belowdate", soon),
        ("belowjunk", 0),
        ("close", 0),
        ("far", 0),
        ("huge", soon),
        ("hugejunk", 0),
        ("hugeq", soon),
        ("hugewins", soon),
        ("junk", soon),
        ("kept", NOW + 60),
        ("last", soon),
        ("minus", 0),
        ("none", soon),
        ("open", 0),
        ("quoted", NOW + 60),
        ("quotes", 0),
    ]
    .iter()
    .map(|(n, e)| format!("example.com\tFALSE\t/\tFALSE\t{e}\t{n}\tv"))
    .collect();
    want.sort();
    assert_eq!(got, want);
}

/// Every slash a path ends in is dropped but its first, from an attribute,
/// the request's path and a file's line alike: `/a//` is `/a`, sent for
/// `/a` too.
#[test]
fn drops_all_the_slashes_a_path_ends_in() {
    let mut jar = running();
    for (name, path) in [
        ("a", "/a//"),
        ("b", "\"/a/b///\""),
        ("c", "///"),
        ("d", "/"),
    ] {
        let line = format!("{name}=1; path={path}");
        set(&mut jar, b"example.com", b"/", line.as_bytes());
    }
    set(&mut jar, b"example.com", b"/e//x", b"e=1");
    jar.add_line(
        b"example.com\tFALSE\t/f//\tFALSE\t0\tf\t1",
        None,
        NOW,
        &mut 0,
    )
    .unwrap();
    let mut got = lines(&jar);
    got.sort();
    let mut want = [
        ("/a", "a"),
        ("/a/b", "b"),
        ("/", "c"),
        ("/", "d"),
        ("/e", "e"),
        ("/f", "f"),
    ]
    .map(|(path, name)| format!("example.com\tFALSE\t{path}\tFALSE\t0\t{name}\t1"));
    want.sort();
    assert_eq!(got, want);
    assert_eq!(
        sent(&jar, b"example.com", b"/a", false),
        ["a=1", "d=1", "c=1"]
    );
}

/// A `Path` not starting with `/` (inside quotes or not) is ignored, and
/// the default path is used.
#[test]
fn ignores_a_path_without_a_slash() {
    let mut jar = running();
    set(
        &mut jar,
        b"example.com",
        b"/we/want/x",
        b"a=1; path=slashless",
    );
    set(&mut jar, b"example.com", b"/", b"b=2; path=\"slashless\"");
    set(&mut jar, b"example.com", b"/", b"c=3; path=/p; path=q");
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(
        got,
        [
            "example.com\tFALSE\t/\tFALSE\t0\tb\t2",
            "example.com\tFALSE\t/p\tFALSE\t0\tc\t3",
            "example.com\tFALSE\t/we/want\tFALSE\t0\ta\t1",
        ]
    );
}

#[test]
fn reads_netscape_lines_as_c() {
    let mut jar = Jar::default();
    let file = b"# a comment\n\
        .example.com\tTRUE\t/p/\tFALSE\t0\tfull\tv\n\
        #HttpOnly_example.com\tFALSE\t/\tFALSE\t2000000000\th\tw\n\
        example.com\tT\t\t0\tempty\n\
        example.com\tFALSE\t\tFALSE\t0\tshifted\tv\n\
        example.com\tFALSE\tFALSE\t0\tnopath\tx\n\
        example.com\tFALSE\t/\tTRUE\t0\tsec\ty\n\
        example.com\tFALSE\t/\tFALSE\tsoon\tbad\tz\n\
        example.com\tFALSE\t/\tFALSE\t0\tctl\t\x01\n\
        example.com\tFALSE\t/\tFALSE\t0\ttoo\tmany\tfields\n\
        \tFALSE\t/\tFALSE\t0\tnodomain\tv\n\
        .\tFALSE\t/\tFALSE\t0\tdot\tv\n\
        example.com\tFALSE\t/\tFALSE\t0\t\tnoname\n\
        \n";
    jar.load(file, false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert!(jar.running());
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(
        got,
        [
            "#HttpOnly_example.com\tFALSE\t/\tFALSE\t2000000000\th\tw",
            // An empty path reads as the secure field, and the fields
            // after it move up one: a line that wrote one is lost.
            ".example.com\tTRUE\t/\tTRUE\t0\tempty\t",
            ".example.com\tTRUE\t/p\tFALSE\t0\tfull\tv",
            "example.com\tFALSE\t/\tFALSE\t0\tnopath\tx",
            "example.com\tFALSE\t/\tTRUE\t0\tsec\ty",
        ]
    );
}

/// A file's or the application's line whose path, out of its quotes, is
/// not empty and does not start with a slash is dropped, silently as C
/// drops a line; an empty one is `/`, as in C. C keeps the cookie with
/// path `/`, sent to every path (DIVERGENCE.md): measured with `-b` and
/// `-c`, `foo` and `"foo"` written as `/` and sent to `/other/x`.
#[test]
fn a_line_s_path_without_a_slash_drops_it() {
    let file = b"example.com\tFALSE\tfoo\tFALSE\t0\tbare\tv\n\
        example.com\tFALSE\t\"foo\"\tFALSE\t0\tquoted\tv\n\
        example.com\tFALSE\t\"foo\tFALSE\t0\topen\tv\n\
        example.com\tFALSE\t\"\"\tFALSE\t0\tempty\tv\n\
        example.com\tFALSE\t\"\tFALSE\t0\tquote\tv\n\
        example.com\tFALSE\t\"/p\"\tFALSE\t0\tslash\tv\n";
    let mut jar = Jar::default();
    jar.load(file, false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    let mut got = lines(&jar);
    got.sort();
    let want = [
        "example.com\tFALSE\t/\tFALSE\t0\tempty\tv",
        "example.com\tFALSE\t/\tFALSE\t0\tquote\tv",
        "example.com\tFALSE\t/p\tFALSE\t0\tslash\tv",
    ];
    assert_eq!(got, want);
    let mut went = sent(&jar, b"example.com", b"/other/x", false);
    went.sort();
    assert_eq!(went, ["empty=v", "quote=v"]);
    let mut jar = Jar::default();
    for line in file.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        jar.add_line(line, None, NOW, &mut 0).unwrap();
    }
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(got, want);
}

#[test]
fn passes_over_session_cookies_in_a_new_session() {
    let mut jar = Jar::default();
    let file = b"example.com\tFALSE\t/\tFALSE\t0\tsession\tv\n\
        example.com\tFALSE\t/\tFALSE\t2000000000\tkept\tw\n\
        Set-Cookie: hdr=x; domain=example.com\n";
    jar.load(file, true, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(
        lines(&jar),
        ["example.com\tFALSE\t/\tFALSE\t2000000000\tkept\tw"]
    );
    jar.load(file, false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(jar.len(), 3);
}

/// A `Set-Cookie:` line read from a file has no request to take a
/// path from: without one of its own its path is `/`, so a cookie of
/// the same name a server then sets without TLS may not overlay it when
/// it is secure (`storecookie`, test 3612).
#[test]
fn a_file_s_set_cookie_line_without_a_path_has_the_root() {
    let mut jar = Jar::default();
    let file = b"Set-Cookie: nopath=import; domain=example.com; Secure;\n\
        Set-Cookie: withpath=name; domain=example.com; Secure; path=\"/\";\n";
    jar.load(file, false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    assert_eq!(
        lines(&jar),
        [
            ".example.com\tTRUE\t/\tTRUE\t0\tnopath\timport",
            ".example.com\tTRUE\t/\tTRUE\t0\twithpath\tname"
        ]
    );
    set(
        &mut jar,
        b"example.com",
        b"/",
        b"nopath=update; domain=example.com;",
    );
    assert_eq!(
        sent(&jar, b"example.com", b"/36120002", true),
        ["withpath=name", "nopath=import"]
    );
}

/// A file's line fits what C reads it into up to 8000001 bytes with its
/// newline, the last line counted with the newline C adds to it; a
/// longer one stops the file with `TooLarge`, the cookies before it
/// kept, those after it never read, and the jar started all the same
/// (`cookie_load`, `Curl_get_line`; measured on the C build with
/// `curl -b`: exit 100 and the jar written with the first cookie alone).
#[test]
fn a_file_s_line_too_long_stops_it() {
    const FIT: usize = 8_000_001;
    let first = b"example.com\tFALSE\t/\tFALSE\t0\tone\t1\n";
    let after = b"example.com\tFALSE\t/\tFALSE\t0\ttwo\t2\n";
    for (len, last, ok) in [
        (FIT, false, true),
        (FIT + 1, false, false),
        (FIT - 1, true, true),
        (FIT, true, false),
    ] {
        // A comment of `len` bytes, its newline counted unless last.
        let mut file = first.to_vec();
        file.push(b'#');
        file.resize(file.len() + len - 1 - usize::from(!last), b'x');
        if !last {
            file.push(b'\n');
            file.extend_from_slice(after);
        }
        let mut jar = Jar::default();
        let loaded = jar
            .load(&file, false, false, None, NOW, &mut 0, |_| {})
            .map(drop);
        let want: &[&str] = match ok {
            true => {
                assert_eq!(loaded, Ok(()), "{len} bytes, last {last}");
                &["one", "two"][..1 + usize::from(!last)]
            }
            false => {
                assert_eq!(loaded, Err(LoadError::TooLarge), "{len} bytes, last {last}");
                &["one"]
            }
        };
        assert!(jar.running(), "{len} bytes, last {last}");
        assert_eq!(names(&jar), want, "{len} bytes, last {last}");
    }
}

#[test]
fn replaces_in_place_of_time_and_keeps_live_cookies() {
    let mut jar = Jar::default();
    jar.load(
        b"example.com\tFALSE\t/\tFALSE\t0\ta\tfile\n",
        false,
        false,
        None,
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    set(&mut jar, b"example.com", b"/", b"b=1");
    // The server's replaces the file's, keeping its creation time: older
    // than `b`, it goes after it.
    let said = set(&mut jar, b"example.com", b"/", b"a=live");
    assert_eq!(
        said.as_deref(),
        Some("Replaced cookie a=\"live\" for domain example.com, path /, expire 0")
    );
    assert_eq!(jar.len(), 2);
    assert_eq!(sent(&jar, b"example.com", b"/", false), ["b=1", "a=live"]);
    // A file read again does not replace what a server set.
    jar.load(
        b"example.com\tFALSE\t/\tFALSE\t0\ta\tfile\n",
        false,
        false,
        None,
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert_eq!(sent(&jar, b"example.com", b"/", false), ["b=1", "a=live"]);
}

#[test]
fn refuses_to_overlay_a_secure_cookie() {
    let mut jar = running();
    let mut n = 0;
    let secure = Source::Server {
        host: b"example.com",
        path: b"/",
        secure: true,
    };
    jar.set_by(b"a=s; secure; path=/login", secure, None, NOW, &mut n)
        .unwrap();
    let said = set(&mut jar, b"example.com", b"/", b"a=plain; path=/login/en");
    assert_eq!(
        said.as_deref(),
        Some("cookie 'a' for domain 'example.com' dropped, would overlay an existing cookie")
    );
    // Though C's comment says `/loginhelper` may, it compares the old
    // path's first segment as a prefix.
    assert!(
        set(
            &mut jar,
            b"example.com",
            b"/",
            b"a=plain; path=/loginhelper"
        )
        .is_some_and(|s| s.contains("overlay"))
    );
    assert!(
        set(&mut jar, b"example.com", b"/", b"a=plain; path=/other")
            .is_some_and(|s| s.starts_with("Added"))
    );
}

#[test]
fn matches_hosts_paths_and_security_as_c() {
    let mut jar = running();
    let mut n = 0;
    let secure = Source::Server {
        host: b"www.example.com",
        path: b"/",
        secure: true,
    };
    jar.set_by(b"s=1; secure", secure, None, NOW, &mut n)
        .unwrap();
    set(
        &mut jar,
        b"www.example.com",
        b"/",
        b"d=1; domain=example.com",
    );
    set(&mut jar, b"www.example.com", b"/", b"h=1");
    set(&mut jar, b"www.example.com", b"/", b"p=1; path=/dir");
    set(
        &mut jar,
        b"www.example.com",
        b"/",
        b"longer=1; path=/dir/sub",
    );
    assert_eq!(
        sent(&jar, b"www.example.com", b"/dir/sub/x", false),
        ["longer=1", "p=1", "h=1", "d=1"]
    );
    // A longer domain goes first, then the newer.
    assert_eq!(
        sent(&jar, b"www.example.com", b"/dirt", true),
        ["h=1", "s=1", "d=1"]
    );
    assert_eq!(sent(&jar, b"a.example.com", b"/", true), ["d=1"]);
    assert_eq!(sent(&jar, b"WWW.EXAMPLE.COM", b"", false), ["h=1", "d=1"]);
    assert!(sent(&jar, b"badexample.com", b"/", true).is_empty());
    // A host that ends in the domain, but not after a dot, is not in it;
    // it hashes with the domain, so the jar looks at the cookie.
    set(
        &mut jar,
        b"www.example.com",
        b"/",
        b"w=1; domain=www.example.com",
    );
    assert_eq!(sent(&jar, b"awww.example.com", b"/", true), ["d=1"]);
}

/// A cookie with no domain, from a cookie file or the application's list,
/// goes to every host named by an address, IPv4 or IPv6, and to no host
/// named by a name, whichever bucket the name's cookies are in. This is curl/curl#24048's behaviour, closed upstream as
/// not a bug, and kept on purpose as C has it (DIVERGENCE.md, "Residuals
/// shared with C").
#[test]
fn a_cookie_without_a_domain_goes_to_every_address() {
    let mut jar = running();
    jar.load(
        b"Set-Cookie: file=1\n",
        false,
        false,
        None,
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    jar.add_line(b"Set-Cookie: list=2", None, NOW, &mut 0)
        .unwrap();
    assert_eq!(lines(&jar), Vec::<String>::new(), "neither has a domain");
    for host in [&b"127.0.0.1"[..], b"192.0.2.7", b"::1", b"2001:db8::1"] {
        assert_eq!(
            sent(&jar, host, b"/", false),
            ["list=2", "file=1"],
            "{}",
            host.escape_ascii()
        );
    }
    for host in [&b"localhost"[..], b"example.com"] {
        assert!(sent(&jar, host, b"/", false).is_empty());
    }
    let mut beside = 0;
    for i in 0..500 {
        let host = format!("www.site{i}.com");
        beside += usize::from(bucket(Some(host.as_bytes())) == bucket(None));
        assert!(
            sent(&jar, host.as_bytes(), b"/", false).is_empty(),
            "{host}"
        );
    }
    assert!(beside > 0, "a name is looked for in their bucket");
}

#[test]
fn caps_the_cookies_a_request_sends() {
    let mut jar = Jar::default();
    let mut file = Vec::new();
    for i in 0..200 {
        file.extend_from_slice(format!("example.com\tFALSE\t/\tFALSE\t0\tc{i}\tv\n").as_bytes());
    }
    jar.load(&file, false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    let m = jar.matching(b"example.com", b"/", false, 0).unwrap();
    assert_eq!(m.cookies.len(), 150);
    assert_eq!(
        m.limited.unwrap().line(|p| p.concat()),
        b"Included max number of cookies (150) in request!"
    );
}

/// 150 that match are all sent and nothing is said; the 151st is said.
#[test]
fn says_the_cookies_are_capped_only_when_one_is_left_out() {
    for (stored, capped) in [(150, false), (151, true)] {
        let mut jar = Jar::default();
        let file: String = (0..stored)
            .map(|i| format!("example.com\tFALSE\t/\tFALSE\t0\tc{i}\tv\n"))
            .collect();
        jar.load(file.as_bytes(), false, false, None, NOW, &mut 0, |_| {})
            .unwrap();
        let m = jar.matching(b"example.com", b"/", false, 0).unwrap();
        assert_eq!((m.cookies.len(), m.limited.is_some()), (150, capped));
    }
}

/// Where not all fit, the cookies that the most hosts could have set go
/// first, whichever was stored first: those of a secure connection stay,
/// then those for the host alone, then those for the longest domain. What
/// is left is sent in the usual order.
#[test]
fn cookies_of_other_hosts_do_not_push_out_the_hosts_own() {
    let mut file = String::new();
    // A sibling's flood for the parent, over the paths that sort first.
    for i in 0..200 {
        file += &format!(".example.com\tTRUE\t/dir\tFALSE\t0\tflood{i}\tv\n");
    }
    file += "www.example.com\tFALSE\t/\tFALSE\t0\town\t1\n";
    file += ".www.example.com\tTRUE\t/\tFALSE\t0\tlonger\t1\n";
    file += ".example.com\tTRUE\t/\tTRUE\t0\tsafe\t1\n";
    let mut jar = Jar::default();
    jar.load(file.as_bytes(), false, false, None, NOW, &mut 0, |_| {})
        .unwrap();
    let m = jar.matching(b"www.example.com", b"/dir", true, 0).unwrap();
    let names: Vec<&[u8]> = m.cookies.iter().map(|co| co.name()).collect();
    assert_eq!(names.len(), 150);
    assert_eq!(names[147..], [&b"longer"[..], b"own", b"safe"]);
    // The size limit leaves them out alike: the line has room for the
    // three beside what is reserved, and for none of the flood's.
    let m = jar
        .matching(b"www.example.com", b"/dir", true, 8150)
        .unwrap();
    let names: Vec<&[u8]> = m.cookies.iter().map(|co| co.name()).collect();
    assert_eq!(names, [&b"longer"[..], b"own", b"safe"]);
    assert!(
        m.limited
            .unwrap()
            .line(|p| p.concat())
            .starts_with(b"Restricted outgoing cookies due to header size, 'flood")
    );
}

/// However many match, by number or by size, the ones sent are the best
/// of them all: where a flood of another host's was stored, before, after
/// or between, changes nothing, neither which are sent nor what is said of
/// those left out. C looks at 600, or four lines' worth
/// (curl/curl#24402, DIVERGENCE.md).
#[test]
fn a_flood_of_any_length_hides_no_cookie() {
    let own = [
        "www.example.com\tFALSE\t/\tFALSE\t0\tsid\t1\n",
        "www.example.com\tFALSE\t/\tTRUE\t0\tsafe\t1\n",
    ];
    let big = "v".repeat(4000);
    for (count, value) in [(9, &big[..]), (599, "v"), (600, "v"), (5000, "v")] {
        // The second half could be set by fewer hosts than the first.
        let flood = |i: usize| {
            let domain = if i * 2 < count { "" } else { "www" };
            let domain = format!("{domain}.example.com");
            let domain = format!(".{}", domain.trim_start_matches('.'));
            format!("{domain}\tTRUE\t/\tFALSE\t0\tf{i:04}\t{value}\n")
        };
        let floods: Vec<String> = (0..count).map(flood).collect();
        let mut said = Vec::new();
        for order in 0..4 {
            let mut lines: Vec<&str> = floods.iter().map(String::as_str).collect();
            match order {
                0 => lines.extend(own),
                1 => lines.splice(..0, own).for_each(drop),
                2 => lines.splice(count / 2..count / 2, own).for_each(drop),
                _ => {
                    lines.extend(own);
                    lines.rotate_left(count / 2);
                }
            }
            let mut jar = Jar::default();
            jar.load(
                lines.concat().as_bytes(),
                false,
                false,
                None,
                NOW,
                &mut 0,
                |_| {},
            )
            .unwrap();
            let m = jar.matching(b"www.example.com", b"/", true, 0).unwrap();
            let sent = |name: &[u8]| m.cookies.iter().any(|co| co.name() == name);
            assert!(sent(b"sid") && sent(b"safe"), "{count} {order}");
            assert!(m.cookies.len() <= MAX_SEND);
            // The rest the first half set goes last.
            let others = m.cookies.iter().filter(|co| co.tailmatch);
            assert!(
                others
                    .clone()
                    .all(|co| co.domain() == Some(b"www.example.com"))
            );
            said.push((m.cookies.len(), m.limited.unwrap().line(|p| p.concat())));
        }
        if count == 9 {
            // Which is the first left out goes by the newest.
            said.iter_mut().for_each(|s| s.1.clear());
        }
        said.dedup();
        assert_eq!(said.len(), 1, "{count}: {said:?}");
    }
}

#[test]
fn stores_50_set_cookie_lines_a_request() {
    let mut jar = running();
    let mut n = 0;
    for i in 0..60 {
        let line = format!("c{i}=v");
        jar.set_by(
            line.as_bytes(),
            server(b"example.com", b"/"),
            None,
            NOW,
            &mut n,
        )
        .unwrap();
    }
    assert_eq!((jar.len(), n), (50, 50));
}

#[test]
fn sweeps_expired_cookies() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"a=1; max-age=10");
    set(&mut jar, b"example.com", b"/", b"b=1");
    jar.sweep(NOW + 10);
    assert_eq!(jar.len(), 2);
    jar.sweep(NOW + 11);
    assert_eq!(sent(&jar, b"example.com", b"/", false), ["b=1"]);
    assert_eq!(jar.len(), 1);
}

#[test]
fn writes_a_file_newest_first() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"old=1");
    set(&mut jar, b"other.org", b"/", b"new=2; domain=other.org");
    let mut out = Vec::new();
    jar.file(NOW, &mut out).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "# Netscape HTTP Cookie File\n\
         # https://curl.se/docs/http-cookies.html\n\
         # This file was generated by libcurl! Edit at your own risk.\n\n\
         .other.org\tTRUE\t/\tFALSE\t0\tnew\t2\n\
         example.com\tFALSE\t/\tFALSE\t0\told\t1\n"
    );
}

#[test]
fn clears_all_or_the_session() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"a=1; max-age=100");
    set(&mut jar, b"example.com", b"/", b"b=1");
    jar.clear_session();
    assert_eq!(sent(&jar, b"example.com", b"/", false), ["a=1"]);
    jar.clear();
    assert_eq!(jar.len(), 0);
    assert!(jar.listed().next().is_none());
}

#[test]
fn takes_application_lines_of_both_forms() {
    let mut jar = Jar::default();
    let mut n = 0;
    jar.add_line(b"Set-Cookie: a=1; domain=example.com", None, NOW, &mut n)
        .unwrap();
    jar.add_line(b"example.com\tFALSE\t/\tTRUE\t0\tb\t2", None, NOW, &mut n)
        .unwrap();
    // A `Set-Cookie:` line counts against the request's.
    assert_eq!(n, 1);
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(
        got,
        [
            // No path: written as `/`.
            ".example.com\tTRUE\t/\tFALSE\t0\ta\t1",
            "example.com\tFALSE\t/\tTRUE\t0\tb\t2",
        ]
    );
}

/// A cookie is small and its strings are one block, name, value, path
/// and domain one after another, as C makes a cookie (`cookiedup`): a
/// jar of many cookies stays within C's memory (test 442).
#[test]
fn a_cookie_is_small_and_its_strings_one_block() {
    assert!(
        std::mem::size_of::<Cookie>() <= 64,
        "{}",
        std::mem::size_of::<Cookie>()
    );
    let mut jar = Jar::default();
    jar.add_line(
        b"example.com\tFALSE\t/p\tFALSE\t0\tname\tvalue",
        None,
        NOW,
        &mut 0,
    )
    .unwrap();
    let co = jar.listed().next().expect("stored");
    assert_eq!(co.text.bytes(), b"namevalue/pexample.com");
    assert_eq!(
        (co.name(), co.value(), co.path().bytes(), co.domain()),
        (
            &b"name"[..],
            &b"value"[..],
            &b"/p"[..],
            Some(&b"example.com"[..])
        )
    );
}

/// A cookie the application gives before any transfer is live, as a
/// server's is: a file read after it does not replace it, and a second
/// line of the application's does (`COOKIE_LIVE` from `cookielist`).
#[test]
fn an_application_cookie_is_kept_over_a_file_s() {
    for (first, second) in [
        (
            &b"example.com\tTRUE\t/\tFALSE\t0\thas_js\tfirst"[..],
            &b"example.com\tTRUE\t/\tFALSE\t0\thas_js\tmanual"[..],
        ),
        (
            b"Set-Cookie: has_js=first; domain=example.com; path=/",
            b"Set-Cookie: has_js=manual; domain=example.com; path=/",
        ),
    ] {
        let mut jar = Jar::default();
        let mut n = 0;
        jar.add_line(first, None, NOW, &mut n).unwrap();
        jar.add_line(second, None, NOW, &mut n).unwrap();
        let file = b"example.com\tTRUE\t/\tFALSE\t0\thas_js\t1\n";
        jar.load(file, false, true, None, NOW, &mut 0, |_| {})
            .unwrap();
        assert_eq!(
            lines(&jar),
            [".example.com\tTRUE\t/\tFALSE\t0\thas_js\tmanual"],
            "{}",
            String::from_utf8_lossy(first)
        );
    }
}

/// A list naming `com` and `co.uk` alone.
struct Two;

impl PublicSuffixes for Two {
    fn is_public_suffix(&self, domain: &[u8]) -> bool {
        domain == b"com" || domain == b"co.uk"
    }

    fn accepts(&self, host: &[u8], domain: &[u8]) -> bool {
        !self.is_public_suffix(domain) || host == domain
    }
}

#[test]
fn checks_public_suffixes() {
    let mut jar = running();
    let mut n = 0;
    let said = jar
        .set_by(
            b"a=1; domain=com",
            server(b"x.com", b"/"),
            Some(&Two),
            NOW,
            &mut n,
        )
        .unwrap()
        .map(|s| said_text(&s));
    assert_eq!(
        said.as_deref(),
        Some("cookie 'a' dropped, domain 'x.com' must not set cookies for 'com'")
    );
    // The domain is named as it is checked, without its last dot, and the
    // host as it is (test 977's line on the C build).
    let said = jar
        .set_by(
            b"a=1; domain=.com.",
            server(b"x.com.", b"/"),
            Some(&Two),
            NOW,
            &mut n,
        )
        .unwrap()
        .map(|s| said_text(&s));
    assert_eq!(
        said.as_deref(),
        Some("cookie 'a' dropped, domain 'x.com.' must not set cookies for 'com'")
    );
    // A suffix may set one for itself alone.
    jar.set_by(
        b"b=1; domain=co.uk",
        server(b"CO.UK", b"/"),
        Some(&Two),
        NOW,
        &mut n,
    )
    .unwrap();
    assert_eq!(lines(&jar), ["co.uk\tFALSE\t/\tFALSE\t0\tb\t1"]);
    // With a list, a domain needs no dot.
    jar.set_by(
        b"c=1; domain=localhost",
        server(b"localhost", b"/"),
        Some(&Two),
        NOW,
        &mut n,
    )
    .unwrap();
    assert_eq!(jar.len(), 2);
    // A file's cookie on a suffix goes to that domain alone.
    jar.load(
        b".com\tTRUE\t/\tFALSE\t0\tf\t1\n",
        false,
        false,
        Some(&Two),
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert!(lines(&jar).contains(&"com\tFALSE\t/\tFALSE\t0\tf\t1".into()));
}

#[test]
fn requires_what_prefixes_promise() {
    let mut jar = running();
    let mut n = 0;
    let secure = Source::Server {
        host: b"example.com",
        path: b"/",
        secure: true,
    };
    for line in [
        &b"__Secure-a=1"[..],
        b"__Host-b=1; secure; path=/x",
        b"__Host-c=1; secure; domain=example.com",
        b"__secure-a=1",
        b"__SECURE-a=1",
        b"__host-b=1; secure; path=/x",
        b"__hOST-c=1; secure; domain=example.com",
    ] {
        assert!(
            jar.set_by(line, secure, None, NOW, &mut n)
                .unwrap()
                .is_none()
        );
    }
    for line in [
        &b"__Secure-a=1; secure"[..],
        b"__Host-b=1; secure; path=/",
        b"__secure-c=1; secure",
        b"__HOST-d=1; secure; path=/",
        b"__Hos=1",
    ] {
        assert!(
            jar.set_by(line, secure, None, NOW, &mut n)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(jar.len(), 5);
    // In a file, a prefix is one as written.
    assert_eq!(Prefix::of_filed(b"__secure-a"), Prefix::None);
    assert_eq!(Prefix::of_filed(b"__Secure-a"), Prefix::Secure);
    assert_eq!(Prefix::of_filed(b"__Host-a"), Prefix::Host);
}

#[test]
fn writes_negative_expiry_with_its_sign() {
    let mut buf = [0u8; 20];
    assert_eq!(signed(-12, &mut buf), b"-12");
    assert_eq!(signed(i64::MIN, &mut buf), b"-9223372036854775808");
    assert_eq!(signed(0, &mut buf), b"0");
}

/// A list that could not be had.
struct Missing;

impl crate::cookie::SuffixCheck for Missing {
    fn with_list(&self, ask: &mut dyn FnMut(Option<&dyn PublicSuffixes>)) {
        ask(None);
    }
}

#[test]
fn without_the_list_every_domain_is_refused() {
    let mut jar = running();
    let mut n = 0;
    let said = jar
        .set_by(
            b"a=1",
            server(b"example.com", b"/"),
            Some(&Missing),
            NOW,
            &mut n,
        )
        .unwrap()
        .map(|s| said_text(&s));
    assert_eq!(
        said.as_deref(),
        Some(
            "libpsl problem, rejecting cookie for safety\n\
             cookie 'a' dropped, domain 'example.com' must not set cookies for 'example.com'"
        )
    );
    // An address needs no list.
    jar.set_by(
        b"b=1",
        server(b"127.0.0.1", b"/"),
        Some(&Missing),
        NOW,
        &mut n,
    )
    .unwrap();
    assert_eq!(jar.len(), 1);
}

/// Store `value` as `host` sets it at `now`, over a connection that is not
/// secure; what the jar said.
fn set_at(jar: &mut Jar, host: &[u8], value: &[u8], now: i64) -> Option<String> {
    let mut n = 0;
    let said = jar
        .set_by(value, server(host, b"/"), None, now, &mut n)
        .unwrap();
    said.map(|s| said_text(&s))
}

fn names(jar: &Jar) -> Vec<String> {
    let mut names: Vec<_> = jar
        .listed()
        .map(|co| String::from_utf8(co.name().to_vec()).unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn sweeps_from_the_earliest_expiry() {
    // A cookie that expires before those stored earlier is swept when it
    // does; one that expires later does not delay that.
    let mut jar = running();
    for value in [
        &b"a=1; max-age=10"[..],
        b"b=1; max-age=5",
        b"c=1; max-age=20",
    ] {
        set(&mut jar, b"example.com", b"/", value);
    }
    jar.sweep(NOW + 6);
    assert_eq!(names(&jar), ["a", "c"]);
    assert_eq!(jar.len(), 2);

    // A sweep finds the earliest of those left, not the last it looked
    // at.
    let mut jar = running();
    for value in [
        &b"x=1; max-age=1"[..],
        b"b=1; max-age=5",
        b"a=1; max-age=10",
    ] {
        set(&mut jar, b"example.com", b"/", value);
    }
    jar.sweep(NOW + 2);
    assert_eq!(names(&jar), ["a", "b"]);
    jar.sweep(NOW + 6);
    assert_eq!(names(&jar), ["a"]);
}

#[test]
fn a_server_s_cookie_sweeps_and_a_file_s_line_does_not() {
    // Storing what a server sets sweeps first.
    let mut jar = running();
    set_at(&mut jar, b"example.com", b"a=1; max-age=10", NOW);
    set_at(&mut jar, b"example.com", b"b=1", NOW + 20);
    assert_eq!(jar.len(), 1);
    assert_eq!(names(&jar), ["b"]);

    // A file is swept once it is read: an expired cookie a later line
    // replaces gives it its creation time, older than the line between.
    let mut jar = Jar::default();
    jar.load(
        b"example.com\tFALSE\t/\tFALSE\t5\ta\told\n\
          example.com\tFALSE\t/\tFALSE\t0\tb\t1\n\
          example.com\tFALSE\t/\tFALSE\t0\ta\tnew\n",
        false,
        false,
        None,
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    let mut out = Vec::new();
    jar.file(NOW, &mut out).unwrap();
    assert!(
        out.ends_with(
            b"\n\nexample.com\tFALSE\t/\tFALSE\t0\tb\t1\n\
              example.com\tFALSE\t/\tFALSE\t0\ta\tnew\n"
        ),
        "{}",
        out.escape_ascii()
    );
}

#[test]
fn files_and_the_application_are_not_checked_against_suffixes() {
    // Without the list a server's cookie is refused; the application's
    // lines and a reload's are taken all the same.
    let mut jar = Jar::default();
    let mut n = 0;
    jar.add_line(
        b"example.com\tFALSE\t/\tFALSE\t0\tapp\t1",
        Some(&Missing),
        NOW,
        &mut n,
    )
    .unwrap();
    jar.load(
        b"example.com\tFALSE\t/\tFALSE\t0\treload\t1\n",
        false,
        true,
        Some(&Missing),
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert_eq!(names(&jar), ["app", "reload"]);
    // A file read untrusted is checked.
    jar.load(
        b"example.com\tFALSE\t/\tFALSE\t0\tfile\t1\n",
        false,
        false,
        Some(&Missing),
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert_eq!(names(&jar), ["app", "reload"]);
}

#[test]
fn replaces_only_the_same_domain_and_path() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"a=1");
    // A server replaces its own.
    assert!(set(&mut jar, b"example.com", b"/", b"a=2").is_some_and(|s| s.starts_with("Replaced")));
    // The same domain for the hosts below it is another cookie.
    assert!(
        set(&mut jar, b"example.com", b"/", b"a=3; domain=example.com")
            .is_some_and(|s| s.starts_with("Added"))
    );
    assert_eq!(jar.len(), 2);

    // Lines without a domain replace one another.
    let mut jar = Jar::default();
    jar.load(
        b"Set-Cookie: a=1\nSet-Cookie: a=2\n",
        false,
        false,
        None,
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert_eq!(jar.len(), 1);
}

#[test]
fn a_secure_cookie_is_not_overlaid_from_a_domain_it_covers() {
    let mut jar = running();
    let mut n = 0;
    let secure = Source::Server {
        host: b"www.example.com",
        path: b"/",
        secure: true,
    };
    jar.set_by(
        b"a=s; secure; domain=example.com; path=/login/en",
        secure,
        None,
        NOW,
        &mut n,
    )
    .unwrap();
    // The host's own domain is below the secure cookie's.
    assert!(
        set(
            &mut jar,
            b"www.example.com",
            b"/",
            b"a=plain; path=/login/fr"
        )
        .is_some_and(|s| s.contains("overlay"))
    );
    // Only the old path's first segment is compared.
    assert!(
        set(&mut jar, b"www.example.com", b"/", b"a=plain; path=/logi")
            .is_some_and(|s| s.starts_with("Added"))
    );
    // A cookie for a sibling host, hashed with it, overlays nothing.
    jar.set_by(b"b=s; secure; path=/login", secure, None, NOW, &mut n)
        .unwrap();
    assert!(
        set(&mut jar, b"api.example.com", b"/", b"b=plain; path=/login")
            .is_some_and(|s| s.starts_with("Added"))
    );
}

#[test]
fn a_cookie_for_its_host_alone_goes_to_no_other() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"h=1");
    assert_eq!(sent(&jar, b"example.com", b"/", false), ["h=1"]);
    assert!(sent(&jar, b"www.example.com", b"/", false).is_empty());
}

#[test]
fn clearing_the_session_counts_what_is_left() {
    let mut jar = running();
    set(&mut jar, b"example.com", b"/", b"a=1; max-age=100");
    set(&mut jar, b"example.com", b"/", b"b=1");
    set(&mut jar, b"example.com", b"/", b"c=1");
    jar.clear_session();
    assert_eq!(jar.len(), 1);
}

#[test]
fn reads_lines_and_dates_up_to_their_limits() {
    // A line of 5000 bytes is read.
    let mut jar = running();
    let mut long = b"n=v; path=/".to_vec();
    long.resize(5000, b'x');
    assert!(set(&mut jar, b"example.com", b"/", &long).is_some_and(|s| s.starts_with("Added")));

    // An `Expires` of 80 bytes is not read as a date; one of 79 is.
    let date = |len: usize| {
        let mut v = b"Mon,".to_vec();
        v.resize(len - 25, b' ');
        v.extend_from_slice(b"01 Jan 2024 00:00:00 GMT");
        v.insert(4, b' ');
        assert_eq!(v.len(), len);
        v
    };
    let mut jar = running();
    for (name, len) in [("long", 80), ("short", 79)] {
        let mut value = format!("{name}=1; expires=").into_bytes();
        value.extend_from_slice(&date(len));
        set(&mut jar, b"example.com", b"/", &value);
    }
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(
        got,
        [
            "example.com\tFALSE\t/\tFALSE\t0\tlong\t1",
            "example.com\tFALSE\t/\tFALSE\t1704067200\tshort\t1",
        ]
    );
}

#[test]
fn an_address_sets_a_domain_only_for_itself() {
    let mut jar = running();
    assert!(
        set(&mut jar, b"127.0.0.1", b"/", b"a=1; domain=127.0.0.1")
            .is_some_and(|s| s.starts_with("Added"))
    );
    assert_eq!(
        set(&mut jar, b"127.0.0.1", b"/", b"b=1; domain=127.0.0.2").as_deref(),
        Some("skipped cookie with bad tailmatch domain: 127.0.0.2")
    );
    assert_eq!(lines(&jar), ["127.0.0.1\tFALSE\t/\tFALSE\t0\ta\t1"]);
}

#[test]
fn without_a_list_a_domain_s_dot_is_not_its_last_byte() {
    let mut jar = running();
    assert_eq!(
        set(&mut jar, b"example.", b"/", b"a=1; domain=example.").as_deref(),
        Some("skipped cookie with bad tailmatch domain: example.")
    );
    assert!(set(&mut jar, b"localhost", b"/", b"a=1; domain=localhost").is_some());
    assert_eq!(jar.len(), 1);
}

/// A list where `foo.ck` is a public suffix only by a wildcard rule, which
/// libpsl does not hold against a cookie's domain: `www.foo.ck` may set
/// one for `foo.ck`.
struct Wildcard;

impl PublicSuffixes for Wildcard {
    fn is_public_suffix(&self, domain: &[u8]) -> bool {
        domain == b"foo.ck"
    }

    fn accepts(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

#[test]
fn only_a_suffix_s_own_cookie_is_for_it_alone() {
    let mut jar = running();
    let mut n = 0;
    for (host, value) in [
        // A suffix allowed from a host below it goes to the hosts below.
        (&b"www.foo.ck"[..], &b"a=1; domain=foo.ck"[..]),
        // A domain that is no suffix set by its own host goes below it.
        (b"example.com", b"b=1; domain=example.com"),
        // A suffix set by itself is for it alone.
        (b"foo.ck", b"c=1; domain=foo.ck"),
    ] {
        jar.set_by(value, server(host, b"/"), Some(&Wildcard), NOW, &mut n)
            .unwrap();
    }
    let mut got = lines(&jar);
    got.sort();
    assert_eq!(
        got,
        [
            ".example.com\tTRUE\t/\tFALSE\t0\tb\t1",
            ".foo.ck\tTRUE\t/\tFALSE\t0\ta\t1",
            "foo.ck\tFALSE\t/\tFALSE\t0\tc\t1",
        ]
    );
}

/// A list that says how often it was asked whether a name is a suffix.
#[derive(Default)]
struct Counted(std::sync::atomic::AtomicU32);

impl PublicSuffixes for Counted {
    fn is_public_suffix(&self, _: &[u8]) -> bool {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }

    fn accepts(&self, _: &[u8], _: &[u8]) -> bool {
        true
    }
}

/// Only a cookie that would go below its own host's name has the list
/// asked again: each question searches the whole of it.
#[test]
fn a_cookie_for_its_host_alone_asks_the_list_once() {
    let mut n = 0;
    for (value, asked) in [
        (&b"a=1"[..], 0),
        (b"b=1; domain=example.com", 1),
        (b"c=1; domain=example.com; path=/", 1),
    ] {
        let list = Counted::default();
        let mut jar = running();
        jar.set_by(
            value,
            server(b"example.com", b"/"),
            Some(&list),
            NOW,
            &mut n,
        )
        .unwrap();
        assert_eq!(jar.len(), 1);
        assert_eq!(list.0.into_inner(), asked, "{value:?}");
    }
}

/// A control byte or DEL is found wherever it is in a name or value, in
/// the words looked through at once and in what is left after them.
#[test]
fn a_control_byte_is_found_anywhere() {
    for len in 1..20 {
        let clean = vec![b' '; len];
        assert!(!invalid_octets(&clean));
        assert!(!invalid_octets(&vec![0xff; len]));
        for at in 0..len {
            for bad in [0u8, 1, 0x1f, 0x7f] {
                let mut s = clean.clone();
                s[at] = bad;
                assert!(invalid_octets(&s), "{bad:#x} at {at} of {len}");
            }
        }
    }
}

#[test]
fn expiry_is_capped_without_overflowing() {
    const MAX: i64 = i64::MAX;
    let rounded = |now: i64| (now + MAX_AGE + 30) / 60 * 60;
    let far = "max-age=9223372036854775807";
    for (value, now, want) in [
        // Too large to read: the largest, capped.
        ("max-age=99999999999999999999", NOW, rounded(NOW)),
        // Where 400 days do not fit, the largest time.
        ("max-age=99999999999999999999", MAX - MAX_AGE - 30, MAX),
        // Exactly 400 days is not rounded.
        ("max-age=34560000", NOW, NOW + MAX_AGE),
        // Past the largest time from now: capped.
        ("max-age=9223372036854775000", NOW, rounded(NOW)),
        // Far in the future, still capped where 400 days fit.
        ("max-age=10000000", 1_000_000_000_000, 1_000_010_000_000),
        (
            far,
            (MAX - MAX_AGE) / 30 + 1,
            rounded((MAX - MAX_AGE) / 30 + 1),
        ),
        // Where they do not, not capped.
        (far, MAX - MAX_AGE - 30, MAX),
        ("max-age=5", MAX - 10, MAX - 5),
    ] {
        let mut jar = running();
        set_at(
            &mut jar,
            b"example.com",
            format!("a=1; {value}").as_bytes(),
            now,
        );
        let co = jar.listed().next().unwrap();
        assert_eq!(co.expires.secs(), want, "{value} at {now}");
    }
}

/// A list naming every domain a public suffix.
struct Every;

impl PublicSuffixes for Every {
    fn is_public_suffix(&self, _: &[u8]) -> bool {
        true
    }

    fn accepts(&self, _: &[u8], _: &[u8]) -> bool {
        false
    }
}

/// A domain too long for C's buffer is not asked of the list, and its
/// cookie is not acceptable (`is_public_suffix`'s 256 bytes): dropped,
/// though a list that is never asked could not refuse it.
#[test]
fn a_domain_too_long_to_check_is_dropped() {
    let mut jar = Jar::default();
    let long = format!("{}.com", "x".repeat(300));
    let line = format!("{long}\tFALSE\t/\tFALSE\t0\tlong\t1\n");
    jar.load(
        line.as_bytes(),
        false,
        false,
        Some(&Every),
        NOW,
        &mut 0,
        |_| {},
    )
    .unwrap();
    assert!(names(&jar).is_empty());
}

#[test]
fn suffixes_debug_as_a_name() {
    let list = Suffixes::new(Box::new(Two)).unwrap();
    assert_eq!(format!("{list:?}"), "Suffixes");
}

const COOKIE_WORDS: &[&[u8]] = &[
    b"a=b",
    b"name=value",
    b"; ",
    b";",
    b"=",
    b"Domain=",
    b"domain=.example.com",
    b"domain=com",
    b"Path=/",
    b"path=/x/",
    b"Secure",
    b"HttpOnly",
    b"SameSite=Lax",
    b"Expires=Tue, 09 Nov 2010 14:49:00 GMT",
    b"expires=",
    b"Max-Age=",
    b"-1",
    b"0",
    b"99999999999999999999",
    b"__Secure-",
    b"__Host-",
    b"\t",
    b"TRUE",
    b"FALSE",
    b"#HttpOnly_",
    b".example.com",
    b"example.com",
    b"www.example.com",
    b"com",
    b"co.uk",
    b"\n",
    b"\r\n",
    b"\"",
    b"\0",
    b"\x7f",
    b" ",
    b"Set-Cookie: ",
    b"#",
];
const COOKIE_LINES: &[&[u8]] = &[
    b"a=1; Domain=.example.com; Path=/; Secure; Max-Age=60",
    b"__Host-x=y; Secure; Path=/",
    b"Set-Cookie: b=2; expires=Tue, 09 Nov 2010 14:49:00 GMT; HttpOnly\n",
    b".example.com\tTRUE\t/\tFALSE\t0\ta\t1\n",
    b"#HttpOnly_example.com\tFALSE\t/x\tTRUE\t2000000000\tb\t2\n",
    b"www.example.com\tFALSE\t/\tFALSE\t0\tempty\t\n",
];
const HOSTS: &[&[u8]] = &[
    b"example.com",
    b"www.example.com",
    b"com",
    b"127.0.0.1",
    b"[::1]",
];
const PATHS: &[&[u8]] = &[b"/", b"/x/y", b"", b"/x"];

#[derive(Clone, Debug)]
enum JarOp {
    /// A file's text read in.
    Load {
        text: Vec<u8>,
        new_session: bool,
        trusted: bool,
    },
    /// A server's `Set-Cookie:`.
    Set {
        value: Vec<u8>,
        host: &'static [u8],
        path: &'static [u8],
        secure: bool,
    },
    /// The application's line.
    Add(Vec<u8>),
    Start,
    /// Time passes.
    Later(i64),
    ClearSession,
    /// Another request: its count of cookies set starts over.
    NextRequest,
}

fn jar_op() -> impl Strategy<Value = JarOp> {
    use proptest::sample::select;
    let line = || crate::untrusted::input(COOKIE_WORDS, COOKIE_LINES, 16);
    prop_oneof![
        1 => (
            proptest::collection::vec(line(), 0..4),
            any::<bool>(),
            any::<bool>()
        )
            .prop_map(|(lines, new_session, trusted)| JarOp::Load {
                text: lines.join(&b'\n'),
                new_session,
                trusted
            }),
        4 => (line(), select(HOSTS), select(PATHS), any::<bool>()).prop_map(
            |(value, host, path, secure)| JarOp::Set {
                value,
                host,
                path,
                secure
            }
        ),
        1 => line().prop_map(JarOp::Add),
        1 => Just(JarOp::Start),
        1 => prop_oneof![0..100i64, 0..1_000_000_000i64].prop_map(JarOp::Later),
        1 => Just(JarOp::ClearSession),
        1 => Just(JarOp::NextRequest),
    ]
}

proptest! {
    #![proptest_config(crate::untrusted::config(256))]

    /// Any lines, from servers, files and the application, are stored or
    /// passed over without a panic; a request stores at most C's count
    /// of them and sends at most C's count, and the jar is written out.
    #[test]
    fn any_cookie_lines_are_stored_or_passed_over(
        ops in proptest::collection::vec(jar_op(), 1..12),
        listed in any::<bool>(),
    ) {
        let suffixes: Option<&dyn crate::cookie::SuffixCheck> = listed.then_some(&Two);
        let mut jar = Jar::default();
        let (mut now, mut set) = (NOW, 0u8);
        for op in &ops {
            match op {
                JarOp::Load { text, new_session, trusted } => {
                    jar.load(text, *new_session, *trusted, suffixes, now, &mut set, |s| drop(said_text(s))).unwrap();
                }
                JarOp::Set { value, host, path, secure } => {
                    let source = Source::Server { host, path, secure: *secure };
                    if let Some(said) = jar.set_by(value, source, suffixes, now, &mut set).unwrap() {
                        said_text(&said);
                    }
                }
                JarOp::Add(line) => {
                    jar.add_line(line, suffixes, now, &mut set).unwrap();
                }
                JarOp::Start => jar.start(),
                JarOp::Later(by) => now += by,
                JarOp::ClearSession => jar.clear_session(),
                JarOp::NextRequest => set = 0,
            }
            prop_assert!(set <= MAX_SET_PER_REQUEST);
            jar.sweep(now);
            for host in HOSTS {
                for path in PATHS {
                    let m = jar.matching(host, path, true, 0).unwrap();
                    prop_assert!(m.cookies.len() <= MAX_SEND);
                    if let Some(limited) = &m.limited {
                        limited.line(|_| ());
                    }
                }
            }
            prop_assert!(jar.listed().count() <= jar.len());
            let mut out = Vec::new();
            jar.file(now, &mut out).unwrap();
            // What the jar writes, it reads back whole (CVE-2026-92386).
            let mut back = Jar::default();
            back.load(&out, false, true, suffixes, now, &mut 0, |s| drop(said_text(s))).unwrap();
            let mut again = Vec::new();
            back.file(now, &mut again).unwrap();
            let mut kept: Vec<Vec<u8>> = sorted_lines(&out)
                .into_iter()
                .filter(|l| !read_as_comment(l))
                .map(as_read_back)
                .collect();
            kept.sort_unstable();
            let again: Vec<Vec<u8>> = sorted_lines(&again).into_iter().map(<[u8]>::to_vec).collect();
            prop_assert_eq!(again, kept);
        }
    }
}

const HEADER_NOW: i64 = 1_700_000_000;

/// `value` read as a `Set-Cookie:` field from `domain` and `path`, no
/// `domain` being C's NULL; `psl`: the build checks public suffixes.
fn read_header<'a>(
    value: &'a [u8],
    domain: Option<&'a [u8]>,
    path: &'a [u8],
    secure: bool,
    psl: bool,
) -> Option<Cookie> {
    let source = match domain {
        Some(host) => Source::Server { host, path, secure },
        None => Source::Application,
    };
    let suffixes: Option<&dyn SuffixCheck> = psl.then_some(&NeverAsked);
    match header_cookie(value, source, suffixes, HEADER_NOW).unwrap() {
        Parsed::Cookie(co) => Some(co),
        Parsed::Dropped(_) => None,
    }
}

/// What a row of unit3308 wants where C takes a prefix as written alone:
/// here it is one in any case.
const ANY_CASE: [(&str, &str); 2] = [
    ("__secure- lowercase not prefix", "T3308_PFX_SEC"),
    ("__host- lowercase not prefix", "T3308_PFX_HOST"),
];

/// unit3308: `parse_cookie_header`'s table, read from the C test, with a
/// list of public suffixes and without one.
#[test]
fn unit3308_reads_each_header_as_c() {
    for psl in [true, false] {
        let rows = crate::c_source::table_after(
            "tests/unit/unit3308.c",
            "static CURLcode test_unit3308",
            "cases[] =",
            |c| match c {
                "defined(USE_LIBPSL)" => psl,
                "!(defined(USE_LIBPSL))" => !psl,
                other => panic!("{other}"),
            },
        );
        assert!(rows.len() > 80, "{}", rows.len());
        for row in &rows {
            let [
                desc,
                header,
                domain,
                path,
                secure,
                ok,
                name,
                value,
                d,
                p,
                flags,
            ] = row.group()
            else {
                panic!("{row:?}");
            };
            let desc = desc.str().escape_ascii().to_string();
            let got = read_header(
                header.str(),
                domain.bytes(),
                path.bytes().unwrap_or_default(),
                secure.word() == "TRUE",
                psl,
            );
            assert_eq!(got.is_some(), ok.word() == "TRUE", "{desc}");
            let Some(co) = got else { continue };
            assert_eq!(co.name(), name.str(), "{desc}");
            assert_eq!(co.value(), value.str(), "{desc}");
            assert_eq!(co.domain(), d.bytes(), "{desc}");
            assert_eq!(co.path().bytes(), p.str(), "{desc}");
            let want: Vec<&str> = match flags.word() {
                "0" => Vec::new(),
                words => words.split('|').map(str::trim).collect(),
            };
            let got: Vec<&str> = [
                (co.tailmatch, "T3308_TAILMATCH"),
                (co.secure, "T3308_SECURE"),
                (co.http_only, "T3308_HTTPONLY"),
                (co.prefix == Prefix::Secure, "T3308_PFX_SEC"),
                (co.prefix == Prefix::Host, "T3308_PFX_HOST"),
            ]
            .iter()
            .filter_map(|&(set, flag)| set.then_some(flag))
            .collect();
            let mut want = want;
            want.extend(ANY_CASE.iter().filter(|c| c.0 == desc).map(|c| c.1));
            want.sort_unstable();
            let mut got = got;
            got.sort_unstable();
            assert_eq!(got, want, "{desc}");
        }
    }
}

/// unit3308: the longest name with value, and the longest line, that are
/// read, and one byte more.
#[test]
fn unit3308_stops_at_c_s_lengths() {
    let read = |line: &[u8]| {
        read_header(line, Some(b"example.com"), b"/", false, true)
            .map(|co| (co.name().to_vec(), co.value().len()))
    };
    let pair = |value: usize| [&b"a="[..], &vec![b'v'; value]].concat();
    assert_eq!(
        read(&pair(MAX_NAME - 1)),
        Some((b"a".to_vec(), MAX_NAME - 1))
    );
    assert_eq!(read(&pair(MAX_NAME)), None);
    let line = |len: usize| [&b"a=b; x="[..], &vec![b'p'; len - 7]].concat();
    assert_eq!(read(&line(MAX_LINE)), Some((b"a".to_vec(), 1)));
    assert_eq!(read(&line(MAX_LINE + 1)), None);
}

/// unit3308: what `Max-Age` and `Expires` make of a cookie's expiry, at a
/// time the test gives where C's reads the clock. C's `maxage` mark has
/// no field here: what it does, keeping a later `Expires` out, is checked
/// by the expiry.
#[test]
fn unit3308_expires_as_c() {
    const PAST: &str = "Expires=Wed, 21 Oct 2015 07:28:00 GMT";
    const FAR: &str = "EXPIRES=Thu, 01 Jan 2099 00:00:00 GMT";
    let cap = (HEADER_NOW + 400 * 24 * 3600 + 30) / 60 * 60;
    let soon = |s: i64| Some(HEADER_NOW + s);
    let long = "x".repeat(85);
    for (attrs, want) in [
        (String::new(), None),
        ("; Max-Age=3600".into(), soon(3600)),
        ("; MAX-AGE=\"120\"".into(), soon(120)),
        ("; Max-Age=0".into(), Some(1)),
        ("; Max-Age=-42".into(), Some(1)),
        ("; Max-Age=\"-42\"".into(), Some(1)),
        ("; Max-Age=-".into(), None),
        ("; Max-Age=abc".into(), None),
        (format!("; Max-Age=abc; {PAST}"), Some(1_445_412_480)),
        ("; Max-Age=".into(), None),
        ("; Max-Age=50000000".into(), Some(cap)),
        ("; Max-Age=9223372036854775807".into(), Some(cap)),
        ("; Max-Age=-9223372036854775809".into(), Some(1)),
        (format!("; {PAST}"), Some(1_445_412_480)),
        ("; Expires=Thu, 01 Jan 1970 00:00:00 GMT".into(), Some(1)),
        (format!("; {FAR}"), Some(cap)),
        ("; Expires=not-a-date".into(), None),
        (format!("; Expires={long}"), None),
        (format!("; Max-Age=600; {PAST}"), soon(600)),
        (format!("; {PAST}; Max-Age=600"), soon(600)),
        (
            format!("; {PAST}; Expires=Thu, 22 Oct 2015 07:28:00 GMT"),
            Some(1_445_498_880),
        ),
        ("; Max-Age=3600; Max-Age=0".into(), Some(1)),
        // A `Max-Age` that cannot be read changes nothing.
        ("; Max-Age=12,34".into(), None),
        ("; Max-Age=99999999999999999999junk".into(), None),
        ("; Max-Age=-99999999999999999999junk".into(), None),
        ("; Max-Age=\"99999999999999999999".into(), None),
        ("; Max-Age=0; Max-Age=60junk".into(), Some(1)),
        (format!("; {PAST}; Max-Age=bad"), Some(1_445_412_480)),
        ("; Max-Age=600; Max-Age=60junk".into(), soon(600)),
        // One too large to read is the largest there is.
        ("; Max-Age=99999999999999999999".into(), Some(cap)),
        ("; Max-Age=\"99999999999999999999\"".into(), Some(cap)),
    ] {
        let line = format!("a=1{attrs}");
        let co = read_header(line.as_bytes(), Some(b"example.com"), b"/", false, true)
            .unwrap_or_else(|| panic!("{line}"));
        assert_eq!(co.expires.at(), want, "{line}");
    }
}

/// unit4997: a cookie that replaces one takes its creation time, and the
/// jar counts one.
#[test]
fn unit4997_a_replacement_keeps_its_creation_time() {
    let mut jar = Jar::default();
    let mut set = |value: &str| {
        let line = format!("example.com\tFALSE\t/\tFALSE\t0\tsid\t{value}");
        jar.add_line(line.as_bytes(), None, NOW, &mut 0).unwrap();
        let created: Vec<(Vec<u8>, u32)> = jar
            .listed()
            .map(|co| (co.value().to_vec(), co.created))
            .collect();
        (created, jar.len())
    };
    assert_eq!(set("old"), (vec![(b"old".to_vec(), 1)], 1));
    assert_eq!(set("new"), (vec![(b"new".to_vec(), 1)], 1));
}
