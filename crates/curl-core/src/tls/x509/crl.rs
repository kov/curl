//! Who issued each revocation list of a file, and when its next is due,
//! so that a certificate is not taken for good by a list out of date.

use curl_alloc::{OutOfMemory, TryVec as _};

use super::{Element, element_within, parse, time};

/// The revocation lists a transfer checks its peer against.
#[derive(Debug, Default)]
pub struct RevocationLists(Vec<List>);

#[derive(Debug)]
struct List {
    /// The issuer's name, its whole encoding.
    issuer: Vec<u8>,
    /// When the next list is due, in seconds since 1970; none if the list
    /// does not say.
    next_update: Option<i64>,
}

impl RevocationLists {
    /// The lists in the PEM text `pem`, none of them if it has none;
    /// `Ok(None)` if one of them does not read.
    pub fn from_pem(pem: &[u8]) -> Result<Option<RevocationLists>, OutOfMemory> {
        const BEGIN: &[u8] = b"-----BEGIN X509 CRL-----";
        const END: &[u8] = b"-----END X509 CRL-----";
        let mut lists = Vec::new();
        let mut rest = pem;
        while let Some(at) = find(rest, BEGIN) {
            rest = &rest[at + BEGIN.len()..];
            let Some(end) = find(rest, END) else {
                return Ok(None);
            };
            let mut text = Vec::new();
            text.try_reserve_exact(end).map_err(|_| OutOfMemory)?;
            for &b in &rest[..end] {
                if !b.is_ascii_whitespace() {
                    text.try_push(b)?;
                }
            }
            rest = &rest[end + END.len()..];
            let Some(der) = crate::base64::decode(&text)? else {
                return Ok(None);
            };
            let Some((issuer, next_update)) = head(&der) else {
                return Ok(None);
            };
            let mut name = Vec::new();
            name.try_extend_from_slice(issuer)?;
            lists.try_push(List {
                issuer: name,
                next_update,
            })?;
        }
        Ok(Some(RevocationLists(lists)))
    }

    /// Whether, at `now` in seconds since 1970, every list of an issuer of
    /// the peer's chain is past its next update: `chain`, DER, the peer's
    /// own certificate first, is followed from it by its issuers' names, to
    /// each certificate of that name, as the library may have taken any of
    /// them. A certificate whose issuer has no list is not checked against
    /// any. What cannot be followed, a certificate that does not read or
    /// more of them than a chain has, is taken to lead to any list there
    /// is.
    pub fn out_of_date<'c>(
        &self,
        chain: impl ExactSizeIterator<Item = &'c [u8]> + Clone,
        now: i64,
    ) -> bool {
        let past = |l: &List| l.next_update.is_some_and(|due| due < now);
        if chain.len() == 0 || !self.0.iter().any(past) {
            return false;
        }
        if chain.len() > 64 {
            return true;
        }
        // A bit for each certificate: reached from the peer's, and looked
        // at since.
        let (mut reached, mut seen) = (1u64, 0u64);
        while reached != seen {
            let at = (reached & !seen).trailing_zeros();
            seen |= 1 << at;
            let Some(c) = chain.clone().nth(at as usize).and_then(parse) else {
                return true;
            };
            let mut of_issuer = self
                .0
                .iter()
                .filter(|l| l.issuer == c.issuer.whole)
                .peekable();
            if of_issuer.peek().is_some() && of_issuer.all(past) {
                return true;
            }
            for (i, next) in chain.clone().enumerate() {
                let Some(next) = parse(next) else {
                    return true;
                };
                if next.subject.whole == c.issuer.whole {
                    reached |= 1 << i;
                }
            }
        }
        false
    }
}

/// The issuer's name and the next update of the DER list `der`
/// (`CertificateList`, RFC 5280 5.1); none if it does not read as one. A
/// list may be far larger than a certificate, and is the application's.
fn head(der: &[u8]) -> Option<(&[u8], Option<i64>)> {
    let element = |der| element_within(der, 0, usize::MAX);
    let (outer, _) = element(der)?;
    let (tbs, _) = element(outer.content)?;
    // The version, which the first lists had none of.
    let (first, mut rest) = element(tbs.content)?;
    if first.tag == 2 {
        rest = element(rest)?.1;
    }
    let (issuer, rest) = element(rest)?;
    let (_this_update, rest) = element(rest)?;
    let is_time = |e: &Element<'_>| e.class == 0 && matches!(e.tag, 0x17 | 0x18);
    let next_update = match element(rest) {
        Some((e, _)) if is_time(&e) => Some(time(e.tag, e.content)?),
        Some(_) => None,
        None if rest.is_empty() => None,
        None => return None,
    };
    Some((issuer.whole, next_update))
}

/// Where `needle` first is in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The DER element `tag` of `content`.
    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..0x80 => out.push(n as u8),
            n => {
                out.push(0x84);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
        }
        out.extend_from_slice(content);
        out
    }

    fn name(n: &str) -> Vec<u8> {
        der(0x30, &der(0x0c, n.as_bytes()))
    }

    /// A certificate of `subject` by `issuer`, as far as it is read.
    fn cert(subject: &str, issuer: &str) -> Vec<u8> {
        let dates = [der(0x17, b"200101000000Z"), der(0x17, b"400101000000Z")].concat();
        let key = [der(0x30, b"\x05\x00"), der(0x03, b"\0k")].concat();
        let tbs = [
            der(0x02, b"\x01"),
            der(0x30, b"\x05\x00"),
            name(issuer),
            der(0x30, &dates),
            name(subject),
            der(0x30, &key),
        ]
        .concat();
        let outer = [der(0x30, &tbs), der(0x30, b"\x05\x00"), der(0x03, b"\0s")].concat();
        der(0x30, &outer)
    }

    /// A list by `issuer`, of version 2 or without one, its next due at
    /// `next`, naming `revoked` bytes of certificates.
    fn list(issuer: &str, v2: bool, next: Option<&[u8]>, revoked: usize) -> String {
        let mut tbs = Vec::new();
        if v2 {
            tbs.extend(der(0x02, b"\x01"));
        }
        tbs.extend(der(0x30, b"\x05\x00"));
        tbs.extend(name(issuer));
        tbs.extend(der(0x17, b"200101000000Z"));
        if let Some(next) = next {
            tbs.extend(der(0x17, next));
        }
        if revoked > 0 {
            tbs.extend(der(0x30, &vec![5; revoked]));
        }
        let outer = [der(0x30, &tbs), der(0x30, b"\x05\x00"), der(0x03, b"\0s")].concat();
        let mut text = Vec::new();
        crate::base64::encode(&der(0x30, &outer), &mut text).unwrap();
        let lines: Vec<&str> = text
            .chunks(64)
            .map(|l| std::str::from_utf8(l).unwrap())
            .collect();
        format!(
            "-----BEGIN X509 CRL-----\n{}\r\n-----END X509 CRL-----\n",
            lines.join("\r\n")
        )
    }

    /// 2021-01-01, when the lists of these tests are looked at.
    const NOW: i64 = 1_609_459_200;
    const PAST: Option<&[u8]> = Some(b"201231235959Z");
    const DUE_NOW: Option<&[u8]> = Some(b"210101000000Z");
    const LATER: Option<&[u8]> = Some(b"400101000000Z");

    fn lists(pem: &str) -> RevocationLists {
        RevocationLists::from_pem(pem.as_bytes()).unwrap().unwrap()
    }

    /// A list is out of date past its next update, with a version or
    /// without, however many it names; one that does not say when the next
    /// is due never is, nor one beside another of its issuer still good.
    #[test]
    fn a_list_is_good_until_its_next_is_due() {
        let chain = [cert("host", "CA")];
        let old = |pem: &str| lists(pem).out_of_date(chain.iter().map(Vec::as_slice), NOW);
        assert!(!old(""));
        for v2 in [true, false] {
            assert!(old(&list("CA", v2, PAST, 0)));
            assert!(
                old(&list("CA", v2, PAST, 0x50000)),
                "larger than a certificate may be"
            );
            assert!(!old(&list("CA", v2, DUE_NOW, 0)));
            assert!(!old(&list("CA", v2, LATER, 9)));
            assert!(!old(&list("CA", v2, None, 9)));
            assert!(!old(&list("CA", v2, None, 0)));
        }
        assert!(!old(&list("another CA", true, PAST, 0)));
        let two = |a, b| [list("CA", true, a, 0), list("CA", true, b, 0)].concat();
        assert!(!old(&two(PAST, LATER)));
        assert!(!old(&two(LATER, PAST)));
        assert!(old(&two(PAST, PAST)));
    }

    /// Each certificate from the peer's up counts, and none shown beside
    /// them.
    #[test]
    fn the_lists_that_count_are_the_chain_s_issuers() {
        let old = |pem: &str, chain: &[Vec<u8>]| {
            lists(pem).out_of_date(chain.iter().map(Vec::as_slice), NOW)
        };
        let root = list("root", true, PAST, 0);
        let host = cert("host", "CA");
        let ca = cert("CA", "root");
        let stray = cert("stray", "root");
        assert!(old(&root, &[host.clone(), stray.clone(), ca]));
        assert!(!old(&root, &[host, stray]));
        // Another certificate of the issuer's name does not hide it.
        let (host, ca) = (cert("host", "CA"), cert("CA", "root"));
        let decoy = cert("CA", "nobody");
        assert!(old(&root, &[host.clone(), decoy.clone(), ca]));
        assert!(!old(&root, &[host.clone(), decoy.clone()]));
        // What cannot be followed is not passed over, where a list is out
        // of date.
        let good = list("root", true, LATER, 0);
        let junk = b"junk".to_vec();
        for unread in [vec![junk.clone()], vec![host.clone(), junk], vec![host; 65]] {
            assert!(old(&root, &unread));
            assert!(!old(&good, &unread));
        }
        // As many as are followed.
        assert!(!old(&root, &vec![cert("host", "CA"); 64]));
        // Issuers that name each other end.
        let ring = [cert("a", "b"), cert("b", "a")];
        assert!(!old(&root, &ring));
        assert!(!old(&root, &[]));
    }

    /// What does not read as a list is not passed over.
    #[test]
    fn a_list_that_does_not_read_is_refused() {
        let refused = |pem: &str| RevocationLists::from_pem(pem.as_bytes()).unwrap().is_none();
        let good = list("CA", true, LATER, 0);
        assert!(!refused(&good));
        assert!(refused(&good.replace("END", "FIN")));
        assert!(refused(&good.replace("CRL-----\n", "CRL-----\n!")));
        assert!(refused(&list("CA", true, Some(b"not a time"), 0)));
        // Its dates followed by what is no element.
        let tbs = [
            der(0x30, b"\x05\x00"),
            name("CA"),
            der(0x17, b"200101000000Z"),
            vec![0],
        ]
        .concat();
        let mut text = Vec::new();
        crate::base64::encode(&der(0x30, &der(0x30, &tbs)), &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(refused(&format!(
            "-----BEGIN X509 CRL-----\n{text}\n-----END X509 CRL-----\n"
        )));
        assert!(refused(&format!(
            "{good}-----BEGIN X509 CRL-----\nMAA=\n-----END X509 CRL-----\n"
        )));
    }
}
