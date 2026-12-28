use super::*;
use curl_os::socket::AsSocket as _;
use std::mem::{offset_of, size_of};

/// A known-hosts entry's key, checked in base64 as the collection gave
/// it, matches its own entry whatever bytes follow it where it is kept:
/// the library compares a base64 key as a C string, so it is passed with
/// its NUL (`libssh2_knownhost_checkp`). Without it, the host with a
/// hashed entry is never found, and no key type is asked of the server.
#[test]
fn a_base64_key_checked_matches_whatever_follows_it() {
    let dir = std::env::temp_dir().join(format!("curl-libssh2-kh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("known_hosts");
    let key = "AAAAC3NzaC1lZDI1NTE5AAAAIGLBTp4Fy7M6YNcJmZyGk5+FEU2qhpd17ay9Znd1Cfmn";
    std::fs::write(&file, format!("[h.test]:2222 ssh-ed25519 {key}\n")).unwrap();
    let mut s = LIBSSH2.session().unwrap();
    s.knownhost_init().unwrap();
    s.knownhost_readfile(file.as_os_str().as_encoded_bytes())
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let entries = s.knownhost_entries().unwrap();
    assert_eq!(entries.len(), 1);
    let kind = entries[0].kind;
    // The key's bytes kept with more after them, as in a larger buffer.
    let kept = format!("{key}more");
    let (check, _) = s
        .knownhost_check(
            b"h.test",
            Some(2222),
            &kept.as_bytes()[..key.len()],
            KeyForm::Base64,
            kind,
        )
        .unwrap();
    assert_eq!(check, Check::Match);
}

/// A known-hosts file read up to a line that does not parse answers
/// otherwise than one that does not open: the hosts after the line are
/// missing from the collection, those before it are there.
#[test]
fn a_known_hosts_file_cut_at_a_broken_line_is_not_one_that_does_not_open() {
    let dir = std::env::temp_dir().join(format!("curl-libssh2-kh-cut-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("known_hosts");
    let key = "AAAAC3NzaC1lZDI1NTE5AAAAIGLBTp4Fy7M6YNcJmZyGk5+FEU2qhpd17ay9Znd1Cfmn";
    std::fs::write(
        &file,
        format!("a.test ssh-ed25519 {key}\ncut.example ssh-rsa AAAA\nb.test ssh-ed25519 {key}\n"),
    )
    .unwrap();
    let mut s = LIBSSH2.session().unwrap();
    s.knownhost_init().unwrap();
    let cut = s.knownhost_readfile(file.as_os_str().as_encoded_bytes());
    let entries = s.knownhost_entries().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let missing = s.knownhost_readfile(file.as_os_str().as_encoded_bytes());
    let cut = cut.unwrap_err();
    assert_ne!(cut, Code::FILE);
    assert_eq!(entries.len(), 1);
    assert_eq!(missing, Err(Code::FILE));
    assert_eq!(Code::FILE.0, sys::LIBSSH2_ERROR_FILE);
}

/// A server that sends without end what the handshake reads past, lines
/// before its banner, does not hold the call: it stops once the session
/// read its share, says so, and leaves the rest unread, over the socket
/// and over the pipes alike. One that waits for the server says it does
/// not stop for that.
#[test]
fn a_flood_does_not_hold_a_call() {
    use std::io::{Read as _, Write as _};
    let flood = b"not a banner\n".repeat(400);
    for piped in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut ours = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        ours.set_nonblocking(true).unwrap();
        let mut s = LIBSSH2.session().unwrap();
        s.set_blocking(Blocking::No);
        if piped {
            s.use_pipes();
        }
        assert_eq!(s.pipes().is_some(), piped);
        let socket = |of: &std::net::TcpStream| {
            // SAFETY: the test's own socket, open to its end.
            unsafe { BorrowedSocket::borrow_raw(curl_os::socket::raw(of.borrow_socket())) }
        };
        let lent = socket(&ours);
        let again = Err(Code::EAGAIN);
        // What the core does between calls, for the pipes.
        let fill = |s: &mut Box<dyn Session2>, bytes: &[u8]| {
            let Some(pipes) = s.pipes() else { return };
            let out = pipes.outbound().len();
            pipes.sent(out);
            if pipes.wanted().is_some() {
                pipes.room(bytes.len()).unwrap().copy_from_slice(bytes);
                pipes.came(bytes.len());
            }
        };
        assert_eq!(s.handshake(Some(lent)), again);
        assert!(!s.share_spent(), "nothing came");
        peer.write_all(&flood).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        // A call or two sends our banner first.
        let mut spent = false;
        for _ in 0..5 {
            fill(&mut s, &flood);
            assert_eq!(s.handshake(Some(lent)), again);
            spent = s.share_spent();
            if spent {
                break;
            }
        }
        assert!(spent, "piped {piped}: it never stopped");
        if !piped {
            let mut rest = vec![0; flood.len()];
            let left = ours.read(&mut rest).unwrap();
            assert!(left > 0, "it read all there was");
        }
        // The next call goes on where it stopped.
        assert_eq!(s.handshake(Some(lent)), again);
    }
}

/// The values and layouts `sys.rs` declares are the headers', in
/// `csrc/layout.c`'s order: a value or field out of step reads or writes
/// the wrong bytes, which no other test would see.
#[test]
// A `long` is 32 bits on Windows, 64 elsewhere.
#[allow(clippy::unnecessary_cast)]
fn the_declarations_are_the_headers() {
    use sys::*;
    let ours: [i64; LAYOUT_LEN] = [
        LIBSSH2_ERROR_NONE as i64,
        LIBSSH2_ERROR_SOCKET_NONE as i64,
        LIBSSH2_ERROR_ALLOC as i64,
        LIBSSH2_ERROR_SOCKET_SEND as i64,
        LIBSSH2_ERROR_TIMEOUT as i64,
        LIBSSH2_ERROR_HOSTKEY_INIT as i64,
        LIBSSH2_ERROR_HOSTKEY_SIGN as i64,
        LIBSSH2_ERROR_PASSWORD_EXPIRED as i64,
        LIBSSH2_ERROR_FILE as i64,
        LIBSSH2_ERROR_PUBLICKEY_UNRECOGNIZED as i64,
        LIBSSH2_ERROR_PUBLICKEY_UNVERIFIED as i64,
        LIBSSH2_ERROR_SCP_PROTOCOL as i64,
        LIBSSH2_ERROR_SOCKET_TIMEOUT as i64,
        LIBSSH2_ERROR_SFTP_PROTOCOL as i64,
        LIBSSH2_ERROR_EAGAIN as i64,
        libssh2_no_crypto as i64,
        libssh2_openssl as i64,
        libssh2_gcrypt as i64,
        libssh2_mbedtls as i64,
        libssh2_wincng as i64,
        libssh2_os400qc3 as i64,
        SSH_DISCONNECT_BY_APPLICATION as i64,
        LIBSSH2_METHOD_HOSTKEY as i64,
        LIBSSH2_FLAG_COMPRESS as i64,
        LIBSSH2_CALLBACK_SEND as i64,
        LIBSSH2_CALLBACK_RECV as i64,
        LIBSSH2_SESSION_BLOCK_INBOUND as i64,
        LIBSSH2_SESSION_BLOCK_OUTBOUND as i64,
        LIBSSH2_HOSTKEY_HASH_MD5 as i64,
        LIBSSH2_HOSTKEY_HASH_SHA256 as i64,
        LIBSSH2_HOSTKEY_TYPE_RSA as i64,
        LIBSSH2_HOSTKEY_TYPE_DSS as i64,
        LIBSSH2_HOSTKEY_TYPE_ECDSA_256 as i64,
        LIBSSH2_HOSTKEY_TYPE_ECDSA_384 as i64,
        LIBSSH2_HOSTKEY_TYPE_ECDSA_521 as i64,
        LIBSSH2_HOSTKEY_TYPE_ED25519 as i64,
        LIBSSH2_KNOWNHOST_TYPE_PLAIN as i64,
        LIBSSH2_KNOWNHOST_KEYENC_RAW as i64,
        LIBSSH2_KNOWNHOST_KEYENC_BASE64 as i64,
        LIBSSH2_KNOWNHOST_KEY_MASK as i64,
        LIBSSH2_KNOWNHOST_KEY_SHIFT as i64,
        LIBSSH2_KNOWNHOST_KEY_RSA1 as i64,
        LIBSSH2_KNOWNHOST_KEY_SSHRSA as i64,
        LIBSSH2_KNOWNHOST_KEY_SSHDSS as i64,
        LIBSSH2_KNOWNHOST_KEY_ECDSA_256 as i64,
        LIBSSH2_KNOWNHOST_KEY_ECDSA_384 as i64,
        LIBSSH2_KNOWNHOST_KEY_ECDSA_521 as i64,
        LIBSSH2_KNOWNHOST_KEY_ED25519 as i64,
        LIBSSH2_KNOWNHOST_CHECK_MATCH as i64,
        LIBSSH2_KNOWNHOST_CHECK_MISMATCH as i64,
        LIBSSH2_KNOWNHOST_CHECK_NOTFOUND as i64,
        LIBSSH2_KNOWNHOST_CHECK_FAILURE as i64,
        LIBSSH2_KNOWNHOST_FILE_OPENSSH as i64,
        LIBSSH2_SFTP_OPENFILE as i64,
        LIBSSH2_SFTP_OPENDIR as i64,
        LIBSSH2_SFTP_RENAME_OVERWRITE as i64,
        LIBSSH2_SFTP_RENAME_ATOMIC as i64,
        LIBSSH2_SFTP_RENAME_NATIVE as i64,
        LIBSSH2_SFTP_STAT as i64,
        LIBSSH2_SFTP_SETSTAT as i64,
        LIBSSH2_SFTP_SYMLINK as i64,
        LIBSSH2_SFTP_READLINK as i64,
        LIBSSH2_SFTP_REALPATH as i64,
        LIBSSH2_SFTP_ATTR_SIZE as i64,
        LIBSSH2_SFTP_ATTR_UIDGID as i64,
        LIBSSH2_SFTP_ATTR_PERMISSIONS as i64,
        LIBSSH2_SFTP_ATTR_ACMODTIME as i64,
        LIBSSH2_FXF_READ as i64,
        LIBSSH2_FXF_WRITE as i64,
        LIBSSH2_FXF_APPEND as i64,
        LIBSSH2_FXF_CREAT as i64,
        LIBSSH2_FXF_TRUNC as i64,
        size_of::<libssh2_knownhost>() as i64,
        offset_of!(libssh2_knownhost, magic) as i64,
        offset_of!(libssh2_knownhost, node) as i64,
        offset_of!(libssh2_knownhost, name) as i64,
        offset_of!(libssh2_knownhost, key) as i64,
        offset_of!(libssh2_knownhost, typemask) as i64,
        size_of::<libssh2_agent_publickey>() as i64,
        offset_of!(libssh2_agent_publickey, magic) as i64,
        offset_of!(libssh2_agent_publickey, node) as i64,
        offset_of!(libssh2_agent_publickey, blob) as i64,
        offset_of!(libssh2_agent_publickey, blob_len) as i64,
        offset_of!(libssh2_agent_publickey, comment) as i64,
        size_of::<LIBSSH2_SFTP_ATTRIBUTES>() as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, flags) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, filesize) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, uid) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, gid) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, permissions) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, atime) as i64,
        offset_of!(LIBSSH2_SFTP_ATTRIBUTES, mtime) as i64,
        size_of::<LIBSSH2_SFTP_STATVFS>() as i64,
        offset_of!(LIBSSH2_SFTP_STATVFS, f_bsize) as i64,
        offset_of!(LIBSSH2_SFTP_STATVFS, f_namemax) as i64,
        size_of::<LIBSSH2_USERAUTH_KBDINT_PROMPT>() as i64,
        offset_of!(LIBSSH2_USERAUTH_KBDINT_PROMPT, text) as i64,
        offset_of!(LIBSSH2_USERAUTH_KBDINT_PROMPT, length) as i64,
        offset_of!(LIBSSH2_USERAUTH_KBDINT_PROMPT, echo) as i64,
        size_of::<LIBSSH2_USERAUTH_KBDINT_RESPONSE>() as i64,
        offset_of!(LIBSSH2_USERAUTH_KBDINT_RESPONSE, text) as i64,
        offset_of!(LIBSSH2_USERAUTH_KBDINT_RESPONSE, length) as i64,
        size_of::<libssh2_struct_stat>() as i64,
        offset_of!(libssh2_struct_stat, st_size) as i64,
        size_of::<libssh2_socket_t>() as i64,
    ];
    // SAFETY: a table of the C build's, read only.
    let theirs = unsafe { &curl_libssh2_values };
    for (i, (a, b)) in ours.iter().zip(theirs.iter()).enumerate() {
        assert_eq!(a, b, "entry {i} of csrc/layout.c");
    }
}
