//! The certificates a session trusts, loaded into its context's store as
//! the peer's first bytes are about to be read (`wssl_populate_x509_store`),
//! and that store kept for the multi's next connections
//! (`Curl_wssl_setup_x509_store`, `wssl_get_cached_x509_store`,
//! `wssl_set_cached_x509_store`), which take it in place of loading their
//! own.

use std::io::Read as _;

use curl_alloc::{OutOfMemory, TryArc, TryVec as _};
use curl_core::error::ErrorKind;
use curl_core::options::CaCache;
use curl_core::tls::{StoreCache, Text, TlsCx, TlsIdentity, TlsShared};

use crate::library::{Ctx, Store as _, Wolfssl, as_c, c_string};

/// What this library keeps for a multi: the store its connections last
/// loaded.
type Kept<S> = StoreCache<S>;

/// A session's trust store: not set up yet, holding the multi's state it
/// may be taken from and kept in; or set up, that state let go, as the
/// connection does not keep the multi's state alive, wherever it goes
/// (`x509_store_setup`).
pub(crate) struct TrustStore(Stage);

enum Stage {
    Waiting(TlsShared),
    Ready,
}

impl TrustStore {
    /// Not set up yet, the store to be taken from and kept in `shared`.
    pub(crate) fn waiting(shared: TlsShared) -> TrustStore {
        TrustStore(Stage::Waiting(shared))
    }

    /// Set the store of `ctx` up, once: it is set up before it is
    /// loaded, as C marks it, so that one that failed is not tried again;
    /// the multi's state goes with the setting up.
    pub(crate) fn ensure<W: Wolfssl>(
        &mut self,
        lib: &W,
        ctx: &mut W::Ctx,
        identity: &TryArc<TlsIdentity>,
        io: &mut TlsCx<'_>,
    ) -> Result<(), ErrorKind> {
        match std::mem::replace(&mut self.0, Stage::Ready) {
            Stage::Waiting(shared) => setup(lib, ctx, identity, Some(&shared), io),
            Stage::Ready => Ok(()),
        }
    }
}

/// A session's store may be taken from the multi, and kept there
/// (`cache_criteria_met`): the certificates to trust come from a file
/// alone, or from the library's default. A session whose context the
/// transfer's handler sets up keeps its store to itself: the handler may
/// have changed it (C shares it).
pub(crate) fn cacheable(identity: &TlsIdentity) -> bool {
    let o = &identity.options;
    o.ca_cache != CaCache::Off
        && !identity.configured_by_handler()
        && identity.verify_peer
        && identity.ca_path().is_none()
        && identity.ca_blob().is_none()
        && o.crl_file.is_none()
        && !identity.native_ca_store()
}

/// A store loaded for `kept` serves `wanted`: they name the same CA file
/// (`wssl_cached_x509_store_different`).
fn same(kept: &TlsIdentity, wanted: &TlsIdentity) -> bool {
    kept.ca_file() == wanted.ca_file()
}

/// What the multi's kept store is to the context.
enum Found<S> {
    /// It is the context's already.
    InUse,
    /// Another reference to it, for the context.
    Take(S),
    /// None serves.
    None,
}

/// Set the trust store of `ctx` up for a session with `identity`
/// (`Curl_wssl_setup_x509_store`): the store `shared` keeps for the
/// multi, if one serves it; else, where the multi may keep one, a store
/// of the context's own made, loaded and kept; else the context's store
/// loaded.
fn setup<W: Wolfssl>(
    lib: &W,
    ctx: &mut W::Ctx,
    identity: &TryArc<TlsIdentity>,
    shared: Option<&TlsShared>,
    io: &mut TlsCx<'_>,
) -> Result<(), ErrorKind> {
    let criteria = cacheable(identity);
    let now = io.now();
    let found = match shared.filter(|_| criteria) {
        Some(shared) => shared
            .with(Kept::<W::Store>::default, |kept| {
                match kept.get(identity, now, same) {
                    Some(store) if ctx.uses_store(store) => Found::InUse,
                    Some(store) => store.another().map_or(Found::None, Found::Take),
                    None => Found::None,
                }
            })
            .ok()
            .flatten()
            .unwrap_or(Found::None),
        None => Found::None,
    };
    match found {
        Found::InUse => Ok(()),
        Found::Take(store) => {
            ctx.set_store(store);
            Ok(())
        }
        Found::None if criteria => {
            // The context's first store is not one to share: one of its
            // own is made for the multi (curl/curl#14278).
            let Some(store) = lib.new_store() else {
                return Err(io.fail(
                    ErrorKind::OutOfMemory,
                    format_args!("SSL: could not create a X509 store"),
                ));
            };
            ctx.set_store(store);
            populate(ctx, identity, io)?;
            if let (Some(shared), Some(store)) = (shared, ctx.store()) {
                // Not kept out of memory, as C goes on without it.
                let (Ok(Some(()) | None) | Err(_)) =
                    shared.with(Kept::<W::Store>::default, |kept| {
                        kept.set(identity, now, store);
                    });
            }
            Ok(())
        }
        Found::None => populate(ctx, identity, io),
    }
}

/// Load what the session trusts into the context's store, then the
/// revocation lists, whose issuers it must trust already
/// (`wssl_populate_x509_store`).
fn populate<C: Ctx>(
    ctx: &mut C,
    identity: &TlsIdentity,
    io: &mut TlsCx<'_>,
) -> Result<(), ErrorKind> {
    load_cas(ctx, identity, io)?;
    let Some(file) = identity.options.crl_file.as_deref() else {
        return Ok(());
    };
    load_crls(ctx, file)
        .map_err(|kind| io.fail(kind, format_args!("error loading CRL file: {}", Text(file))))
}

/// The most one list may take, with the zero byte C's buffer adds
/// (`DYN_CRLFILE_SIZE`).
const CRL_MOST: usize = 400 * 1024 * 1024;

/// Load the revocation lists of `file`, in PEM, and have the peer's chain
/// checked against them (`wssl_load_crl`). A file with none in it, or
/// with anything after the last, is refused: a list that does not load is
/// never one that revokes nothing.
fn load_crls<C: Ctx>(ctx: &mut C, file: &[u8]) -> Result<(), ErrorKind> {
    const BAD: ErrorKind = ErrorKind::SslCrlBadfile;
    if !ctx.check_crls() {
        return Err(BAD);
    }
    let mut file =
        curl_os::fs::with_c_name(file, curl_os::fs::open_read).map_err(|_unopened| BAD)?;
    let mut lists = CrlBlocks::new();
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return lists.end(ctx),
            Ok(n) => {
                for &b in &chunk[..n] {
                    lists.byte(ctx, b)?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(BAD),
        }
    }
}

/// A file of revocation lists taken apart, the library loading one PEM
/// block at a time.
struct CrlBlocks {
    /// The line being read, as far as C's `fgets` takes one at a time.
    line: [u8; 255],
    len: usize,
    /// The block's lines so far.
    block: Vec<u8>,
    /// A list was loaded.
    loaded: bool,
}

impl CrlBlocks {
    fn new() -> CrlBlocks {
        CrlBlocks {
            line: [0; 255],
            len: 0,
            block: Vec::new(),
            loaded: false,
        }
    }

    /// The file's next byte.
    fn byte<C: Ctx>(&mut self, ctx: &mut C, b: u8) -> Result<(), ErrorKind> {
        self.line[self.len] = b;
        self.len += 1;
        if b == b'\n' || self.len == self.line.len() {
            self.end_line(ctx)?;
        }
        Ok(())
    }

    /// The line goes with the block's, but for a blank one before a
    /// block; the block's last has the library load it.
    fn end_line<C: Ctx>(&mut self, ctx: &mut C) -> Result<(), ErrorKind> {
        let line = &self.line[..std::mem::take(&mut self.len)];
        // C sees a line to its first zero byte.
        let line = line.split(|&b| b == 0).next().unwrap_or_default();
        if self.block.is_empty() && line.iter().all(|b| b" \t\r\n".contains(b)) {
            return Ok(());
        }
        if self.block.len() + line.len() >= CRL_MOST {
            return Err(ErrorKind::TooLarge);
        }
        self.block
            .try_extend_from_slice(line)
            .map_err(|OutOfMemory| ErrorKind::OutOfMemory)?;
        if line.starts_with(b"-----END X509 CRL-----") {
            if !ctx.crl_buffer(&self.block) {
                return Err(ErrorKind::SslCrlBadfile);
            }
            self.loaded = true;
            self.block.clear();
        }
        Ok(())
    }

    /// The file is over: a list was loaded, and nothing is left over.
    fn end<C: Ctx>(mut self, ctx: &mut C) -> Result<(), ErrorKind> {
        if self.len > 0 {
            self.end_line(ctx)?;
        }
        if self.loaded && self.block.is_empty() {
            Ok(())
        } else {
            Err(ErrorKind::SslCrlBadfile)
        }
    }
}

/// Load the certificates the session trusts into the context's store: the
/// system's, a blob, and the file (but for a blob) and directory, which
/// fail the session only where it verifies its peer and nothing else
/// loaded.
fn load_cas<C: Ctx>(
    ctx: &mut C,
    identity: &TlsIdentity,
    io: &mut TlsCx<'_>,
) -> Result<(), ErrorKind> {
    let mut native = false;
    if identity.native_ca_store() {
        if ctx.system_ca() {
            native = true;
            io.info(format_args!("successfully imported native CA store"));
        } else {
            io.info(format_args!(
                "error importing native CA store, continuing anyway"
            ));
        }
    }
    let blob = identity.ca_blob();
    if let Some(blob) = blob {
        if !ctx.ca_buffer(blob) {
            return Err(io.fail(
                ErrorKind::SslCacertBadfile,
                format_args!("error importing CA certificate blob"),
            ));
        }
        io.info(format_args!("successfully imported CA certificate blob"));
    }
    // A blob takes the file's place.
    let file = if blob.is_some() {
        None
    } else {
        identity.ca_file()
    };
    let path = identity.ca_path();
    let none = b"none".as_slice();
    io.trace(format_args!(
        "wssl_populate_x509_store, path={}, blob={}",
        Text(file.unwrap_or(none)),
        u8::from(blob.is_some())
    ));
    if file.is_none() && path.is_none() {
        return Ok(());
    }
    let c_file = file.map(c_string).transpose()?;
    let c_path = path.map(c_string).transpose()?;
    let loaded = ctx.ca_locations(c_file.as_deref().map(as_c), c_path.as_deref().map(as_c));
    let (file, path) = (Text(file.unwrap_or(none)), Text(path.unwrap_or(none)));
    if loaded {
        io.info(format_args!(
            "successfully set certificate verify locations:"
        ));
    } else if identity.verify_peer && !native && blob.is_none() {
        return Err(io.fail(
            ErrorKind::SslCacertBadfile,
            format_args!(
                "error setting certificate verify locations: CAfile: {file} CApath: {path}"
            ),
        ));
    } else {
        io.info(format_args!(
            "error setting certificate verify locations, continuing anyway:"
        ));
    }
    io.info(format_args!(" CAfile: {file}"));
    io.info(format_args!(" CApath: {path}"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use curl_core::options::{CaSetting, TlsOptions};

    use super::*;

    /// A store from a CA file alone is kept for the multi, but not one
    /// whose context the transfer's handler sets up: the store is its own.
    #[test]
    fn a_store_a_context_handler_may_change_is_not_kept() {
        let plain = || {
            let mut i = TlsIdentity::for_tests(
                true,
                true,
                TlsOptions::default(),
                curl_core::tls::CaDefaults::NONE,
                curl_core::tls::TlsOrigin::First,
            );
            i.options.ca_file = CaSetting::Given(b"/ca.pem".to_vec());
            i
        };
        assert!(cacheable(&plain()));
        let key = curl_core::handler::SetupKey::new(1);
        assert!(!cacheable(&plain().with_context_for_tests(key)));
    }
}
