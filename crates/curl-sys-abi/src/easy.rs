//! `CURL *`, the easy handle (`lib/easy.c`).
//!
//! A `ShimEasy` is what the application's pointer points to. Its `Easy`
//! lives in it while the handle is on its own and in a multi while it is
//! added there; `Home` says which, and every call reaches the `Easy` where
//! it is. `curl_easy_perform` runs the handle in a multi of its own, kept
//! for the next perform.

#![allow(unsafe_code)]

use core::cell::{Cell, OnceCell, RefCell, UnsafeCell};
use core::ffi::{c_char, c_int, c_void};
use core::ptr::{self, NonNull};
use core::slice;

use curl_alloc::{OutOfMemory, try_box};
use curl_core::easy::{Easy, EasyView, ResetHolder};
use curl_core::error::{ErrorKind, MultiErrorKind};
use curl_core::handler::{Handler, WriteHandler};
use curl_core::multi::raw::RawIo;
use curl_core::multi::{
    EventTable, Multi, PauseRequest, TransferId, drive_by_events_with, drive_to_completion,
};
use curl_core::options::Options;
use curl_core::report::TransferReport;
use curl_core::tls::TlsNative;

use crate::callbacks::{self, CCallbacks, CSettings};
use crate::error_codes::{MultiError, easy_code};
use crate::ffi::{
    self, CURL, CURLE_BAD_FUNCTION_ARGUMENT, CURLE_FAILED_INIT, CURLE_OK, CURLE_OUT_OF_MEMORY,
    CURLE_RECURSIVE_API_CALL, CURLcode,
};
use crate::gate::{EasyCall, EasyStack, Frame, MultiCall, MultiStack, Reach, Recursive};
use crate::multi::{CHost, OwnedMulti, ShimEvents, ShimMulti};
use crate::share::ShimShare;
use crate::sockets::CSockets;
use crate::tls::CTls;

/// C's `CURLEASY_MAGIC_NUMBER`, which tells a live handle.
const MAGIC: u32 = 0xc0de_dbad;

/// C's `CURL_ERROR_SIZE`: the room `CURLOPT_ERRORBUFFER` has.
const ERROR_SIZE: usize = 256;

pub(crate) struct ShimEasy {
    magic: Cell<u32>,
    /// A multi's own handle, which the application may not use (C's
    /// `state.internal`): the admin's, and a DoH probe's for as long as
    /// the multi runs it.
    internal: Cell<bool>,
    pub(crate) stack: EasyStack,
    home: RefCell<Home>,
    pub(crate) ccb: Cell<CCallbacks>,
    pub(crate) set: Cell<CSettings>,
    /// What a POST sends, if not read from the read function.
    pub(crate) post: RefCell<callbacks::Post>,
    /// Which body a POST sends, until another option chooses another.
    pub(crate) post_body: Cell<PostBody>,
    /// The trees a POST may send and the form chain, made the first time
    /// one is set: few handles post either.
    posted: OnceCell<Box<crate::mime::Posted>>,
    /// The application's socket functions and data, made the first time
    /// one is set: few handles set any.
    sockets: OnceCell<Box<Cell<CSockets>>>,
    /// The application's `SSL_CTX` function and data, made the first
    /// time one is set: few handles set either.
    tls: OnceCell<Box<Cell<CTls>>>,
    /// The application's HSTS functions and data, made the first time
    /// one is set: few handles set any.
    hsts: OnceCell<Box<Cell<callbacks::CHsts>>>,
    /// The application's interleave function and data, made the first
    /// time either is set: few handles speak RTSP.
    interleave: OnceCell<Box<Cell<callbacks::CInterleave>>>,
    /// The application's SSH host key function and data, made the first
    /// time either is set: few handles set them.
    #[cfg(feature = "libssh2")]
    host_key: OnceCell<Box<Cell<callbacks::CHostKey>>>,
    /// The application's wildcard download functions and data, made the
    /// first time one is set: few handles set any.
    wildcard: OnceCell<Box<Cell<callbacks::CWildcard>>>,
    /// What `CURLINFO_TLS_SSL_PTR` and `CURLINFO_TLS_SESSION` point to
    /// (C's `data->tsi`).
    pub(crate) tsi: UnsafeCell<ffi::curl_tlssessioninfo>,
    /// `CURLOPT_ERRORBUFFER`.
    pub(crate) errbuf: Cell<*mut c_char>,
    /// The share the application gave (`CURLOPT_SHARE`), whose core the
    /// transfer holds; set only by `share::set` and `share::unlink`.
    pub(crate) share: Cell<Option<NonNull<ShimShare>>>,
    /// The multi `curl_easy_perform` runs in, between performs.
    private: Cell<Option<OwnedMulti>>,
    /// What `curl_multi_info_read` points to.
    pub(crate) msg: UnsafeCell<ffi::CURLMsg>,
    /// What the string infos point to, made the first time one is asked
    /// for, which few applications do; kept until the handle goes.
    pub(crate) string_infos: RefCell<Option<Box<StringInfos>>>,
    /// What `curl_easy_header` and `curl_easy_nextheader` hand out.
    pub(crate) headers_out: [crate::headers::HeaderOut; 2],
    /// What `curl_ws_meta` and `curl_ws_recv` point to (C's
    /// `ws->recvframe`), made the first time one is asked for: few
    /// handles speak WebSocket.
    ws_frame: OnceCell<Box<UnsafeCell<ffi::curl_ws_frame>>>,
}

/// The body a POST sends (C's `HTTPREQ_POST`, `HTTPREQ_POST_MIME` and
/// `HTTPREQ_POST_FORM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PostBody {
    /// Its own: the post fields, or what the read function reads.
    Own,
    /// The tree `CURLOPT_MIMEPOST` gave, or none.
    Mime,
    /// The chain `CURLOPT_HTTPPOST` gave, as a tree.
    Form,
}

/// What the string infos point to, each ended by a zero byte: replaced
/// only by a different text, so a pointer handed out lives until a later
/// transfer's differs, or the handle goes; the addresses' are written in
/// place, as C's arrays are, so theirs lives as long as the handle.
#[derive(Default)]
pub(crate) struct StringInfos {
    pub(crate) effective_url: Vec<u8>,
    pub(crate) content_type: Vec<u8>,
    pub(crate) ftp_entry_path: Vec<u8>,
    pub(crate) redirect_url: Vec<u8>,
    pub(crate) method: Vec<u8>,
    pub(crate) referer: Vec<u8>,
    pub(crate) rtsp_session_id: Vec<u8>,
    pub(crate) primary_ip: IpText,
    pub(crate) local_ip: IpText,
    pub(crate) certinfo: crate::certinfo::Kept,
}

/// An address's text for `CURLINFO_PRIMARY_IP` or `CURLINFO_LOCAL_IP`, in
/// room of C's `MAX_IPADR_LEN` (urldata.h's `remote_ip`, `local_ip`):
/// written in place, so a pointer to it stays readable however the text
/// changes, and clipped to the room as C's `curl_msnprintf` clips a Unix
/// socket's path. The room is a cell written through a shared borrow:
/// a write through a `&mut` made later would end, under Rust's aliasing
/// rules, the pointers handed out before it, which the application may
/// still read.
pub(crate) struct IpText(core::cell::UnsafeCell<[u8; IpText::ROOM]>);

impl IpText {
    /// `sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")`.
    pub(crate) const ROOM: usize = 46;

    /// Hold `text`, clipped, with a zero byte after it; where it is.
    pub(crate) fn set(&self, text: &[u8]) -> *const core::ffi::c_char {
        let n = text.len().min(Self::ROOM - 1);
        let room = self.0.get().cast::<u8>();
        // SAFETY: `n` bytes fit the room, which `text`, a borrow of other
        // memory, does not overlap; the cell is not `Sync`, and no
        // reference to its bytes is ever made, so nothing else reads or
        // writes them during the call.
        unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), room, n) };
        // SAFETY: `n` is below the room's length, so the end is in it.
        let end = unsafe { room.add(n) };
        // SAFETY: the room's byte after the text, written as above.
        unsafe { end.write(0) };
        room.cast_const().cast()
    }
}

impl Default for IpText {
    fn default() -> Self {
        IpText(core::cell::UnsafeCell::new([0; Self::ROOM]))
    }
}

#[cfg(test)]
mod ip_text_tests {
    use super::{IpText, StringInfos};
    use core::cell::RefCell;

    /// The text a pointer the application kept reads, as C's `strlen`
    /// and its copy would.
    fn read(at: *const core::ffi::c_char) -> Vec<u8> {
        // SAFETY: a pointer `IpText::set` gave, into infos still alive,
        // its text ended by the zero byte `set` writes.
        unsafe { core::ffi::CStr::from_ptr(at) }.to_bytes().to_vec()
    }

    /// A pointer handed out reads the text written after it, however the
    /// infos around it were borrowed meanwhile: run under Miri, a write
    /// that ended the pointer's permission to read fails here.
    #[test]
    fn a_kept_pointer_reads_the_text_written_after_it() {
        let infos = RefCell::new(StringInfos::default());
        let ip = |which: fn(&StringInfos) -> &IpText, text: &[u8]| which(&infos.borrow()).set(text);
        let primary = ip(|i| &i.primary_ip, b"127.0.0.1");
        let local = ip(|i| &i.local_ip, b"10.0.0.1");
        assert_eq!(read(primary), b"127.0.0.1");
        infos.borrow_mut().method = b"GET\0".to_vec();
        assert_eq!(ip(|i| &i.primary_ip, b"::1"), primary);
        assert_eq!(read(primary), b"::1");
        assert_eq!(read(local), b"10.0.0.1");
        let long = [b'x'; 2 * IpText::ROOM];
        ip(|i| &i.primary_ip, &long);
        assert_eq!(read(primary), &long[..IpText::ROOM - 1]);
    }
}

/// Where the handle's transfer is.
/// Where a handle that cannot be added to a multi is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotDetached {
    /// In a multi already (`CURLM_ADDED_ALREADY`).
    Added,
    /// A DoH probe's, which is its master's multi's (`CURLM_BAD_EASY_HANDLE`).
    Internal,
    /// Out of reach while its own handlers run, or moved for a moment:
    /// asked from inside it (`CURLM_RECURSIVE_API_CALL`).
    InUse,
}

impl From<NotDetached> for crate::error_codes::MultiError {
    fn from(not: NotDetached) -> crate::error_codes::MultiError {
        use crate::error_codes::MultiError;
        match not {
            NotDetached::Added => MultiError::AddedAlready,
            NotDetached::Internal => {
                MultiError::Core(curl_core::error::MultiErrorKind::BadEasyHandle)
            }
            NotDetached::InUse => MultiError::RecursiveApiCall,
        }
    }
}

enum Home {
    /// In memory of its own, which moves to the multi and back whole.
    Detached(Box<Easy>),
    Added {
        multi: NonNull<ShimMulti>,
        id: TransferId,
    },
    /// A DoH probe's, in its master's multi, which names it by no id:
    /// reached only by its own handlers, which lend through that multi.
    Internal(NonNull<ShimMulti>),
    /// Out of the handle while its own handlers are called outside any
    /// transfer, as its resolves' records go (`Curl_resolv_destroy_all`):
    /// reached through the context the callback running was lent, with
    /// the id it is told it is, while one runs.
    Alone(Option<(Frame, TransferId)>),
    /// Moved for a moment, or a multi's own handle, which has none.
    Nowhere,
}

/// The C side a handle is made with: the application's callbacks and
/// settings, what it posts, its ERRORBUFFER and its socket and `SSL_CTX`
/// functions, from which the handle's adapters are made.
struct CSide {
    ccb: CCallbacks,
    set: CSettings,
    post: callbacks::Post,
    post_body: PostBody,
    httppost: *mut ffi::curl_httppost,
    errbuf: *mut c_char,
    sockets: Option<CSockets>,
    tls: Option<CTls>,
    hsts: Option<callbacks::CHsts>,
    interleave: Option<callbacks::CInterleave>,
    #[cfg(feature = "libssh2")]
    host_key: Option<callbacks::CHostKey>,
    wildcard: Option<callbacks::CWildcard>,
}

impl CSide {
    /// A new handle's.
    fn new() -> CSide {
        CSide {
            ccb: CCallbacks::new(),
            set: CSettings::new(),
            post: callbacks::Post::new(),
            post_body: PostBody::Own,
            httppost: ptr::null_mut(),
            errbuf: ptr::null_mut(),
            sockets: None,
            tls: None,
            hsts: None,
            interleave: None,
            #[cfg(feature = "libssh2")]
            host_key: None,
            wildcard: None,
        }
    }
}

/// A handle is freed only once what it kept of its resolves has been said
/// through its debug function, while the handle was whole
/// (`curl_easy_cleanup`); were the `Easy` to say it as it drops, the debug
/// adapter would reach a handle half gone.
impl Drop for ShimEasy {
    fn drop(&mut self) {
        if let Home::Detached(easy) = self.home.get_mut() {
            assert!(
                !easy.holds_resolves(),
                "a handle freed without letting go of its resolves"
            );
        }
    }
}

impl ShimEasy {
    /// A handle, in memory of its own, for `easy` with the C-side
    /// settings `c`: its adapters are made for it (`adapt`), whatever
    /// `easy`'s options were copied with.
    fn boxed(easy: Easy, c: CSide) -> Result<NonNull<ShimEasy>, OutOfMemory> {
        let mut easy = try_box(easy)?;
        let shim = ShimEasy::homeless(c)?;
        if let Err(e) = ShimEasy::adapt(shim, easy.options_mut(), None) {
            // SAFETY: made by `homeless`, used nowhere else.
            drop(unsafe { Box::from_raw(shim.as_ptr()) });
            return Err(e);
        }
        // SAFETY: just made, and reached only through this pointer.
        unsafe { shim.as_ref() }.settle(easy);
        Ok(shim)
    }

    /// Give a handle made by [`homeless`](ShimEasy::homeless) its `Easy`,
    /// from which on it is one the application may call: the only place
    /// its magic is set.
    fn settle(&self, easy: Box<Easy>) {
        *self.home.borrow_mut() = Home::Detached(easy);
        self.magic.set(MAGIC);
    }

    /// A handle with the C side `c` and no `Easy` yet (`Home::Nowhere`),
    /// freed by `Box::from_raw` until it has one ([`settle`]). A callback
    /// given it meanwhile, as a copy's HSTS reader is, has its calls on it
    /// refused, as C's copy has no magic until it is whole
    /// (`curl_easy_duphandle`).
    ///
    /// [`settle`]: ShimEasy::settle
    fn homeless(c: CSide) -> Result<NonNull<ShimEasy>, OutOfMemory> {
        let shim = try_box(ShimEasy::empty(false, c.ccb, c.set))?;
        if !c.httppost.is_null() {
            shim.posted_or_make()?.chain.set(c.httppost);
        }
        if let Some(sockets) = c.sockets {
            shim.sockets_room()?.set(sockets);
        }
        if let Some(tls) = c.tls {
            shim.tls_room()?.set(tls);
        }
        if let Some(hsts) = c.hsts {
            shim.hsts_room()?.set(hsts);
        }
        if let Some(interleave) = c.interleave {
            shim.interleave_room()?.set(interleave);
        }
        #[cfg(feature = "libssh2")]
        if let Some(host_key) = c.host_key {
            shim.host_key_room()?.set(host_key);
        }
        if let Some(wildcard) = c.wildcard {
            shim.wildcard_room()?.set(wildcard);
        }
        let shim = NonNull::from(Box::leak(shim));
        // SAFETY: just made, and reached only through this pointer.
        let me = unsafe { shim.as_ref() };
        me.errbuf.set(c.errbuf);
        *me.post.borrow_mut() = c.post;
        me.post_body.set(c.post_body);
        Ok(shim)
    }

    /// Every adapter `options` holds, made again for the handle at `me`
    /// from its C-side settings: the write, ERRORBUFFER, header, debug,
    /// text, progress, trailer and upload adapters, the socket opener,
    /// configurer and closer, and the `SSL_CTX` handler. Whatever adapters
    /// the options held before are dropped, so a copy's call through the
    /// copy. The one place a handle's adapters are made whole: a new
    /// handle and a copy (`boxed`) and a reset call it; a setopt only adds
    /// or drops the adapter of the option it sets. `write` is the
    /// handle's own write adapter, which a reset keeps so that it
    /// allocates nothing; without one, one is made.
    /// A handle for a response a server pushes beside `parent`'s request
    /// (`h2_duphandle`): `easy`, which the core made, in a home of its own,
    /// with the parent's write, header, debug and progress functions and
    /// their data, and the parent's share; its handlers, and the share's
    /// lock calls, are its own.
    pub(crate) fn doh_probe(
        parent: &ShimEasy,
        mut easy: Box<Easy>,
    ) -> Result<NonNull<ShimEasy>, OutOfMemory> {
        let from = parent.ccb.get();
        let ccb = CCallbacks {
            debug: from.debug,
            debug_data: from.debug_data,
            stderr: from.stderr,
            ..CCallbacks::new()
        };
        let mut c = CSide {
            ccb,
            ..CSide::new()
        };
        // Its `SSL_CTX` function, called with the probe's handle.
        if parent.tls.get().is_some() {
            c.tls = Some(parent.tls());
        }
        let child = ShimEasy::homeless(c)?;
        // The query is the probe's `CURLOPT_POSTFIELDS`, as `doh_probe_run`
        // sets it: what the C side syncs the body from, so that the body is
        // never the read function's, standard input by default.
        if let curl_core::options::UploadSource::Bytes(query) = &easy.options().upload {
            // SAFETY: just made, and reached only through this pointer.
            let mut post = unsafe { child.as_ref() }.post.borrow_mut();
            post.fields = callbacks::PostFields::Copied(query.clone());
            post.size = i64::try_from(query.len()).expect("a query is short");
        }
        let body = easy.options_mut().callbacks.write.take();
        if ShimEasy::adapt(child, easy.options_mut(), body).is_err() {
            // SAFETY: made by `homeless`, given no `Easy` and handed to no
            // one.
            drop(unsafe { Box::from_raw(child.as_ptr()) });
            return Err(OutOfMemory);
        }
        // SAFETY: just made, and reached only through this pointer.
        let shim = unsafe { child.as_ref() };
        shim.settle(easy);
        // Linked to the master's share as C sets it (`CURLOPT_SHARE`).
        if let Some(share) = parent.share.get() {
            // SAFETY: the parent's share, live while the parent holds it.
            if unsafe { crate::share::set(shim, share.as_ptr().cast()) }.is_err() {
                // SAFETY: just made, and handed to no one.
                unsafe { curl_easy_cleanup(child.as_ptr().cast()) };
                return Err(OutOfMemory);
            }
        }
        shim.internal.set(true);
        Ok(child)
    }

    /// The application's again in all but name: the library's to clean up
    /// with what cleaning up a handle does.
    pub(crate) fn release_internal(&self) {
        self.internal.set(false);
    }

    pub(crate) fn pushed(
        parent: &ShimEasy,
        mut easy: Box<Easy>,
    ) -> Result<NonNull<ShimEasy>, OutOfMemory> {
        let from = parent.ccb.get();
        let ccb = CCallbacks {
            write: from.write,
            write_data: from.write_data,
            header: from.header,
            header_data: from.header_data,
            debug: from.debug,
            debug_data: from.debug_data,
            xferinfo: from.xferinfo,
            progress: from.progress,
            progress_data: from.progress_data,
            ..CCallbacks::new()
        };
        let set = CSettings {
            no_progress: parent.set.get().no_progress,
            ..CSettings::new()
        };
        let child = ShimEasy::homeless(CSide {
            ccb,
            set,
            ..CSide::new()
        })?;
        if ShimEasy::adapt(child, easy.options_mut(), None).is_err() {
            // SAFETY: made by `homeless`, given no `Easy` and handed to no
            // one.
            drop(unsafe { Box::from_raw(child.as_ptr()) });
            return Err(OutOfMemory);
        }
        // SAFETY: just made, and reached only through this pointer.
        let shim = unsafe { child.as_ref() };
        shim.settle(easy);
        // Linked to the parent's share as C links it
        // (`Curl_share_easy_link`).
        if let Some(share) = parent.share.get() {
            // SAFETY: the parent's share, live while the parent holds it.
            if unsafe { crate::share::set(shim, share.as_ptr().cast()) }.is_err() {
                // SAFETY: just made, and handed to no one.
                unsafe { curl_easy_cleanup(child.as_ptr().cast()) };
                return Err(OutOfMemory);
            }
        }
        Ok(child)
    }

    fn adapt(
        me: NonNull<ShimEasy>,
        options: &mut Options,
        write: Option<Handler<dyn WriteHandler>>,
    ) -> Result<(), OutOfMemory> {
        // SAFETY: the handle is live; only its C-side settings are read,
        // cells apart from the options being set.
        let shim = unsafe { me.as_ref() };
        let (ccb, set) = (shim.ccb.get(), shim.set.get());
        callbacks::forget(options);
        // The body always goes through the application's C stream or
        // function, never Rust's own standard output.
        options.callbacks.write = Some(match write {
            Some(write) => write,
            None => Handler::write(callbacks::Adapter(me))?,
        });
        callbacks::sync_error_buffer(options, me, shim.errbuf.get())?;
        callbacks::install_defaults(options, me, &set, &ccb)?;
        crate::sockets::sync(options, me, &shim.sockets())?;
        callbacks::sync_hsts(options, me, &shim.hsts())?;
        callbacks::sync_interleave(options, me, &shim.interleave())?;
        #[cfg(feature = "libssh2")]
        callbacks::sync_ssh_host_key(options, me, &shim.host_key())?;
        callbacks::sync_wildcard(options, me, &shim.wildcard())?;
        crate::tls::sync(options, me, &shim.tls())
    }

    /// The application's wildcard download functions and data.
    pub(crate) fn wildcard(&self) -> callbacks::CWildcard {
        self.wildcard
            .get()
            .map_or(callbacks::CWildcard::NONE, |c| c.get())
    }

    /// Room for them, made now if not yet.
    pub(crate) fn wildcard_room(&self) -> Result<&Cell<callbacks::CWildcard>, OutOfMemory> {
        if self.wildcard.get().is_none() {
            let made = try_box(Cell::new(callbacks::CWildcard::NONE))?;
            assert!(self.wildcard.set(made).is_ok(), "not made yet");
        }
        Ok(self.wildcard.get().expect("made above"))
    }

    /// The application's HSTS functions and data.
    pub(crate) fn hsts(&self) -> callbacks::CHsts {
        self.hsts.get().map_or(callbacks::CHsts::NONE, |c| c.get())
    }

    /// The application's interleave function and data.
    pub(crate) fn interleave(&self) -> callbacks::CInterleave {
        self.interleave
            .get()
            .map_or(callbacks::CInterleave::NONE, |c| c.get())
    }

    /// Room for them, made now if not yet.
    pub(crate) fn interleave_room(&self) -> Result<&Cell<callbacks::CInterleave>, OutOfMemory> {
        if self.interleave.get().is_none() {
            let made = try_box(Cell::new(callbacks::CInterleave::NONE))?;
            assert!(self.interleave.set(made).is_ok(), "not made yet");
        }
        Ok(self.interleave.get().expect("made above"))
    }

    /// The application's SSH host key function and data.
    #[cfg(feature = "libssh2")]
    pub(crate) fn host_key(&self) -> callbacks::CHostKey {
        self.host_key
            .get()
            .map_or(callbacks::CHostKey::NONE, |c| c.get())
    }

    /// Room for them, made now if not yet.
    #[cfg(feature = "libssh2")]
    pub(crate) fn host_key_room(&self) -> Result<&Cell<callbacks::CHostKey>, OutOfMemory> {
        if self.host_key.get().is_none() {
            let made = try_box(Cell::new(callbacks::CHostKey::NONE))?;
            assert!(self.host_key.set(made).is_ok(), "not made yet");
        }
        Ok(self.host_key.get().expect("made above"))
    }

    /// Room for the HSTS functions, made now if not yet.
    pub(crate) fn hsts_room(&self) -> Result<&Cell<callbacks::CHsts>, OutOfMemory> {
        if self.hsts.get().is_none() {
            let made = try_box(Cell::new(callbacks::CHsts::NONE))?;
            assert!(self.hsts.set(made).is_ok(), "not made yet");
        }
        Ok(self.hsts.get().expect("made above"))
    }

    /// The trees and the chain the handle posts, if it was ever given one.
    pub(crate) fn posted(&self) -> Option<&crate::mime::Posted> {
        self.posted.get().map(|p| &**p)
    }

    /// The same, made now if not yet.
    pub(crate) fn posted_or_make(&self) -> Result<&crate::mime::Posted, OutOfMemory> {
        if self.posted.get().is_none() {
            let made = try_box(crate::mime::Posted::new())?;
            assert!(self.posted.set(made).is_ok(), "not made yet");
        }
        Ok(self.posted().expect("made above"))
    }

    /// The application's socket functions and data.
    pub(crate) fn sockets(&self) -> CSockets {
        self.sockets.get().map_or(CSockets::NONE, |c| c.get())
    }

    /// Room for the socket functions, made now if not yet.
    pub(crate) fn sockets_room(&self) -> Result<&Cell<CSockets>, OutOfMemory> {
        if self.sockets.get().is_none() {
            let made = try_box(Cell::new(CSockets::NONE))?;
            assert!(self.sockets.set(made).is_ok(), "not made yet");
        }
        Ok(self.sockets.get().expect("made above"))
    }

    /// The application's `SSL_CTX` function and data, as set.
    pub(crate) fn tls(&self) -> CTls {
        self.tls.get().map_or(CTls::NONE, |c| c.get())
    }

    /// Room for the `SSL_CTX` function and data, made now if not yet.
    pub(crate) fn tls_room(&self) -> Result<&Cell<CTls>, OutOfMemory> {
        if self.tls.get().is_none() {
            let made = try_box(Cell::new(CTls::NONE))?;
            assert!(self.tls.set(made).is_ok(), "not made yet");
        }
        Ok(self.tls.get().expect("made above"))
    }

    /// The object `pick` chooses of the TLS library's objects of the
    /// connection the handle's transfer holds, wherever the transfer is,
    /// or of the one it only made: as the application is handed it, a
    /// pointer whose lifetime the C API leaves to the application, read
    /// while the borrow of the objects lasts.
    pub(crate) fn tls_internals(
        &self,
        pick: fn(TlsNative<'_>) -> Option<NonNull<c_void>>,
    ) -> Result<Option<NonNull<c_void>>, Recursive> {
        let Some((multi, id)) = self.added() else {
            let private = self.private_multi();
            let native = self.with_detached(|e| match private {
                Some(m) => {
                    // SAFETY: the handle owns its private multi.
                    let m = unsafe { m.as_ref() };
                    m.with_private_core(|core| core.tls_native_for(e).and_then(pick))
                }
                None => Ok(e.tls_native().and_then(pick)),
            });
            return native.unwrap_or(Ok(None));
        };
        // SAFETY: the handle's multi outlives its `Added`.
        let multi = unsafe { multi.as_ref() };
        let on_multi = multi.stack.hold()?;
        Ok(match on_multi.reach {
            // SAFETY: nothing runs on the multi, so its core is not
            // borrowed.
            Reach::Direct(direct) => unsafe { multi.core_mut(direct) }
                .tls_native(id)
                .and_then(pick),
            // SAFETY: the frame is the innermost lent, and the borrow
            // ends with this call, inside its callback.
            Reach::Frame(frame) => unsafe { frame.tls_internals(id, pick) },
        })
    }

    /// A multi's own handle, which no call may use.
    pub(crate) fn internal() -> ShimEasy {
        ShimEasy::empty(true, CCallbacks::new(), CSettings::new())
    }

    fn empty(internal: bool, ccb: CCallbacks, set: CSettings) -> ShimEasy {
        ShimEasy {
            magic: Cell::new(0),
            internal: Cell::new(internal),
            stack: EasyStack::default(),
            home: RefCell::new(Home::Nowhere),
            ccb: Cell::new(ccb),
            set: Cell::new(set),
            post: RefCell::new(callbacks::Post::new()),
            post_body: Cell::new(PostBody::Own),
            posted: OnceCell::new(),
            sockets: OnceCell::new(),
            hsts: OnceCell::new(),
            interleave: OnceCell::new(),
            #[cfg(feature = "libssh2")]
            host_key: OnceCell::new(),
            wildcard: OnceCell::new(),
            tls: OnceCell::new(),
            tsi: UnsafeCell::new(ffi::curl_tlssessioninfo {
                backend: ffi::CURLSSLBACKEND_NONE,
                internals: ptr::null_mut(),
            }),
            errbuf: Cell::new(ptr::null_mut()),
            share: Cell::new(None),
            private: Cell::new(None),
            // SAFETY: a `CURLMsg` of zeroes is its empty value.
            msg: UnsafeCell::new(unsafe { core::mem::zeroed() }),
            string_infos: RefCell::new(None),
            headers_out: crate::headers::slots(),
            ws_frame: OnceCell::new(),
        }
    }

    /// The multi the handle's transfer is in, if it is in one.
    pub(crate) fn multi(&self) -> Option<&ShimMulti> {
        match *self.home.borrow() {
            // SAFETY: a multi frees its transfers' handles' `Added` before
            // it is freed itself.
            Home::Added { multi, .. } | Home::Internal(multi) => Some(unsafe { multi.as_ref() }),
            Home::Detached(_) | Home::Alone(_) | Home::Nowhere => None,
        }
    }

    fn multi_stack(&self) -> Option<&MultiStack> {
        self.multi().map(|m| &m.stack)
    }

    /// The handle as the application knows it.
    pub(crate) fn as_curl(&self) -> *mut CURL {
        ptr::from_ref(self).cast_mut().cast()
    }

    /// Admit `call` on the handle. One made while the handle's transfer is
    /// lent out of it, to a call running the application's code with
    /// nothing of it lent onward, is refused: it would find the handle
    /// borrowed.
    pub(crate) fn enter(&self, call: EasyCall) -> Result<crate::gate::EasyEntry<'_>, Recursive> {
        if self.home.try_borrow_mut().is_err() {
            return Err(Recursive);
        }
        let entry = self.stack.enter(call, self.multi_stack())?;
        if call.rules().no_scache_lock && self.sessions_going_out() {
            return Err(Recursive);
        }
        Ok(entry)
    }

    /// The sessions of the cache the handle uses are going out on this
    /// thread (`Curl_ssl_scache_is_locked_by_current_thread`). Not asked of
    /// a handle out of reach: a callback runs on its multi, which the gate
    /// has refused every call this rule names but the WebSocket ones.
    fn sessions_going_out(&self) -> bool {
        let going = self.with_home(|home| match home {
            HomeRef::Detached(e) => e.ssls_going_out(),
            HomeRef::Added(multi, id) => multi
                .easy_ssls_going_out(id)
                .expect("an added handle is in its multi"),
            HomeRef::Frame(..) => false,
        });
        going.unwrap_or(false)
    }

    /// The handle's transfer, to add to a multi; where it is anywhere
    /// but on its own, it stays there and says where. The application
    /// names the handle, so each of these is its error, never ours.
    pub(crate) fn detach(&self) -> Result<Box<Easy>, NotDetached> {
        let mut home = self.home.borrow_mut();
        let not = match &*home {
            Home::Detached(_) => None,
            Home::Added { .. } => Some(NotDetached::Added),
            Home::Internal(_) => Some(NotDetached::Internal),
            Home::Alone(_) | Home::Nowhere => Some(NotDetached::InUse),
        };
        if let Some(not) = not {
            return Err(not);
        }
        match core::mem::replace(&mut *home, Home::Nowhere) {
            Home::Detached(easy) => Ok(easy),
            _ => unreachable!("matched as on its own above"),
        }
    }

    /// The transfer is in `multi` as `id` now.
    pub(crate) fn attach(&self, multi: NonNull<ShimMulti>, id: TransferId) {
        let was = self.home.replace(Home::Added { multi, id });
        assert!(matches!(was, Home::Nowhere), "attached once detached");
    }

    /// The probe's handle is in `multi`, as a transfer of the multi's own.
    pub(crate) fn attach_internal(&self, multi: NonNull<ShimMulti>) {
        let was = self.home.replace(Home::Internal(multi));
        assert!(matches!(was, Home::Nowhere), "attached once detached");
    }

    /// Where the handle is: its multi and id, if in one. A home borrowed
    /// is one being worked on outside a multi (`with_home`'s detached
    /// arm), so in none.
    pub(crate) fn added(&self) -> Option<(NonNull<ShimMulti>, TransferId)> {
        match *self.home.try_borrow().ok()? {
            Home::Added { multi, id } => Some((multi, id)),
            Home::Detached(_) | Home::Internal(_) | Home::Alone(_) | Home::Nowhere => None,
        }
    }

    /// Whether the handle is being worked on by a call under way, from
    /// whose callbacks it cannot be moved into or out of a multi.
    pub(crate) fn out_of_reach(&self) -> bool {
        self.home.try_borrow_mut().is_err()
    }

    /// Whether the handle holds a connection, as far as can be asked: not
    /// while a callback runs on its multi (C's `data->conn`).
    pub(crate) fn holds_connection(&self) -> bool {
        let Some((multi, id)) = self.added() else {
            return match &*self.home.borrow() {
                Home::Detached(easy) => easy.holds_connection(),
                Home::Added { .. } | Home::Internal(_) | Home::Alone(_) | Home::Nowhere => false,
            };
        };
        // SAFETY: the handle's multi outlives its `Added`.
        let multi = unsafe { multi.as_ref() };
        let on_multi = multi.stack.hold();
        match on_multi.as_ref().map(|e| e.reach) {
            // SAFETY: nothing runs on the multi, so its core is not
            // borrowed.
            Ok(Reach::Direct(direct)) => unsafe { multi.core_mut(direct) }.holds_connection(id),
            Ok(Reach::Frame(_)) | Err(_) => false,
        }
    }

    /// Run `f` on the handle's `Easy`, wherever it is: in the handle, in
    /// its multi's core, or through the context of the callback running.
    pub(crate) fn with_easy<R>(&self, f: impl FnOnce(EasyRef<'_>) -> R) -> Result<R, Recursive> {
        self.with_home(|home| {
            f(match home {
                HomeRef::Detached(easy) => EasyRef::Easy(easy.view()),
                HomeRef::Added(multi, id) => {
                    EasyRef::Easy(multi.easy_mut(id).expect("an added handle is in its multi"))
                }
                HomeRef::Frame(frame, id) => EasyRef::Frame(frame, id),
            })
        })
    }

    /// Run `f` on where the handle's `Easy` is, for what differs between
    /// a handle on its own and one in a multi: its share, and its close.
    pub(crate) fn with_home<R>(&self, f: impl FnOnce(HomeRef<'_>) -> R) -> Result<R, Recursive> {
        let added = self.added();
        let Some((multi, id)) = added else {
            let mut home = self.home.borrow_mut();
            return match &mut *home {
                Home::Detached(easy) => Ok(f(HomeRef::Detached(easy))),
                // Its own handler running, the transfer is reached through
                // what that handler was lent.
                // Held out meanwhile, so that a callback `f` runs in turn
                // cannot reach it through the same frame.
                Home::Alone(lent @ Some(_)) => {
                    let (frame, id) = lent.take().expect("matched as lent");
                    drop(home);
                    // Panics abort, so the restore below always runs.
                    let r = f(HomeRef::Frame(frame, id));
                    let was = self.home.replace(Home::Alone(Some((frame, id))));
                    assert!(matches!(was, Home::Alone(None)), "taken out above");
                    Ok(r)
                }
                // Being added, the transfer is in neither place: a callback
                // the add runs cannot reach it.
                // A probe's is no call's to reach, as C refuses its handle.
                Home::Alone(None) | Home::Internal(_) | Home::Nowhere => Err(Recursive),
                Home::Added { .. } => unreachable!("not added"),
            };
        };
        // SAFETY: the handle's multi outlives its `Added`.
        let multi = unsafe { multi.as_ref() };
        let on_multi = multi.stack.hold()?;
        Ok(match on_multi.reach {
            // SAFETY: nothing runs on the multi, so its core is not
            // borrowed.
            Reach::Direct(direct) => f(HomeRef::Added(unsafe { multi.core_mut(direct) }, id)),
            Reach::Frame(frame) => f(HomeRef::Frame(frame, id)),
        })
    }

    /// Run `f` on the handle's options, wherever they are.
    pub(crate) fn with_options<R>(
        &self,
        f: impl FnOnce(&mut Options) -> R,
    ) -> Result<R, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(mut easy) => Ok(f(easy.options_mut())),
            // A frame lent for another transfer alone does not reach this
            // one: refused, as any call it cannot serve.
            EasyRef::Frame(frame, id) => {
                // SAFETY: the frame is the innermost lent, and the
                // borrow ends with this call, inside its callback.
                let options = unsafe { frame.options_mut(id) };
                options.map(f).ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// The handle's options ask another priority or stream weight: its
    /// transfer's server is told, if one runs
    /// (`Curl_conn_ev_prio_changed`).
    pub(crate) fn priority_changed(&self) {
        let Some((multi, id)) = self.added() else {
            // Alone, only its own handler finds it running.
            let told = self.with_home(|home| {
                if let HomeRef::Frame(Frame::Transfer(cx), id) = home {
                    // SAFETY: the callback lent its context and does not
                    // use it until it returns.
                    unsafe { &mut *cx.as_ptr() }.priority_changed(id);
                }
            });
            return told.expect("the handle was reached to set the option");
        };
        // SAFETY: the handle's multi outlives its `Added`.
        let m = unsafe { multi.as_ref() };
        let on_multi = m
            .stack
            .hold()
            .expect("the handle was reached to set the option");
        let mut ev = ShimEvents::new(m);
        match on_multi.reach {
            Reach::Direct(direct) => {
                // SAFETY: nothing runs on the multi.
                unsafe { m.core_mut(direct) }.priority_changed(id, &mut ev);
            }
            // SAFETY: the callback lent its context and does not use it
            // until it returns.
            Reach::Frame(frame) => unsafe { frame.priority_changed(id, &mut ev) },
        }
    }

    /// What the handle's RTSP requests number and read, wherever it is.
    pub(crate) fn rtsp(&self) -> Result<curl_core::easy::RtspState, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(easy) => Ok(easy.rtsp()),
            EasyRef::Frame(frame, id) => {
                // SAFETY: as in `with_options`.
                let rtsp = unsafe { frame.rtsp(id) };
                rtsp.ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// Run `f` on what the handle's RTSP requests number and read,
    /// wherever it is.
    pub(crate) fn with_rtsp<R>(
        &self,
        f: impl FnOnce(Result<&mut curl_core::easy::RtspState, OutOfMemory>) -> R,
    ) -> Result<R, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(mut easy) => Ok(f(easy.rtsp_mut())),
            EasyRef::Frame(frame, id) => {
                // SAFETY: as in `with_options`.
                let rtsp = unsafe { frame.rtsp_mut(id) };
                rtsp.map(f).ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// Run `f` on the RTSP session the handle's requests are of, if any,
    /// wherever it is.
    pub(crate) fn with_rtsp_session<R>(
        &self,
        f: impl FnOnce(Option<&curl_core::easy::RtspSession>) -> R,
    ) -> Result<R, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(easy) => Ok(f(easy.rtsp_session())),
            EasyRef::Frame(frame, id) => {
                // SAFETY: as in `with_options`.
                let session = unsafe { frame.rtsp_session(id) };
                session.map(f).ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// Make `session` the one the handle's RTSP requests are of,
    /// wherever it is.
    pub(crate) fn set_rtsp_session(
        &self,
        session: Option<curl_core::easy::RtspSession>,
    ) -> Result<Result<(), OutOfMemory>, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(mut easy) => Ok(easy.set_rtsp_session(session)),
            EasyRef::Frame(frame, id) => {
                // SAFETY: as in `with_options`.
                let set = unsafe { frame.set_rtsp_session(id, session) };
                set.ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// Run `f` on what the handle's transfer reports.
    pub(crate) fn with_report<R>(
        &self,
        f: impl FnOnce(&TransferReport) -> R,
    ) -> Result<R, Recursive> {
        self.with_easy(|e| match e {
            EasyRef::Easy(easy) => Ok(f(easy.report())),
            EasyRef::Frame(frame, id) => {
                // SAFETY: as in `with_options`.
                let report = unsafe { frame.info(id) };
                report.map(f).ok_or(Recursive)
            }
        })
        .and_then(core::convert::identity)
    }

    /// Copy a transfer's first reason for failing into ERRORBUFFER, as it
    /// is given (`Curl_failf`).
    pub(crate) fn fill_error_buffer(&self, why: &[u8]) {
        let buf = self.errbuf.get();
        if buf.is_null() {
            return;
        }
        // SAFETY: the application gave a buffer of `CURL_ERROR_SIZE` bytes,
        // which nothing else holds during the call.
        let buf = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), ERROR_SIZE) };
        // The core cuts every reason to fit, as `failf` does: one too long
        // fails the copy, loudly.
        buf[..why.len()].copy_from_slice(why);
        buf[why.len()] = 0;
    }

    /// Empty ERRORBUFFER, for a new transfer (`Curl_reset_fail`).
    pub(crate) fn clear_error_buffer(&self) {
        let buf = self.errbuf.get();
        if !buf.is_null() {
            // SAFETY: the application gave a buffer of at least one byte.
            unsafe { *buf = 0 };
        }
    }
}

/// A handle's `Easy`, where it was reached.
pub(crate) enum EasyRef<'a> {
    Easy(EasyView<'a>),
    Frame(Frame, TransferId),
}

/// Where a handle's `Easy` is.
pub(crate) enum HomeRef<'a> {
    /// In the handle, the whole of it its own.
    Detached(&'a mut Easy),
    /// In its multi's core, which nothing is running on.
    Added(&'a mut Multi<CHost>, TransferId),
    /// Out of reach but through the context of the callback running.
    Frame(Frame, TransferId),
}

/// The live handle `curl` points to, if it is one the application may use.
///
/// # Safety
///
/// `curl` is NULL or a pointer `curl_easy_init` or `curl_easy_duphandle`
/// returned, as C requires.
pub(crate) unsafe fn handle<'a>(curl: *mut CURL) -> Option<&'a ShimEasy> {
    let easy = NonNull::new(curl.cast::<ShimEasy>())?;
    // SAFETY: as the caller guarantees.
    let easy = unsafe { easy.as_ref() };
    (easy.magic.get() == MAGIC && !easy.internal.get()).then_some(easy)
}

/// What the libraries libcurl is linked with do for a handle: the content
/// codings they undo, the signatures they make, the TLS they speak and,
/// where the build claims Kerberos (`USE_KERBEROS5`), the GSS-API or the
/// SSPI they authenticate with; before then, as in a C build without
/// either, SOCKS5 offers no GSS-API.
pub(crate) fn libraries(kerberos: bool) -> &'static curl_core::libraries::Libraries {
    if kerberos { &LIBRARIES } else { &WITHOUT_GSS }
}

static LIBRARIES: curl_core::libraries::Libraries = libraries_with(Some(curl_backends::SECURITY));
static WITHOUT_GSS: curl_core::libraries::Libraries = libraries_with(None);

const fn libraries_with(
    security: Option<curl_core::libraries::Security>,
) -> curl_core::libraries::Libraries {
    curl_backends::libraries(
        curl_core::libraries::Library::Static(&crate::tlslib::TLS),
        security,
        RANDOM,
    )
}

/// The debug build's random numbers, `CURL_ENTROPY`'s when it is set.
#[cfg(feature = "debug-hooks")]
const RANDOM: Option<curl_core::libraries::Library<dyn curl_core::libraries::Random>> = Some(
    curl_core::libraries::Library::Static(&crate::root::ROOT_ENTROPY),
);
#[cfg(not(feature = "debug-hooks"))]
const RANDOM: Option<curl_core::libraries::Library<dyn curl_core::libraries::Random>> = None;

/// What converts host names, for the handles and the URL API alike.
pub(crate) const IDN: &dyn curl_core::idn::Idn = curl_backends::IDN;

#[unsafe(no_mangle)]
pub extern "C" fn curl_easy_init() -> *mut CURL {
    // C initialises the library for a program that did not, and makes no
    // handle if it cannot.
    if crate::root::init_unless_done().is_err() {
        return ptr::null_mut();
    }
    let mut handle = Easy::new();
    handle.set_libraries(curl_core::libraries::SharedLibraries::of_static(libraries(
        crate::setopt::kerberos(),
    )));
    handle.set_components(Some(crate::root::components()));
    match ShimEasy::boxed(handle, CSide::new()) {
        Ok(easy) => easy.as_ptr().cast(),
        Err(OutOfMemory) => ptr::null_mut(),
    }
}
const _: ffi::proto::curl_easy_init = curl_easy_init;

/// # Safety
///
/// `curl` is NULL or a live handle, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_cleanup(curl: *mut CURL) {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return;
    };
    let Ok(entry) = easy.enter(EasyCall::Cleanup) else {
        return;
    };
    // One added to a multi leaves it first (multi.c:753).
    if let Some((multi, _)) = easy.added() {
        // SAFETY: the handle's multi outlives its `Added`.
        let multi = unsafe { multi.as_ref() };
        // Cleanup does not recurse: nothing runs on the multi. The removal
        // fails only after the handle has left, its timer callback refusing
        // or the waker failing, and the handle goes all the same, as
        // `Curl_close` ignores what the removal returns.
        let on_multi = multi.stack.hold();
        let Ok(reach @ Reach::Direct(_)) = on_multi.as_ref().map(|e| e.reach) else {
            // The generated table says so, or the build fails.
            const _: () = assert!(!EasyCall::Cleanup.rules().recurse);
            unreachable!("cleanup does not recurse");
        };
        let removed = crate::multi::remove(multi, reach, easy);
        assert!(easy.added().is_none(), "left its multi: {removed:?}");
    }
    // What it keeps of its resolves goes first, said through the debug
    // function while the handle is whole (`Curl_resolv_destroy_all`).
    easy.release_resolves();
    // No longer a handle the application may call: a call from the
    // callbacks of what is saved below is refused, as C's is once
    // `Curl_close` has cleared the magic (`CURLE_BAD_FUNCTION_ARGUMENT`).
    easy.magic.set(0);
    // The jar is written as the handle goes (`Curl_flush_cookies`); one
    // that cannot be fails nothing, as in C, which says so only in the
    // trace, of which there is none outside a transfer here.
    let saved = easy.with_home(|e| match e {
        // Then the alt-svc cache (`Curl_altsvc_save`) and the HSTS cache
        // (`Curl_hsts_save`), whose failures go unsaid too.
        HomeRef::Detached(easy) => (
            easy.save_cookies().ok(),
            easy.save_alt_svc().ok(),
            easy.save_hsts().ok(),
        ),
        HomeRef::Added(..) | HomeRef::Frame(..) => {
            unreachable!("not added to a multi any more")
        }
    });
    assert!(saved.is_ok(), "the handle is its own");
    // Then it leaves its share (`Curl_share_easy_unlink`).
    crate::share::unlink(easy).expect("the handle is its own");
    // The tree it posts is the application's again, or freed if its own.
    crate::mime::detach(easy);
    crate::mime::forget_post_state(easy);
    drop(entry);
    let private = easy.private.take();
    // SAFETY: the handle came from `Box::leak` in `ShimEasy::boxed`, and
    // the caller does not use it again.
    drop(unsafe { Box::from_raw(curl.cast::<ShimEasy>()) });
    // Its private multi last, as C's `Curl_close` frees `multi_easy`.
    drop(private);
}
const _: ffi::proto::curl_easy_cleanup = curl_easy_cleanup;

/// # Safety
///
/// `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_duphandle(curl: *mut CURL) -> *mut CURL {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return ptr::null_mut();
    };
    let Ok(_entry) = easy.enter(EasyCall::Duphandle) else {
        return ptr::null_mut();
    };
    // The copy's adapters are its own, made from its copy of the C-side
    // settings (`adapt`) before it reads its HSTS file and reader, so the
    // application's reader is handed the copy, as C's is.
    let c = CSide {
        ccb: easy.ccb.get(),
        set: easy.set.get(),
        post: easy.post.borrow().clone(),
        post_body: easy.post_body.get(),
        httppost: easy.posted().map_or(ptr::null_mut(), |p| p.chain.get()),
        errbuf: easy.errbuf.get(),
        sockets: easy.sockets.get().map(|c| c.get()),
        tls: easy.tls.get().map(|c| c.get()),
        hsts: easy.hsts.get().map(|c| c.get()),
        interleave: easy.interleave.get().map(|c| c.get()),
        #[cfg(feature = "libssh2")]
        host_key: easy.host_key.get().map(|c| c.get()),
        wildcard: easy.wildcard.get().map(|c| c.get()),
    };
    let Ok(dup) = ShimEasy::homeless(c) else {
        return ptr::null_mut();
    };
    let mut prepare = |o: &mut Options| ShimEasy::adapt(dup, o, None);
    let copy = easy.with_easy(|e| match e {
        EasyRef::Easy(easy) => easy.try_clone_with(&mut prepare),
        EasyRef::Frame(frame, id) => {
            // SAFETY: as in `with_options`.
            let copy = unsafe { frame.duplicate(id, &mut prepare) };
            // One the frame does not reach is not copied.
            copy.unwrap_or(Err(OutOfMemory))
        }
    });
    let copy = match copy {
        Ok(Ok(copy)) => try_box(copy).ok(),
        _ => None,
    };
    let Some(copy) = copy else {
        // SAFETY: made by `homeless`, given no `Easy` and handed to no one.
        drop(unsafe { Box::from_raw(dup.as_ptr()) });
        return ptr::null_mut();
    };
    // SAFETY: just made, and reached only through this pointer.
    unsafe { dup.as_ref() }.settle(copy);
    // The copy posts a copy of the tree, its own (`Curl_mime_duppart`).
    if crate::mime::duplicate(easy, dup).is_err() {
        // SAFETY: just made, and handed to no one.
        unsafe { curl_easy_cleanup(dup.as_ptr().cast()) };
        return ptr::null_mut();
    }
    dup.as_ptr().cast()
}
const _: ffi::proto::curl_easy_duphandle = curl_easy_duphandle;

/// Keep the connections of the handle's pool alive that have gone its
/// `CURLOPT_UPKEEP_INTERVAL_MS` without (`Curl_cpool_upkeep`): its
/// multi's, the one its perform keeps, or its share's. An HTTP/2
/// connection is sent a PING; how that goes is not the caller's to hear.
///
/// # Safety
///
/// `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_upkeep(curl: *mut CURL) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let Ok(_entry) = easy.enter(EasyCall::Upkeep) else {
        return CURLE_RECURSIVE_API_CALL;
    };
    let kept = match easy.added() {
        None => {
            let private = easy.private_multi();
            let kept = easy.with_detached(|e| match private {
                Some(m) => {
                    // SAFETY: the handle owns its private multi.
                    let m = unsafe { m.as_ref() };
                    let mut ev = ShimEvents::new(m);
                    m.with_private_core(|core| core.upkeep_for(e, &mut ev)).ok()
                }
                None => Some(e.upkeep()),
            });
            let Some(kept) = kept.flatten() else {
                return CURLE_RECURSIVE_API_CALL;
            };
            kept
        }
        Some((multi, id)) => {
            // SAFETY: the handle's multi outlives its `Added`.
            let m = unsafe { multi.as_ref() };
            let on_multi = m.stack.hold();
            let Ok(Reach::Direct(direct)) = on_multi.as_ref().map(|e| e.reach) else {
                return CURLE_RECURSIVE_API_CALL;
            };
            let mut ev = ShimEvents::new(m);
            // SAFETY: nothing runs on the multi.
            let core = unsafe { m.core_mut(direct) };
            core.upkeep(id, &mut ev)
                .expect("an added handle is in its multi")
        }
    };
    match kept {
        Ok(()) => CURLE_OK,
        Err(OutOfMemory) => ffi::CURLE_OUT_OF_MEMORY,
    }
}
const _: ffi::proto::curl_easy_upkeep = curl_easy_upkeep;

/// # Safety
///
/// `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_reset(curl: *mut CURL) {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return;
    };
    let Ok(_entry) = easy.enter(EasyCall::Reset) else {
        return;
    };
    // A handle added to a multi is not reset, its transfer's or not, as
    // C's `curl_easy_reset` refuses it.
    if easy.multi().is_some() {
        return;
    }
    Easy::reset_in(easy);
}
const _: ffi::proto::curl_easy_reset = curl_easy_reset;

impl ResetHolder for ShimEasy {
    fn lend(&self, f: &mut dyn FnMut(&mut EasyView<'_>)) {
        self.released(f);
    }

    fn forget(&self) {
        let (ccb, set) = (CCallbacks::new(), CSettings::new());
        self.ccb.set(ccb);
        self.set.set(set);
        *self.post.borrow_mut() = callbacks::Post::new();
        self.post_body.set(PostBody::Own);
        crate::mime::detach(self);
        if let Some(posted) = self.posted() {
            posted.chain.set(ptr::null_mut());
        }
        crate::mime::forget_post_state(self);
        self.errbuf.set(ptr::null_mut());
        if let Some(tls) = self.tls.get() {
            tls.set(CTls::NONE);
        }
        if let Some(sockets) = self.sockets.get() {
            sockets.set(CSockets::NONE);
        }
        if let Some(wildcard) = self.wildcard.get() {
            wildcard.set(callbacks::CWildcard::NONE);
        }
        if let Some(hsts) = self.hsts.get() {
            hsts.set(callbacks::CHsts::NONE);
        }
        if let Some(interleave) = self.interleave.get() {
            interleave.set(callbacks::CInterleave::NONE);
        }
        #[cfg(feature = "libssh2")]
        if let Some(host_key) = self.host_key.get() {
            host_key.set(callbacks::CHostKey::NONE);
        }
    }

    /// The write adapter stays, reading the reset callbacks; the defaults
    /// need no other, so a reset allocates nothing, and cannot fail, as
    /// C's cannot.
    fn default_options(&self, options: &mut Options) {
        let write = options.callbacks.write.take();
        *options = Options::default();
        ShimEasy::adapt(NonNull::from(self), options, write)
            .expect("the defaults allocate no adapter");
    }
}

/// # Safety
///
/// `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_perform(curl: *mut CURL) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let Ok(_entry) = easy.enter(EasyCall::Perform) else {
        return CURLE_RECURSIVE_API_CALL;
    };
    if easy.added().is_some() {
        // "easy handle already used in multi handle"
        return CURLE_FAILED_INIT;
    }
    perform(easy, Drive::Waits)
}
const _: ffi::proto::curl_easy_perform = curl_easy_perform;

/// `curl_easy_perform`, driven through `socket_action` by what the multi
/// tells its timer and socket callbacks: the debug build's test of the
/// event API (`curl_easy_perform_ev`).
///
/// # Safety
///
/// `curl` is NULL or a live handle.
#[cfg(feature = "debug-hooks")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_perform_ev(curl: *mut CURL) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let Ok(_entry) = easy.enter(EasyCall::Perform) else {
        return CURLE_RECURSIVE_API_CALL;
    };
    if easy.added().is_some() {
        return CURLE_FAILED_INIT;
    }
    perform(easy, Drive::Events)
}
#[cfg(feature = "debug-hooks")]
const _: unsafe extern "C" fn(*mut CURL) -> CURLcode = curl_easy_perform_ev;

/// How `perform` drives the handle's multi.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Drive {
    /// Waiting on its sockets (`easy_transfer`).
    Waits,
    /// By its events alone (`easy_events`).
    #[cfg_attr(not(feature = "debug-hooks"), expect(dead_code))]
    Events,
}

/// Run the handle's transfer to its end in its own multi (`easy_perform`).
fn perform(easy: &ShimEasy, drive: Drive) -> CURLcode {
    let owned = match easy.private.take() {
        Some(owned) => owned,
        None => match ShimMulti::private() {
            Ok(owned) => owned,
            Err(OutOfMemory) => return CURLE_OUT_OF_MEMORY,
        },
    };
    let multi = owned.as_ptr();
    easy.private.set(Some(owned));
    // SAFETY: the handle owns its private multi.
    let m = unsafe { multi.as_ref() };
    // The handle's limit is its multi's (`easy_perform`).
    let max = easy
        .with_options(|o| o.limits.reuse.max_connects)
        .expect("perform is not called from a callback");
    if m.with_private_core(|core| core.conn_limits_mut().max_connects = Some(max))
        .is_err()
    {
        return CURLE_RECURSIVE_API_CALL;
    }
    // Counted as a call on the private multi while it adds: a function it
    // calls with nothing lent finds the multi busy.
    let added = match m.stack.hold() {
        Ok(entry) => crate::multi::add(m, entry.reach, easy),
        Err(Recursive) => return CURLE_RECURSIVE_API_CALL,
    };
    if let Err(e) = added {
        return match e {
            MultiError::Core(MultiErrorKind::OutOfMemory) => CURLE_OUT_OF_MEMORY,
            _ => CURLE_FAILED_INIT,
        };
    }
    let (_, id) = easy.added().expect("just added");
    let outcome = {
        let entry = m
            .stack
            .enter(MultiCall::Perform)
            .expect("a private multi runs one call");
        let Reach::Direct(direct) = entry.reach else {
            unreachable!("a private multi runs one call");
        };
        // SAFETY: nothing else runs on the private multi.
        let core = unsafe { m.core_mut(direct) };
        match drive {
            Drive::Waits => drive_to_completion(core, id, &mut ShimEvents::new(m)),
            // A private multi has no callbacks of the application's; the
            // event table stands in for them, kept with the multi.
            Drive::Events => {
                let mut events = m.events.borrow_mut();
                let table = events.get_or_insert_with(EventTable::default);
                drive_by_events_with(core, id, table)
            }
        }
    };
    let result = match outcome {
        Ok(result) => result,
        Err(MultiErrorKind::OutOfMemory) => Err(ErrorKind::OutOfMemory),
        Err(_) => Err(ErrorKind::BadFunctionArgument),
    };
    // The handle has its transfer back for the next call, counted as a
    // call on the private multi as the add is.
    let entry = m.stack.hold().expect("the perform's own call is over");
    let removed = crate::multi::remove(m, entry.reach, easy);
    drop(entry);
    assert!(removed.is_ok(), "a private multi's handle comes out");
    match result {
        Ok(()) => CURLE_OK,
        Err(kind) => easy_code(kind),
    }
}

impl ShimEasy {
    /// Run `f`, a handler of the handle's own called outside any transfer,
    /// with `frame` lent to it as `id`, if the handle's `Easy` is out for
    /// that call (`Home::Alone`); else as the call is.
    pub(crate) fn lend_alone<R>(&self, frame: Frame, id: TransferId, f: impl FnOnce() -> R) -> R {
        if !matches!(*self.home.borrow(), Home::Alone(None)) {
            return f();
        }
        self.home.replace(Home::Alone(Some((frame, id))));
        // Panics abort, so the restore below always runs.
        let r = f();
        let was = self.home.replace(Home::Alone(None));
        assert!(matches!(was, Home::Alone(Some(_))), "lent once");
        r
    }

    /// Run `f` on the handle's transfer while it is in no multi; `None`
    /// while it is moved, as a perform moves it.
    pub(crate) fn with_detached<R>(&self, f: impl FnOnce(&mut Easy) -> R) -> Option<R> {
        match &mut *self.home.borrow_mut() {
            Home::Detached(e) => Some(f(e)),
            Home::Added { .. } | Home::Internal(_) | Home::Alone(_) | Home::Nowhere => None,
        }
    }

    /// Where `curl_ws_meta` and `curl_ws_recv` keep the frame they point
    /// to, made the first time; none if there is no memory for it.
    pub(crate) fn ws_frame(&self) -> Option<*mut ffi::curl_ws_frame> {
        if self.ws_frame.get().is_none() {
            let zero = ffi::curl_ws_frame {
                age: 0,
                flags: 0,
                offset: 0,
                bytesleft: 0,
                len: 0,
            };
            let made = try_box(UnsafeCell::new(zero)).ok()?;
            let _set = self.ws_frame.set(made);
        }
        self.ws_frame.get().map(|f| f.get())
    }

    /// The multi `curl_easy_perform` runs the handle in, once made.
    pub(crate) fn private_multi(&self) -> Option<NonNull<ShimMulti>> {
        let owned = self.private.take();
        let multi = owned.as_ref().map(OwnedMulti::as_ptr);
        self.private.set(owned);
        multi
    }

    /// Let go of what the handle keeps of its resolves, each said through
    /// its debug function (`Curl_resolv_destroy_all`), as `released` says.
    pub(crate) fn release_resolves(&self) {
        self.released(&mut |easy| easy.release_resolves());
    }

    /// Let go of something of the handle's, said through its debug
    /// function: `f` is called on it. On its own, the `Easy` is out of
    /// the handle meanwhile (`Home::Alone`), so that the function may call
    /// the handle, which reaches it through what the function was lent, as
    /// C's reaches a handle whole; in a multi, the function is called as
    /// one of its transfer's.
    fn released(&self, f: &mut dyn FnMut(&mut EasyView<'_>)) {
        if matches!(*self.home.borrow(), Home::Detached(_)) {
            let Home::Detached(mut easy) = self.home.replace(Home::Alone(None)) else {
                unreachable!("matched above");
            };
            f(&mut easy.view());
            let was = self.home.replace(Home::Detached(easy));
            assert!(
                matches!(was, Home::Alone(None)),
                "no handler is left running"
            );
            return;
        }
        let released = self.with_easy(|e| match e {
            EasyRef::Easy(mut easy) => f(&mut easy),
            // Cleanup and reset may not recurse: the gate refuses them while
            // a callback runs on the handle's multi, the only time its
            // transfer is reached through a frame. The generated table says
            // so, or the build fails.
            EasyRef::Frame(..) => {
                const _: () =
                    assert!(!EasyCall::Cleanup.rules().recurse && !EasyCall::Reset.rules().recurse);
                unreachable!("refused by the gate inside a callback")
            }
        });
        match released {
            // A handle being added keeps none.
            Ok(()) | Err(Recursive) => {}
        }
    }

    /// The transfer the multi gave back.
    pub(crate) fn return_home(&self, easy: Box<Easy>) {
        self.home.replace(Home::Detached(easy));
    }

    /// Drop the private multi, as adding the handle to another does.
    pub(crate) fn drop_private(&self) {
        drop(self.private.take());
    }

    pub(crate) fn as_c(&self) -> *mut CURL {
        ptr::from_ref(self).cast_mut().cast::<c_void>()
    }
}

/// # Safety
///
/// `curl` is NULL or a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_pause(curl: *mut CURL, action: c_int) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let Ok(_entry) = easy.enter(EasyCall::Pause) else {
        return CURLE_RECURSIVE_API_CALL;
    };
    let req = PauseRequest {
        recv: action & ffi::CURLPAUSE_RECV != 0,
        send: action & ffi::CURLPAUSE_SEND != 0,
    };
    // A handle on its own has no connection to pause.
    let Some((multi, id)) = easy.added() else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    // SAFETY: the handle's multi outlives its `Added`.
    let m = unsafe { multi.as_ref() };
    let Ok(on_multi) = m.stack.hold() else {
        return CURLE_RECURSIVE_API_CALL;
    };
    let reach = on_multi.reach;
    let paused = match reach {
        Reach::Direct(direct) => {
            // SAFETY: nothing runs on the multi.
            unsafe { m.core_mut(direct) }.pause(id, req, &mut ShimEvents::new(m))
        }
        // SAFETY: the callback lent its context and does not use it until
        // it returns.
        Reach::Frame(Frame::Transfer(cx)) => unsafe { &mut *cx.as_ptr() }.pause(id, req),
        Reach::Frame(Frame::Notify(cx)) => {
            // SAFETY: as above.
            unsafe { &mut *cx.as_ptr() }.pause(id, req, &mut ShimEvents::new(m))
        }
        // The gate refuses a pause in the event callbacks, which let in
        // only calls that read the handle. The generated table says a
        // pause is not one, or the build fails.
        Reach::Frame(Frame::Event(_)) => {
            const _: () = assert!(!EasyCall::Pause.rules().readonly);
            unreachable!("refused by the gate")
        }
    };
    match paused {
        Ok(()) => CURLE_OK,
        Err(kind) => easy_code(kind),
    }
}
const _: ffi::proto::curl_easy_pause = curl_easy_pause;

/// Bytes from the connection the handle's transfer only made
/// (`CURLOPT_CONNECT_ONLY`).
///
/// # Safety
///
/// `curl` is NULL or a live handle; `n` is NULL or points at a `size_t`;
/// `buffer` is NULL or has room for `buflen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_recv(
    curl: *mut CURL,
    buffer: *mut c_void,
    buflen: usize,
    n: *mut usize,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    unsafe { raw(curl, EasyCall::Recv, Raw::Recv(buffer.cast(), buflen), n) }
}
const _: ffi::proto::curl_easy_recv = curl_easy_recv;

/// Bytes to the connection the handle's transfer only made
/// (`CURLOPT_CONNECT_ONLY`).
///
/// # Safety
///
/// As `curl_easy_recv`, `buffer` holding `buflen` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_easy_send(
    curl: *mut CURL,
    buffer: *const c_void,
    buflen: usize,
    n: *mut usize,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    unsafe { raw(curl, EasyCall::Send, Raw::Send(buffer.cast(), buflen), n) }
}
const _: ffi::proto::curl_easy_send = curl_easy_send;

/// The application's buffer for a raw receive or send.
#[derive(Clone, Copy)]
enum Raw {
    Recv(*mut u8, usize),
    Send(*const u8, usize),
}

/// `curl_easy_recv` and `curl_easy_send`: the handle's raw receive or
/// send through the core, where its connection is: in its own multi once
/// `curl_easy_perform` is done, or in the application's multi it is still
/// in. Refused inside a callback.
///
/// # Safety
///
/// As `curl_easy_recv`.
unsafe fn raw(curl: *mut CURL, call: EasyCall, buffer: Raw, n: *mut usize) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(easy) = (unsafe { handle(curl) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let Ok(_entry) = easy.enter(call) else {
        return CURLE_RECURSIVE_API_CALL;
    };
    let (ptr, len) = match buffer {
        Raw::Recv(p, len) => (p.cast_const(), len),
        Raw::Send(p, len) => (p, len),
    };
    if n.is_null() || (len > 0 && ptr.is_null()) {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    }
    // SAFETY: `n` points at a `size_t`, as the caller guarantees.
    unsafe { n.write(0) };
    let bytes = match buffer {
        Raw::Recv(_, 0) => Bytes::In(&mut []),
        // SAFETY: the buffer has room for `len` bytes, as the caller
        // guarantees, and is the application's alone during the call.
        Raw::Recv(p, len) => Bytes::In(unsafe { slice::from_raw_parts_mut(p, len) }),
        Raw::Send(_, 0) => Bytes::Out(&[]),
        // SAFETY: the buffer holds `len` bytes, as the caller guarantees.
        Raw::Send(p, len) => Bytes::Out(unsafe { slice::from_raw_parts(p, len) }),
    };
    let mut held = callbacks::Held::default();
    let notes = &mut |kind, bytes: &[u8]| held.note(kind, bytes);
    let got = match easy.added() {
        None => {
            let private = easy.private_multi();
            let got = easy.with_detached(|e| match (private, bytes) {
                (Some(m), Bytes::In(buf)) => {
                    // SAFETY: the handle owns its private multi.
                    let m = unsafe { m.as_ref() };
                    m.with_private_core(|core| core.recv_raw_for(e, buf, notes))
                        .ok()
                }
                (Some(m), Bytes::Out(out)) => {
                    // SAFETY: as above.
                    let m = unsafe { m.as_ref() };
                    m.with_private_core(|core| core.send_raw_for(e, out, notes))
                        .ok()
                }
                (None, Bytes::In(buf)) => Some(e.recv_raw(buf, notes)),
                (None, Bytes::Out(out)) => Some(e.send_raw(out, notes)),
            });
            let Some(got) = got.flatten() else {
                return CURLE_RECURSIVE_API_CALL;
            };
            got
        }
        Some((multi, id)) => {
            // SAFETY: the handle's multi outlives its `Added`.
            let m = unsafe { multi.as_ref() };
            let on_multi = m.stack.hold();
            let Ok(Reach::Direct(direct)) = on_multi.as_ref().map(|e| e.reach) else {
                return CURLE_RECURSIVE_API_CALL;
            };
            // SAFETY: nothing runs on the multi.
            let core = unsafe { m.core_mut(direct) };
            let got = match bytes {
                Bytes::In(buf) => core.recv_raw(id, buf, notes),
                Bytes::Out(out) => core.send_raw(id, out, notes),
            };
            got.expect("an added handle is in its multi")
        }
    };
    held.say(easy);
    match got {
        Ok(RawIo::Bytes(moved)) => {
            // SAFETY: as above.
            unsafe { n.write(moved) };
            CURLE_OK
        }
        Ok(RawIo::WouldBlock) => ffi::CURLE_AGAIN,
        Err(kind) => easy_code(kind),
    }
}

/// The application's buffer for a raw receive or send, as a slice.
enum Bytes<'a> {
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

#[cfg(test)]
#[allow(
    clippy::multiple_unsafe_ops_per_block,
    reason = "one contract covers each test's sequence of calls"
)]
mod tests {
    use core::ffi::c_long;

    use super::*;
    use crate::multi::{
        curl_multi_add_handle, curl_multi_cleanup, curl_multi_info_read, curl_multi_init,
        curl_multi_perform, curl_multi_remove_handle,
    };

    /// A handle has GSS-API, or on Windows SSPI, only where the build
    /// claims Kerberos, as C has either only where built with it: before
    /// the claim, SOCKS5 offers no GSS-API.
    #[test]
    fn a_handle_has_gss_api_where_claimed() {
        let sspi = |l: &curl_core::libraries::Libraries| {
            matches!(l.security, Some(curl_core::libraries::Security::Sspi(_)))
        };
        assert!(libraries(true).security.is_some());
        assert_eq!(sspi(libraries(true)), cfg!(windows));
        assert!(libraries(false).security.is_none());
        let (with, without) = (libraries(true), libraries(false));
        assert!(with.tls.is_some() && without.tls.is_some());
        // Ed25519 is OpenSSL's, GnuTLS's or wolfSSL's: Schannel's build has
        // none.
        let signs = cfg!(any(
            feature = "openssl-tls",
            feature = "gnutls",
            feature = "wolfssl"
        ));
        assert_eq!(
            (with.ed25519.is_some(), without.ed25519.is_some()),
            (signs, signs)
        );
    }

    /// What the write callback saw and got back from the calls it made.
    #[derive(Default)]
    struct Inside {
        curl: usize,
        body: Vec<u8>,
        getinfo: Option<CURLcode>,
        size: ffi::curl_off_t,
        setopt: Option<CURLcode>,
        perform: Option<CURLcode>,
        cleanup_ran: bool,
    }

    unsafe extern "C" fn write(
        ptr: *mut c_char,
        size: usize,
        n: usize,
        data: *mut c_void,
    ) -> usize {
        // SAFETY: the test passes an `Inside` and the shim `size * n` bytes.
        let (inside, bytes) = unsafe {
            (
                &mut *data.cast::<Inside>(),
                core::slice::from_raw_parts(ptr.cast::<u8>(), size * n),
            )
        };
        inside.body.extend_from_slice(bytes);
        let curl = inside.curl as *mut CURL;
        // SAFETY: the test's live handle, with arguments of each option's
        // and info's type.
        unsafe {
            inside.getinfo = Some(crate::getinfo::curl_easy_getinfo(
                curl,
                ffi::CURLINFO_SIZE_DOWNLOAD_T,
                &mut inside.size as *mut ffi::curl_off_t,
            ));
            inside.setopt = Some(crate::setopt::curl_easy_setopt(
                curl,
                ffi::CURLOPT_VERBOSE,
                0 as c_long,
            ));
            inside.perform = Some(curl_easy_perform(curl));
            // Refused: the handle is in use. The handle stays.
            curl_easy_cleanup(curl);
            inside.cleanup_ran = handle(curl).is_some();
        }
        size * n
    }

    unsafe extern "C" fn sink(_: *mut c_char, size: usize, n: usize, _: *mut c_void) -> usize {
        size * n
    }

    fn file(body: &[u8]) -> (std::path::PathBuf, std::ffi::CString) {
        let path =
            std::env::temp_dir().join(format!("curl-shim-{}-{}", std::process::id(), body.len()));
        std::fs::write(&path, body).unwrap();
        let url = std::ffi::CString::new(format!("file://{}", path.display())).unwrap();
        (path, url)
    }

    /// A callback inside a perform reaches its own handle through the
    /// frame its adapter lent: getinfo and setopt run, a perform and a
    /// cleanup are refused, as api.c refuses them.
    #[test]
    fn calls_from_a_callback_reach_the_running_transfer() {
        let (path, url) = file(b"hello");
        let mut inside = Inside::default();
        let curl = curl_easy_init();
        inside.curl = curl as usize;
        // SAFETY: a live handle, with arguments of each option's type.
        let code = unsafe {
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_URL, url.as_ptr());
            let f: unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize = write;
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_WRITEFUNCTION, f);
            crate::setopt::curl_easy_setopt(
                curl,
                ffi::CURLOPT_WRITEDATA,
                (&raw mut inside).cast::<c_void>(),
            );
            curl_easy_perform(curl)
        };
        std::fs::remove_file(path).unwrap();
        assert_eq!(code, CURLE_OK);
        assert_eq!(inside.body, b"hello");
        assert_eq!(inside.getinfo, Some(CURLE_OK));
        assert_eq!(inside.size, 0, "counted once the write returns");
        assert_eq!(inside.setopt, Some(CURLE_OK));
        assert_eq!(inside.perform, Some(CURLE_RECURSIVE_API_CALL));
        assert!(inside.cleanup_ran, "the refused cleanup left the handle");
        let mut size: ffi::curl_off_t = 0;
        // SAFETY: a live handle and an info of this type.
        unsafe {
            assert_eq!(
                crate::getinfo::curl_easy_getinfo(curl, ffi::CURLINFO_SIZE_DOWNLOAD_T, &mut size),
                CURLE_OK
            );
            curl_easy_cleanup(curl);
        }
        assert_eq!(size, 5);
    }

    /// A handle goes to a multi and back, its transfer with it, and a
    /// multi's cleanup leaves the handle usable on its own.
    #[test]
    fn a_handle_moves_between_multis() {
        let (path, url) = file(b"in a multi");
        let curl = curl_easy_init();
        let (a, b) = (curl_multi_init(), curl_multi_init());
        // SAFETY: live handles throughout, until their cleanups.
        unsafe {
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_URL, url.as_ptr());
            let f: unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize = sink;
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_WRITEFUNCTION, f);
            assert_eq!(curl_multi_add_handle(a, curl), ffi::CURLM_OK);
            assert_eq!(curl_multi_add_handle(b, curl), ffi::CURLM_ADDED_ALREADY);
            assert_eq!(
                curl_multi_remove_handle(b, curl),
                ffi::CURLM_BAD_EASY_HANDLE
            );
            assert_eq!(curl_easy_perform(curl), CURLE_FAILED_INIT);
            let mut running = 1;
            while running > 0 {
                assert_eq!(curl_multi_perform(a, &mut running), ffi::CURLM_OK);
            }
            let mut queued = -1;
            let msg = curl_multi_info_read(a, &mut queued);
            assert!(!msg.is_null());
            assert_eq!(
                ((*msg).easy_handle, (*msg).data.result, queued),
                (curl, CURLE_OK, 0)
            );
            assert_eq!(curl_multi_cleanup(a), ffi::CURLM_OK);
            // On its own again: it performs, and joins another multi.
            assert_eq!(curl_easy_perform(curl), CURLE_OK);
            assert_eq!(curl_multi_add_handle(b, curl), ffi::CURLM_OK);
            curl_easy_cleanup(curl);
            assert_eq!(curl_multi_cleanup(b), ffi::CURLM_OK);
        }
        std::fs::remove_file(path).unwrap();
    }

    /// ERRORBUFFER holds the first reason as it is given, in a multi too,
    /// before the message is read; a new transfer starts it empty, and a
    /// copy of the handle writes to the same buffer.
    #[test]
    fn the_error_buffer_fills_as_the_transfer_fails() {
        let mut buf = [b'x' as c_char; ERROR_SIZE];
        let text = |buf: &[c_char; ERROR_SIZE]| {
            // SAFETY: the shim ends what it writes with a zero byte.
            unsafe { core::ffi::CStr::from_ptr(buf.as_ptr()) }
                .to_bytes()
                .to_vec()
        };
        let missing = c"file:///nonexistent/curl-shim-test";
        let curl = curl_easy_init();
        let m = curl_multi_init();
        // SAFETY: live handles throughout, until their cleanups, and a
        // buffer of `CURL_ERROR_SIZE` that outlives them.
        unsafe {
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_URL, missing.as_ptr());
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_ERRORBUFFER, buf.as_mut_ptr());
            assert_eq!(curl_multi_add_handle(m, curl), ffi::CURLM_OK);
            assert_eq!(text(&buf), b"", "emptied when added");
            let mut running = 1;
            while running > 0 {
                assert_eq!(curl_multi_perform(m, &mut running), ffi::CURLM_OK);
            }
            let why = text(&buf);
            assert_eq!(why, b"Could not open file /nonexistent/curl-shim-test");
            assert_eq!(curl_multi_remove_handle(m, curl), ffi::CURLM_OK);
            buf[0] = b'x' as c_char;
            let dup = curl_easy_duphandle(curl);
            assert_eq!(curl_easy_perform(dup), ffi::CURLE_FILE_COULDNT_READ_FILE);
            assert_eq!(text(&buf), why, "the copy's reason, in the same buffer");
            curl_easy_cleanup(dup);
            curl_easy_reset(curl);
            buf[0] = 0;
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_URL, missing.as_ptr());
            assert_eq!(curl_easy_perform(curl), ffi::CURLE_FILE_COULDNT_READ_FILE);
            assert_eq!(text(&buf), b"", "a reset handle has no buffer");
            curl_easy_cleanup(curl);
            assert_eq!(curl_multi_cleanup(m), ffi::CURLM_OK);
        }
    }

    unsafe extern "C" fn count_debug(
        _: *mut CURL,
        _: ffi::curl_infotype,
        _: *mut c_char,
        _: usize,
        data: *mut c_void,
    ) -> c_int {
        // SAFETY: the test passes a `u32`.
        unsafe { *data.cast::<u32>() += 1 };
        0
    }

    /// A copy's adapters are its own: they call its callbacks with its
    /// data, whatever the original's become.
    #[test]
    fn a_copy_calls_back_with_its_own_data() {
        let (mut mine, mut theirs) = (0u32, 0u32);
        let missing = c"file:///nonexistent/curl-shim-test";
        let curl = curl_easy_init();
        // SAFETY: live handles throughout, until their cleanups, and data
        // that outlives them.
        unsafe {
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_URL, missing.as_ptr());
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_VERBOSE, 1 as c_long);
            let f: unsafe extern "C" fn(
                *mut CURL,
                ffi::curl_infotype,
                *mut c_char,
                usize,
                *mut c_void,
            ) -> c_int = count_debug;
            crate::setopt::curl_easy_setopt(curl, ffi::CURLOPT_DEBUGFUNCTION, f);
            crate::setopt::curl_easy_setopt(
                curl,
                ffi::CURLOPT_DEBUGDATA,
                (&raw mut mine).cast::<c_void>(),
            );
            let dup = curl_easy_duphandle(curl);
            crate::setopt::curl_easy_setopt(
                curl,
                ffi::CURLOPT_DEBUGDATA,
                (&raw mut theirs).cast::<c_void>(),
            );
            assert_eq!(curl_easy_perform(dup), ffi::CURLE_FILE_COULDNT_READ_FILE);
            assert!(mine > 0 && theirs == 0, "{mine} {theirs}");
            curl_easy_cleanup(dup);
            curl_easy_cleanup(curl);
        }
    }
}
