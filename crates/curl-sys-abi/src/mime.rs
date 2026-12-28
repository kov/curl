//! `curl_mime_*` and `CURLOPT_MIMEPOST` (`lib/mime.c`): the tree as C's
//! API shapes it, and the core `Mime` built from it at each request.
//!
//! The application holds pointers to every node and may change any of
//! them between transfers, attach a tree under a part, or free one that a
//! handle or a part still names. So the nodes live here, boxed, with the
//! links C's API needs: each tree knows what it is attached to, and is
//! taken from there when it is freed, so nothing is left pointing at it.
//! The core never sees these: it asks the handle's `MimeTree` for a
//! `Mime` each time it builds a request, as it reads a header list again.

#![allow(unsafe_code)]

use core::cell::Cell;
use core::ffi::{CStr, c_char, c_int, c_void};
use core::num::NonZeroUsize;
use core::ptr::{self, NonNull};

use curl_alloc::{OutOfMemory, TryArc, TryVec as _, try_box};
use curl_core::handler::{Handler, Read, ReadHandler, Rewind, RewindFailed};
use curl_core::mime::{
    Boundary, Content, Encoder, FileData, FileError, MAX_LEVELS, Mime, MimeError, MimeSource, Part,
    Reached, SentHead,
};
use curl_core::multi::TransferCx;

use crate::callbacks::Adapter;
use crate::easy::{PostBody, ShimEasy};
use crate::ffi::{
    self, CURL, CURL_READFUNC_ABORT, CURL_READFUNC_PAUSE, CURL_SEEKFUNC_OK,
    CURLE_BAD_FUNCTION_ARGUMENT, CURLE_OK, CURLE_OUT_OF_MEMORY, CURLE_READ_ERROR,
    CURLE_SEND_FAIL_REWIND, CURLcode, curl_free_callback, curl_mime, curl_mimepart, curl_off_t,
    curl_read_callback, curl_seek_callback, curl_slist,
};

/// A `curl_mime`: parts between boundaries.
pub(crate) struct ShimMime {
    boundary: Boundary,
    parts: Vec<NonNull<ShimPart>>,
    parent: Parent,
}

/// What a tree is attached to (`curl_mime`'s `parent`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Parent {
    None,
    /// A part's subparts, owned by it.
    Part(NonNull<ShimPart>),
    /// A handle's body (`CURLOPT_MIMEPOST`), the application's.
    Easy(NonNull<ShimEasy>),
    /// A handle's body, a copy the handle made and owns
    /// (`curl_easy_duphandle`).
    OwnedBy(NonNull<ShimEasy>),
    /// Being freed: the tree to free after it.
    Freeing(Option<NonNull<ShimMime>>),
}

/// A `curl_mimepart`.
pub(crate) struct ShimPart {
    /// The tree it is in.
    mime: NonNull<ShimMime>,
    name: Option<Vec<u8>>,
    filename: Option<Vec<u8>>,
    mime_type: Option<Vec<u8>>,
    encoder: Option<Encoder>,
    /// `curl_mime_headers`: the lines of the application's list, copied
    /// as it was given (`Curl_frzn_strs_from_slist`).
    headers: Vec<Vec<u8>>,
    content: PartContent,
    /// A request's reading reached it since it last started over: C's
    /// part state past its start, kept across the trees built of it.
    reached: Reached,
}

#[derive(Default)]
enum PartContent {
    #[default]
    None,
    Data(TryArc<Vec<u8>>),
    File(FileData),
    Callback(Callback),
    /// Subparts, owned by the part.
    Subparts(NonNull<ShimMime>),
}

/// `curl_mime_data_cb`'s functions and their argument.
#[derive(Clone, Copy)]
struct Callback {
    read: unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize,
    seek: curl_seek_callback,
    free: curl_free_callback,
    arg: *mut c_void,
    size: Option<u64>,
}

/// # Safety
///
/// `part` is NULL or a live part from `curl_mime_addpart`.
unsafe fn part_at<'a>(part: *mut curl_mimepart) -> Option<&'a mut ShimPart> {
    // SAFETY: as the caller guarantees.
    unsafe { part.cast::<ShimPart>().as_mut() }
}

/// A copy of a C string, or none for NULL.
///
/// # Safety
///
/// `s` is NULL or a C string.
unsafe fn copy_c(s: *const c_char) -> Result<Option<Vec<u8>>, OutOfMemory> {
    if s.is_null() {
        return Ok(None);
    }
    // SAFETY: as the caller guarantees.
    let bytes = unsafe { CStr::from_ptr(s) }.to_bytes();
    copy(bytes).map(Some)
}

fn copy(bytes: &[u8]) -> Result<Vec<u8>, OutOfMemory> {
    let mut v = Vec::new();
    v.try_extend_from_slice(bytes)?;
    Ok(v)
}

/// A boundary drawn as C's debug build draws it: from `CURL_ENTROPY` if
/// set, else from the kernel.
fn new_boundary() -> Option<Boundary> {
    #[cfg(feature = "debug-hooks")]
    if crate::root::forced_entropy_set() {
        return Boundary::draw(|| crate::root::forced_entropy().ok_or(())).ok();
    }
    Boundary::random().ok()
}

/// A new tree, with no parts and a boundary of its own.
fn new_tree() -> Option<NonNull<ShimMime>> {
    let boundary = new_boundary()?;
    let mime = try_box(ShimMime {
        boundary,
        parts: Vec::new(),
        parent: Parent::None,
    })
    .ok()?;
    Some(NonNull::from(Box::leak(mime)))
}

/// # Safety
///
/// `easy` is NULL or a live handle; it is used for nothing but the
/// boundary's randomness, as in C.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_init(_easy: *mut CURL) -> *mut curl_mime {
    new_tree().map_or(ptr::null_mut(), |m| m.as_ptr().cast())
}
const _: ffi::proto::curl_mime_init = curl_mime_init;

/// Append a part to `mime`. The part keeps `mime` itself, not a pointer
/// made from a reference to it: one would be invalidated by the push of
/// the part into the tree's list through that reference's parent.
///
/// # Safety
///
/// `mime` is a live tree no reference is held to.
unsafe fn add_part(mime: NonNull<ShimMime>) -> Option<NonNull<ShimPart>> {
    // SAFETY: as the caller guarantees.
    let tree = unsafe { &mut *mime.as_ptr() };
    tree.parts.try_reserve(1).ok()?;
    let part = try_box(ShimPart {
        mime,
        name: None,
        filename: None,
        mime_type: None,
        encoder: None,
        headers: Vec::new(),
        content: PartContent::None,
        reached: Reached::new().ok()?,
    })
    .ok()?;
    let part = NonNull::from(Box::leak(part));
    tree.parts.try_push(part).expect("reserved above");
    Some(part)
}

/// # Safety
///
/// `mime` is NULL or a live tree.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_addpart(mime: *mut curl_mime) -> *mut curl_mimepart {
    let Some(mime) = NonNull::new(mime.cast::<ShimMime>()) else {
        return ptr::null_mut();
    };
    // SAFETY: as the caller guarantees.
    unsafe { add_part(mime) }.map_or(ptr::null_mut(), |p| p.as_ptr().cast())
}
const _: ffi::proto::curl_mime_addpart = curl_mime_addpart;

/// Set one of a part's strings to a copy of `value`, or none.
///
/// # Safety
///
/// `p` is NULL or a live part; `value` is NULL or a C string.
unsafe fn set_string(
    p: *mut curl_mimepart,
    value: *const c_char,
    field: fn(&mut ShimPart) -> &mut Option<Vec<u8>>,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { part_at(p) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    *field(p) = None;
    // SAFETY: as the caller guarantees.
    match unsafe { copy_c(value) } {
        Ok(v) => {
            *field(p) = v;
            CURLE_OK
        }
        Err(OutOfMemory) => CURLE_OUT_OF_MEMORY,
    }
}

/// # Safety
///
/// `part` is NULL or a live part; `name` is NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_name(part: *mut curl_mimepart, name: *const c_char) -> CURLcode {
    // SAFETY: as the caller guarantees.
    unsafe { set_string(part, name, |p| &mut p.name) }
}
const _: ffi::proto::curl_mime_name = curl_mime_name;

/// # Safety
///
/// `part` is NULL or a live part; `filename` is NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_filename(
    part: *mut curl_mimepart,
    filename: *const c_char,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    unsafe { set_string(part, filename, |p| &mut p.filename) }
}
const _: ffi::proto::curl_mime_filename = curl_mime_filename;

/// # Safety
///
/// `part` is NULL or a live part; `mimetype` is NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_type(
    part: *mut curl_mimepart,
    mimetype: *const c_char,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    unsafe { set_string(part, mimetype, |p| &mut p.mime_type) }
}
const _: ffi::proto::curl_mime_type = curl_mime_type;

/// # Safety
///
/// `part` is NULL or a live part; `encoding` is NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_encoder(
    part: *mut curl_mimepart,
    encoding: *const c_char,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { part_at(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    p.encoder = None;
    if encoding.is_null() {
        return CURLE_OK;
    }
    // SAFETY: as the caller guarantees.
    let name = unsafe { CStr::from_ptr(encoding) }.to_bytes();
    match Encoder::from_name(name) {
        Some(e) => {
            p.encoder = Some(e);
            CURLE_OK
        }
        None => CURLE_BAD_FUNCTION_ARGUMENT,
    }
}
const _: ffi::proto::curl_mime_encoder = curl_mime_encoder;

/// Take a part's content from it, its reading started over, for
/// [`release`] once nothing borrows the part (`cleanup_part_content`).
///
/// # Safety
///
/// `part` is a live part no reference is held to.
unsafe fn take_content(part: NonNull<ShimPart>) -> PartContent {
    // SAFETY: as the caller guarantees; the borrow ends here, before
    // anything calls out.
    let p = unsafe { &mut *part.as_ptr() };
    p.reached.set(false);
    core::mem::take(&mut p.content)
}

/// Let go of content taken from a part (`cleanup_part_content`): the free
/// function called, subparts freed. The application's code runs, and may
/// reach the part and its tree through its own pointers, so nothing of
/// either is borrowed across it.
///
/// # Safety
///
/// `content` was taken from its part ([`take_content`]), and no reference
/// into a tree or part is held.
unsafe fn release(content: PartContent) {
    match content {
        PartContent::Callback(cb) => {
            if let Some(free) = cb.free {
                // SAFETY: the application's free function takes its
                // argument, once the part no longer reads it.
                unsafe { free(cb.arg) };
            }
        }
        // SAFETY: the part owned its subparts, which nothing else frees.
        PartContent::Subparts(sub) => unsafe { free_tree(sub) },
        PartContent::None | PartContent::Data(_) | PartContent::File(_) => {}
    }
}

/// Let go of a part's content: taken from it, then released.
///
/// # Safety
///
/// `part` is a live part no reference is held to.
unsafe fn clear_content(part: NonNull<ShimPart>) {
    // SAFETY: as the caller guarantees.
    let content = unsafe { take_content(part) };
    // SAFETY: taken from the part just now, under a borrow that ended.
    unsafe { release(content) };
}

/// The part at `part`, its content let go of first, as each of C's
/// setters of a part's content begins (`cleanup_part_content`), or none
/// for NULL. The reference is made after the application's free function
/// has run, which may have reached the part through its own pointer.
///
/// # Safety
///
/// `part` is NULL or a live part no reference is held to.
unsafe fn cleared<'a>(part: *mut curl_mimepart) -> Option<&'a mut ShimPart> {
    let at = NonNull::new(part.cast::<ShimPart>())?;
    // SAFETY: as the caller guarantees.
    unsafe { clear_content(at) };
    // SAFETY: as the caller guarantees.
    unsafe { part_at(part) }
}

/// # Safety
///
/// `part` is NULL or a live part; `data` is NULL, or `datasize` readable
/// bytes, or a C string for `CURL_ZERO_TERMINATED`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_data(
    part: *mut curl_mimepart,
    data: *const c_char,
    datasize: usize,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { cleared(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    if data.is_null() {
        return CURLE_OK;
    }
    let bytes = if datasize as u64 == ffi::CURL_ZERO_TERMINATED {
        // SAFETY: as the caller guarantees.
        unsafe { CStr::from_ptr(data) }.to_bytes()
    } else {
        // SAFETY: as the caller guarantees.
        unsafe { core::slice::from_raw_parts(data.cast::<u8>(), datasize) }
    };
    match copy(bytes).and_then(TryArc::try_new) {
        Ok(d) => {
            p.content = PartContent::Data(d);
            CURLE_OK
        }
        Err(OutOfMemory) => CURLE_OUT_OF_MEMORY,
    }
}
const _: ffi::proto::curl_mime_data = curl_mime_data;

/// The last part of a path, as POSIX `basename` gives it: trailing
/// slashes dropped, `/` for slashes alone, `.` for nothing.
#[cfg(unix)]
fn basename(path: &[u8]) -> &[u8] {
    let trimmed = match path.iter().rposition(|&b| b != b'/') {
        Some(end) => &path[..=end],
        None if path.is_empty() => return b".",
        None => return b"/",
    };
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(at) => &trimmed[at + 1..],
        None => trimmed,
    }
}

/// The last part of a path, as C's own `curlx_basename` gives it where the
/// system has no `basename`, as on Windows: what follows the last `/` or
/// `\`, nothing for a path ending in one, the path itself without either.
#[cfg(windows)]
fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/' || b == b'\\') {
        Some(at) => &path[at + 1..],
        None => path,
    }
}

/// # Safety
///
/// `part` is NULL or a live part; `filename` is NULL or a C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_filedata(
    part: *mut curl_mimepart,
    filename: *const c_char,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { cleared(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    if filename.is_null() {
        return CURLE_OK;
    }
    // SAFETY: as the caller guarantees.
    let path = unsafe { CStr::from_ptr(filename) }.to_bytes();
    match FileData::new(path) {
        Ok(f) => p.content = PartContent::File(f),
        Err(FileError::Unreadable) => return CURLE_READ_ERROR,
        Err(FileError::OutOfMemory) => return CURLE_OUT_OF_MEMORY,
    }
    // The part is named after the file, unless named otherwise later.
    match copy(basename(path)) {
        Ok(name) => {
            p.filename = Some(name);
            CURLE_OK
        }
        Err(OutOfMemory) => CURLE_OUT_OF_MEMORY,
    }
}
const _: ffi::proto::curl_mime_filedata = curl_mime_filedata;

/// # Safety
///
/// `part` is NULL or a live part; the functions take `arg`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_data_cb(
    part: *mut curl_mimepart,
    datasize: curl_off_t,
    readfunc: curl_read_callback,
    seekfunc: curl_seek_callback,
    freefunc: curl_free_callback,
    arg: *mut c_void,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { cleared(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    if let Some(read) = readfunc {
        p.content = PartContent::Callback(Callback {
            read,
            seek: seekfunc,
            free: freefunc,
            arg,
            size: u64::try_from(datasize).ok(),
        });
    }
    CURLE_OK
}
const _: ffi::proto::curl_mime_data_cb = curl_mime_data_cb;

/// # Safety
///
/// `part` is NULL or a live part; `headers` is NULL or a list from
/// `curl_slist_append`, which the part frees if `take_ownership`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_headers(
    part: *mut curl_mimepart,
    headers: *mut curl_slist,
    take_ownership: c_int,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { part_at(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    // The lines it had go first, so a copy that fails leaves none.
    p.headers = Vec::new();
    if headers.is_null() {
        return CURLE_OK;
    }
    // SAFETY: as the caller guarantees, a live list.
    let Some(lines) = (unsafe { copy_list(headers) }) else {
        return ffi::CURLE_OUT_OF_MEMORY;
    };
    p.headers = lines;
    // The part takes the list only when it took its lines.
    if take_ownership != 0 {
        // SAFETY: the application gave the part the list to free.
        unsafe { crate::strings::curl_slist_free_all(headers) };
    }
    CURLE_OK
}
const _: ffi::proto::curl_mime_headers = curl_mime_headers;

/// Start over the parts of `mime` a request reached since they last
/// started over, as a tree attached anew is (`mime_subparts_seek`), as the
/// core does as a request starts: whether all could be.
///
/// A part's seek function is the application's, and may add parts to the
/// tree it is in: nothing of the tree is borrowed across it, each part
/// found in the list anew, one added meanwhile included, as C follows its
/// list.
///
/// # Safety
///
/// `mime` is a live tree no unique reference is held to.
unsafe fn rewind_tree(mime: NonNull<ShimMime>) -> bool {
    let mut ok = true;
    let mut at = 0;
    // SAFETY: as the caller guarantees; the borrow ends here, before
    // anything calls out.
    while let Some(&p) = unsafe { mime.as_ref() }.parts.get(at) {
        at += 1;
        // SAFETY: a tree's parts live as long as it does; the borrow ends
        // before anything calls out.
        let part = unsafe { p.as_ref() };
        if !part.reached.get() {
            continue;
        }
        let over = match part.content {
            // Nothing to start over, where C fails (DIVERGENCE.md).
            PartContent::None | PartContent::Data(_) => true,
            // Not a regular file: no way back.
            PartContent::File(ref f) => f.size().is_some(),
            PartContent::Callback(cb) => seek(cb),
            // SAFETY: as above, for its subparts.
            PartContent::Subparts(sub) => unsafe { rewind_tree(sub) },
        };
        if over {
            // SAFETY: as above, borrowed anew.
            unsafe { p.as_ref() }.reached.set(false);
        }
        ok &= over;
    }
    ok
}

/// Start a callback part over with its seek function
/// (`mime_part_rewind`): whether it could be.
fn seek(cb: Callback) -> bool {
    let Some(seek) = cb.seek else {
        return false;
    };
    // SAFETY: the application's seek function takes its argument.
    unsafe { seek(cb.arg, 0, libc::SEEK_SET) == CURL_SEEKFUNC_OK }
}

/// # Safety
///
/// `part` is NULL or a live part; `subparts` is NULL or a live tree,
/// which the part owns from now on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_subparts(
    part: *mut curl_mimepart,
    subparts: *mut curl_mime,
) -> CURLcode {
    // SAFETY: as the caller guarantees.
    let Some(p) = (unsafe { part_at(part) }) else {
        return CURLE_BAD_FUNCTION_ARGUMENT;
    };
    let sub = NonNull::new(subparts.cast::<ShimMime>());
    // The same subparts given again stay.
    if let (PartContent::Subparts(have), Some(sub)) = (&p.content, sub)
        && *have == sub
    {
        return CURLE_OK;
    }
    let Some(sub) = sub else {
        // The part itself, `p` borrowed no more.
        let at = NonNull::new(part.cast::<ShimPart>()).expect("a part was found at it");
        // SAFETY: as the caller guarantees.
        unsafe { clear_content(at) };
        return CURLE_OK;
    };
    // The part itself, not a pointer made from `p`: the write through `p`
    // would invalidate one.
    let at = NonNull::new(part.cast::<ShimPart>()).expect("a part was found at it");
    // SAFETY: as the caller guarantees; `p` is borrowed no more.
    let ready = match unsafe { attachable_under(sub, at) } {
        Ok(ready) => ready,
        Err(NotAttachable::Attached | NotAttachable::Itself) => return CURLE_BAD_FUNCTION_ARGUMENT,
        Err(NotAttachable::Rewind) => return CURLE_SEND_FAIL_REWIND,
    };
    // SAFETY: as the caller guarantees; `p` is borrowed no more.
    unsafe { ready.into_subparts(at) };
    CURLE_OK
}

/// A tree checked to be one a part may take (`Curl_mime_set_subparts`'s
/// checks): attached to nothing, not the root of the part's tree, and
/// rewound. Only [`attachable_under`] makes one, and only what takes it
/// lets go of what the part held, so nothing is let go of for a tree
/// that is then refused. Nothing of the application's runs while there is
/// one, so what was checked still holds as it is attached.
#[must_use]
struct ForPart(NonNull<ShimMime>);

/// A tree checked to be one a handle may post: attached to nothing, and
/// rewound. Only [`attachable_to_post`] makes one, and only what takes it
/// lets go of what the handle posted. One checked for a handle has not
/// been checked against a part's root, so it cannot go under a part.
#[must_use]
struct ForPost(NonNull<ShimMime>);

/// Why a tree may not be taken.
enum NotAttachable {
    /// It is attached elsewhere already.
    Attached,
    /// It is the root of the part it would go under.
    Itself,
    /// A part read before could not be rewound.
    Rewind,
}

/// Check `tree` may go under the part at `at`.
///
/// # Safety
///
/// `tree` is a live tree and `at` a live part, no reference to either
/// held.
unsafe fn attachable_under(
    tree: NonNull<ShimMime>,
    at: NonNull<ShimPart>,
) -> Result<ForPart, NotAttachable> {
    // SAFETY: as the caller guarantees.
    unsafe { attachable(tree, Some(at)) }.map(ForPart)
}

/// The topmost tree above the part at `at`.
///
/// # Safety
///
/// `at` is a live part no unique reference is held to.
unsafe fn root_of(at: NonNull<ShimPart>) -> NonNull<ShimMime> {
    // SAFETY: as the caller guarantees.
    let mut root = unsafe { at.as_ref() }.mime;
    // SAFETY: a part's tree and the parts trees are attached to outlive
    // them.
    while let Parent::Part(up) = unsafe { root.as_ref() }.parent {
        // SAFETY: as above.
        root = unsafe { up.as_ref() }.mime;
    }
    root
}

/// Check `tree` may be what a handle posts.
///
/// # Safety
///
/// `tree` is a live tree no reference is held to.
unsafe fn attachable_to_post(tree: NonNull<ShimMime>) -> Result<ForPost, NotAttachable> {
    // SAFETY: as the caller guarantees.
    unsafe { attachable(tree, None) }.map(ForPost)
}

/// Check `tree` may be taken, by the part at `at` if one takes it, in C's
/// order: attached, its own root, rewound. A part's seek function, which
/// starts it over, may attach any tree meanwhile, so where the tree is and
/// where the part is are asked again after it.
///
/// # Safety
///
/// `tree` is a live tree and `at` a live part, no reference to either
/// held.
unsafe fn attachable(
    tree: NonNull<ShimMime>,
    at: Option<NonNull<ShimPart>>,
) -> Result<NonNull<ShimMime>, NotAttachable> {
    let free = || {
        // SAFETY: as the caller guarantees; the borrow ends here.
        if unsafe { tree.as_ref() }.parent != Parent::None {
            return Err(NotAttachable::Attached);
        }
        // SAFETY: as the caller guarantees.
        if at.is_some_and(|at| unsafe { root_of(at) } == tree) {
            return Err(NotAttachable::Itself);
        }
        Ok(())
    };
    free()?;
    // SAFETY: as the caller guarantees, nothing borrowed.
    if !unsafe { rewind_tree(tree) } {
        return Err(NotAttachable::Rewind);
    }
    free()?;
    Ok(tree)
}

impl ForPart {
    /// Make it the subparts of the part at `at`, then let go of what the
    /// part held, whose free function may attach trees of its own.
    ///
    /// # Safety
    ///
    /// `at` is a live part no reference is held to.
    unsafe fn into_subparts(self, at: NonNull<ShimPart>) {
        // SAFETY: as the caller guarantees.
        let held = unsafe { take_content(at) };
        // SAFETY: checked live by `attachable`, and attached to nothing
        // until now.
        unsafe { (*self.0.as_ptr()).parent = Parent::Part(at) };
        // SAFETY: as the caller guarantees.
        unsafe { (*at.as_ptr()).content = PartContent::Subparts(self.0) };
        // SAFETY: taken from the part just now, nothing borrowed.
        unsafe { release(held) };
    }
}

impl ForPost {
    /// Make it what the handle at `easy` posts, then let go of what it
    /// posted, whose free functions may attach trees of their own.
    fn into_post(self, easy: NonNull<ShimEasy>, posted: &Posted) {
        let own = take_post(posted);
        // SAFETY: checked live by `attachable`, and attached to nothing
        // until now.
        unsafe { (*self.0.as_ptr()).parent = Parent::Easy(easy) };
        posted.mime.set(Some(self.0));
        if let Some(own) = own {
            // SAFETY: the handle's own, which nothing names now.
            unsafe { free_tree(own) };
        }
    }
}
const _: ffi::proto::curl_mime_subparts = curl_mime_subparts;

/// Free a tree and everything under it, without recursing: each tree of
/// subparts is queued through its `parent` (`curl_mime_free`).
///
/// The tree, and each tree queued, says it is being freed before any of
/// the application's free functions runs, and stays allocated until its
/// parts' have: one that frees it again from inside finds it being freed
/// and is refused (`curl_mime_free`), and nothing of it is borrowed
/// across a call out. A part a free function adds meanwhile is freed with
/// the others, as C's loop reads the tree's first part again each time.
///
/// # Safety
///
/// `mime` is a live tree, attached to nothing that will use it again, no
/// reference to it held.
unsafe fn free_tree(mime: NonNull<ShimMime>) {
    // SAFETY: as the caller guarantees.
    unsafe { (*mime.as_ptr()).parent = Parent::Freeing(None) };
    let mut next = Some(mime);
    while let Some(m) = next {
        // SAFETY: queued trees are live and freed only here; the borrow
        // ends before anything calls out.
        next = match unsafe { m.as_ref() }.parent {
            Parent::Freeing(after) => after,
            _ => unreachable!("a queued tree says what follows it"),
        };
        // SAFETY: as above.
        while let Some(parts) = unsafe { taken_parts(m) } {
            // SAFETY: as above.
            unsafe { free_parts(parts, &mut next) };
        }
        // SAFETY: made by `Box::leak` in `new_tree`, freed once, after
        // every free function of its parts has run.
        drop(unsafe { Box::from_raw(m.as_ptr()) });
    }
}

/// The parts a tree being freed holds, taken from it under a borrow that
/// ends here, or none once it holds none.
///
/// # Safety
///
/// `m` is a live tree no reference is held to.
unsafe fn taken_parts(m: NonNull<ShimMime>) -> Option<Vec<NonNull<ShimPart>>> {
    // SAFETY: as the caller guarantees.
    let tree = unsafe { &mut *m.as_ptr() };
    Some(core::mem::take(&mut tree.parts)).filter(|parts| !parts.is_empty())
}

/// Free `parts`, taken from a tree being freed: each one's free function
/// called, then the part freed, as C frees it; its subparts queued
/// before `next`, to be freed after.
///
/// # Safety
///
/// `parts` are live parts their tree no longer holds, no reference to
/// any of them or their trees held.
unsafe fn free_parts(parts: Vec<NonNull<ShimPart>>, next: &mut Option<NonNull<ShimMime>>) {
    for p in parts {
        // SAFETY: owned by the tree, which no one else reaches now;
        // no reference to it held.
        match unsafe { take_content(p) } {
            PartContent::Subparts(sub) => {
                // SAFETY: the part owned it; queued to be freed.
                unsafe { (*sub.as_ptr()).parent = Parent::Freeing(*next) };
                *next = Some(sub);
            }
            // SAFETY: taken from its part, nothing borrowed.
            content => unsafe { release(content) },
        }
        // SAFETY: made by `Box::leak` in `add_part`, owned by the
        // tree, freed once, after its free function as C frees it.
        drop(unsafe { Box::from_raw(p.as_ptr()) });
    }
}

/// # Safety
///
/// `mime` is NULL or a live tree, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn curl_mime_free(mime: *mut curl_mime) {
    let Some(m) = NonNull::new(mime.cast::<ShimMime>()) else {
        return;
    };
    // Taken from what it is attached to (`mime_subparts_unbind`).
    // SAFETY: as the caller guarantees: live, a tree being freed included,
    // until its parts' free functions have run.
    match unsafe { m.as_ref() }.parent {
        Parent::Easy(easy) | Parent::OwnedBy(easy) => {
            // SAFETY: a handle a tree is attached to is live.
            if let Some(posted) = unsafe { easy.as_ref() }.posted() {
                posted.mime.set(None);
            }
        }
        Parent::Part(mut p) => {
            // SAFETY: a part subparts are attached to is live; its content
            // is this tree, freed below and not here.
            unsafe { p.as_mut() }.content = PartContent::None;
        }
        Parent::None => {}
        // Being freed already, by a call this one is made from inside
        // (one of its parts' free functions): the tree is that call's to
        // free, and freeing it here too would free it twice. C frees it
        // here, and the call outside then reads what was freed.
        Parent::Freeing(_) => return,
    }
    // SAFETY: as the caller guarantees, now attached to nothing.
    unsafe { free_tree(m) };
}
const _: ffi::proto::curl_mime_free = curl_mime_free;

/// What `CURLOPT_MIMEPOST` refuses.
pub(crate) enum Refused {
    /// The tree is attached elsewhere already.
    Attached,
    OutOfMemory,
    /// A part read before could not be rewound.
    Rewind,
}

/// `CURLOPT_MIMEPOST`: the handle posts `mime`, the application's, or
/// nothing (`setopt_mimepost`). What it posted before is let go of first.
///
/// # Safety
///
/// `mime` is NULL or a live tree.
pub(crate) unsafe fn set_post(easy: NonNull<ShimEasy>, mime: *mut c_void) -> Result<(), Refused> {
    // SAFETY: the handle is live while its options are set.
    let shim = unsafe { easy.as_ref() };
    let mime = NonNull::new(mime.cast::<ShimMime>());
    let have = shim.posted().and_then(|p| p.mime.get());
    if let (Some(have), Some(m)) = (have, mime)
        && have == m
    {
        return Ok(());
    }
    let Some(m) = mime else {
        detach(shim);
        return Ok(());
    };
    // A tree refused leaves the handle posting what it did
    // (`Curl_mime_set_subparts`).
    let posted = shim.posted_or_make().map_err(|_| Refused::OutOfMemory)?;
    // SAFETY: as the caller guarantees.
    let ready = unsafe { attachable_to_post(m) }.map_err(|e| match e {
        NotAttachable::Attached | NotAttachable::Itself => Refused::Attached,
        NotAttachable::Rewind => Refused::Rewind,
    })?;
    ready.into_post(easy, posted);
    Ok(())
}

/// Let go of what the handle posts: the application's tree unbound, the
/// handle's own copy freed.
pub(crate) fn detach(shim: &ShimEasy) {
    if let Some(own) = shim.posted().and_then(take_post) {
        // SAFETY: the handle's own, which nothing names now.
        unsafe { free_tree(own) };
    }
}

/// Take from a handle the tree it posts: the application's is unbound,
/// the handle's own copy given to be freed.
#[must_use]
fn take_post(posted: &Posted) -> Option<NonNull<ShimMime>> {
    let m = posted.mime.take()?;
    // SAFETY: a tree a handle posts is live until freed, which takes it
    // from the handle first; the borrow ends here.
    let tree = unsafe { &mut *m.as_ptr() };
    match tree.parent {
        Parent::Easy(_) => {
            tree.parent = Parent::None;
            None
        }
        Parent::OwnedBy(_) => Some(m),
        Parent::None | Parent::Part(_) | Parent::Freeing(_) => {
            unreachable!("a tree a handle posts says so")
        }
    }
}

/// Whether a tree's parts nest more than `levels` deep, its own counted
/// as 1: looked at no deeper than that, so a tree of any depth is told
/// without recursing through it (`mime_is_too_deep`).
fn deeper_than(mime: &ShimMime, levels: usize) -> bool {
    let Some(below) = levels.checked_sub(1) else {
        return true;
    };
    mime.parts.iter().any(|p| {
        // SAFETY: a tree's parts live as long as it does.
        match &unsafe { p.as_ref() }.content {
            // SAFETY: as above.
            PartContent::Subparts(sub) => deeper_than(unsafe { sub.as_ref() }, below),
            _ => false,
        }
    })
}

/// Why a handle's tree could not be copied.
pub(crate) enum DupError {
    OutOfMemory,
    /// Past `MAX_LEVELS`.
    TooDeep,
}

/// Give `to`, a copy of `from`, a copy of the tree `from` posts
/// (`Curl_mime_duppart`).
pub(crate) fn duplicate(from: &ShimEasy, to: NonNull<ShimEasy>) -> Result<(), DupError> {
    let Some(m) = from.posted().and_then(|p| p.mime.get()) else {
        return Ok(());
    };
    // SAFETY: a tree a handle posts is live.
    let tree = unsafe { m.as_ref() };
    // The handle's part above the tree is a level of its own.
    if deeper_than(tree, MAX_LEVELS - 1) {
        return Err(DupError::TooDeep);
    }
    // SAFETY: the copy is live.
    let posted = unsafe { to.as_ref() }
        .posted_or_make()
        .map_err(|_| DupError::OutOfMemory)?;
    let copy = copy_tree(tree).ok_or(DupError::OutOfMemory)?;
    // SAFETY: just made, attached to nothing.
    unsafe { (*copy.as_ptr()).parent = Parent::OwnedBy(to) };
    posted.mime.set(Some(copy));
    Ok(())
}

/// A copy of a tree, with a boundary of its own; a part's file read
/// again, and left empty if it cannot be.
fn copy_tree(from: &ShimMime) -> Option<NonNull<ShimMime>> {
    let to = new_tree()?;
    let copied = (|| {
        for &p in &from.parts {
            // SAFETY: a tree's parts live as long as it does.
            let src = unsafe { p.as_ref() };
            // SAFETY: just made and owned here.
            let at = unsafe { add_part(to) }?;
            // SAFETY: as above.
            let dst = unsafe { &mut *at.as_ptr() };
            dst.content = match &src.content {
                PartContent::None => PartContent::None,
                PartContent::Data(d) => PartContent::Data(d.clone()),
                PartContent::File(f) => match FileData::new(f.path()) {
                    Ok(f) => PartContent::File(f),
                    Err(FileError::Unreadable) => PartContent::None,
                    Err(FileError::OutOfMemory) => return None,
                },
                PartContent::Callback(cb) => PartContent::Callback(*cb),
                PartContent::Subparts(sub) => {
                    // SAFETY: as above.
                    let sub = copy_tree(unsafe { sub.as_ref() })?;
                    // SAFETY: just made.
                    unsafe { (*sub.as_ptr()).parent = Parent::Part(at) };
                    PartContent::Subparts(sub)
                }
            };
            for line in &src.headers {
                dst.headers.try_push(copy(line).ok()?).ok()?;
            }
            dst.encoder = src.encoder;
            dst.mime_type = src.mime_type.as_deref().map(copy).transpose().ok()?;
            dst.name = src.name.as_deref().map(copy).transpose().ok()?;
            dst.filename = src.filename.as_deref().map(copy).transpose().ok()?;
        }
        Some(())
    })();
    if copied.is_none() {
        // SAFETY: the partial copy is attached to nothing.
        unsafe { free_tree(to) };
        return None;
    }
    Some(to)
}

/// The lines of the application's list at `list`, copied; none if
/// memory runs out. A node without a string has no line.
///
/// # Safety
///
/// `list` is a live list from `curl_slist_append`.
unsafe fn copy_list(list: *mut curl_slist) -> Option<Vec<Vec<u8>>> {
    let mut lines = Vec::new();
    let mut at = list;
    while let Some(node) = NonNull::new(at) {
        // SAFETY: a live list's nodes, as the caller guarantees.
        let node = unsafe { node.as_ref() };
        if !node.data.is_null() {
            // SAFETY: each node holds a C string.
            let line = unsafe { CStr::from_ptr(node.data) }.to_bytes();
            lines.try_push(copy(line).ok()?).ok()?;
        }
        at = node.next;
    }
    Some(lines)
}

/// What a handle may post besides its own body.
pub(crate) struct Posted {
    /// The tree a MIME POST sends (`CURLOPT_MIMEPOST`).
    pub(crate) mime: Cell<Option<NonNull<ShimMime>>>,
    /// The chain a form POST sends (`CURLOPT_HTTPPOST`), the
    /// application's.
    pub(crate) chain: Cell<*mut ffi::curl_httppost>,
    /// The tree made of that chain for the first request that sent it,
    /// the handle's own, until the chain is set again (`state.formp`).
    pub(crate) form: Cell<Option<NonNull<ShimMime>>>,
    /// The head lines the last request that posted a tree sent, until
    /// the post is set again (`state.mimepost`'s `curlheaders`).
    sent: SentHead,
}

impl Posted {
    pub(crate) fn new() -> Posted {
        Posted {
            mime: Cell::new(None),
            chain: Cell::new(ptr::null_mut()),
            form: Cell::new(None),
            sent: SentHead::default(),
        }
    }
}

/// The tree a handle posts, as the core reads it: built from the
/// application's nodes each time a request is.
pub(crate) struct MimeTree(pub(crate) NonNull<ShimEasy>);

// SAFETY: as for `callbacks::Adapter`: the handle's alone, used by one
// thread at a time.
unsafe impl Send for MimeTree {}
// SAFETY: as for `Send`.
unsafe impl Sync for MimeTree {}

impl MimeSource for MimeTree {
    fn sent_head(&self) -> Option<&SentHead> {
        // SAFETY: the handle outlives the options that hold its adapters.
        let shim = unsafe { self.0.as_ref() };
        shim.posted().map(|p| &p.sent)
    }

    fn mime(&self) -> Result<Option<TryArc<Mime>>, MimeError> {
        // SAFETY: the handle outlives the options that hold its adapters.
        let shim = unsafe { self.0.as_ref() };
        let tree = match shim.post_body.get() {
            PostBody::Mime => shim.posted().and_then(|p| p.mime.get()),
            PostBody::Form => form_tree(shim)?,
            PostBody::Own => None,
        };
        let Some(m) = tree else {
            return Ok(None);
        };
        let easy = self.0;
        let mut handlers = |cb: &Callback| -> Result<Content, MimeError> {
            Ok(Content::Read {
                handler: Handler::read(PartAdapter { cb: *cb, easy })?,
                rewind: Some(Handler::rewind(PartAdapter { cb: *cb, easy })?),
                size: cb.size,
            })
        };
        // SAFETY: a tree a handle posts is live.
        let mime = build(unsafe { m.as_ref() }, &mut handlers, 1)?;
        Ok(Some(TryArc::try_new(mime)?))
    }
}

/// The tree the handle made of its form chain, made now if not yet
/// (`set_post_reader`'s `Curl_getformdata`), its streams read by the read
/// function set now; kept until the chain is set again.
fn form_tree(shim: &ShimEasy) -> Result<Option<NonNull<ShimMime>>, MimeError> {
    // Made when the chain was set.
    let Some(posted) = shim.posted() else {
        return Ok(None);
    };
    if let Some(tree) = posted.form.get() {
        return Ok(Some(tree));
    }
    let read = shim.ccb.get().read.or(Some(crate::callbacks::fread));
    // SAFETY: the application keeps the chain it set alive and unchanged
    // while the handle may post it, as C requires.
    match unsafe { crate::formdata::tree_of(posted.chain.get(), read) } {
        Ok(tree) => {
            posted.form.set(tree);
            Ok(tree)
        }
        Err(crate::formdata::NotConverted(CURLE_OUT_OF_MEMORY)) => Err(MimeError::OutOfMemory),
        // A file it names cannot be read.
        Err(_) => Err(MimeError::Unreadable),
    }
}

/// Let go of what the handle made of its post as it is set again: the
/// tree made of its form chain and the head lines last sent
/// (`state.formp`, `state.mimepost`).
pub(crate) fn forget_post_state(shim: &ShimEasy) {
    let Some(posted) = shim.posted() else {
        return;
    };
    posted.sent.clear();
    if let Some(tree) = posted.form.take() {
        // SAFETY: the handle's own, which nothing else names.
        unsafe { free_tree(tree) };
    }
}

/// The core's tree of `tree`, outside any transfer (`curl_formget`): a
/// part a function reads is read whole now, as there is no transfer to
/// call it in later. Failing, the code to return.
pub(crate) fn whole(tree: &ShimMime) -> Result<TryArc<Mime>, CURLcode> {
    let mut failed = CURLE_OK;
    let mut read_now = |cb: &Callback| -> Result<Content, MimeError> {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let room = match cb.size {
                Some(size) => (size.saturating_sub(bytes.len() as u64)).min(buf.len() as u64),
                None => buf.len() as u64,
            } as usize;
            if room == 0 {
                break;
            }
            // SAFETY: `buf` has room for `room` bytes; the function takes
            // its argument.
            let got = unsafe { (cb.read)(buf.as_mut_ptr().cast(), 1, room, cb.arg) };
            if got == 0 {
                break;
            }
            if got > room {
                failed = if got == CURL_READFUNC_ABORT as usize {
                    ffi::CURLE_ABORTED_BY_CALLBACK
                } else {
                    CURLE_READ_ERROR
                };
                return Err(MimeError::Unreadable);
            }
            bytes.try_extend_from_slice(&buf[..got])?;
        }
        Ok(Content::Bytes(TryArc::try_new(bytes)?))
    };
    let built = build(tree, &mut read_now, 1).and_then(|m| Ok(TryArc::try_new(m)?));
    match built {
        Ok(mime) => Ok(mime),
        Err(_) if failed != CURLE_OK => Err(failed),
        Err(MimeError::OutOfMemory) => Err(CURLE_OUT_OF_MEMORY),
        Err(MimeError::TooDeep) => Err(ffi::CURLE_TOO_LARGE),
        Err(MimeError::Unreadable) => Err(CURLE_READ_ERROR),
    }
}

/// What a part a function reads holds in the core's tree.
type CallbackContent<'a> = dyn FnMut(&Callback) -> Result<Content, MimeError> + 'a;

/// Whether a tree `depth` levels down is deeper than the core sends: it
/// refuses a part more than `MAX_LEVELS` below the handle's, which a tree
/// that deep would be under. Refused here before the core would refuse
/// it, so that a tree of any depth is not walked to its bottom.
fn too_deep(depth: usize) -> bool {
    depth > MAX_LEVELS + 1
}

/// The core's tree of the application's, `depth` levels down, the content
/// of a part a function reads made by `callback`.
fn build(
    from: &ShimMime,
    callback: &mut CallbackContent<'_>,
    depth: usize,
) -> Result<Mime, MimeError> {
    if too_deep(depth) {
        return Err(MimeError::TooDeep);
    }
    let mut mime = Mime::new(from.boundary);
    for &p in &from.parts {
        // SAFETY: a tree's parts live as long as it does.
        let src = unsafe { p.as_ref() };
        let content = match &src.content {
            PartContent::None => Content::None,
            PartContent::Data(d) => Content::Bytes(d.clone()),
            PartContent::File(f) => Content::File(f.try_clone()?),
            PartContent::Callback(cb) => callback(cb)?,
            PartContent::Subparts(sub) => {
                // SAFETY: a part's subparts live as long as it does.
                Content::Parts(build(unsafe { sub.as_ref() }, callback, depth + 1)?)
            }
        };
        let mut headers = Vec::new();
        for line in &src.headers {
            headers.try_push(copy(line)?)?;
        }
        mime.add(Part {
            name: src.name.as_deref().map(copy).transpose()?,
            filename: src.filename.as_deref().map(copy).transpose()?,
            mime_type: src.mime_type.as_deref().map(copy).transpose()?,
            headers,
            encoder: src.encoder,
            content,
            reached: src.reached.clone(),
        })?;
    }
    Ok(mime)
}

/// A callback part's functions, called for the handle's transfer: a
/// copy, taken as the request is made, so that the tree they came from
/// may go meanwhile (the form set again from a callback frees the tree
/// made of its chain) while the functions and their argument, the
/// application's, are still called.
struct PartAdapter {
    cb: Callback,
    easy: NonNull<ShimEasy>,
}

// SAFETY: as for `MimeTree`.
unsafe impl Send for PartAdapter {}
// SAFETY: as for `MimeTree`.
unsafe impl Sync for PartAdapter {}

impl ReadHandler for PartAdapter {
    fn read(&self, cx: &mut TransferCx<'_>, buf: &mut [u8]) -> Read {
        let cb = self.cb;
        let len = buf.len();
        let got = Adapter(self.easy).call(cx, || {
            // SAFETY: `buf` has room for `len` bytes; the function takes
            // its argument.
            unsafe { (cb.read)(buf.as_mut_ptr().cast(), 1, len, cb.arg) }
        });
        if got == CURL_READFUNC_ABORT as usize {
            Read::Abort
        } else if got == CURL_READFUNC_PAUSE as usize {
            Read::Pause
        } else if got >= usize::MAX - 1 {
            // C's `READ_ERROR`, and its `STOP_FILLING`, which it would ask
            // again for ever.
            Read::Fail
        } else {
            NonZeroUsize::new(got).map_or(Read::Eof, Read::Data)
        }
    }
}

impl Rewind for PartAdapter {
    fn rewind(&self, cx: &mut TransferCx<'_>) -> Result<(), RewindFailed> {
        let ok = Adapter(self.easy).call(cx, || seek(self.cb));
        if ok { Ok(()) } else { Err(RewindFailed) }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::multiple_unsafe_ops_per_block,
        reason = "one contract covers each test's sequence of calls"
    )]

    use core::ffi::{c_char, c_void};
    use core::ptr::{self, NonNull};
    use std::cell::Cell;

    use curl_core::mime::{Content, MimeSource as _};
    use curl_core::options::UploadSource;

    use super::{
        MimeTree, PartContent, ShimMime, basename, curl_mime_addpart, curl_mime_data,
        curl_mime_data_cb, curl_mime_encoder, curl_mime_filedata, curl_mime_free, curl_mime_init,
        curl_mime_name, curl_mime_subparts, part_at,
    };
    use crate::easy::{self, curl_easy_cleanup, curl_easy_duphandle, curl_easy_init};
    use crate::ffi::{
        self, CURL, CURLE_BAD_FUNCTION_ARGUMENT, CURLE_OK, CURLE_READ_ERROR,
        CURLE_SEND_FAIL_REWIND, curl_mime, curl_mimepart,
    };
    use crate::setopt::curl_easy_setopt;

    /// A form set again from its own stream's read function, mid-upload,
    /// lets go of the tree the handle made of its chain; the upload goes on
    /// with the functions and argument it started with, to the end of the
    /// part. C reads the part it freed.
    #[test]
    fn a_form_set_again_from_its_read_function_finishes_its_upload() {
        use crate::easy::curl_easy_perform;
        use crate::ffi::curl_httppost;
        use crate::formdata::{curl_formadd, curl_formfree};
        use curl_core::options::script::{Piece, Script};
        thread_local! {
            static HANDLE: Cell<usize> = const { Cell::new(0) };
            static READS: Cell<u32> = const { Cell::new(0) };
        }
        unsafe extern "C" fn read(
            buf: *mut c_char,
            size: usize,
            n: usize,
            arg: *mut c_void,
        ) -> usize {
            assert_eq!(arg.cast_const(), c"stream".as_ptr().cast::<c_void>());
            READS.with(|r| r.set(r.get() + 1));
            // Part of the body, the form set again; the rest at the next
            // read, which the part's size makes the last.
            let piece: &[u8] = if READS.with(Cell::get) == 1 {
                let c = HANDLE.with(Cell::get) as *mut CURL;
                // SAFETY: the live handle whose transfer calls this.
                let set = unsafe {
                    curl_easy_setopt(c, ffi::CURLOPT_HTTPPOST, ptr::null_mut::<c_void>())
                };
                assert_eq!(set, CURLE_OK);
                b"he"
            } else {
                b"llo"
            };
            assert!(size * n >= piece.len());
            // SAFETY: the buffer has room for `size * n` bytes.
            unsafe { ptr::copy_nonoverlapping(piece.as_ptr(), buf.cast::<u8>(), piece.len()) };
            piece.len()
        }
        let (mut first, mut last): (*mut curl_httppost, *mut curl_httppost) =
            (ptr::null_mut(), ptr::null_mut());
        let c = curl_easy_init();
        HANDLE.with(|h| h.set(c as usize));
        // SAFETY: options and values as `curl_formadd` and
        // `curl_easy_setopt` document them, the stream a static string the
        // read function is given; a live handle, then the chain it no
        // longer posts.
        unsafe {
            let added = curl_formadd(
                &mut first,
                &mut last,
                ffi::CURLFORM_COPYNAME.0,
                c"f".as_ptr(),
                ffi::CURLFORM_STREAM.0,
                c"stream".as_ptr(),
                ffi::CURLFORM_CONTENTLEN.0,
                5 as ffi::curl_off_t,
                ffi::CURLFORM_END.0,
            );
            assert_eq!(added, ffi::CURL_FORMADD_OK);
            let url = c"script://a".as_ptr();
            assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_URL, url), CURLE_OK);
            let f = read as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize;
            assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_READFUNCTION, f), CURLE_OK);
            assert_eq!(curl_easy_setopt(c, ffi::CURLOPT_HTTPPOST, first), CURLE_OK);
            let easy = easy::handle(c).expect("a live handle");
            easy.with_options(|o| {
                o.script = Some(Script::new(vec![Piece::SendAll]).unwrap());
            })
            .expect("reachable");
            assert_eq!(curl_easy_perform(c), CURLE_OK);
            curl_easy_cleanup(c);
            curl_formfree(first);
        }
        assert_eq!(READS.with(Cell::get), 2, "read to its end");
    }

    /// POSIX's `basename`, as glibc's libgen gives it to C.
    #[cfg(unix)]
    #[test]
    fn basename_is_posix_s() {
        for (path, base) in [
            (&b"/a/b.txt"[..], &b"b.txt"[..]),
            (b"b", b"b"),
            (b"a/b/", b"b"),
            (b"/", b"/"),
            (b"//", b"/"),
            (b"", b"."),
        ] {
            assert_eq!(basename(path), base, "{}", path.escape_ascii());
        }
    }

    /// C's `curlx_basename` on Windows: after the last of either slash.
    #[cfg(windows)]
    #[test]
    fn basename_is_c_s_own() {
        for (path, base) in [
            (&b"C:\\a\\b.txt"[..], &b"b.txt"[..]),
            (b"a/b\\c", b"c"),
            (b"a\\b/c", b"c"),
            (b"b", b"b"),
            (b"a\\", b""),
            (b"", b""),
        ] {
            assert_eq!(basename(path), base, "{}", path.escape_ascii());
        }
    }

    fn post(c: *mut CURL, mime: *mut curl_mime) -> ffi::CURLcode {
        // SAFETY: a live handle, and a live tree or NULL.
        unsafe { curl_easy_setopt(c, ffi::CURLOPT_MIMEPOST, mime.cast::<c_void>()) }
    }

    /// The tree the core is given for the handle's next request.
    fn posted(c: *mut CURL) -> Option<curl_alloc::TryArc<curl_core::mime::Mime>> {
        // SAFETY: a live handle.
        let easy = unsafe { easy::handle(c) }.expect("a live handle");
        MimeTree(NonNull::from(easy)).mime().expect("built")
    }

    /// A tree of one part named `name` holding `data`.
    fn form(name: &core::ffi::CStr, data: &[u8]) -> *mut curl_mime {
        // SAFETY: a new tree and part, each call given live pointers.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            assert_eq!(curl_mime_name(p, name.as_ptr()), CURLE_OK);
            assert_eq!(
                curl_mime_data(p, data.as_ptr().cast::<c_char>(), data.len()),
                CURLE_OK
            );
            m
        }
    }

    /// `CURLOPT_MIMEPOST` makes the handle a POST of the tree, read
    /// again at each request; freeing the tree takes it from the handle,
    /// which then posts nothing (`mime_subparts_unbind`).
    #[test]
    fn a_freed_tree_leaves_the_handle_posting_nothing() {
        let c = curl_easy_init();
        let m = form(c"f", b"v");
        assert_eq!(post(c, m), CURLE_OK);
        // SAFETY: a live handle.
        let easy = unsafe { easy::handle(c) }.expect("live");
        easy.with_options(|o| assert!(matches!(o.upload, UploadSource::Mime(_))))
            .expect("reachable");
        let mime = posted(c).expect("a tree");
        assert_eq!(mime.parts().len(), 1);
        assert_eq!(mime.parts()[0].name.as_deref(), Some(&b"f"[..]));
        assert!(matches!(&mime.parts()[0].content, Content::Bytes(b) if b[..] == b"v"[..]));
        // SAFETY: the tree, not used again.
        unsafe { curl_mime_free(m) };
        assert!(posted(c).is_none(), "the handle let go of it");
        // SAFETY: a live handle, not used again.
        unsafe { curl_easy_cleanup(c) };
    }

    /// A tree `CURLOPT_MIMEPOST` refuses, one another part holds, leaves
    /// the handle posting the tree it did, as C checks before it lets go
    /// (`Curl_mime_set_subparts`).
    #[test]
    fn a_refused_tree_leaves_the_handle_posting_its_own() {
        let c = curl_easy_init();
        let m = form(c"f", b"v");
        assert_eq!(post(c, m), CURLE_OK);
        let other = form(c"g", b"w");
        let held = form(c"h", b"x");
        // SAFETY: a live tree, its new part, and a tree the part takes.
        unsafe {
            let part = curl_mime_addpart(other);
            assert_eq!(curl_mime_subparts(part, held), CURLE_OK);
        }
        assert_eq!(post(c, held), ffi::CURLE_BAD_FUNCTION_ARGUMENT);
        let mime = posted(c).expect("still a tree");
        assert_eq!(mime.parts()[0].name.as_deref(), Some(&b"f"[..]));
        // SAFETY: a live handle and trees, each freed once.
        unsafe {
            curl_easy_cleanup(c);
            curl_mime_free(m);
            curl_mime_free(other);
        }
    }

    /// `CURLOPT_MIMEPOST` makes the handle a MIME POST, of nothing for
    /// NULL; `CURLOPT_POST` and `CURLOPT_POSTFIELDS` make it a POST of its
    /// own again, the tree kept by the handle (`HTTPREQ_POST_MIME`).
    #[test]
    fn the_post_options_say_which_post() {
        let c = curl_easy_init();
        // SAFETY: a live handle.
        let easy = unsafe { easy::handle(c) }.expect("live");
        let mime = || {
            easy.with_options(|o| {
                (
                    matches!(o.upload, UploadSource::Mime(_)),
                    o.method == curl_core::options::Method::Post,
                )
            })
            .expect("reachable")
        };
        assert_eq!(post(c, ptr::null_mut()), CURLE_OK);
        assert_eq!(mime(), (true, true));
        assert!(posted(c).is_none());
        let m = form(c"f", b"v");
        assert_eq!(post(c, m), CURLE_OK);
        // SAFETY: a live handle; a C string that outlives it.
        unsafe {
            assert_eq!(
                curl_easy_setopt(c, ffi::CURLOPT_POSTFIELDS, c"a=b".as_ptr()),
                CURLE_OK
            );
        }
        assert_eq!(mime(), (false, true));
        assert!(posted(c).is_none(), "the core is given none");
        let kept = easy.posted().and_then(|p| p.mime.get());
        assert_eq!(
            kept.map(NonNull::as_ptr),
            Some(m.cast()),
            "still the handle's"
        );
        assert_eq!(post(c, m), CURLE_OK);
        assert_eq!(mime(), (true, true));
        // SAFETY: a live handle, and a `long` option.
        let set = unsafe { curl_easy_setopt(c, ffi::CURLOPT_POST, 1 as core::ffi::c_long) };
        assert_eq!(set, CURLE_OK);
        assert_eq!(mime(), (false, true));
        // SAFETY: the tree and the handle, not used again.
        unsafe {
            curl_mime_free(m);
            curl_easy_cleanup(c);
        }
    }

    /// A tree goes in one place: a second handle, or a part, is refused
    /// it while the first has it, and a part is refused its own tree or
    /// one above it.
    #[test]
    fn a_tree_is_attached_once() {
        let (a, b) = (curl_easy_init(), curl_easy_init());
        let m = form(c"f", b"v");
        assert_eq!(post(a, m), CURLE_OK);
        assert_eq!(post(b, m), CURLE_BAD_FUNCTION_ARGUMENT);
        // SAFETY: live trees and parts throughout.
        unsafe {
            let top = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(top);
            assert_eq!(curl_mime_subparts(p, m), CURLE_BAD_FUNCTION_ARGUMENT);
            assert_eq!(curl_mime_subparts(p, top), CURLE_BAD_FUNCTION_ARGUMENT);
            let sub = curl_mime_init(ptr::null_mut());
            assert_eq!(curl_mime_subparts(p, sub), CURLE_OK);
            let q = curl_mime_addpart(sub);
            assert_eq!(curl_mime_subparts(q, top), CURLE_BAD_FUNCTION_ARGUMENT);
            // Let go of by the first handle, it may go to the second.
            assert_eq!(post(a, ptr::null_mut()), CURLE_OK);
            assert_eq!(post(b, m), CURLE_OK);
            curl_mime_free(top);
            curl_mime_free(m);
            curl_easy_cleanup(a);
            curl_easy_cleanup(b);
        }
    }

    /// Whose subparts a part holds, and which part a tree is under, as
    /// each was set, through trees and parts made and attached in turn:
    /// the pointers each keeps of the other are as valid as the ones the
    /// application holds (Tree Borrows, under Miri).
    #[test]
    fn parts_and_trees_keep_valid_pointers_to_each_other() {
        // SAFETY: live trees and parts throughout.
        unsafe {
            let mime = curl_mime_init(ptr::null_mut());
            let part = curl_mime_addpart(mime);
            let second = curl_mime_addpart(mime);
            let sub = curl_mime_init(ptr::null_mut());
            let subpart = curl_mime_addpart(sub);
            let subsub = curl_mime_init(ptr::null_mut());
            assert_eq!(curl_mime_subparts(part, sub), CURLE_OK);
            assert_eq!(curl_mime_subparts(subpart, subsub), CURLE_OK);
            // A tree under itself is refused: its root is reached through
            // each part's tree and each tree's part.
            assert_eq!(
                curl_mime_subparts(curl_mime_addpart(subsub), mime),
                CURLE_BAD_FUNCTION_ARGUMENT
            );
            assert_eq!(held(part), sub);
            assert_eq!(held(subpart), subsub);
            assert!(held(second).is_null());
            curl_mime_free(mime);
        }
    }

    /// A part refused a tree nested in the subparts it holds keeps them,
    /// the tree not read once freed (lib643's `t643_nested_add`); so does
    /// one refused a tree attached elsewhere.
    #[test]
    fn a_refused_tree_leaves_the_part_s_subparts() {
        // SAFETY: live trees and parts throughout.
        unsafe {
            let mime = curl_mime_init(ptr::null_mut());
            let part = curl_mime_addpart(mime);
            let sub = curl_mime_init(ptr::null_mut());
            let subpart = curl_mime_addpart(sub);
            let subsub = curl_mime_init(ptr::null_mut());
            assert_eq!(curl_mime_subparts(part, sub), CURLE_OK);
            assert_eq!(curl_mime_subparts(subpart, subsub), CURLE_OK);
            assert_eq!(
                curl_mime_subparts(part, subsub),
                CURLE_BAD_FUNCTION_ARGUMENT
            );
            assert_eq!(held(part), sub);
            assert_eq!(held(subpart), subsub);
            let other = curl_mime_init(ptr::null_mut());
            let elsewhere = curl_mime_init(ptr::null_mut());
            assert_eq!(
                curl_mime_subparts(curl_mime_addpart(other), elsewhere),
                CURLE_OK
            );
            assert_eq!(
                curl_mime_subparts(part, elsewhere),
                CURLE_BAD_FUNCTION_ARGUMENT
            );
            assert_eq!(held(part), sub);
            curl_mime_free(mime);
            curl_mime_free(other);
        }
    }

    /// The subparts a part holds, or NULL.
    ///
    /// # Safety
    ///
    /// `p` is a live part.
    unsafe fn held(p: *mut curl_mimepart) -> *mut curl_mime {
        // SAFETY: as the caller guarantees.
        match unsafe { &part_at(p).unwrap().content } {
            PartContent::Subparts(have) => have.as_ptr().cast::<curl_mime>(),
            _ => ptr::null_mut(),
        }
    }

    /// Freeing subparts takes them from their part, and freeing a tree
    /// frees what is under it, each free function called once.
    #[test]
    fn frees_call_each_free_function_once() {
        thread_local!(static FREED: Cell<u32> = const { Cell::new(0) });
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn free(_: *mut c_void) {
            FREED.with(|f| f.set(f.get() + 1));
        }
        // SAFETY: live trees and parts throughout.
        unsafe {
            let top = curl_mime_init(ptr::null_mut());
            let mut m = top;
            for _ in 0..3 {
                let p = curl_mime_addpart(m);
                let q = curl_mime_addpart(m);
                assert_eq!(
                    curl_mime_data_cb(q, 0, Some(read), None, Some(free), ptr::null_mut()),
                    CURLE_OK
                );
                let sub = curl_mime_init(ptr::null_mut());
                assert_eq!(curl_mime_subparts(p, sub), CURLE_OK);
                m = sub;
            }
            // A part's content replaced: its free function called.
            let p = curl_mime_addpart(m);
            assert_eq!(
                curl_mime_data_cb(p, 0, Some(read), None, Some(free), ptr::null_mut()),
                CURLE_OK
            );
            assert_eq!(curl_mime_data(p, c"x".as_ptr(), 1), CURLE_OK);
            assert_eq!(FREED.with(Cell::get), 1);
            // The innermost tree freed on its own, then the rest.
            curl_mime_free(m);
            curl_mime_free(top);
        }
        assert_eq!(FREED.with(Cell::get), 4);
    }

    /// A free function that frees, from inside, the tree being freed or
    /// a tree of subparts queued to be is refused: the tree is freed once,
    /// by the call outside, and every part's free function runs once. C
    /// frees it again inside, and its call outside then reads what was
    /// freed. A part a free function adds, here from the last part's, is
    /// freed with the rest, its free function run; C leaves one added
    /// from the last part's behind.
    #[test]
    fn a_free_function_freeing_its_tree_again_is_refused() {
        thread_local! {
            static TREES: Cell<[*mut curl_mime; 2]> = const { Cell::new([ptr::null_mut(); 2]) };
            static FREED: Cell<u32> = const { Cell::new(0) };
            static ADDED: Cell<*mut curl_mimepart> = const { Cell::new(ptr::null_mut()) };
        }
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn again(_: *mut c_void) {
            let [top, sub] = TREES.with(Cell::get);
            // SAFETY: both trees are live, being freed.
            unsafe {
                let added = curl_mime_addpart(top);
                ADDED.with(|a| a.set(added));
                let set =
                    curl_mime_data_cb(added, 0, Some(read), None, Some(count), ptr::null_mut());
                assert_eq!(set, CURLE_OK);
                curl_mime_free(sub);
                curl_mime_free(top);
            }
            FREED.with(|f| f.set(f.get() + 1));
        }
        unsafe extern "C" fn count(_: *mut c_void) {
            FREED.with(|f| f.set(f.get() + 1));
        }
        // SAFETY: live trees and parts throughout.
        unsafe {
            let top = curl_mime_init(ptr::null_mut());
            let sub = curl_mime_init(ptr::null_mut());
            let under = curl_mime_addpart(sub);
            assert_eq!(
                curl_mime_data_cb(under, 0, Some(read), None, Some(count), ptr::null_mut()),
                CURLE_OK
            );
            assert_eq!(curl_mime_subparts(curl_mime_addpart(top), sub), CURLE_OK);
            for free in [count, again] {
                let p = curl_mime_addpart(top);
                assert_eq!(
                    curl_mime_data_cb(p, 0, Some(read), None, Some(free), ptr::null_mut()),
                    CURLE_OK
                );
            }
            TREES.with(|t| t.set([top, sub]));
            curl_mime_free(top);
        }
        assert!(!ADDED.with(Cell::get).is_null(), "a part added");
        assert_eq!(FREED.with(Cell::get), 4, "each part's free function once");
    }

    /// A free function a part's new content runs may set the part's
    /// other fields through its own pointer: nothing of the part is
    /// borrowed across it.
    #[test]
    fn a_free_function_may_reach_its_part() {
        thread_local!(static PART: Cell<*mut curl_mimepart> = const { Cell::new(ptr::null_mut()) });
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn rename(_: *mut c_void) {
            // SAFETY: the part is live, its content being replaced.
            let named = unsafe { curl_mime_name(PART.with(Cell::get), c"n".as_ptr()) };
            assert_eq!(named, CURLE_OK);
        }
        // SAFETY: live trees and parts throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            PART.with(|c| c.set(p));
            // Data, subparts and none, each in place of the content whose
            // free function names the part.
            for step in 0..3 {
                assert_eq!(
                    curl_mime_data_cb(p, 0, Some(read), None, Some(rename), ptr::null_mut()),
                    CURLE_OK
                );
                let set = match step {
                    0 => curl_mime_data(p, c"x".as_ptr(), 1),
                    1 => curl_mime_subparts(p, curl_mime_init(ptr::null_mut())),
                    _ => curl_mime_subparts(p, ptr::null_mut()),
                };
                assert_eq!(set, CURLE_OK, "{step}");
                let named = part_at(p).unwrap().name.as_deref();
                assert_eq!(named, Some(&b"n"[..]), "{step}");
                part_at(p).unwrap().name = None;
            }
            curl_mime_free(m);
        }
    }

    /// A free function that sets its own part's content again, as the
    /// content it frees is being replaced, runs once: the content is taken
    /// from the part before its free function is called, and the setter
    /// outside has the last word. C calls the free function again from
    /// inside, still set on the part, until the stack runs out.
    #[test]
    fn a_free_function_setting_its_part_again_runs_once() {
        thread_local! {
            static PART: Cell<*mut curl_mimepart> = const { Cell::new(ptr::null_mut()) };
            static FREED: Cell<u32> = const { Cell::new(0) };
        }
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn again(_: *mut c_void) {
            FREED.with(|f| f.set(f.get() + 1));
            // SAFETY: the part is live, its content being replaced.
            let set = unsafe { curl_mime_data(PART.with(Cell::get), c"inner".as_ptr(), 5) };
            assert_eq!(set, CURLE_OK);
        }
        // SAFETY: live trees and parts throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            PART.with(|c| c.set(p));
            assert_eq!(
                curl_mime_data_cb(p, 0, Some(read), None, Some(again), ptr::null_mut()),
                CURLE_OK
            );
            assert_eq!(curl_mime_data(p, c"outer".as_ptr(), 5), CURLE_OK);
            assert_eq!(FREED.with(Cell::get), 1);
            match &part_at(p).unwrap().content {
                PartContent::Data(d) => assert_eq!(&d[..], b"outer"),
                _ => panic!("not the outer setter's data"),
            }
            curl_mime_free(m);
        }
        assert_eq!(FREED.with(Cell::get), 1, "run again as the tree is freed");
    }

    /// A part a request reached is started over before the
    /// tree is posted again, and a tree that cannot be is refused
    /// (`mime_subparts_seek`).
    #[test]
    fn a_tree_read_before_is_rewound_when_posted() {
        thread_local!(static SEEKS: Cell<u32> = const { Cell::new(0) });
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn seek(
            _: *mut c_void,
            at: ffi::curl_off_t,
            _: core::ffi::c_int,
        ) -> core::ffi::c_int {
            assert_eq!(at, 0);
            SEEKS.with(|s| s.set(s.get() + 1));
            ffi::CURL_SEEKFUNC_OK
        }
        let c = curl_easy_init();
        // SAFETY: live trees and parts throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            assert_eq!(
                curl_mime_data_cb(p, -1, Some(read), Some(seek), None, ptr::null_mut()),
                CURLE_OK
            );
            // Never read: no seek.
            assert_eq!(post(c, m), CURLE_OK);
            assert_eq!(SEEKS.with(Cell::get), 0);
            let part = &*p.cast::<super::ShimPart>();
            part.reached.set(true);
            assert_eq!(post(c, ptr::null_mut()), CURLE_OK);
            assert_eq!(post(c, m), CURLE_OK);
            assert_eq!(SEEKS.with(Cell::get), 1);
            assert!(!part.reached.get());
            // Without a seek function, a part read cannot be.
            assert_eq!(
                curl_mime_data_cb(p, -1, Some(read), None, None, ptr::null_mut()),
                CURLE_OK
            );
            part.reached.set(true);
            assert_eq!(post(c, ptr::null_mut()), CURLE_OK);
            assert_eq!(post(c, m), CURLE_SEND_FAIL_REWIND);
            curl_mime_free(m);
            curl_easy_cleanup(c);
        }
    }

    /// A seek function may add parts to the tree being started over, as
    /// many as move its list: the parts after it are still started over,
    /// and so is one added that was read, as C follows its list.
    #[test]
    fn a_seek_function_may_add_parts_to_its_tree() {
        thread_local! {
            static MIME: Cell<*mut curl_mime> = const { Cell::new(ptr::null_mut()) };
            static SEEKS: Cell<u32> = const { Cell::new(0) };
        }
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        /// A part of the tree, as if a request had read it.
        unsafe fn read_part() {
            // SAFETY: the test's live tree, nothing of it borrowed.
            unsafe {
                let p = curl_mime_addpart(MIME.with(Cell::get));
                assert_eq!(
                    curl_mime_data_cb(p, -1, Some(read), Some(seek), None, ptr::null_mut()),
                    CURLE_OK
                );
                (*p.cast::<super::ShimPart>()).reached.set(true);
            }
        }
        unsafe extern "C" fn seek(
            _: *mut c_void,
            _: ffi::curl_off_t,
            _: core::ffi::c_int,
        ) -> core::ffi::c_int {
            SEEKS.with(|s| s.set(s.get() + 1));
            if SEEKS.with(Cell::get) == 1 {
                for _ in 0..64 {
                    // SAFETY: called by the test, which holds the tree.
                    unsafe { read_part() };
                }
            }
            ffi::CURL_SEEKFUNC_OK
        }
        let c = curl_easy_init();
        // SAFETY: a live handle and tree throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            MIME.with(|t| t.set(m));
            read_part();
            read_part();
            assert_eq!(post(c, m), CURLE_OK);
            assert_eq!(SEEKS.with(Cell::get), 2 + 64);
            let tree = &*m.cast::<ShimMime>();
            assert!(tree.parts.iter().all(|p| !p.as_ref().reached.get()));
            curl_easy_cleanup(c);
            curl_mime_free(m);
        }
    }

    /// A seek or free function that attaches the tree elsewhere, while it is
    /// being attached, leaves it with one owner: the first is refused where
    /// the second came before it, and the second where it came after.
    #[test]
    fn a_tree_attached_from_inside_has_one_owner() {
        thread_local! {
            static TREE: Cell<*mut curl_mime> = const { Cell::new(ptr::null_mut()) };
            static TO: Cell<*mut curl_mimepart> = const { Cell::new(ptr::null_mut()) };
            static INNER: Cell<ffi::CURLcode> = const { Cell::new(CURLE_SEND_FAIL_REWIND) };
        }
        /// Attach the tree to the part, once.
        fn attach() {
            let to = TO.with(|t| t.replace(ptr::null_mut()));
            if !to.is_null() {
                // SAFETY: the test's live tree and part.
                let rc = unsafe { curl_mime_subparts(to, TREE.with(Cell::get)) };
                INNER.with(|i| i.set(rc));
            }
        }
        unsafe extern "C" fn read(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            0
        }
        unsafe extern "C" fn seek(
            _: *mut c_void,
            _: ffi::curl_off_t,
            _: core::ffi::c_int,
        ) -> core::ffi::c_int {
            attach();
            ffi::CURL_SEEKFUNC_OK
        }
        unsafe extern "C" fn free(_: *mut c_void) {
            attach();
        }
        // Miri cannot make a handle: its TLS library is foreign code.
        let handles = !cfg!(miri);
        let c = if handles {
            curl_easy_init()
        } else {
            ptr::null_mut()
        };
        // SAFETY: live trees, parts and a handle throughout.
        unsafe {
            // A tree whose one part a request has read.
            let read_tree = || {
                let sub = curl_mime_init(ptr::null_mut());
                let p = curl_mime_addpart(sub);
                let rc = curl_mime_data_cb(p, -1, Some(read), Some(seek), None, ptr::null_mut());
                assert_eq!(rc, CURLE_OK);
                (*p.cast::<super::ShimPart>()).reached.set(true);
                TREE.with(|t| t.set(sub));
                sub
            };
            let (a, b) = (
                curl_mime_init(ptr::null_mut()),
                curl_mime_init(ptr::null_mut()),
            );
            // From the seek function, to a part and to a handle.
            for posts in [false, true].into_iter().filter(|p| handles || !p) {
                let sub = read_tree();
                TO.with(|t| t.set(curl_mime_addpart(b)));
                let outer = if posts {
                    post(c, sub)
                } else {
                    curl_mime_subparts(curl_mime_addpart(a), sub)
                };
                assert_eq!(INNER.with(Cell::get), CURLE_OK);
                assert_eq!(outer, CURLE_BAD_FUNCTION_ARGUMENT);
            }
            // The part's own tree, put under the one being attached to it.
            let sub = read_tree();
            let under = curl_mime_addpart(sub);
            TREE.with(|t| t.set(a));
            TO.with(|t| t.set(under));
            assert_eq!(
                curl_mime_subparts(curl_mime_addpart(a), sub),
                CURLE_BAD_FUNCTION_ARGUMENT
            );
            assert_eq!(INNER.with(Cell::get), CURLE_OK);
            // From the free function of what the part held.
            let last = curl_mime_init(ptr::null_mut());
            TREE.with(|t| t.set(last));
            let p = curl_mime_addpart(sub);
            let rc = curl_mime_data_cb(p, -1, Some(read), None, Some(free), ptr::null_mut());
            assert_eq!(rc, CURLE_OK);
            TO.with(|t| t.set(curl_mime_addpart(b)));
            assert_eq!(curl_mime_subparts(p, last), CURLE_OK);
            assert_eq!(INNER.with(Cell::get), CURLE_BAD_FUNCTION_ARGUMENT);
            // From that of the copy a duplicated handle posted.
            if handles {
                let first = curl_mime_init(c);
                let p = curl_mime_addpart(first);
                let rc = curl_mime_data_cb(p, -1, Some(read), None, Some(free), ptr::null_mut());
                assert_eq!(rc, CURLE_OK);
                assert_eq!(post(c, first), CURLE_OK);
                let dup = crate::easy::curl_easy_duphandle(c);
                let next = curl_mime_init(ptr::null_mut());
                TREE.with(|t| t.set(next));
                TO.with(|t| t.set(curl_mime_addpart(b)));
                INNER.with(|i| i.set(CURLE_SEND_FAIL_REWIND));
                assert_eq!(post(dup, next), CURLE_OK);
                assert_eq!(INNER.with(Cell::get), CURLE_BAD_FUNCTION_ARGUMENT);
                curl_easy_cleanup(dup);
                curl_mime_free(next);
                curl_mime_free(first);
            }
            curl_easy_cleanup(c);
            // Each frees what it owns, `a` under `sub`.
            curl_mime_free(sub);
            curl_mime_free(b);
        }
    }

    /// Setting the post again forgets the head lines a probe would send
    /// again, as C forgets `state.mimepost`.
    #[test]
    fn setting_the_post_again_forgets_the_head_sent() {
        let c = curl_easy_init();
        // SAFETY: a live handle and tree throughout.
        unsafe {
            let m = form(c"f", b"v");
            assert_eq!(post(c, m), CURLE_OK);
            let easy = easy::handle(c).expect("a live handle");
            let source = MimeTree(NonNull::from(easy));
            let sent = source.sent_head().expect("kept");
            sent.keep(&[b"Content-Type: x".to_vec()]).unwrap();
            assert_eq!(sent.lines().unwrap().len(), 1);
            assert_eq!(post(c, m), CURLE_OK);
            assert!(sent.lines().unwrap().is_empty());
            curl_mime_free(m);
            curl_easy_cleanup(c);
        }
    }

    /// A copy of the handle posts a copy of its tree, the copy's own,
    /// each level with a boundary of its own; a tree nested past the
    /// most levels is not copied, nor the handle (`Curl_mime_duppart`).
    #[test]
    fn a_copied_handle_posts_a_copy_of_the_tree() {
        let c = curl_easy_init();
        // SAFETY: live trees, parts and handles throughout.
        unsafe {
            let m = form(c"f", b"v");
            let p = curl_mime_addpart(m);
            let sub = form(c"g", b"w");
            assert_eq!(curl_mime_subparts(p, sub), CURLE_OK);
            assert_eq!(post(c, m), CURLE_OK);
            let d = curl_easy_duphandle(c);
            assert!(!d.is_null());
            curl_mime_free(m);
            assert!(posted(c).is_none());
            let copy = posted(d).expect("the copy's own");
            assert_eq!(copy.parts().len(), 2);
            assert_eq!(copy.parts()[0].name.as_deref(), Some(&b"f"[..]));
            let Content::Parts(inner) = &copy.parts()[1].content else {
                panic!("subparts copied");
            };
            assert_eq!(inner.parts()[0].name.as_deref(), Some(&b"g"[..]));
            assert_ne!(inner.boundary(), copy.boundary());
            curl_easy_cleanup(d);

            // 40 levels under the handle's part: one too many to copy.
            let top = curl_mime_init(ptr::null_mut());
            let mut at = top;
            for _ in 0..39 {
                let sub = curl_mime_init(ptr::null_mut());
                assert_eq!(curl_mime_subparts(curl_mime_addpart(at), sub), CURLE_OK);
                at = sub;
            }
            assert_eq!(post(c, top), CURLE_OK);
            assert!(
                curl_easy_duphandle(c).is_null(),
                "40 levels below the handle"
            );
            curl_mime_free(top);
            curl_easy_cleanup(c);
        }
    }

    /// The encoders C knows, by name in any case; another is refused.
    /// A file that cannot be read is refused, and names the part after
    /// itself when it can be.
    #[test]
    fn encoders_and_files_are_checked_when_set() {
        // SAFETY: a live tree and part throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            assert_eq!(curl_mime_encoder(p, c"BASE64".as_ptr()), CURLE_OK);
            assert_eq!(
                curl_mime_encoder(p, c"uuencode".as_ptr()),
                CURLE_BAD_FUNCTION_ARGUMENT
            );
            assert_eq!(
                curl_mime_filedata(p, c"/nonexistent/file".as_ptr()),
                CURLE_READ_ERROR
            );
            let dir = std::env::temp_dir().join("curl-mime-filedata");
            std::fs::write(&dir, b"abc").unwrap();
            let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(curl_mime_filedata(p, path.as_ptr()), CURLE_OK);
            let part = &*p.cast::<super::ShimPart>();
            assert_eq!(part.filename.as_deref(), Some(&b"curl-mime-filedata"[..]));
            std::fs::remove_file(&dir).unwrap();
            curl_mime_free(m);
        }
    }

    /// A tree of one part read by `read` from `arg`, `size` bytes long or
    /// -1 for unknown.
    fn read_by(
        read: ffi::curl_read_callback,
        size: ffi::curl_off_t,
        arg: *mut c_void,
    ) -> *mut curl_mime {
        // SAFETY: a new tree and part; the function takes `arg`.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            assert_eq!(curl_mime_data_cb(p, size, read, None, None, arg), CURLE_OK);
            m
        }
    }

    /// The bytes `whole` read for the first part of `m`, or its code.
    fn whole_of(m: *mut curl_mime) -> Result<Vec<u8>, ffi::CURLcode> {
        // SAFETY: a live tree.
        let mime = super::whole(unsafe { &*m.cast::<ShimMime>() })?;
        let Content::Bytes(b) = &mime.parts()[0].content else {
            panic!("read whole");
        };
        Ok(b.to_vec())
    }

    /// `curl_formget`'s tree has a part a function reads read whole at
    /// once: as long as its size says, else to the function's end; a
    /// function that aborts, or says it gave more than asked, fails it
    /// with C's codes.
    #[test]
    fn whole_reads_a_function_s_part_as_c_does() {
        /// Up to two bytes at a time of `abcdef`, from where `arg` says.
        unsafe extern "C" fn give(buf: *mut c_char, _: usize, n: usize, arg: *mut c_void) -> usize {
            // SAFETY: the test's position.
            let at = unsafe { &*arg.cast::<Cell<usize>>() };
            let src = &b"abcdef"[at.get()..];
            let n = n.min(src.len()).min(2);
            // SAFETY: `buf` has room for `n` bytes, `n` at most what was
            // asked for.
            unsafe { ptr::copy_nonoverlapping(src.as_ptr(), buf.cast::<u8>(), n) };
            at.set(at.get() + n);
            n
        }
        unsafe extern "C" fn abort(_: *mut c_char, _: usize, _: usize, _: *mut c_void) -> usize {
            ffi::CURL_READFUNC_ABORT as usize
        }
        unsafe extern "C" fn too_much(_: *mut c_char, _: usize, n: usize, _: *mut c_void) -> usize {
            n + 1
        }
        for (size, want) in [(-1, &b"abcdef"[..]), (3, b"abc"), (0, b"")] {
            let at = Cell::new(0usize);
            let m = read_by(Some(give), size, (&raw const at).cast_mut().cast());
            assert_eq!(whole_of(m).as_deref(), Ok(want), "size {size}");
            // SAFETY: the tree, not used again.
            unsafe { curl_mime_free(m) };
        }
        for (read, size, code) in [
            (
                abort as unsafe extern "C" fn(_, _, _, _) -> _,
                -1,
                ffi::CURLE_ABORTED_BY_CALLBACK,
            ),
            (too_much, -1, CURLE_READ_ERROR),
            (too_much, 5, CURLE_READ_ERROR),
        ] {
            let m = read_by(Some(read), size, ptr::null_mut());
            assert_eq!(whole_of(m), Err(code), "size {size}");
            // SAFETY: as above.
            unsafe { curl_mime_free(m) };
        }
    }

    /// A tree of `levels` trees, each the subparts of the one part of the
    /// one above it, the last empty; made from the bottom up.
    fn nested(levels: usize) -> *mut curl_mime {
        // SAFETY: new trees and parts, each attached once.
        unsafe {
            let mut below = curl_mime_init(ptr::null_mut());
            for _ in 1..levels {
                let m = curl_mime_init(ptr::null_mut());
                assert_eq!(curl_mime_subparts(curl_mime_addpart(m), below), CURLE_OK);
                below = m;
            }
            below
        }
    }

    /// A handle posting a tree nested far deeper than a copy is made of
    /// is refused by `curl_easy_duphandle`, the tree looked at no deeper
    /// than the limit, and the tree is freed, neither recursing through
    /// it (`mime_is_too_deep`, the CVE-2026-92391 class): on a stack a
    /// walk per level would overflow, at 20 bytes a level. The libraries'
    /// thread-local data comes out of it too, 1.4 MB of it wolfSSL's.
    #[test]
    #[cfg_attr(miri, ignore = "a hundred thousand trees")]
    fn a_tree_too_deep_to_walk_is_not_copied_and_is_freed() {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(|| {
                let c = curl_easy_init();
                let deep = nested(100_000);
                // SAFETY: a live handle and tree, each freed once.
                unsafe {
                    assert_eq!(post(c, deep), CURLE_OK);
                    assert!(curl_easy_duphandle(c).is_null(), "too deep to copy");
                    curl_easy_cleanup(c);
                    curl_mime_free(deep);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    /// A tree as deep as the core sends is made whole: 40 trees, the
    /// last empty, have no part more than 40 below the handle's. One 42
    /// deep is refused as too large, and so is one too deep to walk.
    #[test]
    fn whole_refuses_a_tree_deeper_than_the_core_sends() {
        let deepest = nested(40);
        // SAFETY: a live tree.
        let mime = super::whole(unsafe { &*deepest.cast::<ShimMime>() }).expect("made");
        assert_eq!(mime.depth(), 40);
        // SAFETY: the tree, not used again.
        unsafe { curl_mime_free(deepest) };
        for levels in [42, 100_000] {
            let deep = nested(levels);
            // SAFETY: a live tree.
            let made = super::whole(unsafe { &*deep.cast::<ShimMime>() });
            assert_eq!(made.err(), Some(ffi::CURLE_TOO_LARGE), "{levels} levels");
            // SAFETY: as above.
            unsafe { curl_mime_free(deep) };
        }
    }

    /// A copy of a handle copies its parts' header lines, a list of its
    /// own in the same order, and sends them.
    #[test]
    fn a_copied_handle_copies_the_header_lines() {
        let c = curl_easy_init();
        // SAFETY: live trees, parts, lists and handles throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            let mut list = crate::strings::curl_slist_append(ptr::null_mut(), c"X-A: 1".as_ptr());
            list = crate::strings::curl_slist_append(list, c"X-B: 2".as_ptr());
            assert_eq!(super::curl_mime_headers(p, list, 0), CURLE_OK);
            assert_eq!(post(c, m), CURLE_OK);
            let d = curl_easy_duphandle(c);
            assert!(!d.is_null());
            curl_mime_free(m);
            crate::strings::curl_slist_free_all(list);
            let copy = posted(d).expect("the copy's own");
            assert_eq!(copy.parts()[0].headers, [&b"X-A: 1"[..], b"X-B: 2"]);
            curl_easy_cleanup(d);
            curl_easy_cleanup(c);
        }
    }

    /// A part copies the header lines it is given: the list may be freed
    /// at once, a line appended after is not taken, and a list given to
    /// the part is freed when its lines are taken (`curl_mime_headers`).
    #[test]
    fn a_part_copies_its_header_lines() {
        let c = curl_easy_init();
        // SAFETY: live trees, parts, lists and handles throughout.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            let list = crate::strings::curl_slist_append(ptr::null_mut(), c"X-A: 1".as_ptr());
            assert_eq!(super::curl_mime_headers(p, list, 0), CURLE_OK);
            crate::strings::curl_slist_append(list, c"X-B: 2".as_ptr());
            crate::strings::curl_slist_free_all(list);
            let q = curl_mime_addpart(m);
            let given = crate::strings::curl_slist_append(ptr::null_mut(), c"X-C: 3".as_ptr());
            assert_eq!(super::curl_mime_headers(q, given, 1), CURLE_OK);
            assert_eq!(post(c, m), CURLE_OK);
            let sent = posted(c).expect("the handle's");
            assert_eq!(sent.parts()[0].headers, [&b"X-A: 1"[..]]);
            assert_eq!(sent.parts()[1].headers, [&b"X-C: 3"[..]]);
            curl_easy_cleanup(c);
            curl_mime_free(m);
        }
        // A list given to the part is freed as its lines are taken, and
        // only then: a copy that fails leaves it the caller's.
        use crate::formdata::tests::{HELD, counting};
        counting();
        let held = || HELD.with(core::cell::Cell::get);
        // SAFETY: a tree, its part and a list, made and freed here.
        unsafe {
            let m = curl_mime_init(ptr::null_mut());
            let p = curl_mime_addpart(m);
            let given = crate::strings::curl_slist_append(ptr::null_mut(), c"X-C: 3".as_ptr());
            let before = held();
            #[cfg(feature = "debug-hooks")]
            {
                let (refused, any) = curl_alloc::track::fail_once_after_here(0, || {
                    super::curl_mime_headers(p, given, 1)
                });
                assert!(any, "the copy allocates");
                assert_eq!(refused, ffi::CURLE_OUT_OF_MEMORY);
                assert_eq!(held(), before, "the list is still the caller's");
            }
            assert_eq!(super::curl_mime_headers(p, given, 1), CURLE_OK);
            assert_eq!(held(), before - 2, "the list's node and string are freed");
            curl_mime_free(m);
        }
    }
}
