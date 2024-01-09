#![allow(
    clippy::useless_conversion,
    clippy::unnecessary_cast,
    clippy::needless_update
)]

use crate::buffer_io::{InternallyTypedWriter, TypeableWriter, Writer};
use crate::filesystem::{self, SerializableFileSystem};
use crate::fs_cache_req_handler::FsCacheReqHandler;
use crate::fuse::*;
use crate::server::{reply_error, reply_ok, FileSystemInlineReply, RequestContext};
use crate::{Error, Result};
use std::convert::TryInto;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::fs::File;
use std::io::{self, Write};
use std::mem::size_of;
use std::os::fd::{FromRawFd, IntoRawFd};
use std::{ptr, slice};
use vm_memory::ByteValued;

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
struct FuseConnInfo {
    proto_major: c_uint,
    proto_minor: c_uint,
    max_write: c_uint,
    max_read: c_uint,
    max_readahead: c_uint,
    capable: c_uint,
    want: c_uint,
    max_background: c_uint,
    congestion_threshold: c_uint,
    time_gran: c_uint,
    reserved: [c_uint; 22],
}

#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct FuseFileInfo {
    flags: c_int,
    settings: u32,
    padding2: u32,
    fh: u64,
    lock_owner: u64,
    poll_events: u32,
}

#[repr(C)]
struct FuseBuf {
    size: libc::size_t,
    flags: c_int,
    mem: *mut c_void,
    fd: c_int,
    pos: libc::off_t,
}

#[repr(C)]
pub struct FuseBufvec {
    count: libc::size_t,
    idx: libc::size_t,
    off: libc::size_t,
    buf: [FuseBuf; 1],
}

#[repr(C)]
struct FuseForgetData {
    ino: FuseIno,
    nlookup: u64,
}

#[repr(C)]
pub struct FuseReq(*const c_void); // actually FuseReqS pointer

#[repr(C)]
pub struct FuseCtx {
    uid: libc::uid_t,
    gid: libc::gid_t,
    pid: libc::pid_t,
    umask: libc::mode_t,
}

type LibfuseRequestContext<'a, 'b> = RequestContext<InternallyTypedWriter<'a, 'b>>;

pub struct FuseReqS<'a, 'b> {
    req_ctx: LibfuseRequestContext<'a, 'b>,
    userdata: *mut c_void,
    fuse_ctx: FuseCtx,
}

type FuseIno = u64;
type FusePollhandle = c_void;

impl FuseReq {
    fn with_req<'a, R, W: TypeableWriter<'a>, F: FnOnce(FuseReq) -> R>(
        req_ctx: &mut RequestContext<W>,
        userdata: *mut c_void,
        f: F,
    ) -> R {
        let fuse_ctx = FuseCtx {
            uid: req_ctx.ctx.uid as libc::uid_t,
            gid: req_ctx.ctx.gid as libc::gid_t,
            pid: req_ctx.ctx.pid as libc::pid_t,
            umask: 0,
        };
        let req_s = FuseReqS {
            req_ctx: req_ctx.internally_typed(),
            userdata,
            fuse_ctx,
        };
        f(FuseReq(&req_s as *const FuseReqS as *const c_void))
    }

    fn run_op_with_req<'a, T, W: TypeableWriter<'a>, F: FnOnce(&T, FuseReq)>(
        req_ctx: &mut RequestContext<W>,
        userdata: *mut c_void,
        op: &Option<T>,
        f: F,
    ) -> Result<usize> {
        if let Some(op) = op.as_ref() {
            let fuse_ctx = FuseCtx {
                uid: req_ctx.ctx.uid as libc::uid_t,
                gid: req_ctx.ctx.gid as libc::gid_t,
                pid: req_ctx.ctx.pid as libc::pid_t,
                umask: 0,
            };
            let req_s = FuseReqS {
                req_ctx: req_ctx.internally_typed(),
                userdata,
                fuse_ctx,
            };
            f(op, FuseReq(&req_s as *const FuseReqS as *const c_void));
            Ok(req_ctx.w.bytes_written())
        } else {
            reply_enosys(req_ctx)
        }
    }

    fn run_op_with_req_and_umask<'a, T, W: TypeableWriter<'a>, F: FnOnce(&T, FuseReq)>(
        req_ctx: &mut RequestContext<W>,
        userdata: *mut c_void,
        umask: u32,
        op: &Option<T>,
        f: F,
    ) -> Result<usize> {
        if let Some(op) = op.as_ref() {
            let fuse_ctx = FuseCtx {
                uid: req_ctx.ctx.uid as libc::uid_t,
                gid: req_ctx.ctx.gid as libc::gid_t,
                pid: req_ctx.ctx.pid as libc::pid_t,
                umask,
            };
            let req_s = FuseReqS {
                req_ctx: req_ctx.internally_typed(),
                userdata,
                fuse_ctx,
            };
            f(op, FuseReq(&req_s as *const FuseReqS as *const c_void));
            Ok(req_ctx.w.bytes_written())
        } else {
            reply_enosys(req_ctx)
        }
    }

    /// Safety: `self` must be a valid pointer to a `FuseReqS`.  The lifetimes `'a` and `'b` cannot
    /// be guaranteed; the caller is responsible for ensuring that they are still valid.
    unsafe fn req_ctx<'a, 'b>(&mut self) -> &mut LibfuseRequestContext<'a, 'b> {
        let req_s = unsafe { &mut *(self.0 as *mut FuseReqS) };
        &mut req_s.req_ctx
    }

    /// Safety: `self` must be a valid pointer to a `FuseReqS`.
    unsafe fn userdata(&self) -> *mut c_void {
        let req_s = unsafe { &*(self.0 as *const FuseReqS) };
        req_s.userdata
    }

    /// Safety: `self` must be a valid pointer to a `FuseReqS`.
    unsafe fn fuse_ctx(&self) -> *const FuseCtx {
        let req_s = unsafe { &*(self.0 as *const FuseReqS) };
        &req_s.fuse_ctx as *const FuseCtx
    }
}

#[repr(C)]
struct FuseLowlevelOps {
    init: Option<extern "C" fn(*mut c_void, *mut FuseConnInfo)>,
    destroy: Option<extern "C" fn(*mut c_void)>,
    lookup: Option<extern "C" fn(FuseReq, FuseIno, *mut c_char)>,
    forget: Option<extern "C" fn(FuseReq, FuseIno, u64)>,
    getattr: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    setattr: Option<extern "C" fn(FuseReq, FuseIno, *mut libc::stat, c_int, *mut FuseFileInfo)>,
    readlink: Option<extern "C" fn(FuseReq, FuseIno)>,
    mknod: Option<extern "C" fn(FuseReq, FuseIno, *const c_char, libc::mode_t, libc::dev_t)>,
    mkdir: Option<extern "C" fn(FuseReq, FuseIno, *const c_char, libc::mode_t)>,
    unlink: Option<extern "C" fn(FuseReq, FuseIno, *const c_char)>,
    rmdir: Option<extern "C" fn(FuseReq, FuseIno, *const c_char)>,
    symlink: Option<extern "C" fn(FuseReq, *const c_char, FuseIno, *const c_char)>,
    rename: Option<extern "C" fn(FuseReq, FuseIno, *const c_char, FuseIno, *const c_char, c_uint)>,
    link: Option<extern "C" fn(FuseReq, FuseIno, FuseIno, *const c_char)>,
    open: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    read: Option<extern "C" fn(FuseReq, FuseIno, libc::size_t, libc::off_t, *mut FuseFileInfo)>,
    write: Option<
        extern "C" fn(
            FuseReq,
            FuseIno,
            *const c_char,
            libc::size_t,
            libc::off_t,
            *mut FuseFileInfo,
        ),
    >,
    flush: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    release: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    fsync: Option<extern "C" fn(FuseReq, FuseIno, c_int, *mut FuseFileInfo)>,
    opendir: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    readdir: Option<extern "C" fn(FuseReq, FuseIno, libc::size_t, libc::off_t, *mut FuseFileInfo)>,
    releasedir: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo)>,
    fsyncdir: Option<extern "C" fn(FuseReq, FuseIno, c_int, *mut FuseFileInfo)>,
    statfs: Option<extern "C" fn(FuseReq, FuseIno)>,
    setxattr:
        Option<extern "C" fn(FuseReq, FuseIno, *const c_char, *const c_char, libc::size_t, c_int)>,
    getxattr: Option<extern "C" fn(FuseReq, FuseIno, *const c_char, libc::size_t)>,
    listxattr: Option<extern "C" fn(FuseReq, FuseIno, libc::size_t)>,
    removexattr: Option<extern "C" fn(FuseReq, FuseIno, *const c_char)>,
    access: Option<extern "C" fn(FuseReq, FuseIno, c_int)>,
    create: Option<extern "C" fn(FuseReq, FuseIno, *const c_char, libc::mode_t, *mut FuseFileInfo)>,
    getlk: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo, *mut libc::flock)>,
    setlk: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo, *mut libc::flock, c_int)>,
    bmap: Option<extern "C" fn(FuseReq, FuseIno, libc::size_t, u64)>,

    // FIXME: Different before version 35
    ioctl: Option<
        extern "C" fn(
            FuseReq,
            FuseIno,
            c_uint,
            *mut c_void,
            *mut FuseFileInfo,
            c_uint,
            *const c_void,
            libc::size_t,
            libc::size_t,
        ),
    >,

    poll: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo, *mut FusePollhandle)>,
    write_buf:
        Option<extern "C" fn(FuseReq, FuseIno, *mut FuseBufvec, libc::off_t, *mut FuseFileInfo)>,
    retrieve_reply:
        Option<extern "C" fn(FuseReq, *mut c_void, FuseIno, libc::off_t, *mut FuseBufvec)>,
    forget_multi: Option<extern "C" fn(FuseReq, libc::size_t, *mut FuseForgetData)>,
    flock: Option<extern "C" fn(FuseReq, FuseIno, *mut FuseFileInfo, c_int)>,
    fallocate:
        Option<extern "C" fn(FuseReq, FuseIno, c_int, libc::off_t, libc::off_t, *mut FuseFileInfo)>,
    readdirplus:
        Option<extern "C" fn(FuseReq, FuseIno, libc::size_t, libc::off_t, *mut FuseFileInfo)>,
    copy_file_range: Option<
        extern "C" fn(
            FuseReq,
            FuseIno,
            libc::off_t,
            *mut FuseFileInfo,
            FuseIno,
            libc::off_t,
            *mut FuseFileInfo,
            libc::size_t,
            c_int,
        ),
    >,
    lseek: Option<extern "C" fn(FuseReq, FuseIno, libc::off_t, c_int, *mut FuseFileInfo)>,
}

pub struct FuseLowlevelFs {
    ops: &'static FuseLowlevelOps,
    userdata: *mut c_void,
    deinit: Option<Box<dyn FnOnce()>>,
}

// FIXME: This is not safe, we do not know whether the userdata is thread-safe and/or cannot
// statically verify that we will only use a single thread to access it
unsafe impl Send for FuseLowlevelFs {}
unsafe impl Sync for FuseLowlevelFs {}

impl FuseLowlevelFs {
    fn new(
        ops: &'static FuseLowlevelOps,
        userdata: *mut c_void,
        deinit: Option<Box<dyn FnOnce()>>,
    ) -> Self {
        FuseLowlevelFs {
            ops,
            userdata,
            deinit,
        }
    }
}

impl Drop for FuseLowlevelFs {
    fn drop(&mut self) {
        if let Some(deinit) = self.deinit.take() {
            deinit();
        }
    }
}

fn reply_enosys<'a, W: TypeableWriter<'a>>(req: &mut RequestContext<W>) -> Result<usize> {
    reply_error(io::Error::from_raw_os_error(libc::ENOSYS), req)
}

#[no_mangle]
pub extern "C" fn fuse_req_userdata(req: FuseReq) -> *mut c_void {
    // Caller guarantees `req` is valid
    unsafe { req.userdata() }
}

#[no_mangle]
pub extern "C" fn fuse_req_ctx(req: FuseReq) -> *const FuseCtx {
    // Caller guarantees `req` is valid
    unsafe { req.fuse_ctx() }
}

#[no_mangle]
pub extern "C" fn fuse_reply_none(_req: FuseReq) -> c_int {
    0
}

#[no_mangle]
pub extern "C" fn fuse_reply_err(mut req: FuseReq, err: c_int) -> c_int {
    // Caller guarantees `req` is valid.
    // Lifetimes are fine if called within the context of one of the `FuseReq::*with_req*()`
    // functions.  As long as the FUSE server’s callbacks don’t store `FuseReq` anywhere, that is
    // true.
    let ctx = unsafe { req.req_ctx() };
    match reply_error(io::Error::from_raw_os_error(err), ctx) {
        Ok(_) => 0,
        Err(err) => -err.raw_os_error() as c_int,
    }
}

fn reply_ok_wrapper<T: ByteValued>(out: Option<T>, data: Option<&[u8]>, mut req: FuseReq) -> c_int {
    // Caller guarantees `req` is valid.
    // Lifetimes are fine if called within the context of one of the `FuseReq::*with_req*()`
    // functions.  As long as the FUSE server’s callbacks don’t store `FuseReq` anywhere, that is
    // true.
    let ctx = unsafe { req.req_ctx() };
    match reply_ok::<T, InternallyTypedWriter>(out, data, ctx) {
        Ok(_) => 0,
        Err(err) => -err.raw_os_error() as c_int,
    }
}

fn reply_obj<T: ByteValued>(out: T, data: Option<&[u8]>, req: FuseReq) -> c_int {
    reply_ok_wrapper(Some(out), data, req)
}

fn reply_no_obj(data: Option<&[u8]>, req: FuseReq) -> c_int {
    // Type does not matter, just needs to be ByteValued (which `()` is not)
    reply_ok_wrapper::<i8>(None, data, req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_ok(req: FuseReq) -> c_int {
    reply_no_obj(None, req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_open(req: FuseReq, fi: *mut FuseFileInfo) -> c_int {
    let fi = unsafe { &*fi };
    let out = OpenOut {
        fh: fi.fh,
        open_flags: fi.flags.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(out, None, req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_create(
    req: FuseReq,
    e: *const FuseEntryParam,
    fi: *const FuseFileInfo,
) -> c_int {
    let e = unsafe { &*e };
    let fi = unsafe { &*fi };
    let entry_out = EntryOut {
        nodeid: e.ino,
        generation: e.generation,
        entry_valid: e.entry_timeout as u64,
        attr_valid: e.attr_timeout as u64,
        entry_valid_nsec: (e.entry_timeout.fract() * 1000000000.0) as u32,
        attr_valid_nsec: (e.attr_timeout.fract() * 1000000000.0) as u32,
        attr: (&e.attr).into(),
    };
    let open_out = OpenOut {
        fh: fi.fh,
        open_flags: fi.flags.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(entry_out, Some(open_out.as_slice()), req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_attr(
    req: FuseReq,
    attr: *const libc::stat,
    attr_timeout: f64,
) -> c_int {
    let attr = unsafe { &*attr };
    let out = AttrOut {
        attr_valid: attr_timeout as u64,
        attr_valid_nsec: (attr_timeout.fract() * 1000000000.0) as u32,
        dummy: 0,
        attr: attr.into(),
    };

    reply_obj(out, None, req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_readlink(req: FuseReq, linkname: *const c_char) -> c_int {
    let linkname = unsafe { CStr::from_ptr(linkname) };
    reply_no_obj(Some(linkname.to_bytes()), req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_write(req: FuseReq, count: libc::size_t) -> c_int {
    let out = WriteOut {
        size: count.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(out, None, req)
}

fn fuse_write_buf<W: Writer>(w: &mut W, buf: &FuseBuf, offset: libc::size_t) -> io::Result<usize> {
    if buf.flags & (1 << 1) != 0 {
        // fd
        let pos = if buf.flags & (1 << 2) != 0 {
            buf.pos as u64 + offset as u64
        } else {
            0
        };
        let file = unsafe { File::from_raw_fd(buf.fd) };
        let res = w.write_from_at(&file, buf.size - offset as usize, pos);
        let _ = file.into_raw_fd();
        res
    } else {
        // mem
        let slice = unsafe { slice::from_raw_parts(buf.mem as *const u8, buf.size) };
        w.write_all(&slice[(offset as usize)..])
            .map(|()| buf.size as usize - offset as usize)
    }
}

fn fuse_write_bufv<W: Writer>(mut w: W, bufv: &FuseBufvec) -> io::Result<usize> {
    let bufs = unsafe { slice::from_raw_parts(&bufv.buf[0] as *const FuseBuf, bufv.count) };

    let mut total_size: usize = 0;

    let mut buf_iter = bufs.iter().skip(bufv.idx);
    if bufv.off > 0 {
        let buf = buf_iter.next().unwrap();
        let bw = fuse_write_buf(&mut w, buf, bufv.off)?;
        debug_assert!(bw == (buf.size - bufv.off) as usize);
        total_size += bw;
    }

    for buf in buf_iter {
        let bw = fuse_write_buf(&mut w, buf, 0)?;
        debug_assert!(bw == buf.size as usize);
        total_size += bw;
    }

    Ok(total_size)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_data(
    mut req: FuseReq,
    bufv: *mut FuseBufvec,
    _flags: c_int,
) -> c_int {
    let req = req.req_ctx();
    let bufv = unsafe { &*bufv };

    // Split the writer into 2 pieces: one for the `OutHeader` and the rest for the data.
    // FIXME: Not sure whether that may break the whole bytes_written thing
    let data_writer = req.w.split_at(size_of::<OutHeader>()).unwrap();

    match fuse_write_bufv(data_writer, bufv) {
        Ok(bw) => {
            let out = OutHeader {
                len: (size_of::<OutHeader>() + bw) as u32,
                error: 0,
                unique: req.unique,
            };

            debug!("Replying OK, header: {:?}", out);
            match req.w.write_all(out.as_slice()) {
                Ok(_) => 0,
                Err(err) => -err.raw_os_error().unwrap_or(libc::EIO) as c_int,
            }
        }

        Err(err) => match reply_error(err, req) {
            Ok(_) => 0,
            Err(err) => -err.raw_os_error() as c_int,
        },
    }
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_statfs(req: FuseReq, stbuf: *const libc::statvfs) -> c_int {
    let st = unsafe { &*stbuf };
    let out = StatfsOut {
        st: Kstatfs {
            blocks: st.f_blocks.try_into().unwrap(),
            bfree: st.f_bfree.try_into().unwrap(),
            bavail: st.f_bavail.try_into().unwrap(),
            files: st.f_files.try_into().unwrap(),
            ffree: st.f_ffree.try_into().unwrap(),
            bsize: st.f_bsize.try_into().unwrap(),
            namelen: st.f_namemax.try_into().unwrap(),
            frsize: st.f_frsize.try_into().unwrap(),
            ..Default::default()
        },
    };

    reply_obj(out, None, req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_xattr(req: FuseReq, count: libc::size_t) -> c_int {
    let out = GetxattrOut {
        size: count.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(out, None, req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_lock(req: FuseReq, lock: *const libc::flock) -> c_int {
    let lock = unsafe { &*lock };
    let mut out = LkOut {
        lk: FileLock {
            pid: lock.l_pid.try_into().unwrap(),
            ..Default::default()
        },
    };

    if lock.l_type != libc::F_UNLCK.try_into().unwrap() {
        out.lk.start = lock.l_start.try_into().unwrap();
        if lock.l_len == 0 {
            out.lk.end = i64::MAX as u64;
        } else {
            out.lk.end = (lock.l_start + lock.l_len - 1).try_into().unwrap();
        }
    }

    reply_obj(out, None, req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_bmap(req: FuseReq, idx: u64) -> c_int {
    let out = BmapOut {
        block: idx.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(out, None, req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_lseek(req: FuseReq, off: libc::off_t) -> c_int {
    let out = LseekOut {
        offset: off.try_into().unwrap(),
        ..Default::default()
    };

    reply_obj(out, None, req)
}

#[no_mangle]
pub extern "C" fn fuse_reply_ioctl(
    _req: FuseReq,
    _result: c_int,
    _buf: *const c_void,
    _size: libc::size_t,
) -> c_int {
    todo!("ioctl not supported")
}

#[no_mangle]
pub extern "C" fn fuse_reply_poll(_req: FuseReq, _revents: c_uint) -> c_int {
    todo!("poll not supported")
}

#[repr(C)]
pub struct FuseEntryParam {
    ino: FuseIno,
    generation: u64,
    attr: libc::stat,
    attr_timeout: f64,
    entry_timeout: f64,
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_reply_entry(mut req: FuseReq, e: *const FuseEntryParam) -> c_int {
    let e = unsafe { &*e };
    let out = EntryOut {
        nodeid: e.ino,
        generation: e.generation,
        entry_valid: e.entry_timeout as u64,
        attr_valid: e.attr_timeout as u64,
        entry_valid_nsec: (e.entry_timeout.fract() * 1000000000.0) as u32,
        attr_valid_nsec: (e.attr_timeout.fract() * 1000000000.0) as u32,
        attr: (&e.attr).into(),
    };

    match reply_ok(Some(out), None, req.req_ctx()) {
        Ok(_) => 0,
        Err(err) => -err.raw_os_error() as c_int,
    }
}

#[no_mangle]
pub extern "C" fn fuse_reply_buf(req: FuseReq, buf: *const c_char, size: libc::size_t) -> c_int {
    let data =
        (size > 0).then(|| unsafe { slice::from_raw_parts(buf as *const u8, size as usize) });
    reply_no_obj(data, req)
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_add_direntry(
    _req: FuseReq,
    buf: *mut c_char,
    bufsize: libc::size_t,
    name: *const c_char,
    stbuf: *const libc::stat,
    off: libc::off_t,
) -> libc::size_t {
    let name = unsafe { CStr::from_ptr(name) };
    let name_bytes = name.to_bytes();
    let entlen = size_of::<Dirent>() + name_bytes.len();
    let entlen_padded = entlen.next_multiple_of(size_of::<u64>());

    if buf.is_null() || entlen_padded > bufsize as usize {
        return entlen_padded as libc::size_t;
    }

    let dirent = unsafe { &mut *(buf as *mut Dirent) };
    let stbuf = unsafe { &*stbuf };
    dirent.ino = stbuf.st_ino;
    dirent.off = off.try_into().unwrap();
    dirent.namelen = name_bytes.len().try_into().unwrap();
    dirent.type_ = ((stbuf.st_mode & libc::S_IFMT) >> 12).try_into().unwrap();

    unsafe { slice::from_raw_parts_mut(buf.add(size_of::<Dirent>()) as *mut u8, name_bytes.len()) }
        .copy_from_slice(name_bytes);

    unsafe {
        slice::from_raw_parts_mut(
            buf.add(size_of::<Dirent>() + name_bytes.len()) as *mut u8,
            entlen_padded - entlen,
        )
    }
    .fill(0);

    entlen_padded as libc::size_t
}

/// # Safety
/// Very unsafe
#[no_mangle]
pub unsafe extern "C" fn fuse_add_direntry_plus(
    _req: FuseReq,
    buf: *mut c_char,
    bufsize: libc::size_t,
    name: *const c_char,
    e: *const FuseEntryParam,
    off: libc::off_t,
) -> libc::size_t {
    let name = unsafe { CStr::from_ptr(name) };
    let name_bytes = name.to_bytes();
    let entlen = size_of::<Direntplus>() + name_bytes.len();
    let entlen_padded = entlen.next_multiple_of(size_of::<u64>());

    if buf.is_null() || entlen_padded > bufsize as usize {
        return entlen_padded as libc::size_t;
    }

    let e = unsafe { &*e };
    let dp = unsafe { &mut *(buf as *mut Direntplus) };
    *dp = Direntplus {
        entry_out: EntryOut {
            nodeid: e.ino,
            generation: e.generation,
            entry_valid: e.entry_timeout as u64,
            attr_valid: e.attr_timeout as u64,
            entry_valid_nsec: (e.entry_timeout.fract() * 1000000000.0) as u32,
            attr_valid_nsec: (e.attr_timeout.fract() * 1000000000.0) as u32,
            attr: (&e.attr).into(),
        },
        dirent: Dirent {
            ino: e.attr.st_ino,
            off: off.try_into().unwrap(),
            namelen: name_bytes.len().try_into().unwrap(),
            type_: ((e.attr.st_mode & libc::S_IFMT) >> 12).try_into().unwrap(),
        },
    };

    unsafe {
        slice::from_raw_parts_mut(
            buf.add(size_of::<Direntplus>()) as *mut u8,
            name_bytes.len(),
        )
    }
    .copy_from_slice(name_bytes);

    unsafe {
        slice::from_raw_parts_mut(
            buf.add(size_of::<Direntplus>() + name_bytes.len()) as *mut u8,
            entlen_padded - entlen,
        )
    }
    .fill(0);

    entlen_padded as libc::size_t
}

impl FileSystemInlineReply for FuseLowlevelFs {
    type Inode = FuseIno;
    type Handle = u64;

    fn init<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        compat: InitInCompat,
        _ext: InitInExt,
    ) -> Result<(Option<FsOptions>, usize)> {
        let mut conn_info = FuseConnInfo {
            proto_major: compat.major.try_into().unwrap(),
            proto_minor: compat.minor.try_into().unwrap(),
            max_readahead: compat.max_readahead.try_into().unwrap(),
            capable: compat.flags.try_into().unwrap(), // FIXME: Is this right?
            ..Default::default()
        };

        if let Some(init) = self.ops.init {
            (init)(self.userdata, &mut conn_info as *mut FuseConnInfo);
        }

        let mut default_flags = FsOptions::ASYNC_READ
            | FsOptions::PARALLEL_DIROPS
            | FsOptions::AUTO_INVAL_DATA
            | FsOptions::HANDLE_KILLPRIV
            | FsOptions::ASYNC_DIO
            | FsOptions::HAS_IOCTL_DIR
            | FsOptions::ATOMIC_O_TRUNC
            | FsOptions::SPLICE_READ;
        if self.ops.getlk.is_some() && self.ops.setlk.is_some() {
            default_flags |= FsOptions::POSIX_LOCKS;
        }
        if self.ops.flock.is_some() {
            default_flags |= FsOptions::FLOCK_LOCKS;
        }
        if self.ops.readdirplus.is_some() {
            default_flags |= FsOptions::DO_READDIRPLUS;
            if self.ops.readdir.is_some() {
                default_flags |= FsOptions::READDIRPLUS_AUTO;
            }
        }

        let enabled = (conn_info.want | default_flags.bits() as u32) & conn_info.capable;

        let out = InitOut {
            major: conn_info.proto_major.try_into().unwrap(),
            minor: conn_info.proto_minor.try_into().unwrap(),
            max_readahead: conn_info.max_readahead.try_into().unwrap(),
            flags: enabled.try_into().unwrap(),
            max_background: conn_info.max_background.try_into().unwrap(),
            congestion_threshold: conn_info.congestion_threshold.try_into().unwrap(),
            max_write: conn_info.max_write.try_into().unwrap(),
            time_gran: conn_info.time_gran.try_into().unwrap(),
            ..Default::default()
        };

        let enabled = FsOptions::from_bits_truncate(enabled.into());
        reply_ok(Some(out), None, req).map(|bw| (Some(enabled), bw))
    }

    fn destroy(&self) {
        if let Some(destroy) = self.ops.destroy {
            (destroy)(self.userdata);
        }
    }

    fn lookup<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.lookup, |lookup, fr| {
            (lookup)(fr, parent, name.as_ptr() as *mut c_char);
        })
    }

    fn forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        count: u64,
    ) -> Result<usize> {
        if let Some(forget) = self.ops.forget {
            FuseReq::with_req(req, self.userdata, |fr| {
                (forget)(fr, inode, count);
            });
        }
        Ok(req.w.bytes_written())
    }

    fn batch_forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        requests: Vec<(Self::Inode, u64)>,
    ) -> Result<usize> {
        let mut bw = 0;
        for request in requests {
            bw += self.forget(req, request.0, request.1)?;
        }
        Ok(bw)
    }

    fn getattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Option<Self::Handle>,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.getattr, |getattr, fr| {
            if let Some(handle) = handle {
                let mut fi = FuseFileInfo {
                    fh: handle,
                    ..Default::default()
                };
                (getattr)(fr, inode, &mut fi as *mut FuseFileInfo);
            } else {
                (getattr)(fr, inode, ptr::null_mut());
            }
        })
    }

    fn setattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        attr: libc::stat64,
        handle: Option<Self::Handle>,
        valid: SetattrValid,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.setattr, |setattr, fr| {
            let mut statbuf = [0u8; size_of::<libc::stat>()];
            let stat = unsafe { std::mem::transmute::<&mut _, &mut libc::stat>(&mut statbuf) };
            stat.st_dev = attr.st_dev;
            stat.st_ino = attr.st_ino;
            stat.st_mode = attr.st_mode;
            stat.st_nlink = attr.st_nlink;
            stat.st_uid = attr.st_uid;
            stat.st_gid = attr.st_gid;
            stat.st_rdev = attr.st_rdev;
            stat.st_size = attr.st_size;
            stat.st_blksize = attr.st_blksize.try_into().unwrap();
            stat.st_blocks = attr.st_blocks.try_into().unwrap();
            stat.st_atime = attr.st_atime;
            stat.st_atime_nsec = attr.st_atime_nsec;
            stat.st_mtime = attr.st_mtime;
            stat.st_mtime_nsec = attr.st_mtime_nsec;
            stat.st_ctime = attr.st_ctime;
            stat.st_ctime_nsec = attr.st_ctime_nsec;

            if let Some(handle) = handle {
                let mut fi = FuseFileInfo {
                    fh: handle,
                    ..Default::default()
                };
                (setattr)(
                    fr,
                    inode,
                    stat as *mut libc::stat,
                    valid.bits() as c_int,
                    &mut fi as *mut FuseFileInfo,
                );
            } else {
                (setattr)(
                    fr,
                    inode,
                    stat as *mut libc::stat,
                    valid.bits() as c_int,
                    ptr::null_mut(),
                );
            }
        })
    }

    fn readlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.readlink, |readlink, fr| {
            (readlink)(fr, inode);
        })
    }

    fn symlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        linkname: &CStr,
        parent: Self::Inode,
        name: &CStr,
        _extensions: filesystem::Extensions,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.symlink, |symlink, fr| {
            (symlink)(fr, linkname.as_ptr(), parent, name.as_ptr());
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn mknod<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        _extensions: filesystem::Extensions,
    ) -> Result<usize> {
        FuseReq::run_op_with_req_and_umask(
            req,
            self.userdata,
            umask,
            &self.ops.mknod,
            |mknod, fr| {
                (mknod)(
                    fr,
                    inode,
                    name.as_ptr(),
                    mode.try_into().unwrap(),
                    rdev.into(),
                );
            },
        )
    }

    fn mkdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        _extensions: filesystem::Extensions,
    ) -> Result<usize> {
        FuseReq::run_op_with_req_and_umask(
            req,
            self.userdata,
            umask,
            &self.ops.mkdir,
            |mkdir, fr| {
                (mkdir)(fr, parent, name.as_ptr(), mode.try_into().unwrap());
            },
        )
    }

    fn unlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.unlink, |unlink, fr| {
            (unlink)(fr, parent, name.as_ptr());
        })
    }

    fn rmdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.rmdir, |rmdir, fr| {
            (rmdir)(fr, parent, name.as_ptr());
        })
    }

    fn rename<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        olddir: Self::Inode,
        oldname: &CStr,
        newdir: Self::Inode,
        newname: &CStr,
        flags: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.rename, |rename, fr| {
            (rename)(
                fr,
                olddir,
                oldname.as_ptr(),
                newdir,
                newname.as_ptr(),
                flags.try_into().unwrap(),
            );
        })
    }

    fn link<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        newparent: Self::Inode,
        newname: &CStr,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.link, |link, fr| {
            (link)(fr, inode, newparent, newname.as_ptr());
        })
    }

    fn open<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        _kill_priv: bool,
        flags: u32,
    ) -> Result<usize> {
        let mut fi = FuseFileInfo {
            flags: flags.try_into().unwrap(),
            ..Default::default()
        };
        FuseReq::with_req(req, self.userdata, |fr| {
            if let Some(open) = self.ops.open {
                (open)(fr, inode, &mut fi as *mut FuseFileInfo);
            } else {
                unsafe { fuse_reply_open(fr, &mut fi as *mut FuseFileInfo) };
            }
        });
        Ok(req.w.bytes_written())
    }

    #[allow(clippy::too_many_arguments)]
    fn create<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        _kill_priv: bool,
        flags: u32,
        umask: u32,
        _extensions: filesystem::Extensions,
    ) -> Result<usize> {
        FuseReq::run_op_with_req_and_umask(
            req,
            self.userdata,
            umask,
            &self.ops.create,
            |create, fr| {
                let mut fi = FuseFileInfo {
                    flags: flags.try_into().unwrap(),
                    ..Default::default()
                };
                (create)(
                    fr,
                    parent,
                    name.as_ptr(),
                    mode.try_into().unwrap(),
                    &mut fi as *mut FuseFileInfo,
                );
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn read<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        flags: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.read, |read, fr| {
            let mut fi = FuseFileInfo {
                flags: flags.try_into().unwrap(),
                fh: handle,
                lock_owner: lock_owner.unwrap_or(0),
                ..Default::default()
            };
            (read)(
                fr,
                inode,
                size.try_into().unwrap(),
                offset.try_into().unwrap(),
                &mut fi as *mut FuseFileInfo,
            );
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn write<'a, R: io::Read + filesystem::ZeroCopyReader, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        mut r: R,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        _delayed_write: bool,
        _kill_priv: bool,
        flags: u32,
    ) -> Result<usize> {
        let mut buf = vec![0; size.try_into().unwrap()];
        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        FuseReq::run_op_with_req(req, self.userdata, &self.ops.write, |write, fr| {
            let mut fi = FuseFileInfo {
                flags: flags.try_into().unwrap(),
                fh: handle,
                lock_owner: lock_owner.unwrap_or(0),
                ..Default::default()
            };
            (write)(
                fr,
                inode,
                buf.as_ptr() as *const c_char,
                size.try_into().unwrap(),
                offset.try_into().unwrap(),
                &mut fi as *mut FuseFileInfo,
            );
        })
    }

    fn flush<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        lock_owner: u64,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.flush, |flush, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                lock_owner,
                ..Default::default()
            };
            (flush)(fr, inode, &mut fi as *mut FuseFileInfo);
        })
    }

    fn fsync<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.fsync, |fsync, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                ..Default::default()
            };
            (fsync)(fr, inode, datasync as c_int, &mut fi as *mut FuseFileInfo);
        })
    }

    fn fallocate<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.fallocate, |fallocate, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                ..Default::default()
            };
            (fallocate)(
                fr,
                inode,
                mode.try_into().unwrap(),
                offset.try_into().unwrap(),
                length.try_into().unwrap(),
                &mut fi as *mut FuseFileInfo,
            );
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn release<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
        handle: Self::Handle,
        flush: bool,
        flock_release: bool,
        lock_owner: Option<u64>,
    ) -> Result<usize> {
        FuseReq::with_req(req, self.userdata, |fr| {
            if let Some(release) = self.ops.release {
                let flush_flag = if flush { 1 << 4 } else { 0 };
                let release_flag = if flock_release { 1 << 6 } else { 0 };
                let mut fi = FuseFileInfo {
                    flags: flags.try_into().unwrap(),
                    fh: handle,
                    lock_owner: lock_owner.unwrap_or(0),
                    settings: flush_flag | release_flag,
                    ..Default::default()
                };
                (release)(fr, inode, &mut fi as *mut FuseFileInfo);
            } else {
                fuse_reply_ok(fr);
            }
        });
        Ok(req.w.bytes_written())
    }

    fn statfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.statfs, |statfs, fr| {
            (statfs)(fr, inode);
        })
    }

    fn setxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
        _extra_flags: SetxattrFlags,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.setxattr, |setxattr, fr| {
            (setxattr)(
                fr,
                inode,
                name.as_ptr(),
                value.as_ptr() as *const c_char,
                value.len(),
                flags.try_into().unwrap(),
            );
        })
    }

    fn getxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        size: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.getxattr, |getxattr, fr| {
            (getxattr)(fr, inode, name.as_ptr(), size.try_into().unwrap());
        })
    }

    fn listxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        size: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.listxattr, |listxattr, fr| {
            (listxattr)(fr, inode, size.try_into().unwrap());
        })
    }

    fn removexattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(
            req,
            self.userdata,
            &self.ops.removexattr,
            |removexattr, fr| {
                (removexattr)(fr, inode, name.as_ptr());
            },
        )
    }

    fn opendir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
    ) -> Result<usize> {
        let mut fi = FuseFileInfo {
            flags: flags.try_into().unwrap(),
            ..Default::default()
        };
        FuseReq::with_req(req, self.userdata, |fr| {
            if let Some(opendir) = self.ops.opendir {
                (opendir)(fr, inode, &mut fi as *mut FuseFileInfo);
            } else {
                unsafe { fuse_reply_open(fr, &mut fi as *mut FuseFileInfo) };
            }
        });
        Ok(req.w.bytes_written())
    }

    fn readdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.readdir, |readdir, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                ..Default::default()
            };
            (readdir)(
                fr,
                inode,
                size.try_into().unwrap(),
                offset.try_into().unwrap(),
                &mut fi as *mut FuseFileInfo,
            );
        })
    }

    fn readdirplus<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(
            req,
            self.userdata,
            &self.ops.readdirplus,
            |readdirplus, fr| {
                let mut fi = FuseFileInfo {
                    fh: handle,
                    ..Default::default()
                };
                (readdirplus)(
                    fr,
                    inode,
                    size.try_into().unwrap(),
                    offset.try_into().unwrap(),
                    &mut fi as *mut FuseFileInfo,
                );
            },
        )
    }

    fn fsyncdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.fsyncdir, |fsyncdir, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                ..Default::default()
            };
            (fsyncdir)(fr, inode, datasync as c_int, &mut fi as *mut FuseFileInfo);
        })
    }

    fn releasedir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
        handle: Self::Handle,
    ) -> Result<usize> {
        let mut fi = FuseFileInfo {
            flags: flags.try_into().unwrap(),
            fh: handle,
            ..Default::default()
        };
        FuseReq::with_req(req, self.userdata, |fr| {
            if let Some(releasedir) = self.ops.releasedir {
                releasedir(fr, inode, &mut fi as *mut FuseFileInfo);
            } else {
                fuse_reply_ok(fr);
            }
        });
        Ok(req.w.bytes_written())
    }

    #[allow(clippy::too_many_arguments)]
    fn setupmapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        _inode: Self::Inode,
        _handle: Self::Handle,
        _foffset: u64,
        _len: u64,
        _flags: u64,
        _moffset: u64,
        _vu_req: &mut T,
    ) -> Result<usize> {
        reply_enosys(req)
    }

    fn removemapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        _requests: Vec<RemovemappingOne>,
        _vu_req: &mut T,
    ) -> Result<usize> {
        reply_enosys(req)
    }

    fn access<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        mask: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.access, |access, fr| {
            (access)(fr, inode, mask.try_into().unwrap());
        })
    }

    fn lseek<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        offset: u64,
        whence: u32,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(req, self.userdata, &self.ops.lseek, |lseek, fr| {
            let mut fi = FuseFileInfo {
                fh: handle,
                ..Default::default()
            };
            (lseek)(
                fr,
                inode,
                offset.try_into().unwrap(),
                whence.try_into().unwrap(),
                &mut fi as *mut FuseFileInfo,
            );
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn copyfilerange<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode_in: Self::Inode,
        handle_in: Self::Handle,
        offset_in: u64,
        inode_out: Self::Inode,
        handle_out: Self::Handle,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> Result<usize> {
        FuseReq::run_op_with_req(
            req,
            self.userdata,
            &self.ops.copy_file_range,
            |copy_file_range, fr| {
                let mut fi_in = FuseFileInfo {
                    fh: handle_in,
                    ..Default::default()
                };
                let mut fi_out = FuseFileInfo {
                    fh: handle_out,
                    ..Default::default()
                };
                (copy_file_range)(
                    fr,
                    inode_in,
                    offset_in.try_into().unwrap(),
                    &mut fi_in as *mut FuseFileInfo,
                    inode_out,
                    offset_out.try_into().unwrap(),
                    &mut fi_out as *mut FuseFileInfo,
                    len.try_into().unwrap(),
                    flags.try_into().unwrap(),
                )
            },
        )
    }

    fn syncfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        _inode: Self::Inode,
    ) -> Result<usize> {
        reply_enosys(req)
    }

    fn getlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn setlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn setlkw<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn ioctl<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn bmap<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn poll<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn notify_reply<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
    ) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }

    fn tmpfile<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        reply_enosys(req) // not yet supported by our infrastructure
    }
}

// Keep default implementations (which always return errors)
impl SerializableFileSystem for FuseLowlevelFs {}

extern "C" {
    static hello_ll_oper: FuseLowlevelOps;
    static fuse_path_ops: FuseLowlevelOps;
    fn init_sshfs(argc: c_int, argv: *mut *mut c_char) -> *mut c_void;
    fn init_archivemount(argc: c_int, argv: *mut *mut c_char) -> *mut c_void;
    fn deinit_archivemount();
    fn init_nfs(argc: c_int, argv: *mut *mut c_char) -> *mut c_void;
    fn deinit_nfs();
}

// Convert `args` to `char **argv`, run the given function with that, and return the result
fn run_with_argv<R, F: FnOnce(c_int, *mut *mut c_char) -> R>(
    args: Vec<String>,
    f: F,
) -> std::result::Result<R, String> {
    let mut argv_cstr = Vec::with_capacity(args.len());
    for arg in args {
        let cstring = CString::new(arg.as_bytes())
            .map_err(|err| format!("{arg}: Failed to convert to C string: {err}"))?;
        argv_cstr.push(cstring);
    }

    let mut argv_ptr: Vec<*mut c_char> = argv_cstr
        .iter()
        .map(|arg| arg.as_ptr() as *mut c_char)
        .collect();
    argv_ptr.push(ptr::null_mut());

    Ok(f(argv_cstr.len() as c_int, argv_ptr.as_mut_ptr()))
}

pub fn create_hello(args: Vec<String>) -> std::result::Result<FuseLowlevelFs, String> {
    // Skip binary name
    if args.len() > 1 {
        return Err(format!("Unrecognized arguments: {}", args[1..].join(" ")));
    }

    let fs = FuseLowlevelFs::new(unsafe { &hello_ll_oper }, ptr::null_mut(), None);
    Ok(fs)
}

pub fn create_sshfs(args: Vec<String>) -> std::result::Result<FuseLowlevelFs, String> {
    let userdata = run_with_argv(args, |argc, argv| unsafe { init_sshfs(argc, argv) })?;
    if userdata.is_null() {
        return Err("Error staring sshfs".into());
    }
    let fs = FuseLowlevelFs::new(unsafe { &fuse_path_ops }, userdata, None);

    Ok(fs)
}

pub fn create_archivemount(args: Vec<String>) -> std::result::Result<FuseLowlevelFs, String> {
    let userdata = run_with_argv(args, |argc, argv| unsafe { init_archivemount(argc, argv) })?;
    if userdata.is_null() {
        return Err("Error staring sshfs".into());
    }
    let fs = FuseLowlevelFs::new(
        unsafe { &fuse_path_ops },
        userdata,
        Some(Box::new(|| unsafe { deinit_archivemount() })),
    );

    Ok(fs)
}

pub fn create_nfs(args: Vec<String>) -> std::result::Result<FuseLowlevelFs, String> {
    let userdata = run_with_argv(args, |argc, argv| unsafe { init_nfs(argc, argv) })?;
    if userdata.is_null() {
        return Err("Error staring nfs".into());
    }
    let fs = FuseLowlevelFs::new(
        unsafe { &fuse_path_ops },
        userdata,
        Some(Box::new(|| unsafe { deinit_nfs() })),
    );

    Ok(fs)
}
