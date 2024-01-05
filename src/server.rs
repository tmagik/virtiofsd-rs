// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::fs_cache_req_handler::FsCacheReqHandler;
use crate::buffer_io::{InternallyTypedWriter, Reader, TypeableWriter, Writer};
use crate::filesystem::{
    Context, DirEntry, DirectoryIterator, Entry, Extensions, FileSystem, GetxattrReply,
    ListxattrReply, SecContext, SerializableFileSystem, ZeroCopyReader, ZeroCopyWriter,
};
use crate::fuse::*;
use crate::passthrough::util::einval;
use crate::{oslib, Error, Result};
use std::convert::{TryFrom, TryInto};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::mem::{size_of, MaybeUninit};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use vm_memory::ByteValued;

const FUSE_BUFFER_HEADER_SIZE: u32 = 0x1000;
pub const MAX_BUFFER_SIZE: u32 = 1 << 20;
const DIRENT_PADDING: [u8; 8] = [0; 8];

const CURRENT_DIR_CSTR: &[u8] = b".";
const PARENT_DIR_CSTR: &[u8] = b"..";

struct ZcReader<R: Reader>(R);

impl<R: Reader> ZeroCopyReader for ZcReader<R> {
    fn read_to(
        &mut self,
        f: &File,
        count: usize,
        off: u64,
        flags: Option<oslib::WritevFlags>,
    ) -> io::Result<usize> {
        self.0.read_to_at(f, count, off, flags)
    }
}

impl<R: Reader> io::Read for ZcReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

struct ZcWriter<W: Writer>(W);

impl<W: Writer> ZeroCopyWriter for ZcWriter<W> {
    fn write_from(&mut self, f: &File, count: usize, off: u64) -> io::Result<usize> {
        self.0.write_from_at(f, count, off)
    }
}

impl<W: Writer> io::Write for ZcWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub struct Server<F: FileSystemInlineReply + Sync> {
    fs: F,
    options: AtomicU64,
}

impl<F: FileSystemInlineReply + Sync> Server<F> {
    pub fn new(fs: F) -> Server<F> {
        Server {
            fs,
            options: AtomicU64::new(FsOptions::empty().bits()),
        }
    }

    #[allow(clippy::cognitive_complexity)]
    pub fn handle_message<'a, T: FsCacheReqHandler, R: Reader, W: TypeableWriter<'a>>(
        &self,
        mut r: R,
        w: W,
        vu_req: Option<&mut T>,
    ) -> Result<usize> {
        let in_header: InHeader = r.read_obj().map_err(Error::DecodeMessage)?;

        if in_header.len > (MAX_BUFFER_SIZE + FUSE_BUFFER_HEADER_SIZE) {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        if let Ok(opcode) = Opcode::try_from(in_header.opcode) {
            debug!(
                "Received request: opcode={:?} ({}), inode={}, unique={}, pid={}",
                opcode, in_header.opcode, in_header.nodeid, in_header.unique, in_header.pid
            );
            match opcode {
                Opcode::Lookup => self.lookup(in_header, r, w),
                Opcode::Forget => self.forget(in_header, r, w),
                Opcode::Getattr => self.getattr(in_header, r, w),
                Opcode::Setattr => self.setattr(in_header, r, w),
                Opcode::Readlink => self.readlink(in_header, w),
                Opcode::Symlink => self.symlink(in_header, r, w),
                Opcode::Mknod => self.mknod(in_header, r, w),
                Opcode::Mkdir => self.mkdir(in_header, r, w),
                Opcode::Unlink => self.unlink(in_header, r, w),
                Opcode::Rmdir => self.rmdir(in_header, r, w),
                Opcode::Rename => self.rename(in_header, r, w),
                Opcode::Link => self.link(in_header, r, w),
                Opcode::Open => self.open(in_header, r, w),
                Opcode::Read => self.read(in_header, r, w),
                Opcode::Write => self.write(in_header, r, w),
                Opcode::Statfs => self.statfs(in_header, w),
                Opcode::Release => self.release(in_header, r, w),
                Opcode::Fsync => self.fsync(in_header, r, w),
                Opcode::Setxattr => self.setxattr(in_header, r, w),
                Opcode::Getxattr => self.getxattr(in_header, r, w),
                Opcode::Listxattr => self.listxattr(in_header, r, w),
                Opcode::Removexattr => self.removexattr(in_header, r, w),
                Opcode::Flush => self.flush(in_header, r, w),
                Opcode::Init => self.init(in_header, r, w),
                Opcode::Opendir => self.opendir(in_header, r, w),
                Opcode::Readdir => self.readdir(in_header, r, w),
                Opcode::Releasedir => self.releasedir(in_header, r, w),
                Opcode::Fsyncdir => self.fsyncdir(in_header, r, w),
                Opcode::Getlk => self.getlk(in_header, r, w),
                Opcode::Setlk => self.setlk(in_header, r, w),
                Opcode::Setlkw => self.setlkw(in_header, r, w),
                Opcode::Access => self.access(in_header, r, w),
                Opcode::Create => self.create(in_header, r, w),
                Opcode::Interrupt => Ok(self.interrupt(in_header)),
                Opcode::Bmap => self.bmap(in_header, r, w),
                Opcode::Destroy => Ok(self.destroy()),
                Opcode::Ioctl => self.ioctl(in_header, r, w),
                Opcode::Poll => self.poll(in_header, r, w),
                Opcode::NotifyReply => self.notify_reply(in_header, r, w),
                Opcode::BatchForget => self.batch_forget(in_header, r, w),
                Opcode::Fallocate => self.fallocate(in_header, r, w),
                Opcode::Readdirplus => self.readdirplus(in_header, r, w),
                Opcode::Rename2 => self.rename2(in_header, r, w),
                Opcode::Lseek => self.lseek(in_header, r, w),
                Opcode::CopyFileRange => self.copyfilerange(in_header, r, w),
                Opcode::SetupMapping => self.setupmapping(in_header, r, w, vu_req),
                Opcode::RemoveMapping => self.removemapping(in_header, r, w, vu_req),
                Opcode::Syncfs => self.syncfs(in_header, w),
                Opcode::TmpFile => self.tmpfile(in_header, r, w),
            }
        } else {
            debug!(
                "Received unknown request: opcode={}, inode={}",
                in_header.opcode, in_header.nodeid
            );
            reply_error(
                io::Error::from_raw_os_error(libc::ENOSYS),
                &mut RequestContext::from(in_header, w),
            )
        }
    }

    fn setupmapping<'a, T: FsCacheReqHandler, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
        vu_req: Option<&mut T>,
    ) -> Result<usize> {
        if let Some(req) = vu_req {
            let SetupmappingIn {
                fh,
                foffset,
                len,
                flags,
                moffset,
            } = r.read_obj().map_err(Error::DecodeMessage)?;

            self.fs.setupmapping(
                &mut RequestContext::from(in_header, w),
                in_header.nodeid.into(),
                fh.into(),
                foffset,
                len,
                flags,
                moffset,
                req,
            )
        } else {
            reply_error(
                io::Error::from_raw_os_error(libc::EINVAL),
                &mut RequestContext::from(in_header, w),
            )
        }
    }

    fn removemapping<'a, T: FsCacheReqHandler, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
        vu_req: Option<&mut T>,
    ) -> Result<usize> {
        if let Some(req) = vu_req {
            let RemovemappingIn { count } = r.read_obj().map_err(Error::DecodeMessage)?;

            if let Some(size) = (count as usize).checked_mul(size_of::<RemovemappingOne>()) {
                if size > MAX_BUFFER_SIZE as usize {
                    return reply_error(
                        io::Error::from_raw_os_error(libc::ENOMEM),
                        &mut RequestContext::from(in_header, w),
                    );
                }
            } else {
                return reply_error(
                    io::Error::from_raw_os_error(libc::EOVERFLOW),
                    &mut RequestContext::from(in_header, w),
                );
            }

            let mut requests = Vec::with_capacity(count as usize);
            for _ in 0..count {
                requests.push(
                    r.read_obj::<RemovemappingOne>()
                        .map_err(Error::DecodeMessage)?,
                );
            }

            self.fs
                .removemapping(&mut RequestContext::from(in_header, w), requests, req)
        } else {
            reply_error(
                io::Error::from_raw_os_error(libc::EINVAL),
                &mut RequestContext::from(in_header, w),
            )
        }
    }

    fn lookup<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .ok_or(Error::InvalidHeaderLength)?;

        let mut buf = vec![0u8; namelen];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        let name = bytes_to_cstr(buf.as_ref())?;

        self.fs.lookup(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            name,
        )
    }

    fn forget<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ForgetIn { nlookup } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.forget(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            nlookup,
        )
    }

    fn getattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let GetattrIn { flags, fh, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        let handle = if (flags & GETATTR_FH) != 0 {
            Some(fh.into())
        } else {
            None
        };

        self.fs.getattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            handle,
        )
    }

    fn setattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let setattr_in: SetattrIn = r.read_obj().map_err(Error::DecodeMessage)?;

        let handle = if setattr_in.valid & FATTR_FH != 0 {
            Some(setattr_in.fh.into())
        } else {
            None
        };

        let valid = SetattrValid::from_bits_truncate(setattr_in.valid);

        let st: libc::stat64 = setattr_in.into();

        self.fs.setattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            st,
            handle,
            valid,
        )
    }

    fn readlink<'a, W: TypeableWriter<'a>>(&self, in_header: InHeader, w: W) -> Result<usize> {
        self.fs.readlink(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
        )
    }

    fn symlink<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        // Unfortunately the name and linkname are encoded one after another and
        // separated by a nul character.
        let len = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .ok_or(Error::InvalidHeaderLength)?;
        let mut buf = vec![0; len];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        let mut components = buf.split_inclusive(|c| *c == b'\0');

        let name = components.next().ok_or(Error::MissingParameter)?;
        let linkname = components.next().ok_or(Error::MissingParameter)?;

        let options = FsOptions::from_bits_truncate(self.options.load(Ordering::Relaxed));

        let extensions = get_extensions(options, name.len() + linkname.len(), buf.as_slice())?;

        self.fs.symlink(
            &mut RequestContext::from(in_header, w),
            bytes_to_cstr(linkname)?,
            in_header.nodeid.into(),
            bytes_to_cstr(name)?,
            extensions,
        )
    }

    fn mknod<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let MknodIn {
            mode, rdev, umask, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let remaining_len = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(size_of::<MknodIn>()))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut buf = vec![0; remaining_len];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;
        let mut components = buf.split_inclusive(|c| *c == b'\0');
        let name = components.next().ok_or(Error::MissingParameter)?;

        let options = FsOptions::from_bits_truncate(self.options.load(Ordering::Relaxed));

        let extensions = get_extensions(options, name.len(), buf.as_slice())?;

        self.fs.mknod(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(name)?,
            mode,
            rdev,
            umask,
            extensions,
        )
    }

    fn mkdir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let MkdirIn { mode, umask } = r.read_obj().map_err(Error::DecodeMessage)?;

        let remaining_len = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(size_of::<MkdirIn>()))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut buf = vec![0; remaining_len];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;
        let mut components = buf.split_inclusive(|c| *c == b'\0');
        let name = components.next().ok_or(Error::MissingParameter)?;

        let options = FsOptions::from_bits_truncate(self.options.load(Ordering::Relaxed));

        let extensions = get_extensions(options, name.len(), buf.as_slice())?;

        self.fs.mkdir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(name)?,
            mode,
            umask,
            extensions,
        )
    }

    fn unlink<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .ok_or(Error::InvalidHeaderLength)?;
        let mut name = vec![0; namelen];

        r.read_exact(&mut name).map_err(Error::DecodeMessage)?;

        self.fs.unlink(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(&name)?,
        )
    }

    fn rmdir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .ok_or(Error::InvalidHeaderLength)?;
        let mut name = vec![0; namelen];

        r.read_exact(&mut name).map_err(Error::DecodeMessage)?;

        self.fs.rmdir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(&name)?,
        )
    }

    fn do_rename<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        msg_size: usize,
        newdir: u64,
        flags: u32,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let buflen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(msg_size))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut buf = vec![0; buflen];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        // We want to include the '\0' byte in the first slice.
        let split_pos = buf
            .iter()
            .position(|c| *c == b'\0')
            .map(|p| p + 1)
            .ok_or(Error::MissingParameter)?;

        let (oldname, newname) = buf.split_at(split_pos);

        self.fs.rename(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(oldname)?,
            newdir.into(),
            bytes_to_cstr(newname)?,
            flags,
        )
    }

    fn rename<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let RenameIn { newdir } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.do_rename(in_header, size_of::<RenameIn>(), newdir, 0, r, w)
    }

    fn rename2<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let Rename2In { newdir, flags, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        let flags =
            flags & (libc::RENAME_EXCHANGE | libc::RENAME_NOREPLACE | libc::RENAME_WHITEOUT);

        self.do_rename(in_header, size_of::<Rename2In>(), newdir, flags, r, w)
    }

    fn link<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let LinkIn { oldnodeid } = r.read_obj().map_err(Error::DecodeMessage)?;

        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(size_of::<LinkIn>()))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut name = vec![0; namelen];

        r.read_exact(&mut name).map_err(Error::DecodeMessage)?;

        self.fs.link(
            &mut RequestContext::from(in_header, w),
            oldnodeid.into(),
            in_header.nodeid.into(),
            bytes_to_cstr(&name)?,
        )
    }

    fn open<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let OpenIn {
            flags, open_flags, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let kill_priv = open_flags & OPEN_KILL_SUIDGID != 0;

        self.fs.open(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            kill_priv,
            flags,
        )
    }

    fn read<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ReadIn {
            fh,
            offset,
            size,
            read_flags,
            lock_owner,
            flags,
            ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let owner = if read_flags & READ_LOCKOWNER != 0 {
            Some(lock_owner)
        } else {
            None
        };

        self.fs.read(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            size,
            offset,
            owner,
            flags,
        )
    }

    fn write<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let WriteIn {
            fh,
            offset,
            size,
            write_flags,
            lock_owner,
            flags,
            ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let owner = if write_flags & WRITE_LOCKOWNER != 0 {
            Some(lock_owner)
        } else {
            None
        };

        let delayed_write = write_flags & WRITE_CACHE != 0;
        let kill_priv = write_flags & WRITE_KILL_PRIV != 0;

        let data_reader = ZcReader(r);

        self.fs.write(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            data_reader,
            size,
            offset,
            owner,
            delayed_write,
            kill_priv,
            flags,
        )
    }

    fn statfs<'a, W: TypeableWriter<'a>>(&self, in_header: InHeader, w: W) -> Result<usize> {
        self.fs.statfs(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
        )
    }

    fn release<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ReleaseIn {
            fh,
            flags,
            release_flags,
            lock_owner,
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let flush = release_flags & RELEASE_FLUSH != 0;
        let flock_release = release_flags & RELEASE_FLOCK_UNLOCK != 0;
        let lock_owner = if flush || flock_release {
            Some(lock_owner)
        } else {
            None
        };

        self.fs.release(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            flags,
            fh.into(),
            flush,
            flock_release,
            lock_owner,
        )
    }

    fn fsync<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let FsyncIn {
            fh, fsync_flags, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;
        let datasync = fsync_flags & 0x1 != 0;

        self.fs.fsync(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            datasync,
            fh.into(),
        )
    }

    fn setxattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let options = FsOptions::from_bits_truncate(self.options.load(Ordering::Relaxed));
        let (
            SetxattrIn {
                size,
                flags,
                setxattr_flags,
                ..
            },
            setxattrin_size,
        ) = if options.contains(FsOptions::SETXATTR_EXT) {
            (
                r.read_obj().map_err(Error::DecodeMessage)?,
                size_of::<SetxattrIn>(),
            )
        } else {
            let SetxattrInCompat { size, flags } = r.read_obj().map_err(Error::DecodeMessage)?;
            (
                SetxattrIn {
                    size,
                    flags,
                    setxattr_flags: 0,
                    padding: 0,
                },
                size_of::<SetxattrInCompat>(),
            )
        };

        // The name and value and encoded one after another and separated by a '\0' character.
        let len = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(setxattrin_size))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut buf = vec![0; len];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        // We want to include the '\0' byte in the first slice.
        let split_pos = buf
            .iter()
            .position(|c| *c == b'\0')
            .map(|p| p + 1)
            .ok_or(Error::MissingParameter)?;

        let (name, value) = buf.split_at(split_pos);

        if size != value.len() as u32 {
            return Err(Error::InvalidXattrSize((size, value.len())));
        }

        self.fs.setxattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(name)?,
            value,
            flags,
            SetxattrFlags::from_bits_truncate(setxattr_flags),
        )
    }

    fn getxattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let GetxattrIn { size, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(size_of::<GetxattrIn>()))
            .ok_or(Error::InvalidHeaderLength)?;
        let mut name = vec![0; namelen];

        r.read_exact(&mut name).map_err(Error::DecodeMessage)?;

        if size > MAX_BUFFER_SIZE {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        self.fs.getxattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(&name)?,
            size,
        )
    }

    fn listxattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let GetxattrIn { size, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        if size > MAX_BUFFER_SIZE {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        self.fs.listxattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            size,
        )
    }

    fn removexattr<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let namelen = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .ok_or(Error::InvalidHeaderLength)?;

        let mut buf = vec![0; namelen];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;

        let name = bytes_to_cstr(&buf)?;

        self.fs.removexattr(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            name,
        )
    }

    fn flush<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let FlushIn { fh, lock_owner, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.flush(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            lock_owner,
        )
    }

    fn init<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let compat: InitInCompat = r.read_obj().map_err(Error::DecodeMessage)?;
        let options = FsOptions::from_bits_truncate(compat.flags as u64);

        let ext: InitInExt = if options.contains(FsOptions::INIT_EXT) {
            r.read_obj().map_err(Error::DecodeMessage)?
        } else {
            InitInExt::default()
        };

        let (enabled, bytes_written) =
            self.fs
                .init(&mut RequestContext::from(in_header, w), compat, ext)?;
        if let Some(enabled) = enabled {
            self.options.store(enabled.bits(), Ordering::Relaxed);
        }
        Ok(bytes_written)
    }

    fn opendir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let OpenIn { flags, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.opendir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            flags,
        )
    }

    fn readdir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ReadIn {
            fh, offset, size, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        if size > MAX_BUFFER_SIZE {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        let available_bytes = w.available_bytes();
        if available_bytes < size as usize {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        self.fs.readdir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            size,
            offset,
        )
    }

    fn readdirplus<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ReadIn {
            fh, offset, size, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        if size > MAX_BUFFER_SIZE {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        let available_bytes = w.available_bytes();
        if available_bytes < size as usize {
            return reply_error(
                io::Error::from_raw_os_error(libc::ENOMEM),
                &mut RequestContext::from(in_header, w),
            );
        }

        self.fs.readdirplus(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            size,
            offset,
        )
    }

    fn releasedir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let ReleaseIn { fh, flags, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.releasedir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            flags,
            fh.into(),
        )
    }

    fn fsyncdir<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let FsyncIn {
            fh, fsync_flags, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;
        let datasync = fsync_flags & 0x1 != 0;

        self.fs.fsyncdir(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            datasync,
            fh.into(),
        )
    }

    fn getlk<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.getlk(&mut RequestContext::from(in_header, w))
    }

    fn setlk<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.setlk(&mut RequestContext::from(in_header, w))
    }

    fn setlkw<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.setlkw(&mut RequestContext::from(in_header, w))
    }

    fn access<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let AccessIn { mask, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.access(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            mask,
        )
    }

    fn create<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let CreateIn {
            flags,
            mode,
            umask,
            open_flags,
            ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        let remaining_len = (in_header.len as usize)
            .checked_sub(size_of::<InHeader>())
            .and_then(|l| l.checked_sub(size_of::<CreateIn>()))
            .ok_or(Error::InvalidHeaderLength)?;

        let mut buf = vec![0; remaining_len];

        r.read_exact(&mut buf).map_err(Error::DecodeMessage)?;
        let mut components = buf.split_inclusive(|c| *c == b'\0');
        let name = components.next().ok_or(Error::MissingParameter)?;

        let options = FsOptions::from_bits_truncate(self.options.load(Ordering::Relaxed));

        let extensions = get_extensions(options, name.len(), buf.as_slice())?;

        let kill_priv = open_flags & OPEN_KILL_SUIDGID != 0;

        self.fs.create(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            bytes_to_cstr(name)?,
            mode,
            kill_priv,
            flags,
            umask,
            extensions,
        )
    }

    fn interrupt(&self, _in_header: InHeader) -> usize {
        0
    }

    fn bmap<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.bmap(&mut RequestContext::from(in_header, w))
    }

    fn destroy(&self) -> usize {
        // No reply to this function.
        self.fs.destroy();
        self.options
            .store(FsOptions::empty().bits(), Ordering::Relaxed);

        0
    }

    fn ioctl<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.ioctl(&mut RequestContext::from(in_header, w))
    }

    fn poll<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.poll(&mut RequestContext::from(in_header, w))
    }

    fn notify_reply<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs
            .notify_reply(&mut RequestContext::from(in_header, w))
    }

    fn batch_forget<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let BatchForgetIn { count, .. } = r.read_obj().map_err(Error::DecodeMessage)?;

        if let Some(size) = (count as usize).checked_mul(size_of::<ForgetOne>()) {
            if size > MAX_BUFFER_SIZE as usize {
                return reply_error(
                    io::Error::from_raw_os_error(libc::ENOMEM),
                    &mut RequestContext::from(in_header, w),
                );
            }
        } else {
            return reply_error(
                io::Error::from_raw_os_error(libc::EOVERFLOW),
                &mut RequestContext::from(in_header, w),
            );
        }

        let mut requests = Vec::with_capacity(count as usize);
        for _ in 0..count {
            requests.push(
                r.read_obj::<ForgetOne>()
                    .map(|f| (f.nodeid.into(), f.nlookup))
                    .map_err(Error::DecodeMessage)?,
            );
        }

        self.fs
            .batch_forget(&mut RequestContext::from(in_header, w), requests)
    }

    fn fallocate<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let FallocateIn {
            fh,
            offset,
            length,
            mode,
            ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.fallocate(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            mode,
            offset,
            length,
        )
    }

    fn lseek<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let LseekIn {
            fh, offset, whence, ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.lseek(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh.into(),
            offset,
            whence,
        )
    }

    fn copyfilerange<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        mut r: R,
        w: W,
    ) -> Result<usize> {
        let CopyfilerangeIn {
            fh_in,
            off_in,
            nodeid_out,
            fh_out,
            off_out,
            len,
            flags,
            ..
        } = r.read_obj().map_err(Error::DecodeMessage)?;

        self.fs.copyfilerange(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
            fh_in.into(),
            off_in,
            nodeid_out.into(),
            fh_out.into(),
            off_out,
            len,
            flags,
        )
    }

    fn syncfs<'a, W: TypeableWriter<'a>>(&self, in_header: InHeader, w: W) -> Result<usize> {
        self.fs.syncfs(
            &mut RequestContext::from(in_header, w),
            in_header.nodeid.into(),
        )
    }

    fn tmpfile<'a, R: Reader, W: TypeableWriter<'a>>(
        &self,
        in_header: InHeader,
        _r: R,
        w: W,
    ) -> Result<usize> {
        self.fs.tmpfile(&mut RequestContext::from(in_header, w))
    }
}

impl<F: FileSystemInlineReply + SerializableFileSystem + Sync> SerializableFileSystem
    for Server<F>
{
    fn prepare_serialization(&self, cancel: Arc<AtomicBool>) {
        self.fs.prepare_serialization(cancel)
    }

    fn serialize(&self, state_pipe: File) -> io::Result<()> {
        self.fs.serialize(state_pipe)
    }

    fn deserialize_and_apply(&self, state_pipe: File) -> io::Result<()> {
        self.fs.deserialize_and_apply(state_pipe)
    }
}

fn reply_readdir<W: Writer>(len: usize, req: &mut RequestContext<W>) -> Result<usize> {
    let out = OutHeader {
        len: (size_of::<OutHeader>() + len) as u32,
        error: 0,
        unique: req.unique,
    };

    debug!("Replying OK, header: {:?}", out);
    req.w
        .write_all(out.as_slice())
        .map_err(Error::EncodeMessage)?;
    req.w.flush().map_err(Error::FlushMessage)?;
    Ok(out.len as usize)
}

pub fn reply_ok<T: ByteValued, W: Writer>(
    out: Option<T>,
    data: Option<&[u8]>,
    req: &mut RequestContext<W>,
) -> Result<usize> {
    let mut len = size_of::<OutHeader>();

    if out.is_some() {
        len += size_of::<T>();
    }

    if let Some(data) = data {
        len += data.len();
    }

    let header = OutHeader {
        len: len as u32,
        error: 0,
        unique: req.unique,
    };

    debug!("Replying OK, header: {:?}", header);

    req.w
        .write_all(header.as_slice())
        .map_err(Error::EncodeMessage)?;

    if let Some(out) = out {
        req.w
            .write_all(out.as_slice())
            .map_err(Error::EncodeMessage)?;
    }

    if let Some(data) = data {
        req.w.write_all(data).map_err(Error::EncodeMessage)?;
    }

    debug_assert_eq!(len, req.w.bytes_written());
    Ok(len)
}

fn strerror(error: i32) -> String {
    let mut err_desc: Vec<u8> = vec![0; 256];
    let buf_ptr = err_desc.as_mut_ptr() as *mut libc::c_char;

    // Safe because libc::strerror_r writes in err_desc at most err_desc.len() bytes
    unsafe {
        // We ignore the returned value since the two possible error values are:
        // EINVAL and ERANGE, in the former err_desc will be "Unknown error #"
        // and in the latter the message will be truncated to fit err_desc
        libc::strerror_r(error, buf_ptr, err_desc.len());
    }
    let err_desc = err_desc.split(|c| *c == b'\0').next().unwrap();
    String::from_utf8(err_desc.to_vec()).unwrap_or_else(|_| "".to_owned())
}

pub fn reply_error<W: Writer>(e: io::Error, req: &mut RequestContext<W>) -> Result<usize> {
    let header = OutHeader {
        len: size_of::<OutHeader>() as u32,
        error: -e.raw_os_error().unwrap_or(libc::EIO),
        unique: req.unique,
    };

    debug!(
        "Replying ERROR, header: OutHeader {{ error: {} ({}), unique: {}, len: {} }}",
        header.error,
        strerror(-header.error),
        header.unique,
        header.len
    );

    req.w
        .write_all(header.as_slice())
        .map_err(Error::EncodeMessage)?;

    debug_assert_eq!(header.len as usize, req.w.bytes_written());
    Ok(header.len as usize)
}

fn bytes_to_cstr(buf: &[u8]) -> Result<&CStr> {
    // Convert to a `CStr` first so that we can drop the '\0' byte at the end
    // and make sure there are no interior '\0' bytes.
    CStr::from_bytes_with_nul(buf).map_err(Error::InvalidCString)
}

fn add_dirent<W: Writer>(
    cursor: &mut W,
    max: usize,
    d: DirEntry,
    entry: Option<Entry>,
) -> io::Result<usize> {
    // Strip the trailing '\0'.
    let name = d.name.to_bytes();
    if name.len() > u32::MAX as usize {
        return Err(io::Error::from_raw_os_error(libc::EOVERFLOW));
    }

    let dirent_len = size_of::<Dirent>()
        .checked_add(name.len())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;

    // Directory entries must be padded to 8-byte alignment.  If adding 7 causes
    // an overflow then this dirent cannot be properly padded.
    let padded_dirent_len = dirent_len
        .checked_add(7)
        .map(|l| l & !7)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?;

    let total_len = if entry.is_some() {
        padded_dirent_len
            .checked_add(size_of::<EntryOut>())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EOVERFLOW))?
    } else {
        padded_dirent_len
    };

    if max < total_len {
        Ok(0)
    } else {
        if let Some(entry) = entry {
            cursor.write_all(EntryOut::from(entry).as_slice())?;
        }

        let dirent = Dirent {
            ino: d.ino,
            off: d.offset,
            namelen: name.len() as u32,
            type_: d.type_,
        };

        cursor.write_all(dirent.as_slice())?;
        cursor.write_all(name)?;

        // We know that `dirent_len` <= `padded_dirent_len` due to the check above
        // so there's no need for checked arithmetic.
        let padding = padded_dirent_len - dirent_len;
        if padding > 0 {
            cursor.write_all(&DIRENT_PADDING[..padding])?;
        }

        Ok(total_len)
    }
}

fn take_object<T: ByteValued>(data: &[u8]) -> Result<(T, &[u8])> {
    if data.len() < size_of::<T>() {
        return Err(Error::DecodeMessage(einval()));
    }

    let (object_bytes, remaining_bytes) = data.split_at(size_of::<T>());
    // SAFETY: `T` implements `ByteValued` that guarantees that it is safe to instantiate
    // `T` with random data.
    let object: T = unsafe { std::ptr::read_unaligned(object_bytes.as_ptr() as *const T) };
    Ok((object, remaining_bytes))
}

fn parse_security_context(nr_secctx: u32, data: &[u8]) -> Result<Option<SecContext>> {
    // Although the FUSE security context extension allows sending several security contexts,
    // currently the guest kernel only sends one.
    if nr_secctx > 1 {
        return Err(Error::DecodeMessage(einval()));
    } else if nr_secctx == 0 {
        // No security context sent. May be no LSM supports it.
        return Ok(None);
    }

    let (secctx, data) = take_object::<Secctx>(data)?;

    if secctx.size == 0 {
        return Err(Error::DecodeMessage(einval()));
    }

    let mut components = data.split_inclusive(|c| *c == b'\0');
    let secctx_name = components.next().ok_or(Error::MissingParameter)?;
    let (_, data) = data.split_at(secctx_name.len());

    if data.len() < secctx.size as usize {
        return Err(Error::DecodeMessage(einval()));
    }

    // Fuse client aligns the whole security context block to 64 byte
    // boundary. So it is possible that after actual security context
    // of secctx.size, there are some null padding bytes left. If
    // we ever parse more data after secctx, we will have to take those
    // null bytes into account. Total size (including null bytes) is
    // available in SecctxHeader->size.
    let (remaining, _) = data.split_at(secctx.size as usize);

    let fuse_secctx = SecContext {
        name: CString::from_vec_with_nul(secctx_name.to_vec()).map_err(Error::InvalidCString2)?,
        secctx: remaining.to_vec(),
    };

    Ok(Some(fuse_secctx))
}

fn parse_sup_groups(data: &[u8]) -> Result<u32> {
    let (group_header, group_id_bytes) = take_object::<SuppGroups>(data)?;

    // The FUSE extension allows sending several group IDs, but currently the guest
    // kernel only sends one.
    if group_header.nr_groups != 1 {
        return Err(Error::DecodeMessage(einval()));
    }

    let (gid, _) = take_object::<u32>(group_id_bytes)?;
    Ok(gid)
}

fn get_extensions(options: FsOptions, skip: usize, request_bytes: &[u8]) -> Result<Extensions> {
    let mut extensions = Extensions::default();

    if !(options.contains(FsOptions::SECURITY_CTX)
        || options.contains(FsOptions::CREATE_SUPP_GROUP))
    {
        return Ok(extensions);
    }

    // It's not guaranty to receive an extension even if it's supported by the guest kernel
    if request_bytes.len() < skip {
        return Err(Error::DecodeMessage(einval()));
    }

    // We need to track if a SecCtx was received, because it's valid
    // for the guest to send an empty SecCtx (i.e, nr_secctx == 0)
    let mut secctx_received = false;

    let mut buf = &request_bytes[skip..];
    while !buf.is_empty() {
        let (extension_header, remaining_bytes) = take_object::<ExtHeader>(buf)?;

        let extension_size = (extension_header.size as usize)
            .checked_sub(size_of::<ExtHeader>())
            .ok_or(Error::InvalidHeaderLength)?;

        let (current_extension_bytes, next_extension_bytes) =
            remaining_bytes.split_at(extension_size);

        let ext_type = ExtType::try_from(extension_header.ext_type)
            .map_err(|_| Error::DecodeMessage(einval()))?;

        match ext_type {
            ExtType::SecCtx(nr_secctx) => {
                if !options.contains(FsOptions::SECURITY_CTX) || secctx_received {
                    return Err(Error::DecodeMessage(einval()));
                }

                secctx_received = true;
                extensions.secctx = parse_security_context(nr_secctx, current_extension_bytes)?;
                debug!("Extension received: {} SecCtx", nr_secctx);
            }
            ExtType::SupGroups => {
                if !options.contains(FsOptions::CREATE_SUPP_GROUP) || extensions.sup_gid.is_some() {
                    return Err(Error::DecodeMessage(einval()));
                }

                extensions.sup_gid = parse_sup_groups(current_extension_bytes)?.into();
                debug!("Extension received: SupGroups({:?})", extensions.sup_gid);
            }
        }

        // Let's process the next extension
        buf = next_extension_bytes;
    }

    // The SupGroup extension can be missing, since it is only sent if needed.
    // A SecCtx is always sent in create/synlink/mknod/mkdir if supported.
    if options.contains(FsOptions::SECURITY_CTX) && !secctx_received {
        return Err(Error::MissingExtension);
    }

    Ok(extensions)
}

#[allow(unused_variables)]
pub trait FileSystemInlineReply {
    type Inode: From<u64> + Into<u64>;
    type Handle: From<u64> + Into<u64>;

    fn init<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        compat: InitInCompat,
        ext: InitInExt,
    ) -> Result<(Option<FsOptions>, usize)>;
    fn destroy(&self);
    fn lookup<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize>;
    fn forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        count: u64,
    ) -> Result<usize>;
    fn batch_forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        requests: Vec<(Self::Inode, u64)>,
    ) -> Result<usize>;
    fn getattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Option<Self::Handle>,
    ) -> Result<usize>;
    fn setattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        attr: libc::stat64,
        handle: Option<Self::Handle>,
        valid: SetattrValid,
    ) -> Result<usize>;
    fn readlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize>;
    fn symlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        linkname: &CStr,
        parent: Self::Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> Result<usize>;
    #[allow(clippy::too_many_arguments)]
    fn mknod<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> Result<usize>;
    fn mkdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> Result<usize>;
    fn unlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize>;
    fn rmdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize>;
    fn rename<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        olddir: Self::Inode,
        oldname: &CStr,
        newdir: Self::Inode,
        newname: &CStr,
        flags: u32,
    ) -> Result<usize>;
    fn link<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        newparent: Self::Inode,
        newname: &CStr,
    ) -> Result<usize>;
    fn open<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        kill_priv: bool,
        flags: u32,
    ) -> Result<usize>;
    #[allow(clippy::too_many_arguments)]
    fn create<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> Result<usize>;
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
    ) -> Result<usize>;
    #[allow(clippy::too_many_arguments)]
    fn write<'a, R: io::Read + ZeroCopyReader, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        r: R,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> Result<usize>;
    fn flush<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        lock_owner: u64,
    ) -> Result<usize>;
    fn fsync<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize>;
    fn fallocate<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> Result<usize>;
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
    ) -> Result<usize>;
    fn statfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize>;
    fn setxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
        extra_flags: SetxattrFlags,
    ) -> Result<usize>;
    fn getxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        size: u32,
    ) -> Result<usize>;
    fn listxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        size: u32,
    ) -> Result<usize>;
    fn removexattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
    ) -> Result<usize>;
    fn opendir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
    ) -> Result<usize>;
    fn readdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize>;
    fn readdirplus<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize>;
    fn fsyncdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize>;
    fn releasedir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
        handle: Self::Handle,
    ) -> Result<usize>;
    #[allow(clippy::too_many_arguments)]
    fn setupmapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        vu_req: &mut T,
    ) -> Result<usize>;
    fn removemapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        requests: Vec<RemovemappingOne>,
        vu_req: &mut T,
    ) -> Result<usize>;
    fn access<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        mask: u32,
    ) -> Result<usize>;
    fn lseek<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        offset: u64,
        whence: u32,
    ) -> Result<usize>;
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
    ) -> Result<usize>;
    fn syncfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize>;
    fn getlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn setlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn setlkw<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn ioctl<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn bmap<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn poll<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
    fn notify_reply<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>)
        -> Result<usize>;
    fn tmpfile<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize>;
}

fn handle_dirent<'a, 'd, F: FileSystem, W: TypeableWriter<'a>>(
    f: &F,
    req: &mut RequestContext<W>,
    parent: F::Inode,
    dir_entry: DirEntry<'d>,
) -> io::Result<(DirEntry<'d>, Entry)> {
    let name = dir_entry.name.to_bytes();
    let entry = if name == CURRENT_DIR_CSTR || name == PARENT_DIR_CSTR {
        // Don't do lookups on the current directory or the parent directory. Safe because
        // this only contains integer fields and any value is valid.
        let mut attr = unsafe { MaybeUninit::<libc::stat64>::zeroed().assume_init() };
        attr.st_ino = dir_entry.ino;
        attr.st_mode = dir_entry.type_ << 12;

        // We use 0 for the inode value to indicate a negative entry.
        Entry {
            inode: 0,
            generation: 0,
            attr,
            attr_flags: 0,
            attr_timeout: Duration::from_secs(0),
            entry_timeout: Duration::from_secs(0),
        }
    } else {
        f.lookup(req.ctx, parent, dir_entry.name)?
    };

    Ok((dir_entry, entry))
}

pub struct RequestContext<W: Writer> {
    pub ctx: Context,
    pub unique: u64,
    pub w: W,
}

impl<'a, W: TypeableWriter<'a>> RequestContext<W> {
    pub fn internally_typed(&mut self) -> RequestContext<InternallyTypedWriter<'_, 'a>> {
        RequestContext {
            ctx: self.ctx,
            unique: self.unique,
            w: self.w.internally_typed(),
        }
    }
}

impl<'a, W: TypeableWriter<'a>> RequestContext<W> {
    fn from(in_header: InHeader, w: W) -> Self {
        let unique = in_header.unique;
        RequestContext {
            ctx: Context::from(in_header),
            unique,
            w,
        }
    }
}

impl<F: FileSystem> FileSystemInlineReply for F {
    type Inode = F::Inode;
    type Handle = F::Handle;

    fn init<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        compat: InitInCompat,
        ext: InitInExt,
    ) -> Result<(Option<FsOptions>, usize)> {
        let InitInCompat {
            major,
            minor,
            max_readahead,
            flags,
        } = compat;

        let InitInExt { flags2, .. } = ext;

        if major < KERNEL_VERSION {
            error!("Unsupported fuse protocol version: {}.{}", major, minor);
            return reply_error(io::Error::from_raw_os_error(libc::EPROTO), req)
                .map(|bw| (None, bw));
        }

        if major > KERNEL_VERSION {
            // Wait for the kernel to reply back with a 7.X version.
            let out = InitOut {
                major: KERNEL_VERSION,
                minor: KERNEL_MINOR_VERSION,
                ..Default::default()
            };

            return reply_ok(Some(out), None, req).map(|bw| (None, bw));
        }

        if minor < MIN_KERNEL_MINOR_VERSION {
            error!(
                "Unsupported fuse protocol minor version: {}.{}",
                major, minor
            );
            return reply_error(io::Error::from_raw_os_error(libc::EPROTO), req)
                .map(|bw| (None, bw));
        }

        // These fuse features are supported by this server by default.
        let supported = FsOptions::ASYNC_READ
            | FsOptions::PARALLEL_DIROPS
            | FsOptions::BIG_WRITES
            | FsOptions::AUTO_INVAL_DATA
            | FsOptions::ASYNC_DIO
            | FsOptions::HAS_IOCTL_DIR
            | FsOptions::ATOMIC_O_TRUNC
            | FsOptions::MAX_PAGES
            | FsOptions::SUBMOUNTS
            | FsOptions::INIT_EXT
            | FsOptions::CREATE_SUPP_GROUP;

        let flags_64 = ((flags2 as u64) << 32) | (flags as u64);
        let capable = FsOptions::from_bits_truncate(flags_64);

        let page_size: u32 = unsafe { libc::sysconf(libc::_SC_PAGESIZE).try_into().unwrap() };
        let max_pages = ((MAX_BUFFER_SIZE - 1) / page_size) + 1;

        match FileSystem::init(self, capable) {
            Ok(want) => {
                let enabled = capable & (want | supported);

                let out = InitOut {
                    major: KERNEL_VERSION,
                    minor: KERNEL_MINOR_VERSION,
                    max_readahead,
                    flags: enabled.bits() as u32,
                    max_background: u16::MAX,
                    congestion_threshold: (u16::MAX / 4) * 3,
                    max_write: MAX_BUFFER_SIZE,
                    time_gran: 1, // nanoseconds
                    max_pages: max_pages.try_into().unwrap(),
                    map_alignment: 0,
                    flags2: (enabled.bits() >> 32) as u32,
                    ..Default::default()
                };

                reply_ok(Some(out), None, req).map(|bw| (Some(enabled), bw))
            }
            Err(e) => reply_error(e, req).map(|bw| (None, bw)),
        }
    }

    fn destroy(&self) {
        FileSystem::destroy(self)
    }

    fn lookup<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        match FileSystem::lookup(self, req.ctx, parent, name) {
            Ok(entry) => {
                let out = EntryOut::from(entry);
                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        count: u64,
    ) -> Result<usize> {
        FileSystem::forget(self, req.ctx, inode, count);

        // There is no reply for forget messages.
        Ok(0)
    }

    fn batch_forget<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        requests: Vec<(Self::Inode, u64)>,
    ) -> Result<usize> {
        FileSystem::batch_forget(self, req.ctx, requests);

        // No reply for forget messages.
        Ok(0)
    }

    fn getattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Option<Self::Handle>,
    ) -> Result<usize> {
        match FileSystem::getattr(self, req.ctx, inode, handle) {
            Ok((st, timeout)) => {
                let out = AttrOut {
                    attr_valid: timeout.as_secs(),
                    attr_valid_nsec: timeout.subsec_nanos(),
                    dummy: 0,
                    attr: st.into(),
                };
                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn setattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        attr: libc::stat64,
        handle: Option<Self::Handle>,
        valid: SetattrValid,
    ) -> Result<usize> {
        match FileSystem::setattr(self, req.ctx, inode, attr, handle, valid) {
            Ok((st, timeout)) => {
                let out = AttrOut {
                    attr_valid: timeout.as_secs(),
                    attr_valid_nsec: timeout.subsec_nanos(),
                    dummy: 0,
                    attr: st.into(),
                };
                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn readlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize> {
        match FileSystem::readlink(self, req.ctx, inode) {
            Ok(linkname) => {
                // We need to disambiguate the option type here even though it is `None`.
                reply_ok(None::<u8>, Some(&linkname), req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn symlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        linkname: &CStr,
        parent: Self::Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> Result<usize> {
        match FileSystem::symlink(self, req.ctx, linkname, parent, name, extensions) {
            Ok(entry) => {
                let out = EntryOut::from(entry);

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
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
        extensions: Extensions,
    ) -> Result<usize> {
        match FileSystem::mknod(self, req.ctx, inode, name, mode, rdev, umask, extensions) {
            Ok(entry) => {
                let out = EntryOut::from(entry);

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn mkdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> Result<usize> {
        match FileSystem::mkdir(self, req.ctx, parent, name, mode, umask, extensions) {
            Ok(entry) => {
                let out = EntryOut::from(entry);

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn unlink<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        match FileSystem::unlink(self, req.ctx, parent, name) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn rmdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        match FileSystem::rmdir(self, req.ctx, parent, name) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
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
        match FileSystem::rename(self, req.ctx, olddir, oldname, newdir, newname, flags) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn link<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        newparent: Self::Inode,
        newname: &CStr,
    ) -> Result<usize> {
        match FileSystem::link(self, req.ctx, inode, newparent, newname) {
            Ok(entry) => {
                let out = EntryOut::from(entry);

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn open<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        kill_priv: bool,
        flags: u32,
    ) -> Result<usize> {
        match FileSystem::open(self, req.ctx, inode, kill_priv, flags) {
            Ok((handle, opts)) => {
                let out = OpenOut {
                    fh: handle.map(Into::into).unwrap_or(0),
                    open_flags: opts.bits(),
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn create<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        parent: Self::Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> Result<usize> {
        match FileSystem::create(
            self, req.ctx, parent, name, mode, kill_priv, flags, umask, extensions,
        ) {
            Ok((entry, handle, opts)) => {
                let entry_out = EntryOut {
                    nodeid: entry.inode,
                    generation: entry.generation,
                    entry_valid: entry.entry_timeout.as_secs(),
                    attr_valid: entry.attr_timeout.as_secs(),
                    entry_valid_nsec: entry.entry_timeout.subsec_nanos(),
                    attr_valid_nsec: entry.attr_timeout.subsec_nanos(),
                    attr: Attr::with_flags(entry.attr, entry.attr_flags),
                };
                let open_out = OpenOut {
                    fh: handle.map(Into::into).unwrap_or(0),
                    open_flags: opts.bits(),
                    ..Default::default()
                };

                // Kind of a hack to write both structs.
                reply_ok(Some(entry_out), Some(open_out.as_slice()), req)
            }
            Err(e) => reply_error(e, req),
        }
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
        // Split the writer into 2 pieces: one for the `OutHeader` and the rest for the data.
        let data_writer = ZcWriter(req.w.split_at(size_of::<OutHeader>()).unwrap());

        match FileSystem::read(
            self,
            req.ctx,
            inode,
            handle,
            data_writer,
            size,
            offset,
            lock_owner,
            flags,
        ) {
            Ok(count) => {
                // Don't use `reply_ok` because we need to set a custom size length for the
                // header.
                let out = OutHeader {
                    len: (size_of::<OutHeader>() + count) as u32,
                    error: 0,
                    unique: req.unique,
                };

                debug!("Replying OK, header: {:?}", out);
                req.w
                    .write_all(out.as_slice())
                    .map_err(Error::EncodeMessage)?;
                Ok(out.len as usize)
            }
            Err(e) => reply_error(e, req),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write<'a, R: io::Read + ZeroCopyReader, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        r: R,
        size: u32,
        offset: u64,
        lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> Result<usize> {
        match FileSystem::write(
            self,
            req.ctx,
            inode,
            handle,
            r,
            size,
            offset,
            lock_owner,
            delayed_write,
            kill_priv,
            flags,
        ) {
            Ok(count) => {
                let out = WriteOut {
                    size: count as u32,
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn flush<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        lock_owner: u64,
    ) -> Result<usize> {
        match FileSystem::flush(self, req.ctx, inode, handle, lock_owner) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn fsync<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize> {
        match FileSystem::fsync(self, req.ctx, inode, datasync, handle) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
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
        match FileSystem::fallocate(self, req.ctx, inode, handle, mode, offset, length) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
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
        match FileSystem::release(
            self,
            req.ctx,
            inode,
            flags,
            handle,
            flush,
            flock_release,
            lock_owner,
        ) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn statfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize> {
        match FileSystem::statfs(self, req.ctx, inode) {
            Ok(st) => reply_ok(Some(Kstatfs::from(st)), None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn setxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
        extra_flags: SetxattrFlags,
    ) -> Result<usize> {
        match FileSystem::setxattr(self, req.ctx, inode, name, value, flags, extra_flags) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn getxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
        size: u32,
    ) -> Result<usize> {
        match FileSystem::getxattr(self, req.ctx, inode, name, size) {
            Ok(GetxattrReply::Value(val)) => reply_ok(None::<u8>, Some(&val), req),
            Ok(GetxattrReply::Count(count)) => {
                let out = GetxattrOut {
                    size: count,
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn listxattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        size: u32,
    ) -> Result<usize> {
        match FileSystem::listxattr(self, req.ctx, inode, size) {
            Ok(ListxattrReply::Names(val)) => reply_ok(None::<u8>, Some(&val), req),
            Ok(ListxattrReply::Count(count)) => {
                let out = GetxattrOut {
                    size: count,
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn removexattr<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        name: &CStr,
    ) -> Result<usize> {
        match FileSystem::removexattr(self, req.ctx, inode, name) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn opendir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
    ) -> Result<usize> {
        match FileSystem::opendir(self, req.ctx, inode, flags) {
            Ok((handle, opts)) => {
                let out = OpenOut {
                    fh: handle.map(Into::into).unwrap_or(0),
                    open_flags: opts.bits(),
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn readdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize> {
        // Skip over enough bytes for the header.
        let mut cursor = req.w.split_at(size_of::<OutHeader>()).unwrap();

        let result = match FileSystem::readdir(self, req.ctx, inode, handle, size, offset) {
            Ok(mut entries) => {
                let mut total_written = 0;
                let mut err = None;
                while let Some(dirent) = entries.next() {
                    let remaining = (size as usize).saturating_sub(total_written);
                    match add_dirent(&mut cursor, remaining, dirent, None) {
                        // No more space left in the buffer.
                        Ok(0) => break,
                        Ok(bytes_written) => {
                            total_written += bytes_written;
                        }
                        Err(e) => {
                            err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(err) = err {
                    Err(err)
                } else {
                    Ok(total_written)
                }
            }
            Err(e) => Err(e),
        };

        match result {
            Ok(total_written) => reply_readdir(total_written, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn readdirplus<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        size: u32,
        offset: u64,
    ) -> Result<usize> {
        // Skip over enough bytes for the header.
        let mut cursor = req.w.split_at(size_of::<OutHeader>()).unwrap();

        // Convert to u64 so we get Copy without having it to require on Self::Inode
        let inode: u64 = inode.into();

        let result = match FileSystem::readdir(self, req.ctx, inode.into(), handle, size, offset) {
            Ok(mut entries) => {
                let mut total_written = 0;
                let mut err = None;
                while let Some(dirent) = entries.next() {
                    let mut entry_inode = None;
                    match handle_dirent(self, req, inode.into(), dirent).and_then(|(d, e)| {
                        entry_inode = Some(e.inode);
                        let remaining = (size as usize).saturating_sub(total_written);
                        add_dirent(&mut cursor, remaining, d, Some(e))
                    }) {
                        Ok(0) => {
                            // No more space left in the buffer but we need to undo the lookup
                            // that created the Entry or we will end up with mismatched lookup
                            // counts.
                            if let Some(inode) = entry_inode {
                                FileSystemInlineReply::forget(self, req, inode.into(), 1)?;
                            }
                            break;
                        }
                        Ok(bytes_written) => {
                            total_written += bytes_written;
                        }
                        Err(e) => {
                            if let Some(inode) = entry_inode {
                                FileSystemInlineReply::forget(self, req, inode.into(), 1)?;
                            }

                            if total_written == 0 {
                                // We haven't filled any entries yet so we can just propagate
                                // the error.
                                err = Some(e);
                            }

                            // We already filled in some entries. Returning an error now will
                            // cause lookup count mismatches for those entries so just return
                            // whatever we already have.
                            break;
                        }
                    }
                }
                if let Some(err) = err {
                    Err(err)
                } else {
                    Ok(total_written)
                }
            }
            Err(e) => Err(e),
        };

        match result {
            Ok(total_written) => reply_readdir(total_written, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn fsyncdir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        datasync: bool,
        handle: Self::Handle,
    ) -> Result<usize> {
        match FileSystem::fsyncdir(self, req.ctx, inode, datasync, handle) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn releasedir<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        flags: u32,
        handle: Self::Handle,
    ) -> Result<usize> {
        match FileSystem::releasedir(self, req.ctx, inode, flags, handle) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn setupmapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        vu_req: &mut T,
    ) -> Result<usize> {
        match FileSystem::setupmapping(
            self, req.ctx, inode, handle, foffset, len, flags, moffset, vu_req,
        ) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn removemapping<'a, T: FsCacheReqHandler, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        requests: Vec<RemovemappingOne>,
        vu_req: &mut T,
    ) -> Result<usize> {
        match FileSystem::removemapping(self, req.ctx, requests, vu_req) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn access<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        mask: u32,
    ) -> Result<usize> {
        match FileSystem::access(self, req.ctx, inode, mask) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn lseek<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
        handle: Self::Handle,
        offset: u64,
        whence: u32,
    ) -> Result<usize> {
        match FileSystem::lseek(self, req.ctx, inode, handle, offset, whence) {
            Ok(offset) => {
                let out = LseekOut { offset };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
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
        match FileSystem::copyfilerange(
            self, req.ctx, inode_in, handle_in, offset_in, inode_out, handle_out, offset_out, len,
            flags,
        ) {
            Ok(count) => {
                let out = WriteOut {
                    size: count as u32,
                    ..Default::default()
                };

                reply_ok(Some(out), None, req)
            }
            Err(e) => reply_error(e, req),
        }
    }

    fn syncfs<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
        inode: Self::Inode,
    ) -> Result<usize> {
        match FileSystem::syncfs(self, req.ctx, inode) {
            Ok(()) => reply_ok(None::<u8>, None, req),
            Err(e) => reply_error(e, req),
        }
    }

    fn getlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::getlk(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn setlk<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::setlk(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn setlkw<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::setlkw(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn ioctl<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::ioctl(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn bmap<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::bmap(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn poll<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        if let Err(e) = FileSystem::poll(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn notify_reply<'a, W: TypeableWriter<'a>>(
        &self,
        req: &mut RequestContext<W>,
    ) -> Result<usize> {
        if let Err(e) = FileSystem::notify_reply(self) {
            reply_error(e, req)
        } else {
            Ok(0)
        }
    }

    fn tmpfile<'a, W: TypeableWriter<'a>>(&self, req: &mut RequestContext<W>) -> Result<usize> {
        let e = FileSystem::tmpfile(self)
            .err()
            .unwrap_or_else(|| panic!("unsupported operation"));
        reply_error(e, req)
    }
}
