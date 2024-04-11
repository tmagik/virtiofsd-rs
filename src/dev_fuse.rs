// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Provide functionality to connect virtiofsd to /dev/fuse (i.e. not using virtio-fs).

use crate::buffer_io::buffer;
use crate::filesystem::FileSystem;
use crate::server::{self, Server};
use crate::{fuse, util};
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::Mutex;

/// Represents a connection to a /dev/fuse device
pub struct DevFuseServer {
    readonly: bool,
    max_read: usize,
    dev_fuse_fd: Option<File>,
}

/// List of FUSE mounts to be unmounted via `unmount_all()`
static FUSE_MOUNTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl DevFuseServer {
    pub fn new(readonly: bool, max_read: usize) -> Self {
        DevFuseServer {
            readonly,
            max_read,
            dev_fuse_fd: None,
        }
    }

    /// Mount the FUSE filesystem on the given mount point, using the fusermount3 helper program
    pub fn mount(&mut self, mountpoint: String) -> io::Result<()> {
        // fusermount opens /dev/fuse, mounts it (i.e. adds fd={} to the mount options and calls
        // `mount()`), and then returns it as an SCM_RIGHTS ancillary message via a Unix socket
        // (that we provide through the _FUSE_COMMFD environment variable).

        let (send_socket, recv_socket) = UnixStream::pair()?;
        // Clear CLOEXEC
        unsafe { libc::fcntl(send_socket.as_raw_fd(), libc::F_SETFD, 0) };

        let rw = if self.readonly { "ro" } else { "rw" };
        let mountopts = format!("{},max_read={}", rw, self.max_read);

        let result = Command::new("fusermount3")
            .args(["-o", &mountopts, &mountpoint])
            .env("_FUSE_COMMFD", format!("{}", send_socket.as_raw_fd()))
            .output()
            .map_err(|err| io::Error::other(format!("Failed to execute fusermount3: {err}")))?;
        if !result.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&result.stderr).trim(),
            ));
        }

        let (_, mut fds) = recv_fds_from_socket::<u8>(recv_socket)?;
        self.dev_fuse_fd = Some(fds.pop().ok_or(io::ErrorKind::Other)?);
        FUSE_MOUNTS.lock().unwrap().push(mountpoint);

        Ok(())
    }

    /// Indefinitely fetch FUSE requests, hand them to `fs` for processing, and return them to the
    /// FUSE kernel driver.
    pub fn request_loop<F: FileSystem + Sync>(&mut self, fs: F) -> crate::Result<()> {
        let Some(mut dev_fuse_fd) = self.dev_fuse_fd.as_ref() else {
            return Err(crate::Error::DecodeMessage(io::Error::other("Not mounted")));
        };

        let server = Server::new(fs);

        // As defined by the FUSE kernel driver, this is the minimum read size (enough to contain
        // any kind of request)
        let fuse_in_size = std::cmp::max(
            8192,
            size_of::<fuse::InHeader>()
                + size_of::<fuse::WriteIn>()
                + server::MAX_BUFFER_SIZE as usize,
        );
        // Our response buffer must be able to hold all kinds of read responses, and just in
        // general be big enough for other responses, too
        let fuse_out_size = std::cmp::max(8192, size_of::<fuse::OutHeader>() + self.max_read);

        let mut fuse_in_buf = vec![0u8; fuse_in_size];
        let mut fuse_out_buf = vec![0u8; fuse_out_size];

        loop {
            let len = dev_fuse_fd.read(&mut fuse_in_buf).map_err(|err| {
                crate::Error::DecodeMessage(io::Error::new(
                    err.kind(),
                    format!("Failed to read from /dev/fuse: {err}"),
                ))
            })?;

            let reader = buffer::ReadWrite::new(vec![&mut fuse_in_buf[..len]]);
            let writer = buffer::ReadWrite::new(vec![&mut fuse_out_buf]);

            let out_len =
                server.handle_message(reader, writer, None::<&mut vhost::vhost_user::Backend>)?;

            dev_fuse_fd
                .write_all(&fuse_out_buf[..out_len])
                .map_err(crate::Error::FlushMessage)?;
        }
    }
}

/// Unmount a FUSE filesystem on the given mount point, using the fusermount3 helper program
fn unmount(mountpoint: &str) -> io::Result<()> {
    // Better use lazy unmounting.  Otherwise, this will surely fail with EBUSY when we have to
    // exit during initialization, i.e. before FUSE INIT has been processed.
    let result = Command::new("fusermount3")
        .args(["-uz", mountpoint])
        .output()
        .map_err(|err| io::Error::other(format!("Failed to execute fusermount3: {err}")))?;

    if result.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&result.stderr).trim(),
        ))
    }
}

/// Unmount all FUSE filesystems that have been mounted via `DevFuseServer.mount()` so far (as
/// registered in the `FUSE_MOUNTS` list)
pub fn unmount_all() {
    let mut fuse_mounts = FUSE_MOUNTS.lock().unwrap();
    for mp in fuse_mounts.drain(..) {
        if let Err(e) = unmount(&mp) {
            warn!("Failed to unmount '{mp}': {e}");
        }
    }
}

/// Fork off the current process, so the parent can await its termination and then run
/// `unmount_all()`, to automatically unmount all filesystems that have been mounted until now.
/// Note that this should be done before setting up seccomp filters, and outside of a sandbox.
pub fn setup_auto_unmount() -> io::Result<()> {
    let child = util::sfork()?;
    if child == 0 {
        // Clear mount list.  Our parent is going to take care of it now.
        // (For the unusual but imaginable case where someone wants to mount another filesystem
        // after calling this function once, and then calls this function again to have this other
        // filesystem be unmounted, too.)
        FUSE_MOUNTS.lock().unwrap().clear();
        return Ok(());
    }

    // Ignore SIGINT, let it be handled by our child, so we can unmount all FUSE filesystems after
    // it has exited
    unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };

    let mut status = 0;
    // Safe: status pointer is valid and we read it only on success
    let exit_code = if unsafe { libc::waitpid(child, &mut status, 0) } == child {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            -libc::WTERMSIG(status)
        } else {
            libc::EXIT_FAILURE
        }
    } else {
        error!("Error during waitpid()");
        libc::EXIT_FAILURE
    };

    unmount_all();

    std::process::exit(exit_code)
}

/// Receive up to 16 FDs from the given Unix socket connection, as an SCM_RIGHTS ancillary message
/// accompanying a data object of type `T`.  Always expect at least one FD, and return an error if
/// none were received.
fn recv_fds_from_socket<T: Sized>(con: UnixStream) -> io::Result<(T, Vec<File>)> {
    #[derive(Copy, Clone)]
    #[repr(C, packed)]
    struct CmsgFds {
        header: libc::cmsghdr,
        fds: [RawFd; 16],
    }

    let mut cmsg = CmsgFds {
        header: libc::cmsghdr {
            cmsg_len: 0,
            cmsg_level: 0,
            cmsg_type: 0,
        },
        fds: [-1; 16],
    };

    let mut data = unsafe {
        #[allow(clippy::uninit_assumed_init)]
        MaybeUninit::<T>::uninit().assume_init()
    };
    let mut data_iov = libc::iovec {
        iov_base: &mut data as *mut T as *mut libc::c_void,
        iov_len: size_of::<T>(),
    };

    let mut msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut data_iov as *mut libc::iovec,
        msg_iovlen: 1,
        msg_control: &mut cmsg as *mut CmsgFds as *mut libc::c_void,
        msg_controllen: size_of::<CmsgFds>(),
        msg_flags: 0,
    };

    let mut remaining = size_of::<T>() as isize;
    while remaining > 0 {
        let ret = unsafe { libc::recvmsg(con.as_raw_fd(), &mut msg as *mut libc::msghdr, 0) };
        match ret.cmp(&0) {
            std::cmp::Ordering::Less => {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            std::cmp::Ordering::Equal => return Err(io::ErrorKind::ConnectionAborted.into()),

            std::cmp::Ordering::Greater => {
                remaining -= ret;
                if remaining > 0 {
                    data_iov.iov_base =
                        (data_iov.iov_base as usize + ret as usize) as *mut libc::c_void;
                    data_iov.iov_len = remaining as usize;
                }
            }
        }
    }

    if cmsg.header.cmsg_len <= size_of::<libc::cmsghdr>() {
        return Err(io::Error::other(
            "Failed to receive FDs through Unix socket (received none)",
        ));
    }

    // SOL_SOCKET?
    if cmsg.header.cmsg_level != 1 {
        let cmsg_level = cmsg.header.cmsg_level;
        return Err(io::Error::other(format!(
            "Failed to receive FDs through Unix socket (expected cmsg_level == 1, got {cmsg_level})",
        )));
    }

    // SCM_RIGHTS?
    if cmsg.header.cmsg_type != 1 {
        let cmsg_type = cmsg.header.cmsg_type;
        return Err(io::Error::other(format!(
            "Failed to receive FDs through Unix socket (expected cmsg_type == 1, got {cmsg_type})",
        )));
    }

    let fd_count = (cmsg.header.cmsg_len - size_of::<libc::cmsghdr>()) / size_of::<RawFd>();
    let mut fds = Vec::with_capacity(fd_count);
    // Cannot use `iter().map().collect()` because `cmsg.fds` may be unaligned
    for i in 0..fd_count {
        fds.push(unsafe { File::from_raw_fd(cmsg.fds[i]) });
    }
    Ok((data, fds))
}
