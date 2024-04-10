// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Creates and runs a connection to the FUSE server.

use crate::dev_fuse::{self, DevFuseServer};
use crate::util::ResultErrorContext;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use vhost::vhost_user::Listener;

/// Represents a connection to a FUSE client (the in-kernel FUSE driver).
pub enum FuseClientConnection {
    /// Socket connection to a vhost-user front-end with a guest kernel
    VhostUser(Listener),
    /// /dev/fuse FD, i.e. connected to the host kernel
    DevFuse(DevFuseServer),
}

impl FuseClientConnection {
    /// Listen to incoming vhost-user connections on the given socket FD
    pub fn new_vhost_user_fd(fd: RawFd) -> Self {
        let listener = unsafe { Listener::from_raw_fd(fd) };
        FuseClientConnection::VhostUser(listener)
    }

    /// Listen to incoming vhost-user connections on the given socket path.
    /// The socket on this path will be deleted when the returend `FuseClientConnection` object is
    /// dropped; use `.drop_without_delete()` to prevent that.
    pub fn new_vhost_user_path(path: &str) -> vhost::Result<Self> {
        let listener = Listener::new(path, true)?;
        Ok(FuseClientConnection::VhostUser(listener))
    }

    /// Mount the given connection to a FUSE client (via /dev/fuse) to the given mountpoint, and
    /// set up auto-unmounting when virtiofsd exits.
    pub fn new_dev_fuse(mut con: DevFuseServer, mountpoint: &str) -> io::Result<Self> {
        con.mount(String::from(mountpoint))
            .err_context(|| "Failed to mount")?;

        if let Err(err) =
            dev_fuse::setup_auto_unmount().err_context(|| "Failed to set up FUSE auto-unmount")
        {
            dev_fuse::unmount_all();
            return Err(err);
        }

        Ok(FuseClientConnection::DevFuse(con))
    }

    /// Drop this object without deleting the underlying socket file, in case it was created via
    /// `Self::new_vhost_user_path()`
    pub fn drop_without_delete(self) {
        match self {
            FuseClientConnection::VhostUser(listener) => {
                let fd = listener.as_raw_fd();

                // `vhost::Listener` beside closing the FD, it will remove the socket, if dropped
                std::mem::forget(listener);

                // Let's close the FD without removing the socket file
                // SAFETY: `fd` is open and nobody owns it
                let fd = unsafe { OwnedFd::from_raw_fd(fd) };
                drop(fd);
            }

            FuseClientConnection::DevFuse(_) => (),
        }
    }
}
