// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
//
// This module allows creating a thread with the current privileges (i.e. root), and then switching
// the current thread to an arbitrary (less privileged) UID to reduce guest privileges.  The
// privileged thread then allows a very limited set of operations (specifically opening file
// handles) that can be used internally by virtiofsd, without granting the guest any such
// privileges.

use crate::passthrough::file_handle::OpenableFileHandle;
use crate::passthrough::util::other_io_err;

use std::fs::File;
use std::sync::{mpsc, OnceLock};
use std::{fmt, io, thread};

static GLOBAL_PRIVILEGED_THREAD: OnceLock<PrivilegedThread> = OnceLock::new();

pub struct PrivilegedThread {
    channel: mpsc::Sender<PrivilegedCommand>,
}

struct PrivilegedThreadData {
    channel: mpsc::Receiver<PrivilegedCommand>,
}

enum PrivilegedCommand {
    FileHandle {
        // Sender must guarantee this lives until the result is received through `fd_channel`
        fh: &'static OpenableFileHandle,
        flags: libc::c_int,
        fd_channel: mpsc::SyncSender<io::Result<File>>,
    },
}

/// Create a global static `PrivilegedThread` (accessible via `privileged_thread()`) that runs with
/// the current UID, then switch the current thread to `new_uid`.  This does not affect any other
/// existing threads, so should be run before any other thread is created.
pub fn create_global_and_switch_uid(new_uid: u16) -> io::Result<()> {
    let (sender, receiver) = mpsc::channel();

    thread::Builder::new()
        .name("privileged".into())
        .spawn(move || {
            let thread_data = PrivilegedThreadData { channel: receiver };
            thread_data.run();
        })?;

    let pt = PrivilegedThread { channel: sender };
    GLOBAL_PRIVILEGED_THREAD.set(pt).expect("privileged_thread::create_global_and_switch_uid() called twice");

    // Safe: Will either succeed and switch to the user-requested UID, or fail
    let ret = unsafe {
        libc::syscall(
            libc::SYS_setresuid,
            new_uid as libc::uid_t,
            new_uid as libc::uid_t,
            new_uid as libc::uid_t,
        )
    };
    if ret < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(err.kind(), format!("Failed to drop to UID {}: {}", new_uid, err)));
    }

    Ok(())
}

impl PrivilegedThread {
    pub fn open_file_handle(
        &self,
        fh: &OpenableFileHandle,
        flags: libc::c_int,
    ) -> io::Result<File> {
        let (fd_send, fd_recv) = mpsc::sync_channel(1);
        // Increase the lifetime so we can send the reference to the privileged thread.  It
        // requires that this reference lives until we read the `fd_channel` result, which it will
        // (unless sending fails, in which case the privileged thread should not receive the
        // reference at all).
        let fh = unsafe {
            std::mem::transmute::<&'_ OpenableFileHandle, &'static OpenableFileHandle>(fh)
        };
        self.channel
            .send(PrivilegedCommand::FileHandle {
                fh,
                flags,
                fd_channel: fd_send,
            })
            .map_err(other_io_err)?;
        fd_recv.recv().map_err(other_io_err)?
    }
}

pub fn privileged_thread() -> Option<&'static PrivilegedThread> {
    GLOBAL_PRIVILEGED_THREAD.get()
}

impl fmt::Debug for PrivilegedThread {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> Result<(), fmt::Error> {
        write!(fmt, "PrivilegedThread {{ channel: <opaque> }}")
    }
}

impl PrivilegedThreadData {
    fn run(self) {
        while let Ok(command) = self.channel.recv() {
            match command {
                PrivilegedCommand::FileHandle {
                    fh,
                    flags,
                    fd_channel,
                } => {
                    fd_channel.send(fh.open(flags)).unwrap();
                }
            }
        }
    }
}
