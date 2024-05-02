// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::{InodeLocation, InodeMigrationInfo, InodeMigrationInfoConstructor};
use crate::fuse;
use crate::passthrough::file_handle::{self, FileOrHandle, SerializableFileHandle};
use crate::passthrough::inode_store::{InodeData, StrongInodeReference};
use crate::passthrough::util::printable_fd;
use crate::passthrough::PassthroughFs;
use crate::util::{other_io_error, ResultErrorContext};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(in crate::passthrough) struct FileHandle {
    pub handle: SerializableFileHandle,
}

pub(super) struct Constructor<'a> {
    /// Reference to the filesystem for which to reconstruct inodes' paths.
    fs: &'a PassthroughFs,
    /// Set to true when we are supposed to cancel
    cancel: Arc<AtomicBool>,
}

impl<'a> Constructor<'a> {
    pub fn new(fs: &'a PassthroughFs, cancel: Arc<AtomicBool>) -> Self {
        Constructor { fs, cancel }
    }
}

impl FileHandle {
    pub fn new(handle: SerializableFileHandle) -> Self {
        FileHandle { handle }
    }

    pub fn for_each_strong_reference<F: FnMut(StrongInodeReference)>(self, _: F) {}
}

impl From<FileHandle> for InodeLocation {
    fn from(fh: FileHandle) -> Self {
        InodeLocation::FileHandle(fh)
    }
}

impl InodeMigrationInfoConstructor for Constructor<'_> {
    fn execute(self: Box<Self>) -> io::Result<()> {
        let Ok(root) = self.fs.inodes.get_strong(fuse::ROOT_ID) else {
            // Now double-check that our inode's `migration_info` is set -- if it is not, the path
            return Ok(());
        };

        let root_info = root.get();

        let mig_info = InodeMigrationInfo::new_root(&self.fs.cfg, &root_info.file_or_handle)?;
        *root_info.migration_info.lock().unwrap() = Some(mig_info);

        self.fs.inodes.for_each(|inode_data| {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(other_io_error("Cancelled serialization preparation"));
            }

            // Migration info is automatically cleared before `execute()`, so if we find migration
            // info here, it must be up-to-date, and we don't need to fill it in.
            // (May come from filling in the root node's information above, or from calling
            // `serialize_inode()` below, or from runtime functionality in `PassthroughFs` that
            // sets migration info when the guest looks up new nodes etc.)
            if inode_data.migration_info.lock().unwrap().is_some() {
                return Ok(());
            }

            if let Err(err) = self.serialize_inode(&inode_data) {
                let inode = inode_data.inode;
                let inode_path = match inode_data.get_file() {
                    Ok(f) => printable_fd(&f, Some(&self.fs.proc_self_fd)),
                    Err(_) => String::from("path not found"),
                };
                error!("Inode {inode} ({inode_path:?}): {err}")
            }

            Ok(())
        })
    }
}

impl Constructor<'_> {
    fn serialize_inode(&self, inode_data: &InodeData) -> io::Result<()> {
        let handle: SerializableFileHandle = match &inode_data.file_or_handle {
            FileOrHandle::File(file) => file_handle::FileHandle::from_fd_fail_hard(file)
                .err_context(|| "Failed to generate file handle")?
                .into(),
            FileOrHandle::Handle(handle) => {
                if handle.was_incoming() {
                    // File handles that are still retained from a previous migration have mount
                    // IDs that are not necessarily valid on this host.  Re-generate those handles.
                    let file = handle
                        .open(libc::O_PATH)
                        .err_context(|| "Failed to open file handle")?;
                    file_handle::FileHandle::from_fd_fail_hard(&file)
                        .err_context(|| "Failed to generate file handle")?
                        .into()
                } else {
                    handle.inner().into()
                }
            }
            FileOrHandle::Invalid(err) => return Err(io::Error::new(err.kind(), Arc::clone(err))),
        };

        let mig_info = InodeMigrationInfo::new_internal(
            &self.fs.cfg,
            FileHandle::new(handle.clone()),
            || Ok(handle),
        )?;

        *inode_data.migration_info.lock().unwrap() = Some(mig_info);
        Ok(())
    }
}
