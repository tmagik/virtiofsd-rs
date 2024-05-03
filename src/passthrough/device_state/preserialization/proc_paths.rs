// Copyright 2024 Red Hat, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use super::{InodeMigrationInfo, InodeMigrationInfoConstructor};
use crate::fuse;
use crate::passthrough::inode_store::{InodeData, StrongInodeReference};
use crate::passthrough::util::relative_path;
use crate::passthrough::PassthroughFs;
use crate::util::{other_io_error, ResultErrorContext};
use std::ffi::{CStr, CString};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(super) struct Constructor<'a> {
    fs: &'a PassthroughFs,
    cancel: Arc<AtomicBool>,
}

impl<'a> Constructor<'a> {
    pub fn new(fs: &'a PassthroughFs, cancel: Arc<AtomicBool>) -> Self {
        Constructor { fs, cancel }
    }
}

impl<'a> InodeMigrationInfoConstructor for Constructor<'a> {
    fn execute(self: Box<Self>) -> io::Result<()> {
        let Ok(root) = self.fs.inodes.get_strong(fuse::ROOT_ID) else {
            // No root node?  Then the filesystem is not mounted and we do not need to do anything.
            return Ok(());
        };

        let root_info = root.get();

        let mig_info = InodeMigrationInfo::new_root(&self.fs.cfg, &root_info.file_or_handle)?;
        *root_info.migration_info.lock().unwrap() = Some(mig_info);

        let shared_dir_path = root_info.get_path(&self.fs.proc_self_fd)?;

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

            // Print errors, but do not abort the iteration.  Inodes without their migration info
            // filled in are going to be serialized as invalid inodes, for the destination to
            // decide how to handle them.
            if let Err(err) = self.serialize_inode(inode_data, &root, &shared_dir_path) {
                error!("{err}");
            }

            Ok(())
        })
    }
}

impl Constructor<'_> {
    fn serialize_inode(
        &self,
        inode_data: Arc<InodeData>,
        shared_dir_root: &StrongInodeReference,
        shared_dir_path: &CStr,
    ) -> io::Result<()> {
        let inode = inode_data.inode;
        let inode_path = inode_data
            .get_path(&self.fs.proc_self_fd)
            .err_context(|| format!("Inode {inode}"))?;
        let in_shared_dir_path = relative_path(&inode_path, shared_dir_path)
            .err_context(|| format!("Inode {inode} ({inode_path:?})"))?;

        let in_shared_dir_path = in_shared_dir_path.to_str().map_err(|_| {
            other_io_error(format!("Inode {inode}: Path {inode_path:?} is not UTF-8"))
        })?;

        // Ensure all inodes along the path to this inode have their `migration_info` set
        let path = Path::new(in_shared_dir_path);
        let mut parent = shared_dir_root.clone();
        for element in path {
            // We already checked that the whole path is UTF-8, so unwrapping `to_str()` is
            // safe; and it was originally a C string, so must not contain inner NULs, so
            // unwrapping `CString::new()` is also safe
            let element_cstr = CString::new(element.to_str().unwrap()).unwrap();
            let entry = self
                .fs
                .do_lookup(parent.get().inode, &element_cstr)
                .err_context(|| format!("{element:?} in {in_shared_dir_path:?}"))?;

            // Must succeed, we have a strong reference
            let entry_data = self.fs.inodes.get(entry.inode).unwrap();
            // Safe: `entry.inode` is a leaked strong reference
            let entry_inode =
                unsafe { StrongInodeReference::new_no_increment(entry_data, &self.fs.inodes) };

            {
                let entry_data = entry_inode.get();
                let mut mig_info = entry_data.migration_info.lock().unwrap();
                if mig_info.is_none() {
                    *mig_info = Some(InodeMigrationInfo::new(
                        &self.fs.cfg,
                        parent,
                        &element_cstr,
                        &entry_data.file_or_handle,
                    )?);
                }
            }

            parent = entry_inode;
        }

        // Now double-check that our inode's `migration_info` is set -- if it is not, the path
        // we got from /proc/self/fd must have been incorrect
        if inode_data.migration_info.lock().unwrap().is_none() {
            return Err(other_io_error(format!(
                "Inode {}: /proc/self/fd reported path {:?}, which does not seem to match",
                inode_data.inode, inode_path
            )));
        }

        Ok(())
    }
}
