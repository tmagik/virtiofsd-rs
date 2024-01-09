/// Deserialization functionality (i.e. what happens in
/// `SerializableFileSystem::deserialize_and_apply()`): Take a plain vector of bytes, deserialize
/// it into our serializable structs ('serialized' module), and then apply the information from
/// there to a `PassthroughFs`, restoring the state from the migration source.
use crate::fuse;
use crate::passthrough::device_state::preserialization::HandleMigrationInfo;
use crate::passthrough::device_state::serialized;
use crate::passthrough::inode_store::{
    Inode as InodeId, InodeData, InodeIds, InodeStore, StrongInodeReference,
};
use crate::passthrough::stat::statx;
use crate::passthrough::util::openat;
use crate::passthrough::{
    FileOrHandle, HandleData, HandleDataFile, OnRestoreError, PassthroughFs, StatExt,
};
use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::io;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

impl TryFrom<Vec<u8>> for serialized::PassthroughFs {
    type Error = io::Error;

    /// Root of deserialization: Turn plain bytes into a structured `serialized::PassthroughFs`
    fn try_from(serialized: Vec<u8>) -> io::Result<Self> {
        postcard::from_bytes(&serialized).map_err(|err| io::Error::new(io::ErrorKind::Other, err))
    }
}

impl serialized::PassthroughFsV1 {
    /// Apply the state represented in `self: PassthroughFsV1` to the given actual filesystem state
    /// `fs: &PassthroughFs` (i.e. restore the inode store, open handles, etc.)
    pub(super) fn apply(mut self, fs: &PassthroughFs) -> io::Result<()> {
        // Apply options as negotiated with the guest on the source
        self.negotiated_opts.apply(fs)?;

        *fs.inodes.write().unwrap() = InodeStore::default();

        // Some inodes may depend on other inodes being deserialized before them, so trying to
        // deserialize them without their dependency being fulfilled will return `false` below,
        // asking to be deferred.  Therefore, it may take multiple iterations until we have
        // successfully deserialized all inodes.
        // (However serialized inodes are represented, it must be ensured that no loops occur in
        // such dependencies.)
        while !self.inodes.is_empty() {
            let mut i = 0;
            let mut processed_any = false;
            while i < self.inodes.len() {
                if self.inodes[i].deserialize_with_fs(fs)? {
                    // All good
                    self.inodes.remove(i);
                    processed_any = true;
                } else {
                    // Process this inode later (e.g. needs to resolve a reference to a parent node
                    // that has not yet been deserialized)
                    i += 1;
                }
            }

            if !processed_any {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "Unresolved references between serialized inodes",
                ));
            }
        }

        fs.next_inode.store(self.next_inode, Ordering::Relaxed);

        // Reconstruct handles (i.e., open those files)
        *fs.handles.write().unwrap() = BTreeMap::new();
        for handle in self.handles {
            handle.deserialize_with_fs(fs)?;
        }

        fs.next_handle.store(self.next_handle, Ordering::Relaxed);

        Ok(())
    }
}

impl serialized::NegotiatedOpts {
    /// Apply the options negotiated with the guest on the source side to `fs`'s configuration
    fn apply(self, fs: &PassthroughFs) -> io::Result<()> {
        if !fs.cfg.writeback && self.writeback {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Migration source wants writeback enabled, but it is disabled on the destination",
            ));
        } else {
            // We can safely disable writeback, because that is done anyway if the guest does not
            // support it
            fs.writeback.store(self.writeback, Ordering::Relaxed);
        }

        if !fs.cfg.announce_submounts && self.announce_submounts {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Migration source wants announce-submounts enabled, but it is disabled on the \
                 destination",
            ));
        } else {
            // We can safely disable announce-submounts, because that is done anyway if the guest
            // does not support it
            fs.announce_submounts
                .store(self.announce_submounts, Ordering::Relaxed);
        }

        if !fs.cfg.posix_acl && self.posix_acl {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Migration source wants posix ACLs enabled, but it is disabled on the destination",
            ));
        } else {
            // We can safely disable posix ACLs, because that is done anyway if the guest does not
            // support it
            fs.posix_acl.store(self.posix_acl, Ordering::Relaxed);
        }

        Ok(())
    }
}

impl serialized::Inode {
    fn deserialize_path(
        fs: &PassthroughFs,
        parent: &InodeId,
        filename: &str,
    ) -> io::Result<Option<(StatExt, FileOrHandle)>> {
        let parent_data = match fs.inodes.read().unwrap().get(parent).map(Arc::clone) {
            Some(data) => data,
            None => return Ok(None), // Defer deserialization until `parent` is present
        };

        // Safe because the migration source guarantees that this reference is included in
        // the parent node's refcount.  Once we have deserialized this inode, we must drop
        // that reference, and dropping this object will achieve that.
        let parent_ref =
            unsafe { StrongInodeReference::new_no_increment(parent_data, Arc::clone(&fs.inodes)) };

        let parent_fd = parent_ref.get().get_file()?;
        let fd = openat(
            &parent_fd,
            filename,
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "Opening {{fd:{}}}/{}: {}",
                    parent_fd.as_raw_fd(),
                    filename,
                    err
                ),
            )
        })?;

        let st = statx(&fd, None)?;
        let handle = fs.get_file_handle_opt(&fd, &st)?;

        let file_or_handle = if let Some(h) = handle.as_ref() {
            FileOrHandle::Handle(fs.make_file_handle_openable(h)?)
        } else {
            FileOrHandle::File(fd)
        };

        Ok(Some((st, file_or_handle)))
    }

    /// Deserialize this inode into `fs`'s inode store.  Return `Ok(true)` on success, `Err(_)` on
    /// error, and `Ok(false)` when there is a dependency to another inode that has not yet been
    /// deserialized, so deserialization should be re-attempted later.
    fn deserialize_with_fs(&self, fs: &PassthroughFs) -> io::Result<bool> {
        let (st, file_or_handle) = match &self.location {
            serialized::InodeLocation::RootNode => {
                assert!(self.id == fuse::ROOT_ID);

                // We open the root node ourselves (from the configuration the user gave us)...
                fs.open_root_node()?;
                // ...and only take the refcount from the source, ignoring filename and parent
                // information.  Note that we must not call `fs.open_root_node()` before we have
                // the correct refcount, or deserializing child nodes (which drops one reference
                // each) would quickly reduce the refcount below 0.
                fs.inodes
                    .read()
                    .unwrap()
                    .get(&fuse::ROOT_ID)
                    .unwrap()
                    .refcount
                    .store(self.refcount, Ordering::Relaxed);

                return Ok(true);
            }

            serialized::InodeLocation::Path { parent, filename } => {
                assert!(self.id != fuse::ROOT_ID);
                match Self::deserialize_path(fs, parent, filename) {
                    Ok(Some(x)) => x,
                    Ok(None) => return Ok(false), // defer
                    Err(err) => match fs.cfg.on_restore_error {
                        OnRestoreError::Abort => return Err(err),
                        OnRestoreError::GuestError => {
                            warn!("Invalid inode {} indexed: {}", self.id, err);
                            let inode_data = InodeData {
                                inode: self.id,
                                file_or_handle: FileOrHandle::Invalid(Arc::new(err)),
                                refcount: AtomicU64::new(self.refcount),
                                ids: Default::default(),
                                mode: Default::default(),
                                migration_info: Default::default(),
                            };
                            fs.inodes.write().unwrap().insert(Arc::new(inode_data));
                            return Ok(true);
                        }
                    },
                }
            }
        };

        let inode_data = InodeData {
            inode: self.id,
            file_or_handle,
            refcount: AtomicU64::new(self.refcount),
            ids: InodeIds {
                ino: st.st.st_ino,
                dev: st.st.st_dev,
                mnt_id: st.mnt_id,
            },
            mode: st.st.st_mode,
            migration_info: Mutex::new(None),
        };
        fs.inodes.write().unwrap().insert(Arc::new(inode_data));
        Ok(true)
    }
}

impl serialized::Handle {
    /// Deserialize this handle into `fs`'s handle map.
    fn deserialize_with_fs(&self, fs: &PassthroughFs) -> io::Result<()> {
        let inode_store = fs.inodes.read().unwrap();
        let inode = inode_store.get(&self.inode).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Inode {} not found", self.inode),
            )
        })?;
        if let FileOrHandle::Invalid(err) = &inode.file_or_handle {
            warn!(
                "Invalid inode {} ({}) is open in guest (handle {})",
                self.inode, err, self.id
            );
        }

        let (file, migration_info) = match self.source {
            serialized::HandleSource::OpenInode { flags } => {
                let file = match &inode.file_or_handle {
                    FileOrHandle::Invalid(err) => HandleDataFile::Invalid(Arc::clone(err)),
                    _ => HandleDataFile::File(RwLock::new(
                        inode.open_file(flags, &fs.proc_self_fd)?.into_file()?,
                    )),
                };
                let migration_info = HandleMigrationInfo::OpenInode { flags };
                (file, migration_info)
            }
        };

        let handle_data = HandleData {
            inode: self.inode,
            file,
            migration_info,
        };
        fs.handles
            .write()
            .unwrap()
            .insert(self.id, Arc::new(handle_data));
        Ok(())
    }
}
