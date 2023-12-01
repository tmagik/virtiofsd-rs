use crate::filesystem::DirectoryIterator;
use crate::fuse;
use crate::passthrough::device_state::{
    NegotiatedOpts, PassthroughFsDeviceState, PassthroughFsDeviceStateV1,
    PreserializedHandleRepresentation, PreserializedInodeRepresentation, SerializableHandleData,
    SerializableHandleRepresentation, SerializableInodeData, SerializableInodeRepresentation,
};
use crate::passthrough::inode_store::{
    InodeData, InodeIds, RwLockInodeStoreHelpers, StrongInodeReference,
};
use crate::passthrough::stat::statx;
use crate::passthrough::{FileOrHandle, Handle, HandleData, PassthroughFs};
use crate::read_dir::ReadDir;
use std::convert::{TryFrom, TryInto};
use std::ffi::CStr;
use std::fs::File;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Helper object for constructing serializable data for inodes, using the
/// `PreserializedInodeRepresentation::Path` variant.
/// It does so by recursing through a filesystem (i.e. the shared directory), looking up all
/// entries, matching them with the inodes we have in our store, and setting
/// `InodeData.migration_info` for every such inode, using the found parent node and filename.
pub struct PathReconstructor {
    /// Reference to the filesystem for which to reconstruct inodes' paths.
    fs: Arc<PassthroughFs>,
}

impl TryFrom<PassthroughFsDeviceState> for Vec<u8> {
    type Error = io::Error;

    fn try_from(state: PassthroughFsDeviceState) -> io::Result<Self> {
        postcard::to_stdvec(&state).map_err(|err| io::Error::new(io::ErrorKind::Other, err))
    }
}

impl PathReconstructor {
    pub fn new(fs: Arc<PassthroughFs>) -> Self {
        PathReconstructor { fs }
    }

    /// Run the reconstructor: Recurse through the filesystem and reconstruct paths for all inodes,
    /// as far as possible.
    pub fn execute(self) -> io::Result<()> {
        self.fs.inodes.read().unwrap().clear_migration_info();
        if let Ok(root) = self.fs.inodes.get_strong(&fuse::ROOT_ID) {
            // Root node is special in that the destination gets no information on how to find it,
            // because that is configured by the user
            *root.get().migration_info.lock().unwrap() =
                Some(PreserializedInodeRepresentation::RootNode);

            self.recurse_from(root)
        } else {
            // No root node?  Then the filesystem is not mounted and we do not need to do anything.
            Ok(())
        }
    }

    /// Recurse from the given directory inode
    fn recurse_from(&self, inode_ref: StrongInodeReference) -> io::Result<()> {
        let dirfd = inode_ref.get().open_file(
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            &self.fs.proc_self_fd,
        )?;
        let mut dir_buf = vec![0u8; 1024];

        // Read all directory entries, check them for matches in our inode store, and recurse down
        // any directory
        loop {
            // Safe because we use nothing but this function on the FD
            let mut entries = unsafe { ReadDir::new_no_seek(&dirfd, dir_buf.as_mut()) }?;
            if entries.remaining() == 0 {
                return Ok(());
            }

            while let Some(entry) = entries.next() {
                if !self.fs.track_migration_info.load(Ordering::Relaxed) {
                    // `track_migration_info` should be set throughout the time we prepare for
                    // serialization.  `cancel_migration()` can clear it early to signal that
                    // preparation should be cancelled, so if is cleared, we will abort.
                    return Ok(());
                }

                if let Some(entry_inode) = self.discover(&inode_ref, &dirfd, entry.name)? {
                    // For directories: Recurse down
                    self.recurse_from(entry_inode)?;
                }
            }
        }
    }

    /// Check the given directory entry (parent + name) for matches in our inode store.  If we find
    /// any corresponding `InodeData` there, its `.migration_info` is set accordingly.
    /// For all directories (and directories only), return a strong reference to an inode in our
    /// store that can be used to recurse further.
    fn discover<F: AsRawFd>(
        &self,
        parent_reference: &StrongInodeReference,
        parent_fd: &F,
        name: &CStr,
    ) -> io::Result<Option<StrongInodeReference>> {
        let utf8_name = name.to_str().map_err(|err| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Cannot convert filename into UTF-8: {:?}: {err}", name),
            )
        })?;

        // Ignore these
        if utf8_name == "." || utf8_name == ".." {
            return Ok(None);
        }

        let path_fd = {
            let fd = self
                .fs
                .open_relative_to(parent_fd, name, libc::O_PATH, None)?;
            unsafe { File::from_raw_fd(fd) }
        };
        let stat = statx(&path_fd, None)?;
        let handle = self.fs.get_file_handle_opt(&path_fd, &stat)?;

        let ids = InodeIds {
            ino: stat.st.st_ino,
            dev: stat.st.st_dev,
            mnt_id: stat.mnt_id,
        };

        let is_directory = stat.st.st_mode & libc::S_IFMT == libc::S_IFDIR;

        // Be sure to limit the scope of the `.read()` lock
        {
            if let Ok(inode_ref) = self.fs.inodes.claim_inode(handle.as_ref(), &ids) {
                *inode_ref.get().migration_info.lock().unwrap() =
                    Some(PreserializedInodeRepresentation::Path {
                        parent: StrongInodeReference::clone(parent_reference),
                        filename: utf8_name.to_string(),
                    });

                return Ok(is_directory.then_some(inode_ref));
            }
        }

        // We did not find a matching entry in our inode store.  In case of non-directories, we are
        // done.
        if !is_directory {
            return Ok(None);
        }

        // However, in case of directories, we must create an entry, so we can return it.
        // (Our inode store may still have matching entries recursively downwards from this
        // directory.  Because every node is serialized referencing its parent, this directory
        // inode may end up being recursively referenced this way, we don't know yet.
        // In case there is no such entry, the refcount will eventually return to 0 before
        // `Self::execute()` returns, dropping it from the inode store again, so it will not
        // actually end up being serialized.)

        let file_or_handle = if let Some(h) = handle.as_ref() {
            FileOrHandle::Handle(self.fs.make_file_handle_openable(h)?)
        } else {
            FileOrHandle::File(path_fd)
        };

        let new_inode = InodeData {
            inode: self.fs.next_inode.fetch_add(1, Ordering::Relaxed),
            file_or_handle,
            refcount: AtomicU64::new(1),
            ids,
            mode: stat.st.st_mode,
            migration_info: Mutex::new(Some(PreserializedInodeRepresentation::Path {
                parent: StrongInodeReference::clone(parent_reference),
                filename: utf8_name.to_string(),
            })),
        };

        Ok(Some(self.fs.inodes.new_inode(new_inode)))
    }
}

impl TryFrom<&PassthroughFs> for PassthroughFsDeviceStateV1 {
    type Error = io::Error;

    /// Serialize `fs`, assuming it has been prepared for serialization (i.e. all inodes must have
    /// their migration info set)
    fn try_from(fs: &PassthroughFs) -> io::Result<Self> {
        let inodes_map = fs.inodes.read().unwrap();
        let handles_map = fs.handles.read().unwrap();

        let inodes = inodes_map
            .iter()
            .map(|inode| inode.as_ref().try_into())
            .collect::<io::Result<Vec<SerializableInodeData>>>()?;

        let handles = handles_map
            .iter()
            .map(|(handle, data)| (*handle, data.as_ref()).into())
            .collect();

        Ok(PassthroughFsDeviceStateV1 {
            inodes,
            next_inode: fs.next_inode.load(Ordering::Relaxed),

            handles,
            next_handle: fs.next_handle.load(Ordering::Relaxed),

            negotiated_opts: fs.into(),
        })
    }
}

impl From<&PassthroughFs> for NegotiatedOpts {
    fn from(fs: &PassthroughFs) -> Self {
        NegotiatedOpts {
            writeback: fs.writeback.load(Ordering::Relaxed),
            announce_submounts: fs.announce_submounts.load(Ordering::Relaxed),
            posix_acl: fs.posix_acl.load(Ordering::Relaxed),
        }
    }
}

impl TryFrom<&InodeData> for SerializableInodeData {
    type Error = io::Error;

    /// Serialize `data`, which requires that its `migration_info` is set
    fn try_from(data: &InodeData) -> io::Result<Self> {
        let inode = data.inode;
        let refcount = data.refcount.load(Ordering::Relaxed);

        let migration_info_locked = data.migration_info.lock().unwrap();
        let migration_info = migration_info_locked.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "Cannot serialize inode {} (st_dev={}, mnt_id={}, st_ino={}): \
                    Failed to construct serializable information",
                    data.inode, data.ids.dev, data.ids.mnt_id, data.ids.ino,
                ),
            )
        })?;

        // The root node (and only the root node) must have its special kind of placeholder info
        assert!(
            (inode == fuse::ROOT_ID)
                == matches!(migration_info, PreserializedInodeRepresentation::RootNode)
        );

        // Serialize the information that tells the destination how to find this inode
        let representation = migration_info.try_into().map_err(|err: io::Error| {
            io::Error::new(
                err.kind(),
                format!(
                    "Cannot serialize inode {} (st_dev={}, mnt_id={}, st_ino={}): {}",
                    data.inode, data.ids.dev, data.ids.mnt_id, data.ids.ino, err,
                ),
            )
        })?;

        Ok(SerializableInodeData {
            inode,
            refcount,
            representation,
        })
    }
}

impl TryFrom<&PreserializedInodeRepresentation> for SerializableInodeRepresentation {
    type Error = io::Error;

    /// Turn the prepared `PreserializedInodeRepresentation` into an actually serializable
    /// `SerializableInodeRepresentation`
    fn try_from(repr: &PreserializedInodeRepresentation) -> io::Result<Self> {
        Ok(match repr {
            PreserializedInodeRepresentation::RootNode => SerializableInodeRepresentation::RootNode,

            PreserializedInodeRepresentation::Path { parent, filename } => {
                // Safe: We serialize everything before we will drop the serialized state (the
                // inode store), so the strong refcount in there will outlive this weak reference
                // (which means that the ID we get will remain valid until everything is
                // serialized, i.e. that parent node will be part of the serialized state)
                let parent = unsafe { parent.get_raw() };
                let filename = filename.clone();

                let parent = parent.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Other, "No parent information".to_string())
                })?;

                SerializableInodeRepresentation::Path { parent, filename }
            }
        })
    }
}

impl From<&PreserializedHandleRepresentation> for SerializableHandleRepresentation {
    /// Turn the prepared `PreserializedHandleRepresentation` into an actually serializable
    /// `SerializableHandleRepresentation`
    fn from(repr: &PreserializedHandleRepresentation) -> Self {
        match repr {
            PreserializedHandleRepresentation::OpenInode { flags } => {
                SerializableHandleRepresentation::OpenInode { flags: *flags }
            }
        }
    }
}

impl From<(Handle, &HandleData)> for SerializableHandleData {
    /// Turn the given handle (with its data) into serializable data
    fn from(handle: (Handle, &HandleData)) -> Self {
        let representation = (&handle.1.migration_info).into();
        SerializableHandleData {
            handle: handle.0,
            inode: handle.1.inode,
            representation,
        }
    }
}

impl PreserializedInodeRepresentation {
    /// Create the migration info for an inode that is collected during the `prepare_serialization`
    /// phase
    pub fn new(parent_ref: StrongInodeReference, filename: &CStr) -> io::Result<Self> {
        let utf8_name = filename.to_str().map_err(|err| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Cannot convert filename into UTF-8: {filename:?}: {err}"),
            )
        })?;

        Ok(PreserializedInodeRepresentation::Path {
            parent: parent_ref,
            filename: utf8_name.to_string(),
        })
    }
}

impl PreserializedHandleRepresentation {
    /// Create the migration info for a handle that will be required when serializing
    pub fn new(flags: i32) -> Self {
        PreserializedHandleRepresentation::OpenInode {
            // Remove flags that make sense when the file is first opened by the guest, but which
            // we should not set when continuing to use the file after migration because they would
            // e.g. modify the file
            flags: flags & !(libc::O_CREAT | libc::O_EXCL | libc::O_TRUNC),
        }
    }
}
