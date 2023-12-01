use crate::filesystem::{DirectoryIterator, SerializableFileSystem};
use crate::fuse;
use crate::passthrough::inode_store::{
    Inode, InodeData, InodeIds, InodeStore, RwLockInodeStoreHelpers, StrongInodeReference,
};
use crate::passthrough::stat::statx;
use crate::passthrough::util::openat;
use crate::passthrough::{FileOrHandle, Handle, HandleData, PassthroughFs};
use crate::read_dir::ReadDir;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::convert::{TryFrom, TryInto};
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Full serialized device state (for `PassthroughFs`).  This is an enum so in case incompatible
/// changes have to be made, new version variants can be added while still being able to migrate
/// from older versions.
#[derive(Debug, Deserialize, Serialize)]
enum PassthroughFsDeviceState {
    /// Initial version
    V1(PassthroughFsDeviceStateV1),
}

#[derive(Debug, Deserialize, Serialize)]
struct PassthroughFsDeviceStateV1 {
    /// List of all looked up inodes
    inodes: Vec<SerializableInodeData>,
    /// Next free index for inode IDs
    next_inode: u64,

    /// List of all open files (handles)
    handles: Vec<SerializableHandleData>,
    /// Next free index for handle IDs
    next_handle: u64,

    /// Remember which options have been negotiated during INIT
    negotiated_opts: NegotiatedOpts,
}

/// Options that can be negotiated during INIT, i.e. ones for which we must remember whether we
/// have enabled them after negotiating with the guest
#[derive(Debug, Deserialize, Serialize)]
struct NegotiatedOpts {
    writeback: bool,
    announce_submounts: bool,
    posix_acl: bool,
}

/// Serializable data for an inode that has been looked up
#[derive(Debug, Deserialize, Serialize)]
struct SerializableInodeData {
    /// ID
    inode: Inode,

    /// Current refcount
    refcount: u64,

    /// Representation of this inode that allows the destination to find it
    representation: SerializableInodeRepresentation,
}

/// Serializable representation of some inode that allows the destination to find it
#[derive(Debug, Deserialize, Serialize)]
enum SerializableInodeRepresentation {
    /// The root node is not represented at all; the destination is supposed to find it on its own
    RootNode,

    /// Represented by its path: The destination will have to open the given filename
    Path {
        /// ID of the parent inode; ignored for the root node (`.inode == fuse::ROOT_ID`)
        parent: Inode,

        /// A filename relative to the parent that allows opening this inode.  Note that using
        /// `String` restricts us to paths that can be represented as UTF-8, which is not
        /// necessarily a restriction that all operating systems have.  However, we need to use
        /// some common encoding (i.e., cannot use `OsString`), or otherwise we could not migrate
        /// between operating systems using different string representations.
        /// Ignored for the root node (`.inode == fuse::ROOT_ID`).
        filename: String,
    },
}

/// Precursor to `SerializableInodeRepresentation` that is constructed while serialization is being
/// prepared, and will then be transformed into the latter at the time of serialization
pub enum PreserializedInodeRepresentation {
    RootNode,

    Path {
        parent: StrongInodeReference,
        filename: String,
    },
}

/// Serializable representation of an open file (a handle)
#[derive(Debug, Deserialize, Serialize)]
struct SerializableHandleData {
    /// ID
    handle: Handle,

    /// Inode to which this handle refers
    inode: Inode,

    /// Representation of this handle that allows the destination to open it
    representation: SerializableHandleRepresentation,
}

/// Serializable representation of some handle that allows the destination to open it
#[derive(Debug, Deserialize, Serialize)]
enum SerializableHandleRepresentation {
    /// Represented by the `open(2)` flags that allow the destination to open the associated inode
    /// to restore the handle
    OpenInode {
        /// Flags passed to `openat(2)`
        flags: i32,
    },
}

/// Precursor to `SerializableHandleRepresentation` that is constructed while serialization is
/// being prepared, and will then be transformed into the latter at the time of serialization
pub enum PreserializedHandleRepresentation {
    OpenInode { flags: i32 },
}

/// Helper object for constructing serializable data for inodes, using the
/// `PreserializedInodeRepresentation::Path` variant.
/// It does so by recursing through a filesystem (i.e. the shared directory), looking up all
/// entries, matching them with the inodes we have in our store, and setting
/// `InodeData.migration_info` for every such inode, using the found parent node and filename.
struct PathReconstructor {
    /// Reference to the filesystem for which to reconstruct inodes' paths.
    fs: Arc<PassthroughFs>,
}

impl PathReconstructor {
    fn new(fs: Arc<PassthroughFs>) -> Self {
        PathReconstructor { fs }
    }

    /// Run the reconstructor: Recurse through the filesystem and reconstruct paths for all inodes,
    /// as far as possible.
    fn execute(self) -> io::Result<()> {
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

impl SerializableFileSystem for PassthroughFs {
    fn prepare_serialization(self: &Arc<Self>) -> io::Result<()> {
        // Set this so the filesystem code knows that every node is supposed to have up-to-date
        // migration information.  For example, nodes that are created after they would have been
        // visited by the reconstructor below will not get migration info, unless the general
        // filesystem code makes an effort to set it (when the node is created).
        self.track_migration_info.store(true, Ordering::Relaxed);

        let cloned_fs = Arc::clone(self);
        let mut thread_handle_mutex_guard = self.serialization_prepare_thread.lock().unwrap();

        if thread_handle_mutex_guard.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Already preparing for serialization".to_string(),
            ));
        }

        // Create the reconstructor (which reconstructs parent+filename information for each node
        // in our inode store), and run it in its own thread
        let reconstructor = PathReconstructor::new(cloned_fs);
        let thread_handle = std::thread::spawn(move || reconstructor.execute());

        *thread_handle_mutex_guard = Some(thread_handle);
        Ok(())
    }

    fn serialize(&self, mut state_pipe: File) -> io::Result<()> {
        if let Some(thread) = self.serialization_prepare_thread.lock().unwrap().take() {
            // It isn't great to have this vhost-user message block, but if the preparations are
            // still ongoing, we have no choice
            thread.join().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::Other,
                    "Failed to finalize serialization preparation".to_string(),
                )
            })??;
        }

        self.track_migration_info.store(false, Ordering::Relaxed);

        let state: PassthroughFsDeviceState = PassthroughFsDeviceState::V1(self.try_into()?);
        let serialized: Vec<u8> = state.try_into()?;
        state_pipe.write_all(&serialized)?;
        Ok(())
    }

    fn deserialize_and_apply(&self, mut state_pipe: File) -> io::Result<()> {
        let mut serialized: Vec<u8> = Vec::new();
        state_pipe.read_to_end(&mut serialized)?;
        match PassthroughFsDeviceState::try_from(serialized)? {
            PassthroughFsDeviceState::V1(state) => state.apply(self)?,
        };
        Ok(())
    }

    fn cancel_migration(&self) {
        // Clearing `track_migration_info` signals to `PathReconstructor::recurse_from()` that it
        // should abort
        self.track_migration_info.store(false, Ordering::Relaxed);

        if let Some(thread) = self.serialization_prepare_thread.lock().unwrap().take() {
            // Ignore result, but do wait on it to be settled (should be done very quickly, since
            // `recurse_from()` checks `track_migration_info` every iteration)
            let _: std::thread::Result<io::Result<()>> = thread.join();
        }

        self.inodes.read().unwrap().clear_migration_info();
    }
}

impl PassthroughFsDeviceStateV1 {
    /// Apply the state represented in `self: PassthroughFsDeviceStateV1` to the given actual
    /// filesystem state `fs: &PassthroughFs` (i.e. restore the inode store, open handles, etc.)
    pub fn apply(mut self, fs: &PassthroughFs) -> io::Result<()> {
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
        let mut handles = BTreeMap::new();
        for handle in self.handles {
            handles.insert(handle.handle, Arc::new(handle.deserialize_with_fs(fs)?));
        }
        *fs.handles.write().unwrap() = handles;

        fs.next_handle.store(self.next_handle, Ordering::Relaxed);

        Ok(())
    }
}

impl NegotiatedOpts {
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

impl SerializableInodeData {
    /// Deserialize this inode into `fs`'s inode store.  Return `Ok(true)` on success, `Err(_)` on
    /// error, and `Ok(false)` when there is a dependency to another inode that has not yet been
    /// deserialized, so deserialization should be re-attempted later.
    fn deserialize_with_fs(&self, fs: &PassthroughFs) -> io::Result<bool> {
        let (st, file_or_handle) = match &self.representation {
            SerializableInodeRepresentation::RootNode => {
                assert!(self.inode == fuse::ROOT_ID);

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

            SerializableInodeRepresentation::Path { parent, filename } => {
                assert!(self.inode != fuse::ROOT_ID);

                let parent_data = match fs.inodes.read().unwrap().get(parent).map(Arc::clone) {
                    Some(data) => data,
                    None => return Ok(false), // Defer deserialization until `parent` is present
                };

                // Safe because the migration source guarantees that this reference is included in
                // the parent node's refcount.  Once we have deserialized this inode, we must drop
                // that reference, and dropping this object will achieve that.
                let parent_ref = unsafe {
                    StrongInodeReference::new_no_increment(parent_data, Arc::clone(&fs.inodes))
                };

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

                (st, file_or_handle)
            }
        };

        let inode_data = InodeData {
            inode: self.inode,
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

impl SerializableHandleData {
    /// Deserialize this handle for `fs`, returning its `HandleData`
    fn deserialize_with_fs(&self, fs: &PassthroughFs) -> io::Result<HandleData> {
        let inode_store = fs.inodes.read().unwrap();
        let inode = inode_store.get(&self.inode).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("Inode {} not found", self.inode),
            )
        })?;

        let (file, migration_info) = match self.representation {
            SerializableHandleRepresentation::OpenInode { flags } => {
                let file = inode.open_file(flags, &fs.proc_self_fd)?.into_file()?;
                let migration_info = PreserializedHandleRepresentation::OpenInode { flags };
                (file, migration_info)
            }
        };

        Ok(HandleData {
            inode: self.inode,
            file: RwLock::new(file),
            migration_info,
        })
    }
}

impl TryFrom<PassthroughFsDeviceState> for Vec<u8> {
    type Error = io::Error;

    fn try_from(state: PassthroughFsDeviceState) -> io::Result<Self> {
        postcard::to_stdvec(&state).map_err(|err| io::Error::new(io::ErrorKind::Other, err))
    }
}

impl TryFrom<Vec<u8>> for PassthroughFsDeviceState {
    type Error = io::Error;

    fn try_from(serialized: Vec<u8>) -> io::Result<Self> {
        postcard::from_bytes(&serialized).map_err(|err| io::Error::new(io::ErrorKind::Other, err))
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
