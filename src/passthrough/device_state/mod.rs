pub mod deserialization;
pub mod serialization;

use crate::filesystem::SerializableFileSystem;
use crate::passthrough::inode_store::{Inode, StrongInodeReference};
use crate::passthrough::{Handle, PassthroughFs};
use serde::{Deserialize, Serialize};
use serialization::PathReconstructor;
use std::convert::{TryFrom, TryInto};
use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Full serialized device state (for `PassthroughFs`).  This is an enum so in case incompatible
/// changes have to be made, new version variants can be added while still being able to migrate
/// from older versions.
#[derive(Debug, Deserialize, Serialize)]
enum PassthroughFsDeviceState {
    /// Initial version
    V1(PassthroughFsDeviceStateV1),
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PassthroughFsDeviceStateV1 {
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
