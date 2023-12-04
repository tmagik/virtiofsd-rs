/// Serialization functionality (i.e. what happens in `SerializableFileSystem::serialize()`): Take
/// information that we have collected during preserialization and turn it into actually
/// serializable structs ('serialized' module), which are then turned into a plain vector of bytes.
use crate::fuse;
use crate::passthrough::device_state::preserialization::{HandleMigrationInfo, InodeMigrationInfo};
use crate::passthrough::device_state::serialized;
use crate::passthrough::inode_store::InodeData;
use crate::passthrough::{Handle, HandleData, PassthroughFs};
use std::convert::{TryFrom, TryInto};
use std::io;
use std::sync::atomic::Ordering;

impl TryFrom<serialized::PassthroughFs> for Vec<u8> {
    type Error = io::Error;

    /// Root of serialization: Turn the final `serialized::PassthroughFs` struct into plain bytes
    fn try_from(state: serialized::PassthroughFs) -> io::Result<Self> {
        postcard::to_stdvec(&state).map_err(|err| io::Error::new(io::ErrorKind::Other, err))
    }
}

impl TryFrom<&PassthroughFs> for serialized::PassthroughFsV1 {
    type Error = io::Error;

    /// Serialize `fs`, assuming it has been prepared for serialization (i.e. all inodes must have
    /// their migration info set)
    fn try_from(fs: &PassthroughFs) -> io::Result<Self> {
        let inodes_map = fs.inodes.read().unwrap();
        let handles_map = fs.handles.read().unwrap();

        let inodes = inodes_map
            .iter()
            .map(|inode| inode.as_ref().try_into())
            .collect::<io::Result<Vec<serialized::Inode>>>()?;

        let handles = handles_map
            .iter()
            .map(|(handle, data)| (*handle, data.as_ref()).into())
            .collect();

        Ok(serialized::PassthroughFsV1 {
            inodes,
            next_inode: fs.next_inode.load(Ordering::Relaxed),

            handles,
            next_handle: fs.next_handle.load(Ordering::Relaxed),

            negotiated_opts: fs.into(),
        })
    }
}

impl From<&PassthroughFs> for serialized::NegotiatedOpts {
    /// Serialize the options we have negotiated with the guest
    fn from(fs: &PassthroughFs) -> Self {
        serialized::NegotiatedOpts {
            writeback: fs.writeback.load(Ordering::Relaxed),
            announce_submounts: fs.announce_submounts.load(Ordering::Relaxed),
            posix_acl: fs.posix_acl.load(Ordering::Relaxed),
        }
    }
}

impl TryFrom<&InodeData> for serialized::Inode {
    type Error = io::Error;

    /// Serialize an inode, which requires that its `migration_info` is set
    fn try_from(data: &InodeData) -> io::Result<Self> {
        let id = data.inode;
        let refcount = data.refcount.load(Ordering::Relaxed);

        let migration_info_locked = data.migration_info.lock().unwrap();
        let migration_info = migration_info_locked.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                format!(
                    "Cannot serialize inode {} (st_dev={}, mnt_id={}, st_ino={}): \
                    Failed to reconstruct inode locations",
                    id, data.ids.dev, data.ids.mnt_id, data.ids.ino,
                ),
            )
        })?;

        // The root node (and only the root node) must have its special kind of placeholder info
        assert!((id == fuse::ROOT_ID) == matches!(migration_info, InodeMigrationInfo::RootNode));

        // Serialize the information that tells the destination how to find this inode
        let location = migration_info.try_into().map_err(|err: io::Error| {
            io::Error::new(
                err.kind(),
                format!(
                    "Cannot serialize inode {} (st_dev={}, mnt_id={}, st_ino={}): {}",
                    id, data.ids.dev, data.ids.mnt_id, data.ids.ino, err,
                ),
            )
        })?;

        Ok(serialized::Inode {
            id,
            refcount,
            location,
        })
    }
}

impl TryFrom<&InodeMigrationInfo> for serialized::InodeLocation {
    type Error = io::Error;

    /// Helper for serializing inodes: Turn their prepared `migration_info` into a
    /// `serialized::InodeLocation`
    fn try_from(repr: &InodeMigrationInfo) -> io::Result<Self> {
        Ok(match repr {
            InodeMigrationInfo::RootNode => serialized::InodeLocation::RootNode,

            InodeMigrationInfo::Path { parent, filename } => {
                // Safe: We serialize everything before we will drop the serialized state (the
                // inode store), so the strong refcount in there will outlive this weak reference
                // (which means that the ID we get will remain valid until everything is
                // serialized, i.e. that parent node will be part of the serialized state)
                let parent = unsafe { parent.get_raw() };
                let filename = filename.clone();

                serialized::InodeLocation::Path { parent, filename }
            }
        })
    }
}

impl From<(Handle, &HandleData)> for serialized::Handle {
    /// Serialize a handle
    fn from(handle: (Handle, &HandleData)) -> Self {
        let source = (&handle.1.migration_info).into();
        serialized::Handle {
            id: handle.0,
            inode: handle.1.inode,
            source,
        }
    }
}

impl From<&HandleMigrationInfo> for serialized::HandleSource {
    /// Helper for serializing handles: Turn their prepared `migration_info` into a
    /// `serialized::HandleSource`
    fn from(repr: &HandleMigrationInfo) -> Self {
        match repr {
            HandleMigrationInfo::OpenInode { flags } => {
                serialized::HandleSource::OpenInode { flags: *flags }
            }
        }
    }
}
