// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.

use crate::passthrough::device_state::preserialization::InodeMigrationInfo;
use crate::passthrough::file_handle::{FileHandle, FileOrHandle};
use crate::passthrough::stat::{statx, MountId};
use crate::passthrough::util::{
    ebadf, get_path_by_fd, is_safe_inode, openat, reopen_fd_through_proc,
};
use crate::util::other_io_error;
use crate::{fuse, oslib};
use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::ops::Deref;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub type Inode = u64;

#[derive(Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct InodeIds {
    pub ino: libc::ino64_t,
    pub dev: libc::dev_t,
    pub mnt_id: MountId,
}

/// Strong reference to some inode in our inode store, which is counted against the
/// `InodeData.refcount` field.  Dropping this object will thus decrement that refcount, and
/// potentially remove the inode from the store (when the refcount reaches 0).
/// Note that dropping this object locks its inode store, so care must be taken not to drop strong
/// references while the inode store is locked, or to use `StrongInodeReference::drop_unlocked()`.
pub struct StrongInodeReference {
    /// Referenced inode's data.
    /// Is only `None` after the inode has been leaked, which cannot occur outside of `leak()` and
    /// `drop()`, because `leak()` consumes the object.
    inode_data: Option<Arc<InodeData>>,

    /// Inode store that holds the referenced inode.
    inode_store: Arc<RwLock<InodeStoreInner>>,
}

pub struct InodeData {
    pub inode: Inode,
    // Most of these aren't actually files but ¯\_(ツ)_/¯.
    pub file_or_handle: FileOrHandle,
    pub refcount: AtomicU64,

    // Used as key in the `InodeStoreInner::by_ids` map.
    pub ids: InodeIds,

    // File type and mode
    pub mode: u32,

    // Constructed in the `prepare_serialization` phase of migration, and must be set on all inodes
    // when we are actually going to serialize our internal state to send it to the migration
    // destination.
    // Because this may contain a strong inode reference, which must not be dropped while the inode
    // store is locked, this info must in turn not be dropped while the store is locked.
    // To ensure this, locking of the store is only done here in this file, and here we ensure that
    // while the store is locked, `InodeMigrationInfo` (e.g. as part of an `InodeData`) is dropped
    // only by using `drop_unlocked()` for a potentially contained strong reference.
    pub(super) migration_info: Mutex<Option<InodeMigrationInfo>>,

    // Mutex instead of atomic so it can be locked and thus allows a critical section for creating
    // the hard link
    pub hardlink_refcount: Mutex<u64>,
    pub hardlink_inmigrated: AtomicBool,
}

/**
 * Represents the file associated with an inode (`InodeData`).
 *
 * When obtaining such a file, it may either be a new file (the `Owned` variant), in which case the
 * object's lifetime is static, or it may reference `InodeData.file` (the `Ref` variant), in which
 * case the object's lifetime is that of the respective `InodeData` object.
 */
pub enum InodeFile<'inode_lifetime> {
    Owned(File),
    Ref(&'inode_lifetime File),
}

struct InodeStoreInner {
    data: BTreeMap<Inode, Arc<InodeData>>,
    by_ids: BTreeMap<InodeIds, Inode>,
    by_handle: BTreeMap<FileHandle, Inode>,

    hard_link_dir: Option<Arc<File>>,
}

pub struct InodeStore {
    inner: Arc<RwLock<InodeStoreInner>>,
}

/// Iterates over the inode store
pub struct InodeIterator<'a> {
    /// Inode store
    store: &'a InodeStore,
    /// Inode IDs already iterated over
    ids_done: HashSet<Inode>,
    /// Inode IDs not yet iterated over
    ids_to_do: Vec<Inode>,
}

impl<'a> InodeData {
    /// Get an `O_PATH` file for this inode
    pub fn get_file(&'a self) -> io::Result<InodeFile<'a>> {
        match &self.file_or_handle {
            FileOrHandle::File(f) => Ok(InodeFile::Ref(f)),
            FileOrHandle::Handle(h) => {
                let file = h.open(libc::O_PATH)?;
                Ok(InodeFile::Owned(file))
            }
            FileOrHandle::Invalid(err) => Err(io::Error::new(
                err.kind(),
                format!("Inode is invalid because of an error during the preceding migration, which was: {err}"),
            )),
        }
    }

    /// Try to obtain this inode's path through /proc/self/fd
    pub fn get_path(&self, proc_self_fd: &File) -> io::Result<CString> {
        let path = get_path_by_fd(&self.get_file()?, proc_self_fd)?;

        // Kernel will report nodes beyond our root as having path / -- but only the root node (the
        // shared directory) can actually have that path, so for others, it must be inaccurate
        if path.as_bytes() == b"/" && self.inode != fuse::ROOT_ID {
            return Err(other_io_error(
                "Got empty path for non-root node, so it is outside the shared directory"
                    .to_string(),
            ));
        }

        Ok(path)
    }

    /// Open this inode with the given flags
    /// (always returns a new (i.e. `Owned`) file, hence the static lifetime)
    pub fn open_file(
        &self,
        flags: libc::c_int,
        proc_self_fd: &File,
    ) -> io::Result<InodeFile<'static>> {
        // Do not move the `is_safe_inode()` check up: It is always false for invalid inodes, so
        // would hide their perfectly good error message
        match &self.file_or_handle {
            FileOrHandle::File(f) => {
                if !is_safe_inode(self.mode) {
                    return Err(ebadf());
                }
                let new_file = reopen_fd_through_proc(f, flags, proc_self_fd)?;
                Ok(InodeFile::Owned(new_file))
            }
            FileOrHandle::Handle(h) => {
                if !is_safe_inode(self.mode) {
                    return Err(ebadf());
                }
                let new_file = h.open(flags)?;
                Ok(InodeFile::Owned(new_file))
            }
            FileOrHandle::Invalid(err) => Err(io::Error::new(
                err.kind(),
                format!("Inode is invalid because of an error during the preceding migration, which was: {err}"),
            )),
        }
    }

    /// Return some human-readable identification of this inode, ideally the path.  Will perform
    /// I/O, so is not extremely cheap to call.
    pub fn identify(&self, proc_self_fd: &File) -> String {
        if let Ok(path) = self.get_path(proc_self_fd) {
            path.to_string_lossy().to_string()
        } else {
            let mode = match self.mode & libc::S_IFMT {
                libc::S_IFREG => "file",
                libc::S_IFDIR => "directory",
                libc::S_IFLNK => "symbolic link",
                libc::S_IFIFO => "FIFO",
                libc::S_IFSOCK => "socket",
                libc::S_IFCHR => "character device",
                libc::S_IFBLK => "block device",
                _ => "unknown inode type",
            };
            format!(
                "[{}; mount_id={} device_id={} inode_id={}]",
                mode, self.ids.mnt_id, self.ids.dev, self.ids.ino,
            )
        }
    }

    pub fn isreg(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFREG
    }

    pub fn isdir(&self) -> bool {
        self.mode & libc::S_IFMT == libc::S_IFDIR
    }

    pub fn check_same_file(
        &self,
        file: &impl AsRawFd,
        ref_handle: Option<&FileHandle>,
    ) -> io::Result<()> {
        if let Some(ref_handle) = ref_handle {
            if let Ok(Some(handle)) = FileHandle::from_fd(file) {
                if handle == *ref_handle {
                    return Ok(());
                } else {
                    return Err(other_io_error(String::from(
                        "Failed to create hard link for inode: {}: \
                        Not the same inode (file handles differ)",
                    )));
                }
            }
        }

        let st = statx(file, None)?;
        if st.st.st_dev == self.ids.dev && st.st.st_ino == self.ids.ino {
            Ok(())
        } else {
            Err(other_io_error(format!(
                "Failed to create hard link for inode {}: \
                Not the same inode (original dev/ino: {}/{}; link dev/ino: {}/{})",
                self.inode, self.ids.dev, self.ids.ino, st.st.st_dev, st.st.st_ino,
            )))
        }
    }

    pub fn hardlink_name_for(inode: Inode) -> String {
        format!(".virtiofsd.inode{inode}")
    }

    pub fn hardlink_name(&self) -> String {
        Self::hardlink_name_for(self.inode)
    }

    pub fn open_file_through_hardlink(
        &self,
        flags: libc::c_int,
        proc_self_fd: &File,
        link_dir_fd: &impl AsRawFd,
    ) -> io::Result<InodeFile<'static>> {
        use crate::util::ResultErrorContext;

        if !self.isreg() {
            return Err(ebadf());
        }

        // FIXME: Problem is, after migration, this can just link to the deleted hard link
        // Consider in-guest rename during migration:
        // - Inode X is open before migration (as handle Y), and is kept open
        // - Then, X is renamed
        // - Because Y is open, migration will operate via hard links, and open the hard link for X
        //   to provide Y on the destination
        // - Y is then closed after migration, deleting the hard link
        // - X is opened again (to get handle Z); now, the only path we have for it was the hard
        //   link, which is now deleted...
        // Conclusion is probably that we need to keep in-migrated hard links around until the
        // inode is completely forgotten.
        // FIXME: We really don’t want to get the path through /proc/self/fd, honestly, but we have
        // little choice.  Directly linking /proc/self/fd/{inode} doesn’t work in sandboxed mode
        // (EXDEV), and also not outside of sandboxed mode (for some reason links the wrong inode?!
        // such that check_same_file() fails).
        // Note also that we don’t have/get a path from the OPEN operation, it operates directly
        // on the inode that we have; creating a hard link off of an FD alone is possible, but
        // requires CAP_DAC_READ_SEARCH (and when you have that, you should just use file handles).
        // So we need to get the current path from somewhere, and /proc/self/fd is the only real
        // option we have.  (We could create hard links in LOOKUP instead, but doing that for every
        // single inode ever looked up is awfully expensive.)
        let path = self.get_path(proc_self_fd).err_context(|| format!("get_path for inode - {}", self.inode))?;
        let target = self.hardlink_name();

        {
            let mut hardlink_refcount = self.hardlink_refcount.lock().unwrap();
            let target_cstr = CString::new(target.clone())?;
            if *hardlink_refcount == 0 {
                let ret = unsafe {
                    libc::linkat(
                        -1,
                        path.as_ptr(),
                        link_dir_fd.as_raw_fd(),
                        target_cstr.as_ptr(),
                        0,
                    )
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    // Ignore EEXIST, chances are this is the correct inode still (e.g. after
                    // migration, when the source has created it).  We always check that the inode
                    // matches (for TOCTTOU), so ignoring EEXIST is safe.
                    if !matches!(err.raw_os_error(), Some(libc::EEXIST)) {
                        return Err(err).err_context(|| "linkat");
                    }
                }
            }
            *hardlink_refcount += 1;
        }

        let file = openat(link_dir_fd, &target, flags)?;

        match &self.file_or_handle {
            FileOrHandle::File(_) => {
                self.check_same_file(&file, None)?;
                Ok(InodeFile::Owned(file))
            }

            FileOrHandle::Handle(h) => {
                self.check_same_file(&file, Some(h.inner()))?;
                Ok(InodeFile::Owned(file))
            }

            FileOrHandle::Invalid(err) => Err(io::Error::new(err.kind(), Arc::clone(err))),
        }
    }

    pub fn unref_hardlink(&self, link_dir_fd: &impl AsRawFd) {
        if !self.isreg() {
            panic!("unref_hardlink() called on inode that is not a regular file");
        }

        let mut hardlink_refcount = self.hardlink_refcount.lock().unwrap();
        *hardlink_refcount = hardlink_refcount
            .checked_sub(1)
            .expect("Hard link refcount decremented below zero");
        // About `hardlink_inmigrated`: Look for FIXME above
        if *hardlink_refcount == 0 && !self.hardlink_inmigrated.load(Ordering::Relaxed) {
            self.unlink_hardlink(link_dir_fd);
        }
    }

    fn unlink_hardlink(&self, link_dir_fd: &impl AsRawFd) {
        // Must succeed: `target` contains no NUL byte
        let target_cstr = CString::new(self.hardlink_name()).unwrap();

        if let Err(err) = oslib::check_retval(unsafe {
            libc::unlinkat(link_dir_fd.as_raw_fd(), target_cstr.as_ptr(), 0)
        }) {
            warn!(
                "Unlinking hard link for inode {} failed: {}",
                self.inode, err
            );
        }
    }
}

impl InodeFile<'_> {
    /// Create a standalone `File` object
    pub fn into_file(self) -> io::Result<File> {
        match self {
            Self::Owned(file) => Ok(file),
            Self::Ref(file_ref) => file_ref.try_clone(),
        }
    }
}

impl AsRawFd for InodeFile<'_> {
    /// Return a file descriptor for this file
    /// Note: This fd is only valid as long as the `InodeFile` exists.
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Owned(file) => file.as_raw_fd(),
            Self::Ref(file_ref) => file_ref.as_raw_fd(),
        }
    }
}

impl InodeStoreInner {
    /// Insert a new entry into the inode store.  Panics if the entry already existed.
    /// (This guarantees that inserting a value will not drop an existing `InodeMigrationInfo`
    /// object.)
    fn insert_new(&mut self, data: Arc<InodeData>) {
        // Overwriting something in `by_ids` or `by_handle` is not exactly what we want, but having
        // the same physical inode under several different FUSE IDs is not catastrophic, so do not
        // panic about that.
        self.by_ids.insert(data.ids, data.inode);
        if let FileOrHandle::Handle(handle) = &data.file_or_handle {
            self.by_handle.insert(handle.inner().clone(), data.inode);
        }
        let existing = self.data.insert(data.inode, data);
        assert!(existing.is_none());
    }

    /// Remove the given inode, and, if found, take care to drop any associated strong reference in
    /// the migration info via `drop_unlocked()`.
    fn remove(&mut self, inode: Inode) {
        let data = self.data.remove(&inode);
        if let Some(data) = data {
            if let FileOrHandle::Handle(handle) = &data.file_or_handle {
                self.by_handle.remove(handle.inner());
            }
            self.by_ids.remove(&data.ids);
            if let Some(mig_info) = data.migration_info.lock().unwrap().take() {
                mig_info.for_each_strong_reference(|strong_ref| strong_ref.drop_unlocked(self));
            }

            if let Some(link_dir_fd) = self.hard_link_dir.as_ref() {
                if data.hardlink_inmigrated.load(Ordering::Relaxed) {
                    assert!(*data.hardlink_refcount.lock().unwrap() == 0);
                    data.unlink_hardlink(link_dir_fd);
                }
            }
        }
    }

    fn clear(&mut self) {
        self.clear_migration_info();
        self.data.clear();
        self.by_handle.clear();
        self.by_ids.clear();
    }

    /// Clears all migration info, using `drop_unlocked()` to drop any strong references within.
    fn clear_migration_info(&mut self) {
        let mut strong_references = Vec::<StrongInodeReference>::new();
        for inode in self.data.values() {
            if inode.inode == fuse::ROOT_ID {
                // Ignore root inode, we always want to keep its migration info around
                continue;
            }

            if let Some(mig_info) = inode.migration_info.lock().unwrap().take() {
                mig_info.for_each_strong_reference(|strong_ref| strong_references.push(strong_ref));
            }
        }
        for strong_reference in strong_references {
            strong_reference.drop_unlocked(self);
        }
    }

    fn get(&self, inode: Inode) -> Option<&Arc<InodeData>> {
        self.data.get(&inode)
    }

    fn get_by_ids(&self, ids: &InodeIds) -> Option<&Arc<InodeData>> {
        self.inode_by_ids(ids).map(|inode| self.get(inode).unwrap())
    }

    fn get_by_handle(&self, handle: &FileHandle) -> Option<&Arc<InodeData>> {
        self.inode_by_handle(handle)
            .map(|inode| self.get(inode).unwrap())
    }

    fn contains(&self, inode: Inode) -> bool {
        self.data.contains_key(&inode)
    }

    fn inode_by_ids(&self, ids: &InodeIds) -> Option<Inode> {
        self.by_ids.get(ids).copied()
    }

    fn inode_by_handle(&self, handle: &FileHandle) -> Option<Inode> {
        self.by_handle.get(handle).copied()
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Decrement the refcount of the given `inode` ID, and remove it from the store when it
    /// reaches 0
    fn forget_one(&mut self, inode: Inode, count: u64) {
        if let Some(data) = self.get(inode) {
            // Having a mutable reference on `self` prevents concurrent lookups from incrementing
            // the refcount but there is the possibility that a previous lookup already acquired a
            // reference to the inode data and is in the process of updating the refcount so we
            // need to loop here until we can decrement successfully.
            loop {
                let refcount = data.refcount.load(Ordering::Relaxed);

                // Saturating sub because it doesn't make sense for a refcount to go below zero and
                // we don't want misbehaving clients to cause integer overflow.
                let new_count = refcount.saturating_sub(count);

                // We don't need any stronger ordering, because the refcount itself doesn't protect
                // any data.
                if data.refcount.compare_exchange(
                    refcount,
                    new_count,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) == Ok(refcount)
                {
                    if new_count == 0 {
                        // We just removed the last refcount for this inode. There's no need for an
                        // acquire fence here because we have a mutable reference on `self`. So
                        // there's is no other release store for us to synchronize with before
                        // deleting the entry.
                        self.remove(inode);
                    }
                    break;
                }
            }
        }
    }
}

impl InodeStore {
    pub fn new(hard_link_dir: Option<File>) -> Self {
        InodeStore {
            inner: Arc::new(RwLock::new(InodeStoreInner {
                data: BTreeMap::new(),
                by_ids: BTreeMap::new(),
                by_handle: BTreeMap::new(),

                hard_link_dir: hard_link_dir.map(Arc::new),
            })),
        }
    }

    pub fn get(&self, inode: Inode) -> Option<Arc<InodeData>> {
        self.inner.read().unwrap().get(inode).cloned()
    }

    pub fn get_by_ids(&self, ids: &InodeIds) -> Option<Arc<InodeData>> {
        self.inner.read().unwrap().get_by_ids(ids).cloned()
    }

    pub fn get_by_handle(&self, handle: &FileHandle) -> Option<Arc<InodeData>> {
        self.inner.read().unwrap().get_by_handle(handle).cloned()
    }

    pub fn inode_by_ids(&self, ids: &InodeIds) -> Option<Inode> {
        self.inner.read().unwrap().inode_by_ids(ids)
    }

    pub fn inode_by_handle(&self, handle: &FileHandle) -> Option<Inode> {
        self.inner.read().unwrap().inode_by_handle(handle)
    }

    /// Iterate over every inode that we have in the store, not keeping the store locked.
    /// Also returns inodes that are added while iterating.
    pub fn iter(&self) -> InodeIterator<'_> {
        InodeIterator {
            store: self,
            ids_done: HashSet::new(),
            ids_to_do: Vec::new(),
        }
    }

    /// Turn the weak reference `inode` into a strong one (increments its refcount)
    pub fn get_strong(&self, inode: Inode) -> io::Result<StrongInodeReference> {
        StrongInodeReference::new(inode, self)
    }

    /// Attempt to get an inode from `inodes` and create a strong reference to it, i.e. increment
    /// its refcount.  Return that reference on success, and an error on failure.
    /// Reasons for failure can be that the inode isn't in the map or that the refcount is zero.
    /// This function will never increment a refcount that's already zero.
    /// Note that dropping the returned strong reference will automatically decrement the refcount
    /// again.
    pub fn claim_inode(
        &self,
        handle: Option<&FileHandle>,
        ids: &InodeIds,
    ) -> io::Result<StrongInodeReference> {
        self.do_claim_inode(&self.inner.read().unwrap(), handle, ids)
    }

    fn do_claim_inode<I: Deref<Target = InodeStoreInner>>(
        &self,
        inner: &I,
        handle: Option<&FileHandle>,
        ids: &InodeIds,
    ) -> io::Result<StrongInodeReference> {
        let data = handle
            .and_then(|h| inner.get_by_handle(h))
            .or_else(|| {
                inner.get_by_ids(ids).filter(|data| {
                    // When we have to fall back to looking up an inode by its inode ID, ensure
                    // that we hit an entry that has a valid file descriptor.  Having an FD open
                    // means that the inode cannot really be deleted until the FD is closed, so
                    // that the inode ID remains valid until we evict the `InodeData`.  With no FD
                    // open (and just a file handle), the inode can be deleted while we still have
                    // our `InodeData`, and so the inode ID may be reused by a completely different
                    // new inode.  Such inodes must be looked up by file handle, because this
                    // handle contains a generation ID to differentiate between the old and the new
                    // inode.
                    matches!(data.file_or_handle, FileOrHandle::File(_))
                })
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "Cannot take strong reference to inode by handle or IDs, not found".to_string(),
                )
            })?;

        StrongInodeReference::new_with_data(Arc::clone(data), self)
    }

    /// Check whether a matching inode is already present (see `claim_inode`), and if so, return
    /// that inode and drop `inode_data`.
    /// Otherwise, insert `inode_data`, and return a strong reference to it.  `inode_data.refcount`
    /// is ignored; the returned strong reference is the only one that can exist, so the refcount
    /// is hard-set to 1.
    pub fn get_or_insert(&self, mut inode_data: InodeData) -> io::Result<StrongInodeReference> {
        let mut inner = self.inner.write().unwrap();
        let handle = match &inode_data.file_or_handle {
            FileOrHandle::File(_) => None,
            FileOrHandle::Handle(handle) => Some(handle.inner()),
            FileOrHandle::Invalid(_) => None,
        };
        if let Ok(inode) = self.do_claim_inode(&inner, handle, &inode_data.ids) {
            // `InodeData`s should not be dropped while the inode store is locked, so drop the lock
            // before `inode_data`
            drop(inner);
            return Ok(inode);
        }
        if inner.contains(inode_data.inode) {
            // `InodeData`s should not be dropped while the inode store is locked, so drop the lock
            // before `inode_data`
            drop(inner);
            return Err(other_io_error(format!(
                "Double-use of FUSE inode ID {}",
                inode_data.inode
            )));
        }

        // Safe because we have the only reference
        inode_data.refcount = AtomicU64::new(1);
        let inode_data = Arc::new(inode_data);
        inner.insert_new(Arc::clone(&inode_data));

        // We just set the reference to 1 to account for this
        Ok(unsafe { StrongInodeReference::new_no_increment(inode_data, self) })
    }

    /// Insert `inode_data` into the inode store regardless of whether a matching inode already
    /// exists.  However, if the given inode ID already exists, return an error and drop
    /// `inode_data.`
    pub fn new_inode(&self, inode_data: InodeData) -> io::Result<()> {
        let mut inner = self.inner.write().unwrap();
        if inner.contains(inode_data.inode) {
            // `InodeData`s should not be dropped while the inode store is locked, so drop the lock
            // before `inode_data`
            drop(inner);
            return Err(other_io_error(format!(
                "Double-use of FUSE inode ID {}",
                inode_data.inode
            )));
        }
        inner.insert_new(Arc::new(inode_data));
        Ok(())
    }

    pub fn remove(&self, inode: Inode) {
        self.inner.write().unwrap().remove(inode);
    }

    pub fn forget_one(&self, inode: Inode, count: u64) {
        self.inner.write().unwrap().forget_one(inode, count);
    }

    pub fn forget_many<I: IntoIterator<Item = (Inode, u64)>>(&self, inodes: I) {
        let mut inner = self.inner.write().unwrap();
        for (inode, count) in inodes {
            inner.forget_one(inode, count);
        }
    }

    pub fn clear(&self) {
        self.inner.write().unwrap().clear();
    }

    pub fn clear_migration_info(&self) {
        self.inner.write().unwrap().clear_migration_info();
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().unwrap().is_empty()
    }

    pub fn migration_hard_link_dir(&self) -> Option<Arc<File>> {
        self.inner.read().unwrap().hard_link_dir.as_ref().cloned()
    }
}

impl StrongInodeReference {
    /// Create a new strong reference to the given inode in the given inode store, incrementing the
    /// refcount appropriately.
    pub fn new(inode: Inode, inode_store: &InodeStore) -> io::Result<Self> {
        let inode_data = inode_store.get(inode).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("Cannot take strong reference to inode {inode}: Not found"),
            )
        })?;

        Self::new_with_data(inode_data, inode_store)
    }

    /// Create a new strong reference to an inode with the given data from the given inode store,
    /// incrementing the refcount appropriately.
    pub fn new_with_data(inode_data: Arc<InodeData>, inode_store: &InodeStore) -> io::Result<Self> {
        Self::increment_refcount_for(&inode_data)?;

        // Safe because we have just incremented the refcount
        Ok(unsafe { StrongInodeReference::new_no_increment(inode_data, inode_store) })
    }

    /// Create a new strong reference to an inode with the given data from the given inode store,
    /// but do not increment the inode's refcount, and instead assume that the caller has already
    /// done it.
    ///
    /// # Safety
    /// Caller ensures the inode's refcount is incremented by 1 to account for this strong
    /// reference.
    pub unsafe fn new_no_increment(inode_data: Arc<InodeData>, inode_store: &InodeStore) -> Self {
        StrongInodeReference {
            inode_data: Some(inode_data),
            inode_store: Arc::clone(&inode_store.inner),
        }
    }

    /// Tries to increment the refcount in the given `inode_data`, but will refuse to increment a
    /// refcount that is 0 (because in this case, the inode is already in the process of being
    /// removed from the store, so continuing to use it would not be safe).
    fn increment_refcount_for(inode_data: &InodeData) -> io::Result<()> {
        // Use `.fetch_update()` instead of `.fetch_add()` to ensure we never increment the
        // refcount from zero to one.
        match inode_data
            .refcount
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |rc| {
                (rc > 0).then_some(rc + 1)
            }) {
            Ok(_old_rc) => Ok(()),
            Err(_old_rc) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Cannot take strong reference to inode {}: Is already deleted",
                    inode_data.inode
                ),
            )),
        }
    }

    /// Consume this strong reference, yield the underlying inode ID, without decrementing the
    /// inode's refcount.
    ///
    /// # Safety
    /// Caller must guarantee that the refcount is tracked somehow still, i.e. that forget_one()
    /// will eventually be called.  Otherwise, this inode will be truly leaked, which generally is
    /// not good.
    pub unsafe fn leak(mut self) -> Inode {
        // Unwrapping is safe: Every initializer sets this to `Some(_)`, and every function that
        // `take()`s the value (`leak()`, `drop_unlocked()`, `drop()`) also consumes `self`, so
        // outside of them, this must always be `None`.
        self.inode_data.take().unwrap().inode
    }

    /// Yield the underlying inode ID.
    ///
    /// # Safety
    /// The inode ID is technically a form of a weak reference.  To ensure safety, the caller may
    /// not assume that it is valid beyond the lifetime of the corresponding strong reference.
    pub unsafe fn get_raw(&self) -> Inode {
        // Unwrapping is safe: Every initializer sets this to `Some(_)`, and every function that
        // `take()`s the value (`leak()`, `drop_unlocked()`, `drop()`) also consumes `self`, so
        // outside of them, this must always be `None`.
        self.inode_data.as_ref().unwrap().inode
    }

    /// Get the associated inode data.
    pub fn get(&self) -> &InodeData {
        // Unwrapping is safe: Every initializer sets this to `Some(_)`, and every function that
        // `take()`s the value (`leak()`, `drop_unlocked()`, `drop()`) also consumes `self`, so
        // outside of them, this must always be `None`.
        self.inode_data.as_ref().unwrap()
    }

    /// This function allows dropping a `StrongInodeReference` while the inode store is locked, but
    /// the caller must have mutable access to the inode store.
    fn drop_unlocked(mut self, inodes: &mut InodeStoreInner) {
        if let Some(inode_data) = self.inode_data.take() {
            inodes.forget_one(inode_data.inode, 1);
        }
    }
}

impl Clone for StrongInodeReference {
    /// Create an additional strong reference.
    fn clone(&self) -> Self {
        // Unwrapping is safe: Every initializer sets this to `Some(_)`, and every function that
        // `take()`s the value (`leak()`, `drop_unlocked()`, `drop()`) also consumes `self`, so
        // outside of them, this must always be `None`.
        let cloned_data = Arc::clone(self.inode_data.as_ref().unwrap());
        let cloned_store = Arc::clone(&self.inode_store);

        // Unwrapping is safe, because this can only fail if the refcount became 0, which is
        // impossible because `self` is a strong reference
        Self::increment_refcount_for(&cloned_data).unwrap();

        StrongInodeReference {
            inode_data: Some(cloned_data),
            inode_store: cloned_store,
        }
    }
}

impl Drop for StrongInodeReference {
    /// Decrement the refcount on the referenced inode, removing it from the store when the
    /// refcount reaches 0.
    /// Note that this function locks `self.inode_store`, so a `StrongInodeReference` must not be
    /// dropped while that inode store is locked.  In such a case,
    /// `StrongInodeReference::drop_unlocked()` must be used.
    fn drop(&mut self) {
        if let Some(inode_data) = self.inode_data.take() {
            self.inode_store
                .write()
                .unwrap()
                .forget_one(inode_data.inode, 1);
        }
    }
}

impl Drop for InodeStore {
    /// Explicitly clear the inner inode store on drop, because there may be circular references
    /// within (in the migration info's strong references) that may otherwise prevent the
    /// `InodeStoreInner` from being dropped.
    fn drop(&mut self) {
        self.inner.write().unwrap().clear();
    }
}

impl Iterator for InodeIterator<'_> {
    type Item = Arc<InodeData>;

    fn next(&mut self) -> Option<Arc<InodeData>> {
        let id = if let Some(id) = self.ids_to_do.pop() {
            id
        } else {
            let store = self.store.inner.read().unwrap();
            // Update to-do list when empty: Add all inodes that we have not yet returned; if there
            // are no new inodes, return `None`, ending iteration.
            // Note that inode IDs are never reused; new inodes always get an ID that is greater
            // than all previously assigned IDs.  We can theoretically overflow, but that is
            // something we assume will not happen (or we would immediately overflow into
            // `fuse::ROOT_ID`, which would break a lot of things).
            self.ids_to_do = store
                .data
                .keys()
                .filter(|id| !self.ids_done.contains(id))
                .copied()
                .collect();
            self.ids_to_do.pop()?
        };

        self.ids_done.insert(id);
        // Get the `InodeData`, if it (still) exists.  If not, fetch the next inode.
        // (Keep read lock in own block to ensure its scope ends before `self.next()`.)
        let inode_data = { self.store.inner.read().unwrap().get(id).cloned() };
        inode_data.or_else(|| self.next())
    }
}
