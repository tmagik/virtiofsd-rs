use crate::filesystem::SerializableFileSystem;
use crate::passthrough::PassthroughFs;

/// Adds serialization (migration) capabilities to `PassthroughFs`
impl SerializableFileSystem for PassthroughFs {}
