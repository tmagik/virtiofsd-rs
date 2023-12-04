/**
 * Module for migrating our internal FS state (i.e. serializing and deserializing it), with the
 * following submodules:
 * - serialized: Serialized data structures
 */
mod serialized;

use crate::filesystem::SerializableFileSystem;
use crate::passthrough::PassthroughFs;

/// Adds serialization (migration) capabilities to `PassthroughFs`
impl SerializableFileSystem for PassthroughFs {}
