use crate::filesystem::SerializableFileSystem;
use crate::passthrough::PassthroughFs;

impl SerializableFileSystem for PassthroughFs {}
