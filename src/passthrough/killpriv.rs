//! The `killpriv` module contains a guard-type which is meant to make dealing
//! with FUSE_HANDLE_KILLPRIV-style behaviors easier.

use std::result::Result;

/// A guard-type for dropping a capability for the scope of its lifetime.
///
/// The `ScopedCap` will attempt to regain the capability it dropped at the
/// start of its lifetime.
pub struct ScopedCap {
    cap_set: caps::CapSet,
    cap: caps::Capability,
}

impl ScopedCap {
    /// Create a new `ScopedCap`
    ///
    /// Note: this will immediately attempt to drop the capability it is meant
    /// to scope.
    #[allow(dead_code)]
    pub fn new(
        cap_set: caps::CapSet,
        cap: caps::Capability,
    ) -> Result<Self, caps::errors::CapsError> {
        let sc = Self { cap_set, cap };
        let _ = caps::drop(None, sc.cap_set, sc.cap)?;
        Ok(sc)
    }
}

impl Drop for ScopedCap {
    fn drop(&mut self) {
        let _ = caps::raise(None, self.cap_set, self.cap);
    }
}
