//! Helpers shared by the privileged daemon integration tests.

use std::ops::{Deref, DerefMut};
use std::process::Child;

/// Owns a spawned `outcalld` and kills it when dropped.
///
/// A test that panics before its explicit `kill()` would otherwise leave the
/// daemon running with the `outcall0` bridge and the `inet outcall` table,
/// and every later daemon test would then fail for an unrelated reason.
pub struct DaemonGuard(pub Child);

impl Deref for DaemonGuard {
    type Target = Child;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for DaemonGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
