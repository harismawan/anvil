//! Persistent durable storage engine: deterministic binary codec,
//! segmented hardware-CRC32C + SHA-256 hash-chained WAL, atomic snapshots,
//! and beyond-RAM immutable Cold SSTable archive with Bloom filters.

pub mod codec;
pub mod cold_store;
pub mod snapshot;
pub mod wal;

use crate::error::BankResult;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use wal::fsync_dir;

/// RAII guard that removes a `.tmp` file on drop unless disarmed after atomic rename.
pub(crate) struct TmpFileGuard {
    path: Option<PathBuf>,
}

impl TmpFileGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub(crate) fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TmpFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Atomically write `chunks` to `dir/filename` via `<filename>.tmp`, `sync_all`,
/// `rename`, and `fsync_dir`, cleaning up `.tmp` on any I/O error.
pub(crate) fn atomic_write_file(
    dir: &Path,
    filename: &str,
    chunks: &[&[u8]],
) -> BankResult<PathBuf> {
    fs::create_dir_all(dir)?;
    let final_path = dir.join(filename);
    let tmp_path = dir.join(format!("{filename}.tmp"));
    let mut guard = TmpFileGuard::new(tmp_path.clone());
    {
        let mut f = File::create(&tmp_path)?;
        for chunk in chunks {
            f.write_all(chunk)?;
        }
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &final_path)?;
    guard.disarm();
    fsync_dir(dir)?;
    Ok(final_path)
}
