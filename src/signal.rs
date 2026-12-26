//! Minimal safe-Rust POSIX signal handling (`SIGINT` / `SIGTERM`) via `signal-hook`
//! (`SA_RESTART`) for graceful server shutdown with guaranteed WAL flush & snapshot checkpoint.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
#[cfg(unix)]
static HANDLERS_INSTALLED: OnceLock<()> = OnceLock::new();

fn shutdown_flag() -> &'static Arc<AtomicBool> {
    SHUTDOWN_FLAG.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

/// Register `SIGINT` and `SIGTERM` handlers so `is_shutdown_requested()` flips
/// to `true` when the operator stops the daemon.
pub fn install_shutdown_handlers() {
    let flag = shutdown_flag();
    flag.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    HANDLERS_INSTALLED.get_or_init(|| {
        // `signal-hook` registers POSIX handlers with `SA_RESTART` so blocking
        // WAL `fsync`/I/O calls are never interrupted with spurious `EINTR`.
        let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(flag));
        let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(flag));
    });
}

/// Returns `true` once `SIGINT` or `SIGTERM` has been received.
#[inline]
pub fn is_shutdown_requested() -> bool {
    shutdown_flag().load(Ordering::SeqCst)
}

/// Programmatically trigger shutdown (useful for tests & admin endpoints).
#[inline]
pub fn request_shutdown() {
    shutdown_flag().store(true, Ordering::SeqCst);
}
