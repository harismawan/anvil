//! Minimal POSIX signal handling (`SIGINT` / `SIGTERM`) using `libc` for
//! graceful server shutdown with guaranteed WAL flush & snapshot checkpoint.

use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    // Async-signal-safe: only performs a relaxed atomic store.
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Register `SIGINT` and `SIGTERM` handlers so `is_shutdown_requested()` flips
/// to `true` when the operator stops the daemon.
pub fn install_shutdown_handlers() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_signal as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        // Set SA_RESTART so SIGINT/SIGTERM never interrupts blocking WAL fsync/IO
        // with spurious EINTR during graceful shutdown.
        sa.sa_flags = libc::SA_RESTART;
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
    }
}

/// Returns `true` once `SIGINT` or `SIGTERM` has been received.
#[inline]
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Programmatically trigger shutdown (useful for tests & admin endpoints).
#[inline]
pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}
