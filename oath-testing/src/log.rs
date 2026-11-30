//! Capture tracing logs.

use std::{
    cell::RefCell,
    io,
    sync::{Arc, Mutex, OnceLock},
};

use tokio::runtime::RuntimeFlavor;
use tracing_subscriber::fmt::MakeWriter;

/// What was logged on this thread while the guard from [`capture_logs`] is alive.
#[derive(Debug, Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    /// Returns the logged text as a string.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

thread_local! {
    /// Where this thread's log output goes, while a test is capturing it.
    static CAPTURE: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

/// Writes each event to the capturing test on the current thread, if there is
/// one, and discards it otherwise.
#[derive(Clone, Copy)]
struct Router;

impl io::Write for Router {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        CAPTURE.with(|capture| {
            if let Some(logs) = &*capture.borrow() {
                logs.0.lock().unwrap().extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Router {
    type Writer = Router;

    fn make_writer(&self) -> Self::Writer {
        *self
    }
}

/// Ends the capture when dropped.
#[derive(Debug)]
pub struct CaptureGuard;

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURE.with(|capture| *capture.borrow_mut() = None);
    }
}

/// Record what is logged on this thread until the guard is dropped. Only
/// meaningful in a single-threaded `#[tokio::test]`, where the code under test
/// runs on the test's own thread.
///
/// One global subscriber serves every test, and output is routed to the test
/// capturing on the thread that logged it. Per-test subscribers do not work
/// here: `tracing` caches whether each log call site is enabled, and tests
/// running in parallel race over that cache, so some capture nothing.
///
/// # Panics
///
/// If another global subscriber is already installed (by `#[test_log::test]`,
/// say) in the same test binary, since nothing could then be captured.
pub fn capture_logs() -> (Logs, CaptureGuard) {
    debug_assert_eq!(
        tokio::runtime::Handle::current().runtime_flavor(),
        RuntimeFlavor::CurrentThread,
        "capture_logs requires a current-thread runtime"
    );
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    let installed = *INSTALLED.get_or_init(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Router)
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::set_global_default(subscriber).is_ok()
    });
    assert!(
        installed,
        "capture_logs cannot capture: another global tracing subscriber is installed"
    );

    let logs = Logs::default();
    CAPTURE.with(|capture| *capture.borrow_mut() = Some(logs.clone()));
    (logs, CaptureGuard)
}
