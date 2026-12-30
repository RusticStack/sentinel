//! Internal diagnostics, not durable job stdout/stderr. A slow sink may lose events.
//! No field may hold a secret, a configuration body, an environment or what a command printed.
use std::{
    io::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use sentinel_core::{UnixMillis, service_log::ServiceLog};
use tracing::{
    Dispatch, Event, Level, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    Layer,
    fmt::MakeWriter,
    layer::{Context, SubscriberExt},
};

use crate::{LogFormat, LogLevel};

/// Records that may wait for the sink. A full queue drops the new one: logging never blocks a caller.
pub const LOG_QUEUE_CAPACITY: usize = 256;
pub const MAX_RECORD_BYTES: usize = 16 * 1024;

#[derive(Default)]
struct Counters {
    full: AtomicU64,
    oversized: AtomicU64,
    closed: AtomicU64,
    io_errors: AtomicU64,
}

/// Records lost since the start. Only these counters are complete: an event that reports them takes
/// the same queue and can be lost or filtered out itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct LossSnapshot {
    pub full: u64,
    pub oversized: u64,
    pub closed: u64,
    pub io_errors: u64,
}

#[derive(Clone)]
struct QueueWriter {
    sender: Arc<Mutex<Option<SyncSender<Vec<u8>>>>>,
    counters: Arc<Counters>,
}

impl QueueWriter {
    fn snapshot(&self) -> LossSnapshot {
        LossSnapshot {
            full: self.counters.full.load(Ordering::Relaxed),
            oversized: self.counters.oversized.load(Ordering::Relaxed),
            closed: self.counters.closed.load(Ordering::Relaxed),
            io_errors: self.counters.io_errors.load(Ordering::Relaxed),
        }
    }
}

struct RecordWriter {
    queue: QueueWriter,
    bytes: Vec<u8>,
    oversized: bool,
}

impl Write for RecordWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RECORD_BYTES.saturating_sub(self.bytes.len()) {
            self.oversized = true;
        }
        if !self.oversized {
            self.bytes.extend_from_slice(bytes);
        }
        // Losing one whole event is preferable to emitting invalid/truncated JSON.
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for RecordWriter {
    fn drop(&mut self) {
        let counters = &self.queue.counters;
        if self.oversized {
            counters.oversized.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self.bytes.is_empty() {
            return;
        }
        let sender = self
            .queue
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(sender) = sender.as_ref() else {
            counters.closed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match sender.try_send(std::mem::take(&mut self.bytes)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                counters.full.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                counters.closed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl<'a> MakeWriter<'a> for QueueWriter {
    type Writer = RecordWriter;
    fn make_writer(&'a self) -> Self::Writer {
        RecordWriter {
            queue: self.clone(),
            bytes: Vec::with_capacity(512),
            oversized: false,
        }
    }
}

/// Hands the warnings and errors that the level lets through to the [`ServiceLog`] too.
struct Keep(Option<Arc<ServiceLog>>);

impl<S: Subscriber> Layer<S> for Keep {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let level = *event.metadata().level();
        let Some(log) = self.0.as_ref().filter(|_| level <= Level::WARN) else {
            return;
        };
        let mut said = Said::default();
        event.record(&mut said);
        let text = match (said.message.is_empty(), said.fields.is_empty()) {
            (false, false) => format!("{} ({})", said.message, said.fields),
            (true, _) => said.fields,
            (false, true) => said.message,
        };
        let error = level == Level::ERROR;
        log.keep(error, &said.event, &text, UnixMillis::now());
    }
}

#[derive(Default)]
struct Said {
    event: String,
    message: String,
    fields: String,
}

impl Said {
    fn add(&mut self, name: &str, value: &str) {
        let value = value.replace(char::is_control, " ");
        match name {
            "event" => self.event = value,
            "message" => self.message = value,
            // The setup token: whoever has the machine may read it, this log also goes over the network.
            "token" => {}
            _ => {
                let space = if self.fields.is_empty() { "" } else { " " };
                self.fields.push_str(&format!("{space}{name}={value}"));
            }
        }
    }
}

impl Visit for Said {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.add(field.name(), value);
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.add(field.name(), &format!("{value:?}"));
    }
}

pub struct Diagnostics {
    dispatch: Dispatch,
    writer: QueueWriter,
    done: Receiver<()>,
    thread: Option<JoinHandle<()>>,
}

impl Diagnostics {
    pub fn stderr(
        format: LogFormat,
        level: LogLevel,
        kept: Option<Arc<ServiceLog>>,
    ) -> io::Result<Self> {
        Self::with_sink(format, level, io::stderr(), kept)
    }

    /// `kept` gets the warnings and errors as well.
    pub fn with_sink(
        format: LogFormat,
        level: LogLevel,
        mut sink: impl Write + Send + 'static,
        kept: Option<Arc<ServiceLog>>,
    ) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(LOG_QUEUE_CAPACITY);
        let (done_sender, done) = mpsc::sync_channel(1);
        let writer = QueueWriter {
            sender: Arc::new(Mutex::new(Some(sender))),
            counters: Arc::new(Counters::default()),
        };
        let counters = writer.counters.clone();
        let thread = thread::Builder::new()
            .name("sentinel-diagnostics".into())
            .spawn(move || {
                while let Ok(bytes) = receiver.recv() {
                    if sink.write_all(&bytes).is_err() {
                        counters.io_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if sink.flush().is_err() {
                    counters.io_errors.fetch_add(1, Ordering::Relaxed);
                }
                let _ = done_sender.send(());
            })?;
        let level = match level {
            LogLevel::Error => tracing::Level::ERROR,
            LogLevel::Warn => tracing::Level::WARN,
            LogLevel::Info => tracing::Level::INFO,
            LogLevel::Debug => tracing::Level::DEBUG,
            LogLevel::Trace => tracing::Level::TRACE,
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer.clone())
            .with_max_level(level)
            .with_ansi(false);
        let dispatch = match format {
            LogFormat::Text => Dispatch::new(subscriber.finish().with(Keep(kept))),
            LogFormat::Json => Dispatch::new(
                subscriber
                    .json()
                    .with_current_span(false)
                    .with_span_list(false)
                    .finish()
                    .with(Keep(kept)),
            ),
        };
        Ok(Self {
            dispatch,
            writer,
            done,
            thread: Some(thread),
        })
    }

    pub fn dispatch(&self) -> &Dispatch {
        &self.dispatch
    }
    pub fn losses(&self) -> LossSnapshot {
        self.writer.snapshot()
    }

    // A stalled sink must not delay process exit indefinitely.
    pub fn shutdown(&mut self, timeout: Duration) -> bool {
        self.writer
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if self.thread.is_none() {
            return true;
        }
        if self.done.recv_timeout(timeout).is_ok() {
            return self.thread.take().unwrap().join().is_ok();
        }
        false
    }
}

impl Drop for Diagnostics {
    fn drop(&mut self) {
        self.writer
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIMIT: Duration = Duration::from_secs(2);

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn events_below_the_level_are_left_out_and_oversized_records_are_dropped_whole() {
        let capture = Capture::default();
        let mut logs =
            Diagnostics::with_sink(LogFormat::Json, LogLevel::Warn, capture.clone(), None).unwrap();
        tracing::dispatcher::with_default(logs.dispatch(), || {
            tracing::info!("filtered");
            tracing::warn!("retained");
            tracing::error!(payload = "x".repeat(MAX_RECORD_BYTES * 2), "too large");
        });
        assert!(logs.shutdown(LIMIT));
        assert_eq!(logs.losses().oversized, 1);
        let bytes = capture.0.lock().unwrap();
        let lines = String::from_utf8_lossy(&bytes);
        assert_eq!(lines.lines().count(), 1);
        let record: serde_json::Value = serde_json::from_str(lines.trim()).unwrap();
        assert_eq!(record["fields"]["message"], "retained");
    }

    #[test]
    fn warnings_and_errors_are_kept_without_the_setup_token() {
        let kept = Arc::new(ServiceLog::new(UnixMillis(0)));
        let log = |level| {
            let kept = Some(Arc::clone(&kept));
            Diagnostics::with_sink(LogFormat::Text, level, io::sink(), kept).unwrap()
        };
        tracing::dispatcher::with_default(log(LogLevel::Info).dispatch(), || {
            tracing::info!(event = "api_listening", "not a fault");
            tracing::warn!(event = "setup_required", token = %"sntl_secret", file = %"/a", "setup is open");
            tracing::error!(event = "service_failed", error = "one\ntwo");
        });
        tracing::dispatcher::with_default(log(LogLevel::Error).dispatch(), || {
            tracing::warn!(event = "poll_failed", "the level leaves it out");
        });
        let said: Vec<_> = kept
            .entries()
            .into_iter()
            .map(|each| (each.error, each.event, each.text))
            .collect();
        assert_eq!(
            said,
            [
                (
                    true,
                    "service_failed".to_owned(),
                    "error=one two".to_owned()
                ),
                (
                    false,
                    "setup_required".to_owned(),
                    "setup is open (file=/a)".to_owned()
                ),
            ]
        );
    }

    struct StalledSink {
        started: SyncSender<()>,
        release: Receiver<()>,
    }
    impl Write for StalledSink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let _ = self.started.try_send(());
            self.release.recv_timeout(LIMIT).unwrap();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn slow_sink_has_bounded_queue_and_shutdown_wait() {
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(LOG_QUEUE_CAPACITY + 1);
        let mut logs = Diagnostics::with_sink(
            LogFormat::Json,
            LogLevel::Info,
            StalledSink {
                started: started_tx,
                release: release_rx,
            },
            None,
        )
        .unwrap();
        tracing::dispatcher::with_default(logs.dispatch(), || tracing::info!("first"));
        started_rx.recv_timeout(LIMIT).unwrap();
        tracing::dispatcher::with_default(logs.dispatch(), || {
            for _ in 0..LOG_QUEUE_CAPACITY + 10 {
                tracing::info!("queued");
            }
        });
        assert_eq!(logs.losses().full, 10);
        assert!(!logs.shutdown(Duration::ZERO));
        for _ in 0..LOG_QUEUE_CAPACITY + 1 {
            release_tx.send(()).unwrap();
        }
        assert!(logs.shutdown(LIMIT));
    }

    #[test]
    fn sink_write_failure_is_counted_without_recursive_logging() {
        struct BrokenSink;
        impl Write for BrokenSink {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut logs =
            Diagnostics::with_sink(LogFormat::Json, LogLevel::Info, BrokenSink, None).unwrap();
        tracing::dispatcher::with_default(logs.dispatch(), || tracing::info!("lost"));
        assert!(logs.shutdown(LIMIT));
        assert_eq!(logs.losses().io_errors, 1);
    }
}
