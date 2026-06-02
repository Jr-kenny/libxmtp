//! Stream-liveness floor: a watchdog that detects a silently-dead subscription.
//!
//! A long-lived subscription whose transport wedges open (e.g. an L7 proxy keeps
//! answering HTTP/2 keepalive pings while the backend subscription is gone) delivers
//! neither an error nor a stream close — the consumer simply hangs forever. There is no
//! server-side keepalive on the v3 path today, so the client cannot distinguish a
//! healthy-but-idle stream from a dead one.
//!
//! [`WatchdogStream`] wraps an inner subscription and arms an idle timer that resets on
//! every item. If nothing arrives within the idle timeout (see [`watchdog_idle_timeout`]),
//! it yields a single [`SubscribeError::StreamStale`] and then terminates. The consume
//! loops treat that error as a signal to tear down and reconnect (resuming from the
//! persisted cursor), turning a silent hang into a recoverable reconnect.
//!
//! Because there is no keepalive yet, the timeout is deliberately long: a healthy dormant
//! stream WILL trip and reconnect periodically. That cost is accepted for the floor and
//! shrinks once a server heartbeat exists (see XIP-83). This combinator is
//! endpoint-agnostic and is reused by later phases.
//!
//! All three timing knobs are env-overridable (captured once at first use via
//! [`WATCHDOG`]) so a deployment can tune the floor without a rebuild — see
//! [`WatchdogConfig`].

use std::{
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll},
};

use futures::stream::{FusedStream, Stream};
use pin_project::pin_project;
use xmtp_common::{
    BoxDynFuture, if_native, if_wasm,
    time::{Duration, Instant},
};

use super::SubscribeError;

/// Watchdog timing knobs, read once from the environment at first use.
///
/// Every knob has a safe production default; the env vars exist so a deployment with
/// different liveness needs (a forgiving server-side proxy vs. a latency-sensitive mobile
/// client) can tune the floor without a rebuild. Values are captured once via [`WATCHDOG`]
/// so every stream in the process shares one configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WatchdogConfig {
    /// How long a stream may produce nothing before the watchdog considers it dead.
    idle_timeout: Duration,
    /// Minimum spacing between reconnect attempts (the throttle floor). Only bites when an
    /// attempt finishes faster than this; a normal long-idle trip reconnects immediately.
    reconnect_base: Duration,
    /// Random jitter added to the throttle floor, to de-sync clients that are all
    /// tight-looping against the same upstream.
    reconnect_jitter: Duration,
}

impl WatchdogConfig {
    /// Long on purpose: with no server keepalive we cannot tell a dormant-healthy stream
    /// from a dead one, so this also bounds how often healthy idle streams reconnect.
    const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
    const DEFAULT_RECONNECT_BASE: Duration = Duration::from_secs(1);
    const DEFAULT_RECONNECT_JITTER: Duration = Duration::from_millis(1000);

    const IDLE_TIMEOUT_SECS: &'static str = "XMTP_STREAM_WATCHDOG_IDLE_TIMEOUT_SECS";
    const RECONNECT_BASE_SECS: &'static str = "XMTP_STREAM_WATCHDOG_RECONNECT_BASE_SECS";
    const RECONNECT_JITTER_MS: &'static str = "XMTP_STREAM_WATCHDOG_RECONNECT_JITTER_MS";

    fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Build from a key→value lookup. Injectable so the parsing is unit-testable without
    /// mutating process-global env state.
    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let secs = |key| parse_duration(get(key), Duration::from_secs);
        let millis = |key| parse_duration(get(key), Duration::from_millis);
        Self {
            idle_timeout: secs(Self::IDLE_TIMEOUT_SECS).unwrap_or(Self::DEFAULT_IDLE_TIMEOUT),
            reconnect_base: secs(Self::RECONNECT_BASE_SECS).unwrap_or(Self::DEFAULT_RECONNECT_BASE),
            reconnect_jitter: millis(Self::RECONNECT_JITTER_MS)
                .unwrap_or(Self::DEFAULT_RECONNECT_JITTER),
        }
    }
}

/// Parse a `u64` env value through `unit` (e.g. [`Duration::from_secs`]); `None` when unset
/// or unparseable so the caller falls back to its default. An explicit `0` is honored
/// (e.g. zero jitter), unlike a missing value.
fn parse_duration(raw: Option<String>, unit: fn(u64) -> Duration) -> Option<Duration> {
    raw.and_then(|v| v.trim().parse::<u64>().ok()).map(unit)
}

/// Process-wide watchdog configuration, read from the environment exactly once.
static WATCHDOG: LazyLock<WatchdogConfig> = LazyLock::new(WatchdogConfig::from_env);

/// The idle timeout applied to new watchdog streams.
///
/// In production this is the configured [`WatchdogConfig::idle_timeout`]. Tests may shrink
/// it via [`set_test_idle_timeout`] so the stale-trip and reconnect paths can be exercised
/// in seconds instead of the multi-minute production floor.
pub(crate) fn watchdog_idle_timeout() -> Duration {
    #[cfg(test)]
    {
        if let Some(timeout) = test_overrides::idle_timeout() {
            return timeout;
        }
    }
    WATCHDOG.idle_timeout
}

#[cfg(test)]
pub(crate) use test_overrides::set_idle_timeout as set_test_idle_timeout;

/// Test-only knobs for the watchdog. The override is thread-local, so it only reaches a
/// spawned stream task when that task runs on the setting thread — i.e. under a
/// current-thread runtime such as `traced_test!`.
#[cfg(test)]
mod test_overrides {
    use super::Duration;
    use std::cell::Cell;

    thread_local! {
        static IDLE_TIMEOUT: Cell<Option<Duration>> = const { Cell::new(None) };
    }

    pub(crate) fn idle_timeout() -> Option<Duration> {
        IDLE_TIMEOUT.with(Cell::get)
    }

    /// Override the watchdog idle timeout on the current thread (`None` restores the
    /// production default).
    pub(crate) fn set_idle_timeout(timeout: Option<Duration>) {
        IDLE_TIMEOUT.with(|t| t.set(timeout));
    }
}

/// Throttle reconnects so attempts are spaced at least a short floor apart — *without*
/// adding latency to the common case.
///
/// `attempt_started` is the instant the just-finished connection attempt began. After a
/// normal trip the stream was alive for the whole idle timeout, so the floor has long since
/// elapsed and this returns immediately: a couple seconds of backoff on top of a
/// multi-minute idle would be pointless. It only sleeps when an attempt finished *quickly* —
/// a stream that errors or trips right after creation, or a fast creation failure — capping
/// a tight reconnect loop to one attempt per floor. The jitter de-syncs clients that are all
/// tight-looping against the same upstream.
pub(crate) async fn watchdog_reconnect_delay_since(attempt_started: Instant) {
    let WatchdogConfig {
        reconnect_base,
        reconnect_jitter,
        ..
    } = *WATCHDOG;
    let floor = reconnect_base + rand_jitter(reconnect_jitter);
    let wait = throttle_remaining(floor, attempt_started.elapsed());
    if !wait.is_zero() {
        xmtp_common::time::sleep(wait).await;
    }
}

/// How long to wait so the next attempt lands at least `floor` after the last one began.
/// Zero once `elapsed` reaches `floor` — the common long-idle case, where we reconnect with
/// no added delay.
fn throttle_remaining(floor: Duration, elapsed: Duration) -> Duration {
    floor.saturating_sub(elapsed)
}

/// Draw a uniform random delay in `[0, max]`.
///
/// Uses real randomness (not wall-clock low bits) so two clients booted in lockstep still
/// draw independent delays; mirrors the jitter draw in [`xmtp_common::retry`].
fn rand_jitter(max: Duration) -> Duration {
    if max.is_zero() {
        return Duration::ZERO;
    }
    use rand::RngExt;
    // `max > ZERO` here, so the inclusive range is always valid; the `Err` arm is
    // unreachable but handled without panicking (clippy forbids `unwrap`).
    match rand::distr::Uniform::new_inclusive(Duration::ZERO, max) {
        Ok(distr) => rand::rng().sample(distr),
        Err(_) => Duration::ZERO,
    }
}

// Builds the idle-deadline future. A factory (rather than a fixed `Duration`) so tests can
// inject a clock they drive by hand, keeping the state machine synchronously testable. The
// factory must be `Send` on native (stream tasks spawn on a multi-thread runtime) but
// cannot require `Send` on wasm.
if_native! {
    type IdleTimer = Box<dyn Fn() -> BoxDynFuture<'static, ()> + Send>;
}
if_wasm! {
    type IdleTimer = Box<dyn Fn() -> BoxDynFuture<'static, ()>>;
}

#[pin_project]
pub(crate) struct WatchdogStream<S> {
    #[pin]
    inner: S,
    /// Constructs a fresh idle-deadline future each time the stream goes idle.
    new_timer: IdleTimer,
    /// Armed lazily while the inner stream is idle; dropped (reset) on every item so the
    /// deadline is always measured from the most recent activity.
    timer: Option<BoxDynFuture<'static, ()>>,
    /// Once tripped, the stream is finished and must not be polled again.
    tripped: bool,
}

impl<S> WatchdogStream<S> {
    /// Wrap `inner` with a real wall-clock idle timer of `idle_timeout`.
    pub(crate) fn new(inner: S, idle_timeout: Duration) -> Self {
        Self::with_timer(
            inner,
            Box::new(move || {
                Box::pin(xmtp_common::time::sleep(idle_timeout)) as BoxDynFuture<'static, ()>
            }),
        )
    }

    /// Wrap `inner` with a caller-supplied idle-timer factory. Tests use this to drive the
    /// deadline deterministically; production goes through [`WatchdogStream::new`].
    fn with_timer(inner: S, new_timer: IdleTimer) -> Self {
        Self {
            inner,
            new_timer,
            timer: None,
            tripped: false,
        }
    }
}

impl<S, T> Stream for WatchdogStream<S>
where
    S: Stream<Item = Result<T, SubscribeError>>,
{
    type Item = Result<T, SubscribeError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.project();
        if *this.tripped {
            return Poll::Ready(None);
        }

        match this.inner.poll_next(cx) {
            // Activity: disarm the idle timer and pass the item through.
            Poll::Ready(Some(item)) => {
                *this.timer = None;
                Poll::Ready(Some(item))
            }
            // The inner stream ended on its own; nothing left to watch. Mark tripped so we
            // never poll the inner stream again after it returned `None` (fused behavior,
            // per the `Stream` contract).
            Poll::Ready(None) => {
                *this.tripped = true;
                Poll::Ready(None)
            }
            // Idle: arm the timer if needed, then check whether we have gone stale.
            Poll::Pending => {
                if this.timer.is_none() {
                    *this.timer = Some((this.new_timer)());
                }
                // `BoxDynFuture` is `Pin<Box<..>>`, which is `Unpin`, so polling through
                // the projected `&mut` is sound.
                let timer = this.timer.as_mut().expect("armed above");
                match timer.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        tracing::debug!(
                            "stream watchdog tripped: no activity within idle timeout, \
                             terminating stream to force reconnect"
                        );
                        *this.tripped = true;
                        *this.timer = None;
                        Poll::Ready(Some(Err(SubscribeError::StreamStale)))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<S, T> FusedStream for WatchdogStream<S>
where
    S: Stream<Item = Result<T, SubscribeError>>,
{
    /// Terminated once tripped — by either a stale trip or the inner stream ending. After
    /// that, `poll_next` only ever returns `None`.
    fn is_terminated(&self) -> bool {
        self.tripped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{StreamExt, stream};
    use futures_test::task::noop_context;
    use proptest::prelude::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    fn ok(n: u8) -> Result<u8, SubscribeError> {
        Ok(n)
    }

    /// An idle-timer factory the test fires by hand: pending until `fired` is set, then
    /// ready forever. Lets the state machine be polled synchronously with no real clock.
    fn manual_timer(fired: Arc<AtomicBool>) -> IdleTimer {
        Box::new(move || {
            let fired = fired.clone();
            Box::pin(std::future::poll_fn(move |_| {
                if fired.load(Ordering::Relaxed) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })) as BoxDynFuture<'static, ()>
        })
    }

    /// Items pass through and reset the timer; the trip happens exactly once, only once
    /// idle, and the stream is fused afterward. Fully synchronous — no runtime, no clock.
    #[test]
    fn passes_items_then_trips_once_when_idle() {
        let mut cx = noop_context();
        let fired = Arc::new(AtomicBool::new(false));
        let inner = stream::iter(vec![ok(1), ok(2)]).chain(stream::pending());
        let watchdog = WatchdogStream::with_timer(inner, manual_timer(fired.clone()));
        futures::pin_mut!(watchdog);

        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(Some(Ok(1)))
        ));
        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(Some(Ok(2)))
        ));
        // Idle, but the timer hasn't fired: armed and waiting, not tripped.
        assert!(watchdog.as_mut().poll_next(&mut cx).is_pending());

        fired.store(true, Ordering::Relaxed);
        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(Some(Err(SubscribeError::StreamStale)))
        ));
        // Tripped: terminated and `None` forever after.
        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(None)
        ));
        assert!(watchdog.is_terminated());
    }

    /// A stream that ends on its own is passed through cleanly — no spurious trip — and is
    /// fused afterward even though the timer never fired.
    #[test]
    fn clean_end_is_not_a_trip() {
        let mut cx = noop_context();
        let fired = Arc::new(AtomicBool::new(false));
        let inner = stream::iter(vec![ok(1)]);
        let watchdog = WatchdogStream::with_timer(inner, manual_timer(fired));
        futures::pin_mut!(watchdog);

        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(Some(Ok(1)))
        ));
        assert!(
            matches!(watchdog.as_mut().poll_next(&mut cx), Poll::Ready(None)),
            "clean end must yield None, never StreamStale"
        );
        assert!(watchdog.is_terminated());
    }

    /// While idle, the watchdog stays `Pending` until the timer actually fires — it never
    /// trips early.
    #[test]
    fn does_not_trip_until_timer_fires() {
        let mut cx = noop_context();
        let fired = Arc::new(AtomicBool::new(false));
        let inner = stream::pending::<Result<u8, SubscribeError>>();
        let watchdog = WatchdogStream::with_timer(inner, manual_timer(fired.clone()));
        futures::pin_mut!(watchdog);

        // Poll repeatedly while the timer is unfired: must stay pending every time.
        for _ in 0..5 {
            assert!(watchdog.as_mut().poll_next(&mut cx).is_pending());
        }
        fired.store(true, Ordering::Relaxed);
        assert!(matches!(
            watchdog.as_mut().poll_next(&mut cx),
            Poll::Ready(Some(Err(SubscribeError::StreamStale)))
        ));
    }

    proptest! {
        /// For any sequence of items, the watchdog yields each in order, then — once idle
        /// and the timer fires — exactly one `StreamStale`, then terminates. Synchronous,
        /// so proptest can hammer the state machine with no real time involved.
        #[test]
        fn yields_every_item_then_exactly_one_stale(items in proptest::collection::vec(any::<u8>(), 0..32)) {
            let mut cx = noop_context();
            let fired = Arc::new(AtomicBool::new(false));
            let expected = items.clone();
            let inner = stream::iter(items.into_iter().map(ok)).chain(stream::pending());
            let watchdog = WatchdogStream::with_timer(inner, manual_timer(fired.clone()));
            futures::pin_mut!(watchdog);

            for n in expected {
                prop_assert!(matches!(
                    watchdog.as_mut().poll_next(&mut cx),
                    Poll::Ready(Some(Ok(m))) if m == n
                ));
            }
            // Inner is now idle (pending); fire the deadline and expect a single stale trip.
            fired.store(true, Ordering::Relaxed);
            prop_assert!(matches!(
                watchdog.as_mut().poll_next(&mut cx),
                Poll::Ready(Some(Err(SubscribeError::StreamStale)))
            ));
            prop_assert!(matches!(watchdog.as_mut().poll_next(&mut cx), Poll::Ready(None)));
            prop_assert!(watchdog.is_terminated());
        }
    }

    /// Smoke test of the production constructor: [`WatchdogStream::new`] wires a real
    /// wall-clock timer, so an idle stream trips after the real timeout. The synchronous
    /// tests above cover the state machine; this guards the real-clock wiring.
    #[xmtp_common::test(unwrap_try = true)]
    async fn new_uses_a_real_timer() {
        let inner = stream::pending::<Result<u8, SubscribeError>>();
        let watchdog = WatchdogStream::new(inner, Duration::from_millis(50));
        futures::pin_mut!(watchdog);

        let item = watchdog.next().await;
        assert!(
            matches!(item, Some(Err(SubscribeError::StreamStale))),
            "expected StreamStale, got {item:?}"
        );
        assert!(watchdog.next().await.is_none());
    }

    /// Env parsing: present + valid values win, an explicit `0` is honored, and
    /// missing/garbage falls back to the defaults.
    #[test]
    fn config_reads_env_with_defaults() {
        let custom = WatchdogConfig::from_lookup(|key| match key {
            WatchdogConfig::IDLE_TIMEOUT_SECS => Some("42".into()),
            WatchdogConfig::RECONNECT_JITTER_MS => Some("0".into()),
            WatchdogConfig::RECONNECT_BASE_SECS => Some("not-a-number".into()),
            _ => None,
        });
        assert_eq!(custom.idle_timeout, Duration::from_secs(42));
        assert_eq!(custom.reconnect_jitter, Duration::ZERO);
        // Garbage and missing both fall back to defaults.
        assert_eq!(
            custom.reconnect_base,
            WatchdogConfig::DEFAULT_RECONNECT_BASE
        );

        let empty = WatchdogConfig::from_lookup(|_| None);
        assert_eq!(empty.idle_timeout, WatchdogConfig::DEFAULT_IDLE_TIMEOUT);
        assert_eq!(
            empty.reconnect_jitter,
            WatchdogConfig::DEFAULT_RECONNECT_JITTER
        );
    }

    /// Zero jitter draws no randomness and returns exactly zero (degenerate range guard).
    #[test]
    fn rand_jitter_zero_is_zero() {
        assert_eq!(rand_jitter(Duration::ZERO), Duration::ZERO);
    }

    /// Non-zero jitter always lands within `[0, max]`.
    #[test]
    fn rand_jitter_stays_in_bounds() {
        let max = Duration::from_millis(1000);
        for _ in 0..1000 {
            assert!(rand_jitter(max) <= max);
        }
    }

    /// After a long idle (elapsed dwarfs the floor) the reconnect throttle adds no delay.
    #[test]
    fn throttle_is_immediate_after_long_idle() {
        let floor = Duration::from_secs(2);
        assert_eq!(
            throttle_remaining(floor, Duration::from_secs(300)),
            Duration::ZERO
        );
        // Exactly at the floor also waits nothing.
        assert_eq!(throttle_remaining(floor, floor), Duration::ZERO);
    }

    /// A fast attempt (tight loop) waits only the remainder up to the floor.
    #[test]
    fn throttle_caps_a_tight_loop() {
        let floor = Duration::from_secs(2);
        assert_eq!(
            throttle_remaining(floor, Duration::from_millis(50)),
            Duration::from_millis(1950)
        );
    }
}
