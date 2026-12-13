//! The events a store records on its trace: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#events).

#[cfg(feature = "instrument")]
use tightbeam::trace::TraceCollector;
#[cfg(feature = "instrument")]
use tightbeam::urn;
#[cfg(feature = "instrument")]
use tightbeam::urn::Urn;
use tightbeam::TightBeamError;

use crate::row_key::RowKey;

/// A write that the backend took. The label is `put`, `swap`, or `remove`,
/// and the value is the URN of the row.
#[cfg(feature = "instrument")]
pub const WROTE: Urn<'static> = urn!("tightbeam-store", "event:store/wrote");

/// A read confirmation that holds. The value is the URN of the row.
#[cfg(feature = "instrument")]
pub const CONFIRMED: Urn<'static> = urn!("tightbeam-store", "event:store/confirmed");

/// A commit that made every write of its transaction visible.
#[cfg(feature = "instrument")]
pub const COMMITTED: Urn<'static> = urn!("tightbeam-store", "event:store/committed");

/// A commit that a competing commit refused.
#[cfg(feature = "instrument")]
pub const CONFLICTED: Urn<'static> = urn!("tightbeam-store", "event:store/conflicted");

/// A transaction that its caller rolled back.
#[cfg(feature = "instrument")]
pub const ROLLED_BACK: Urn<'static> = urn!("tightbeam-store", "event:store/rolled-back");

/// A transaction that does no more work after a failed call. The label is
/// the call.
#[cfg(feature = "instrument")]
pub const POISONED: Urn<'static> = urn!("tightbeam-store", "event:store/poisoned");

/// A retry of work. The value is the retry, counted from 1.
#[cfg(feature = "instrument")]
pub const RETRIED: Urn<'static> = urn!("tightbeam-store", "event:store/retried");

/// One event of a store.
#[cfg_attr(
	not(feature = "instrument"),
	expect(dead_code, reason = "only the trace reads an event")
)]
pub(crate) enum Event<'a> {
	/// A write, by its verb, at a row.
	Wrote(&'static str, &'a RowKey),
	/// A confirmation that holds at a row.
	Confirmed(&'a RowKey),
	/// A commit.
	Committed,
	/// A commit that conflicted.
	Conflicted,
	/// A rollback.
	RolledBack,
	/// A poisoned transaction, by the call that failed.
	Poisoned(&'static str),
	/// A retry, counted from 1.
	Retried(usize),
}

/// The trace that a store records its events on, if any.
#[derive(Default)]
pub(crate) struct Audit {
	#[cfg(feature = "instrument")]
	trace: Option<TraceCollector>,
}

impl Clone for Audit {
	/// A clone records on the trace of the original.
	fn clone(&self) -> Self {
		Self {
			#[cfg(feature = "instrument")]
			trace: self.trace.as_ref().map(TraceCollector::share),
		}
	}
}

impl Audit {
	/// The audit that records on `trace`.
	#[cfg(feature = "instrument")]
	pub(crate) fn on(trace: TraceCollector) -> Self {
		Self { trace: Some(trace) }
	}

	/// Record `event`.
	///
	/// # Errors
	///
	/// - The fault that a fault model of the trace injects at the event.
	#[cfg(feature = "instrument")]
	pub(crate) fn record(&self, event: Event<'_>) -> Result<(), TightBeamError> {
		let Some(trace) = &self.trace else {
			return Ok(());
		};

		match event {
			Event::Wrote(verb, key) => trace.emit_event_with_value(WROTE, verb, key.urn().to_string()),
			Event::Confirmed(key) => trace.emit_event_with_value(CONFIRMED, "confirm", key.urn().to_string()),
			Event::Committed => trace.emit_event_with_value(COMMITTED, "commit", ()),
			Event::Conflicted => trace.emit_event_with_value(CONFLICTED, "commit", ()),
			Event::RolledBack => trace.emit_event_with_value(ROLLED_BACK, "rollback", ()),
			Event::Poisoned(call) => trace.emit_event_with_value(POISONED, call, ()),
			Event::Retried(retry) => trace.emit_event_with_value(RETRIED, "retry", retry),
		}
	}

	/// Record `event`, on no trace.
	///
	/// # Errors
	///
	/// - None: a store without the `instrument` feature records nothing.
	#[cfg(not(feature = "instrument"))]
	pub(crate) fn record(&self, _event: Event<'_>) -> Result<(), TightBeamError> {
		Ok(())
	}
}
