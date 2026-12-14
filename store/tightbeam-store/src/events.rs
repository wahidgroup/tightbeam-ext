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

/// An event recorded before its act. A trace that refuses it stops the act.
#[cfg_attr(
	not(feature = "instrument"),
	expect(dead_code, reason = "only the trace reads an event")
)]
pub(crate) enum Gate<'a> {
	/// A write, by its verb, at a row, before its transaction may commit.
	Wrote(&'static str, &'a RowKey),
	/// A confirmation that holds at a row, before its transaction may commit.
	Confirmed(&'a RowKey),
	/// A retry, counted from 1, before it runs.
	Retried(usize),
}

/// An event recorded after its act. A trace that refuses it changes no
/// answer, since the act already happened.
#[cfg_attr(
	not(feature = "instrument"),
	expect(dead_code, reason = "only the trace reads an event")
)]
pub(crate) enum Report {
	/// A commit.
	Committed,
	/// A commit that conflicted.
	Conflicted,
	/// A rollback.
	RolledBack,
	/// A poisoned transaction, by the call that failed.
	Poisoned(&'static str),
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

	/// Record `event`, before its act.
	///
	/// # Errors
	///
	/// - The fault that a fault model of the trace injects at the event.
	#[cfg(feature = "instrument")]
	pub(crate) fn gate(&self, event: Gate<'_>) -> Result<(), TightBeamError> {
		let Some(trace) = &self.trace else {
			return Ok(());
		};

		match event {
			Gate::Wrote(verb, key) => trace.emit_event_with_value(WROTE, verb, key.urn().to_string()),
			Gate::Confirmed(key) => trace.emit_event_with_value(CONFIRMED, "confirm", key.urn().to_string()),
			Gate::Retried(retry) => trace.emit_event_with_value(RETRIED, "retry", retry),
		}
	}

	/// Record `event`, after its act.
	#[cfg(feature = "instrument")]
	pub(crate) fn report(&self, event: Report) {
		let Some(trace) = &self.trace else {
			return;
		};

		let recorded = match event {
			Report::Committed => trace.emit_event_with_value(COMMITTED, "commit", ()),
			Report::Conflicted => trace.emit_event_with_value(CONFLICTED, "commit", ()),
			Report::RolledBack => trace.emit_event_with_value(ROLLED_BACK, "rollback", ()),
			Report::Poisoned(call) => trace.emit_event_with_value(POISONED, call, ()),
		};

		// The act stands whether or not the trace takes its report.
		let _ = recorded;
	}

	/// Record `event`, before its act, on no trace.
	///
	/// # Errors
	///
	/// - None: a store without the `instrument` feature records nothing.
	#[cfg(not(feature = "instrument"))]
	pub(crate) fn gate(&self, _event: Gate<'_>) -> Result<(), TightBeamError> {
		Ok(())
	}

	/// Record `event`, after its act, on no trace.
	#[cfg(not(feature = "instrument"))]
	pub(crate) fn report(&self, _event: Report) {}
}
