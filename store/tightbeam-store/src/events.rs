//! The events a store records on its trace: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#events).

#[cfg(feature = "instrument")]
use tightbeam::trace::TraceCollector;
#[cfg(feature = "instrument")]
use tightbeam::urn;
#[cfg(feature = "instrument")]
use tightbeam::urn::Urn;
use tightbeam::TightBeamError;

use crate::opening::Purpose;
use crate::row_key::RowKey;

/// A write that the backend took. The label is `put`, `swap`, or `remove`,
/// and the value is the URN of the row.
#[cfg(feature = "instrument")]
pub const WROTE: Urn<'static> = urn!("tightbeam-store", "event:store/wrote");

/// A read confirmation that holds. The value is the URN of the row.
#[cfg(feature = "instrument")]
pub const CONFIRMED: Urn<'static> = urn!("tightbeam-store", "event:store/confirmed");

/// A claim of a table that a commit made visible. The label is `claim` or
/// `reclaim`, and the value is the URN of the claim row, whose row id is the
/// name of the table. It is the one event of the transactions of claims.
#[cfg(feature = "instrument")]
pub const CLAIMED: Urn<'static> = urn!("tightbeam-store", "event:store/claimed");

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
pub(crate) enum Report<'a> {
	/// A commit, with the key of each row that it wrote.
	Committed(&'a mut dyn Iterator<Item = &'a RowKey>),
	/// A commit that conflicted.
	Conflicted,
	/// A rollback.
	RolledBack,
	/// A poisoned transaction, by the call that failed.
	Poisoned(&'static str),
}

/// The trace that a store records its events on, if any.
#[derive(Default)]
pub(crate) struct Trace {
	#[cfg(feature = "instrument")]
	collector: Option<TraceCollector>,
}

impl Clone for Trace {
	/// A clone records on the collector of the original.
	fn clone(&self) -> Self {
		Self {
			#[cfg(feature = "instrument")]
			collector: self.collector.as_ref().map(TraceCollector::share),
		}
	}
}

impl Trace {
	/// The trace that records on `collector`.
	#[cfg(feature = "instrument")]
	pub(crate) fn on(collector: TraceCollector) -> Self {
		Self { collector: Some(collector) }
	}

	/// The audit of the transactions of `purpose`, on this trace.
	pub(crate) fn audit(&self, purpose: Purpose) -> Audit {
		Audit { trace: self.clone(), purpose }
	}
}

/// The events of the transactions of one purpose, which the purpose decides.
#[derive(Clone)]
#[cfg_attr(
	not(feature = "instrument"),
	expect(dead_code, reason = "only the trace reads an event")
)]
pub(crate) struct Audit {
	trace: Trace,
	purpose: Purpose,
}

impl Audit {
	/// Record `event`, before its act. A claim records none.
	///
	/// # Errors
	///
	/// - The fault that a fault model of the trace injects at the event.
	#[cfg(feature = "instrument")]
	pub(crate) fn gate(&self, event: Gate<'_>) -> Result<(), TightBeamError> {
		let Some(trace) = &self.trace.collector else {
			return Ok(());
		};

		match (self.purpose, event) {
			(Purpose::Work(_), Gate::Wrote(verb, key)) => {
				trace.emit_event_with_value(WROTE, verb, key.urn().to_string())
			}
			(Purpose::Work(_), Gate::Confirmed(key)) => {
				trace.emit_event_with_value(CONFIRMED, "confirm", key.urn().to_string())
			}
			(Purpose::Work(_), Gate::Retried(retry)) => trace.emit_event_with_value(RETRIED, "retry", retry),
			(Purpose::Claim(_) | Purpose::Reclaim(_), _) => Ok(()),
		}
	}

	/// Record `event`, after its act. A claim records each claim that its
	/// commit made visible, as [`CLAIMED`], and nothing else.
	#[cfg(feature = "instrument")]
	pub(crate) fn report(&self, event: Report<'_>) {
		let Some(trace) = &self.trace.collector else {
			return;
		};

		let recorded = match (self.purpose, event) {
			(Purpose::Work(_), Report::Committed(_)) => trace.emit_event_with_value(COMMITTED, "commit", ()),
			(Purpose::Work(_), Report::Conflicted) => trace.emit_event_with_value(CONFLICTED, "commit", ()),
			(Purpose::Work(_), Report::RolledBack) => trace.emit_event_with_value(ROLLED_BACK, "rollback", ()),
			(Purpose::Work(_), Report::Poisoned(call)) => trace.emit_event_with_value(POISONED, call, ()),
			(Purpose::Claim(_), Report::Committed(written)) => Self::claimed(trace, "claim", written),
			(Purpose::Reclaim(_), Report::Committed(written)) => Self::claimed(trace, "reclaim", written),
			(Purpose::Claim(_) | Purpose::Reclaim(_), _) => Ok(()),
		};

		// The act stands whether or not the trace takes its report.
		let _ = recorded;
	}

	/// Record [`CLAIMED`] of `label` for the claim row at each key of
	/// `written`, in the order of their URNs, and answer the first refusal.
	///
	/// # Errors
	///
	/// - The fault that a fault model of the trace injects at the event.
	#[cfg(feature = "instrument")]
	fn claimed(
		trace: &TraceCollector,
		label: &'static str,
		written: &mut dyn Iterator<Item = &RowKey>,
	) -> Result<(), TightBeamError> {
		let mut urns: Vec<String> = written.map(|key| key.urn().to_string()).collect();
		urns.sort_unstable();
		urns.into_iter()
			.map(|urn| trace.emit_event_with_value(CLAIMED, label, urn))
			.fold(Ok(()), Result::and)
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
	pub(crate) fn report(&self, _event: Report<'_>) {}
}
