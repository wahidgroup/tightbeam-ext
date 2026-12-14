//! One unit of work against a store: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use core::mem;
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::Arc;

use tightbeam::clock::Clock;

use crate::admission::NoAdmissions;
use crate::catalog::{Catalog, Holds};
use crate::claim::TableClaim;
use crate::driver::{CommitOutcome, ConfirmOutcome, DriverTxn, Revision, Row, RowTxnFuture};
use crate::error::StoreError;
use crate::events::{Audit, Gate, Report};
use crate::kv::Stored;
use crate::repository::Repository;
use crate::row_key::RowKey;
use crate::storable::Storable;

/// The id of the next transaction of this process.
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// One transaction of a [`Store`](crate::Store), which reads and writes the
/// types of the catalog `C` through a [`Repository`] each.
///
/// - Every write is visible at once to the other calls of the transaction,
///   and to other transactions after [`commit`](Self::commit).
/// - A call that fails with a [`StoreError::Driver`], or one that its caller
///   drops, poisons the transaction: each later call answers
///   [`StoreError::Poisoned`] before it does anything. A refusal such as
///   [`StoreError::Exists`] leaves it usable.
/// - A drop discards every write, as [`rollback`](Self::rollback) does.
///
/// It lives within the borrow `'s` of its store, so the work of
/// [`Store::retry`](crate::Store::retry) may borrow what outlives that borrow.
pub struct Transaction<'s, C: Catalog> {
	unit: Unit,
	admissions: &'s C::Admissions,
}

/// How an attempt of work ended.
pub(crate) enum Settled<R, E> {
	/// The answer of the work, after its commit or rollback.
	Done(Result<R, E>),
	/// The error of an attempt that met a conflict or an abort, which may run
	/// again.
	Retry(E),
}

impl<'s, C: Catalog> Transaction<'s, C> {
	/// The transaction of the backend transaction `txn`, which orders the
	/// frames it builds at `clock`, records the events of its purpose on
	/// `audit`, and admits each write by `admissions`.
	pub(crate) fn new(
		txn: Box<dyn DriverTxn>,
		clock: Arc<dyn Clock>,
		audit: Audit,
		admissions: &'s C::Admissions,
	) -> Self {
		let unit = Unit {
			id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
			state: State::Ready(txn),
			writes: HashMap::new(),
			written: 0,
			retries: false,
			clock,
			audit,
		};

		Self { unit, admissions }
	}

	/// The repository of the rows of `T` in this transaction.
	pub fn repository<T: Storable>(&mut self) -> Repository<'_, T>
	where
		C: Holds<T>,
	{
		const { C::TABLES.claim_of::<T>() };

		Repository::new(&mut self.unit, self.admissions)
	}

	/// The repository of the claims of the tables of the store, which admits
	/// every write.
	pub(crate) fn claims(&mut self) -> Repository<'_, TableClaim> {
		Repository::new(&mut self.unit, &NoAdmissions)
	}

	/// Make every write of this transaction visible together, or none.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- a competing commit moved a row that this transaction relied on.
	/// - [`StoreError::Poisoned`] -- an earlier call failed or was dropped.
	/// - [`StoreError::Driver`] -- the backend failed, so whether the writes are visible is unknown.
	pub async fn commit(self) -> Result<(), StoreError> {
		self.unit.commit().await
	}

	/// Discard every write of this transaction.
	///
	/// # Errors
	///
	/// - [`StoreError::Driver`] -- the backend failed. The drop of its transaction still discards the writes.
	pub async fn rollback(self) -> Result<(), StoreError> {
		self.unit.rollback().await
	}

	/// Commit when `answer` is `Ok`, roll back when it is `Err`, and answer it.
	///
	/// # Errors
	///
	/// - The error of `answer`.
	/// - The errors of [`commit`](Self::commit), for an `Ok` answer.
	pub async fn finish<R, E: From<StoreError>>(self, answer: Result<R, E>) -> Result<R, E> {
		match self.settle(answer).await {
			Settled::Done(answer) => answer,
			Settled::Retry(error) => Err(error),
		}
	}

	/// Commit when `answer` is `Ok`, roll back when it is `Err`, and say
	/// whether the work may run again: after a conflict or an abort at the
	/// commit, or after any call of the transaction answered one.
	pub(crate) async fn settle<R, E: From<StoreError>>(self, answer: Result<R, E>) -> Settled<R, E> {
		let retries = self.unit.retries;
		match answer {
			Ok(value) => match self.commit().await {
				Ok(()) => Settled::Done(Ok(value)),
				Err(error) if error.retries() => Settled::Retry(error.into()),
				Err(error) => Settled::Done(Err(error.into())),
			},
			Err(error) => {
				// The error of the work is the answer. A rollback that fails
				// leaves the writes to the drop of the backend transaction.
				let _ = self.rollback().await;
				if retries {
					Settled::Retry(error)
				} else {
					Settled::Done(Err(error))
				}
			}
		}
	}
}

/// The state of a transaction that its repositories borrow. Only a [`Live`]
/// call reads or writes rows.
pub(crate) struct Unit {
	id: u64,
	state: State,
	writes: HashMap<RowKey, Write>,
	written: u64,
	retries: bool,
	clock: Arc<dyn Clock>,
	audit: Audit,
}

/// Whether a transaction holds its backend transaction.
enum State {
	/// Between calls.
	Ready(Box<dyn DriverTxn>),
	/// During a call, and for good after a failed or dropped one.
	Poisoned,
}

/// The last write of a transaction at one key.
struct Write {
	/// The count of writes of the transaction, this one included.
	at: u64,
	/// What the first write at the key replaced.
	replaced: Replaced,
}

/// What a write replaced.
enum Replaced {
	/// No row.
	Absent,
	/// The row at this revision.
	Revision(Revision),
	/// A row or none, as an unguarded remove leaves unknown.
	Unknown,
}

impl Write {
	/// Whether a guard of `expected`, loaded after `loaded` writes, still
	/// holds at the commit: when it was loaded after this write, or holds
	/// what the first write at the key replaced, which that write's guard
	/// confirmed.
	fn confirms(&self, expected: Option<&Revision>, loaded: u64) -> ConfirmOutcome {
		let replaced = match (&self.replaced, expected) {
			(Replaced::Absent, None) => true,
			(Replaced::Revision(revision), Some(expected)) => revision == expected,
			_ => false,
		};

		if loaded >= self.at || replaced {
			ConfirmOutcome::Held
		} else {
			ConfirmOutcome::Changed
		}
	}
}

impl Unit {
	/// One call on this transaction, which holds the backend transaction
	/// until it drops.
	///
	/// # Errors
	///
	/// - [`StoreError::Poisoned`] -- an earlier call failed or was dropped.
	pub(crate) fn live(&mut self) -> Result<Live<'_>, StoreError> {
		let State::Ready(txn) = mem::replace(&mut self.state, State::Poisoned) else {
			return Err(StoreError::Poisoned);
		};

		Ok(Live { unit: self, txn: Some(txn) })
	}

	/// Make every write visible together, or none.
	///
	/// # Errors
	///
	/// - The errors of [`Transaction::commit`].
	async fn commit(mut self) -> Result<(), StoreError> {
		let State::Ready(txn) = mem::replace(&mut self.state, State::Poisoned) else {
			return Err(StoreError::Poisoned);
		};

		let committed = txn.commit().await?;
		let mut written = self.writes.keys();
		let report = match &committed {
			CommitOutcome::Committed => Report::Committed(&mut written),
			CommitOutcome::Conflicted(_) => Report::Conflicted,
		};

		self.audit.report(report);
		committed.settled()
	}

	/// Discard every write.
	///
	/// # Errors
	///
	/// - The errors of [`Transaction::rollback`].
	async fn rollback(mut self) -> Result<(), StoreError> {
		if let State::Ready(txn) = mem::replace(&mut self.state, State::Poisoned) {
			txn.rollback().await?;
		}

		self.audit.report(Report::RolledBack);
		Ok(())
	}
}

/// One call on a transaction that is not poisoned. It holds the backend
/// transaction, and hands it back when it drops, unless a failed call
/// poisoned it. A call dropped while the backend holds the transaction
/// leaves it poisoned.
pub(crate) struct Live<'u> {
	unit: &'u mut Unit,
	txn: Option<Box<dyn DriverTxn>>,
}

impl Drop for Live<'_> {
	fn drop(&mut self) {
		if let Some(txn) = self.txn.take() {
			self.unit.state = State::Ready(txn);
		}
	}
}

impl Live<'_> {
	/// The id of the transaction.
	pub(crate) fn id(&self) -> u64 {
		self.unit.id
	}

	/// The clock that orders the frames the transaction builds.
	pub(crate) fn clock(&self) -> &dyn Clock {
		self.unit.clock.as_ref()
	}

	/// The count of writes of the transaction so far.
	pub(crate) fn written(&self) -> u64 {
		self.unit.written
	}

	/// The stored row of each key of `keys`, in their order.
	///
	/// # Errors
	///
	/// - [`StoreError::Batch`] -- the backend answered another count of rows.
	/// - The errors of [`Self::call`].
	pub(crate) async fn get(&mut self, keys: &[RowKey]) -> Result<Vec<Option<Stored>>, StoreError> {
		let stored = self.call("get", |txn| txn.get(keys)).await?;
		if stored.len() != keys.len() {
			return Err(StoreError::Batch { asked: keys.len(), answered: stored.len() });
		}

		Ok(stored)
	}

	/// Write `row` where its key is absent.
	///
	/// # Errors
	///
	/// - [`StoreError::Exists`] -- the key holds a row.
	/// - The errors of [`Self::call`] and [`Self::wrote`].
	pub(crate) async fn put(&mut self, row: &Row) -> Result<(), StoreError> {
		let inserted = self.call("put", |txn| txn.insert(row)).await?;
		inserted.put(row.key())?;
		self.wrote("put", row.key(), Replaced::Absent)
	}

	/// Write `row` where its key holds the revision `expected`, or is absent
	/// when `expected` is `None`.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- the key holds another revision or presence.
	/// - The errors of [`Self::call`] and [`Self::wrote`].
	pub(crate) async fn swap(&mut self, row: &Row, expected: Option<&Revision>) -> Result<(), StoreError> {
		let key = row.key();
		let swapped = match expected {
			Some(revision) => self.call("swap", |txn| txn.swap(row, revision)).await?.guarded(key),
			None => self.call("swap", |txn| txn.insert(row)).await?.guarded(key),
		};

		self.note(swapped)?;

		let replaced = expected.cloned().map_or(Replaced::Absent, Replaced::Revision);
		self.wrote("swap", key, replaced)
	}

	/// Remove the row at `key`, or answer `Ok` for an absent row.
	///
	/// # Errors
	///
	/// - The errors of [`Self::call`] and [`Self::wrote`].
	pub(crate) async fn remove(&mut self, key: &RowKey) -> Result<(), StoreError> {
		let removed = self.call("remove", |txn| txn.remove(key, None)).await?;
		self.note(removed.guarded(key))?;
		self.wrote("remove", key, Replaced::Unknown)
	}

	/// Confirm that `key` still holds the revision `expected`, or no row,
	/// for a guard loaded after `loaded` writes. A key this transaction wrote
	/// answers from its writes.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- the row moved.
	/// - The errors of [`Self::call`] and [`Self::record`].
	pub(crate) async fn confirm(
		&mut self,
		key: &RowKey,
		expected: Option<&Revision>,
		loaded: u64,
	) -> Result<(), StoreError> {
		let own = self.unit.writes.get(key).map(|write| write.confirms(expected, loaded));
		let confirmed = match own {
			Some(confirmed) => confirmed,
			None => self.call("confirm", |txn| txn.confirm(key, expected)).await?,
		};

		self.note(confirmed.guarded(key))?;
		self.record("confirm", Gate::Confirmed(key))
	}

	/// The answer of `op` on the backend transaction, which this call holds
	/// again after it.
	///
	/// # Errors
	///
	/// - [`StoreError::Poisoned`] -- an earlier step of this call failed.
	/// - [`StoreError::Driver`] -- the backend failed, which poisons the transaction.
	async fn call<'a, A>(
		&mut self,
		call: &'static str,
		op: impl FnOnce(Box<dyn DriverTxn>) -> RowTxnFuture<'a, A>,
	) -> Result<A, StoreError> {
		let Some(txn) = self.txn.take() else {
			return Err(StoreError::Poisoned);
		};

		match op(txn).await {
			Ok((txn, answer)) => {
				self.txn = Some(txn);
				Ok(answer)
			}
			Err(error) => {
				self.poison(call);
				self.note(Err(StoreError::Driver(error)))
			}
		}
	}

	/// Keep the write at `key` of `verb`, which replaced `replaced`, and
	/// record it.
	///
	/// # Errors
	///
	/// - The errors of [`Self::record`].
	fn wrote(&mut self, verb: &'static str, key: &RowKey, replaced: Replaced) -> Result<(), StoreError> {
		self.unit.written += 1;
		let at = self.unit.written;
		self.unit
			.writes
			.entry(key.clone())
			.and_modify(|write| write.at = at)
			.or_insert(Write { at, replaced });

		self.record(verb, Gate::Wrote(verb, key))
	}

	/// Record `event` of `call`, before the transaction may commit.
	///
	/// # Errors
	///
	/// - [`StoreError::Trace`] -- the trace refused the event, which poisons the transaction.
	fn record(&mut self, call: &'static str, event: Gate<'_>) -> Result<(), StoreError> {
		let recorded = self.unit.audit.gate(event);
		recorded.map_err(|error| {
			self.poison(call);
			StoreError::Trace(error)
		})
	}

	/// Drop the backend transaction after `call` failed, and report it.
	fn poison(&mut self, call: &'static str) {
		self.txn = None;
		self.unit.audit.report(Report::Poisoned(call));
	}

	/// `answer`, noted when it is an error that lets the work run again.
	fn note<A>(&mut self, answer: Result<A, StoreError>) -> Result<A, StoreError> {
		if let Err(error) = &answer {
			self.unit.retries |= error.retries();
		}

		answer
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The revision `byte`.
	fn revision(byte: u8) -> Revision {
		Revision::new([byte])
	}

	tightbeam::tb_cases! {
		fn an_own_write_confirms_a_guard_that_still_holds((replaced, expected, loaded, outcome): (Replaced, Option<Revision>, u64, ConfirmOutcome)) {
			let write = Write { at: 2, replaced };
			assert_eq!(write.confirms(expected.as_ref(), loaded), outcome);
		}
		cases {
			an_absent_guard_of_an_insert => (Replaced::Absent, None, 0, ConfirmOutcome::Held),
			a_present_guard_of_an_insert => (Replaced::Absent, Some(revision(1)), 1, ConfirmOutcome::Changed),
			the_replaced_revision => (Replaced::Revision(revision(1)), Some(revision(1)), 0, ConfirmOutcome::Held),
			another_revision => (Replaced::Revision(revision(1)), Some(revision(2)), 1, ConfirmOutcome::Changed),
			an_absent_guard_of_a_swap => (Replaced::Revision(revision(1)), None, 0, ConfirmOutcome::Changed),
			a_guard_of_an_unguarded_remove => (Replaced::Unknown, None, 1, ConfirmOutcome::Changed),
			loaded_after_the_write => (Replaced::Unknown, Some(revision(2)), 2, ConfirmOutcome::Held),
		}
	}
}
