//! A row read for an update: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use crate::driver::Revision;
use crate::error::StoreError;
use crate::record::Record;
use crate::row_id::RowId;
use crate::row_key::RowKey;

/// A row of `T` that [`Repository::load_for_update`](crate::Repository::load_for_update)
/// read, with its revision, or its absence.
///
/// [`swap`](crate::Repository::swap) and [`confirm`](crate::Repository::confirm)
/// spend it, in the transaction that read it alone.
#[derive(Debug)]
pub struct Guarded<T> {
	txn: u64,
	key: RowKey,
	current: Option<(Record<T>, Revision)>,
	loaded: u64,
}

/// What a spent guard holds.
pub(crate) struct Spent {
	/// The key of the row.
	pub(crate) key: RowKey,
	/// The revision of the row, or `None` for an absent row.
	pub(crate) revision: Option<Revision>,
	/// The count of writes of the transaction when it read the row.
	pub(crate) loaded: u64,
}

impl<T> Guarded<T> {
	/// The guard of the row at `key`, as the transaction `txn` read it after
	/// `loaded` writes.
	pub(crate) fn new(txn: u64, key: RowKey, current: Option<(Record<T>, Revision)>, loaded: u64) -> Self {
		Self { txn, key, current, loaded }
	}

	/// The id of the guarded row.
	pub fn row_id(&self) -> &RowId {
		self.key.row_id()
	}

	/// The record of the row, or `None` when it was absent.
	pub fn current(&self) -> Option<&Record<T>> {
		self.current.as_ref().map(|(record, _)| record)
	}

	/// This guard, spent by the transaction `txn`.
	///
	/// # Errors
	///
	/// - [`StoreError::ForeignGuard`] -- another transaction read the row.
	pub(crate) fn spend(self, txn: u64) -> Result<Spent, StoreError> {
		if txn != self.txn {
			return Err(StoreError::ForeignGuard);
		}

		let revision = self.current.map(|(_, revision)| revision);
		Ok(Spent { key: self.key, revision, loaded: self.loaded })
	}

	/// This guard, spent by the transaction `txn` on a write of `record`.
	///
	/// # Errors
	///
	/// - [`StoreError::ForeignGuard`] -- another transaction read the row, or `record` is of another row.
	pub(crate) fn admit(self, txn: u64, record: &Record<T>) -> Result<Spent, StoreError> {
		if *record.key() != self.key {
			return Err(StoreError::ForeignGuard);
		}

		self.spend(txn)
	}
}
