//! The rows of one type in one transaction: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use core::marker::PhantomData;
use core::slice;

use tightbeam::urn::Urn;

use crate::admission::Admission;
use crate::driver::{Revision, Row};
use crate::error::StoreError;
use crate::guarded::Guarded;
use crate::record::{IntoRecord, Record};
use crate::row_id::RowId;
use crate::row_key::RowKey;
use crate::storable::Storable;
use crate::transaction::{Live, Unit};

/// The rows of `T` in one [`Transaction`](crate::Transaction).
///
/// A repository holds no state of its own, so a transaction opens one per
/// use with [`Transaction::repository`](crate::Transaction::repository).
/// Each call on a poisoned transaction answers [`StoreError::Poisoned`]
/// before it does anything.
pub struct Repository<'t, T> {
	unit: &'t mut Unit,
	admission: &'t dyn Admission<T>,
	rows: PhantomData<fn() -> T>,
}

impl<'t, T: Storable> Repository<'t, T> {
	/// The rows of `T` in the transaction of `unit`, whose writes `admission`
	/// admits.
	pub(crate) fn new(unit: &'t mut Unit, admission: &'t dyn Admission<T>) -> Self {
		Self { unit, admission, rows: PhantomData }
	}

	/// Write `input` as a new row, and answer its URN.
	///
	/// # Errors
	///
	/// - [`StoreError::Exists`] -- a row holds the row id. The transaction stays usable.
	/// - [`StoreError::Refused`] -- the admission of `T` refused the record. The transaction stays usable.
	/// - [`StoreError::Frame`], [`StoreError::FrameId`], [`StoreError::RowIdLength`] -- `input` builds or admits no frame of `T`.
	/// - [`StoreError::FieldLength`], [`StoreError::FieldCount`] -- the metadata of the frame does not project.
	/// - [`StoreError::Poisoned`], [`StoreError::Driver`], [`StoreError::Trace`] -- the transaction failed.
	pub async fn put(&mut self, input: impl IntoRecord<T>) -> Result<Urn<'static>, StoreError> {
		let mut live = self.unit.live()?;
		let record = input.into_record(live.clock())?;
		let row = Row::new(T::FRAME_TYPE, record.frame())?;

		record.admit(self.admission)?;
		live.put(&row).await?;
		Ok(record.urn().clone())
	}

	/// The message of the row `id`, or `None` when no row holds it.
	///
	/// # Errors
	///
	/// - [`StoreError::Frame`] -- the body of the row is no cleartext `T`.
	/// - The errors of [`get_record`](Self::get_record).
	pub async fn get(&mut self, id: impl AsRef<RowId>) -> Result<Option<T>, StoreError> {
		let record = self.get_record(id).await?;
		record.as_ref().map(Record::message).transpose()
	}

	/// The record of the row `id`, or `None` when no row holds it.
	///
	/// # Errors
	///
	/// - [`StoreError::Corrupt`], [`StoreError::Batch`] -- the backend answered what the store did not write.
	/// - [`StoreError::Poisoned`], [`StoreError::Driver`] -- the transaction failed.
	pub async fn get_record(&mut self, id: impl AsRef<RowId>) -> Result<Option<Record<T>>, StoreError> {
		let mut live = self.unit.live()?;
		let key = Self::key(id)?;
		let found = Self::read(&mut live, &key).await?;
		Ok(found.map(|(record, _)| record))
	}

	/// Remove the row `id`. A row id with no row answers `Ok`.
	///
	/// # Errors
	///
	/// - [`StoreError::Poisoned`], [`StoreError::Driver`], [`StoreError::Trace`] -- the transaction failed.
	pub async fn remove(&mut self, id: impl AsRef<RowId>) -> Result<(), StoreError> {
		let mut live = self.unit.live()?;
		let key = Self::key(id)?;
		live.remove(&key).await
	}

	/// The row `id` with its revision, or its absence, for a later
	/// [`swap`](Self::swap) or [`confirm`](Self::confirm) in this transaction.
	///
	/// # Errors
	///
	/// - The errors of [`get_record`](Self::get_record).
	pub async fn load_for_update(&mut self, id: impl AsRef<RowId>) -> Result<Guarded<T>, StoreError> {
		let mut live = self.unit.live()?;
		let key = Self::key(id)?;
		let loaded = live.written();
		let found = Self::read(&mut live, &key).await?;
		Ok(Guarded::new(live.id(), key, found, loaded))
	}

	/// Write `input` over the row that `guard` read, when the row still holds
	/// what the guard read, and answer its URN. A guard of an absent row
	/// inserts.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- the row moved since the guard read it.
	/// - [`StoreError::ForeignGuard`] -- another transaction read the guard, or `input` is of another row.
	/// - The errors of [`put`](Self::put), but [`StoreError::Exists`].
	pub async fn swap(&mut self, guard: Guarded<T>, input: impl IntoRecord<T>) -> Result<Urn<'static>, StoreError> {
		let mut live = self.unit.live()?;
		let record = input.into_record(live.clock())?;
		let spent = guard.admit(live.id(), &record)?;
		let row = Row::new(T::FRAME_TYPE, record.frame())?;

		record.admit(self.admission)?;
		live.swap(&row, spent.revision.as_ref()).await?;
		Ok(record.urn().clone())
	}

	/// Hold the commit of this transaction to the row that `guard` read: the
	/// commit fails when the row moves before it.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- the row moved since the guard read it.
	/// - [`StoreError::ForeignGuard`] -- another transaction read the guard.
	/// - [`StoreError::Poisoned`], [`StoreError::Driver`], [`StoreError::Trace`] -- the transaction failed.
	pub async fn confirm(&mut self, guard: Guarded<T>) -> Result<(), StoreError> {
		let mut live = self.unit.live()?;
		let spent = guard.spend(live.id())?;
		live.confirm(&spent.key, spent.revision.as_ref(), spent.loaded).await
	}

	/// The key of the row `id` of `T`.
	///
	/// # Errors
	///
	/// - The errors of [`RowKey::new`].
	fn key(id: impl AsRef<RowId>) -> Result<RowKey, StoreError> {
		RowKey::new(T::FRAME_TYPE, id.as_ref().clone())
	}

	/// The record and revision of the row at `key`, read by `live`, or `None`.
	///
	/// # Errors
	///
	/// - The errors of [`get_record`](Self::get_record).
	async fn read(live: &mut Live<'_>, key: &RowKey) -> Result<Option<(Record<T>, Revision)>, StoreError> {
		let mut found = live.get(slice::from_ref(key)).await?;
		let Some(stored) = found.pop().flatten() else {
			return Ok(None);
		};

		let record = Record::stored(key, &stored)?;
		Ok(Some((record, stored.revision().clone())))
	}
}
