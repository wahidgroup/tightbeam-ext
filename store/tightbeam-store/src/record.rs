//! One frame of a message type at its row: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use core::marker::PhantomData;

use tightbeam::builder::{FrameBuilder, TypeBuilder};
use tightbeam::clock::Clock;
use tightbeam::urn::Urn;
use tightbeam::Frame;

use crate::admission::Admission;
use crate::error::StoreError;
use crate::kv::Stored;
use crate::row_id::RowId;
use crate::row_key::RowKey;
use crate::storable::Storable;

/// One frame of `T` at its row, whose `metadata.id` is the row id.
///
/// A write takes a record from `&T`, from a built [`Frame`], or as it is.
/// A read answers one for each row it finds.
#[derive(Clone, Debug, PartialEq)]
pub struct Record<T> {
	key: RowKey,
	frame: Frame,
	message: PhantomData<fn() -> T>,
}

impl<T: Storable> Record<T> {
	/// The frame of `value` at the minimum version of `T`, with its row id as
	/// `metadata.id` and the Unix second of `clock` as its order.
	///
	/// # Errors
	///
	/// - [`StoreError::Frame`] -- the frame does not build, such as for a type that must be signed.
	fn built(value: &T, clock: &dyn Clock) -> Result<Self, StoreError> {
		let row_id = value.row_id();
		let order = clock.unix().get() / 1_000;
		let builder = FrameBuilder::<T>::from(T::MIN_VERSION).with_order(order).with_id(&row_id);
		let frame = builder.with_message(value.clone()).build().map_err(StoreError::Frame)?;
		let key = RowKey::new(T::FRAME_TYPE, row_id)?;
		Ok(Self { key, frame, message: PhantomData })
	}

	/// The record of `frame`, a frame that a caller built.
	///
	/// # Errors
	///
	/// - [`StoreError::RowIdLength`] -- `metadata.id` holds no byte, or more than 512.
	/// - [`StoreError::Frame`] -- the body is no cleartext `T`, or the frame misses a requirement of `T`.
	/// - [`StoreError::FrameId`] -- `metadata.id` is not the row id of the message.
	fn admitted(frame: Frame) -> Result<Self, StoreError> {
		let row_id = RowId::try_from(frame.metadata().id())?;
		let message: T = frame.decode_message().map_err(StoreError::Frame)?;
		if message.row_id() != row_id {
			return Err(StoreError::FrameId);
		}

		let key = RowKey::new(T::FRAME_TYPE, row_id)?;
		Ok(Self { key, frame, message: PhantomData })
	}

	/// The record of the bytes `stored`, which a backend answered at `key`.
	///
	/// # Errors
	///
	/// - [`StoreError::Corrupt`] -- the bytes are no frame, or a frame of another row id.
	pub(crate) fn stored(key: &RowKey, stored: &Stored) -> Result<Self, StoreError> {
		let corrupt = || StoreError::Corrupt(key.urn().clone());
		let frame: Frame = tightbeam::decode(stored.bytes()).map_err(|_| corrupt())?;
		let row_id: &[u8] = key.row_id().as_ref();
		if frame.metadata().id() != row_id {
			return Err(corrupt());
		}

		Ok(Self { key: key.clone(), frame, message: PhantomData })
	}

	/// The message of this record.
	///
	/// # Errors
	///
	/// - [`StoreError::Frame`] -- the body is no cleartext `T`.
	/// - [`StoreError::Corrupt`] -- the message names another row id than the frame.
	pub fn message(&self) -> Result<T, StoreError> {
		let message: T = self.frame.decode_message().map_err(StoreError::Frame)?;
		if message.row_id() != *self.key.row_id() {
			return Err(StoreError::Corrupt(self.key.urn().clone()));
		}

		Ok(message)
	}

	/// Run `admission` on the write of this record.
	///
	/// # Errors
	///
	/// - [`StoreError::Refused`] -- the admission refused the record.
	pub(crate) fn admit(&self, admission: &dyn Admission<T>) -> Result<(), StoreError> {
		let admitted = admission.admit(self);
		admitted.map_err(|refusal| StoreError::Refused { urn: self.urn().clone(), refusal })
	}
}

impl<T> Record<T> {
	/// The key of the row of this record.
	pub(crate) fn key(&self) -> &RowKey {
		&self.key
	}

	/// The id of the row of this record.
	pub fn row_id(&self) -> &RowId {
		self.key.row_id()
	}

	/// The URN of the row of this record.
	pub fn urn(&self) -> &Urn<'static> {
		self.key.urn()
	}

	/// The frame of this record.
	pub fn frame(&self) -> &Frame {
		&self.frame
	}

	/// The frame of this record, by value.
	pub fn into_frame(self) -> Frame {
		self.frame
	}
}

/// A value that a write of `T` takes: `&T`, a built [`Frame`], or a
/// [`Record<T>`].
///
/// - The store builds the frame of `&T` at the minimum version of `T`, with
///   the row id as `metadata.id` and the Unix second of its clock as the
///   order.
/// - A built frame holds `T` in cleartext, meets every requirement of `T`,
///   and carries the row id of its message as `metadata.id`.
pub trait IntoRecord<T: Storable>: sealed::Sealed<T> {}

pub(crate) mod sealed {
	use super::*;

	/// The conversion behind [`IntoRecord`], which only this crate implements.
	pub trait Sealed<T: Storable> {
		/// The record of this value, ordered at the Unix second of `clock` when
		/// the store builds its frame.
		///
		/// # Errors
		///
		/// - The errors of the frame build or of the admission of the frame.
		fn into_record(self, clock: &dyn Clock) -> Result<Record<T>, StoreError>;
	}

	impl<T: Storable> Sealed<T> for &T {
		fn into_record(self, clock: &dyn Clock) -> Result<Record<T>, StoreError> {
			Record::built(self, clock)
		}
	}

	impl<T: Storable> Sealed<T> for Frame {
		fn into_record(self, _clock: &dyn Clock) -> Result<Record<T>, StoreError> {
			Record::admitted(self)
		}
	}

	impl<T: Storable> Sealed<T> for Record<T> {
		fn into_record(self, _clock: &dyn Clock) -> Result<Record<T>, StoreError> {
			Ok(self)
		}
	}
}

impl<T: Storable> IntoRecord<T> for &T {}

impl<T: Storable> IntoRecord<T> for Frame {}

impl<T: Storable> IntoRecord<T> for Record<T> {}

#[cfg(test)]
mod tests {
	use tightbeam::clock::ManualClock;
	use tightbeam::Version;

	use super::*;
	use crate::driver::Revision;
	use crate::test_support::Leaf;

	/// The key of the leaf `north`.
	fn north_key() -> RowKey {
		RowKey::new(Leaf::FRAME_TYPE, Leaf::north(b"north").id).expect("the test key builds")
	}

	/// The DER of a frame of `leaf` under the id `id`.
	fn framed(id: &[u8], leaf: Leaf) -> Vec<u8> {
		let builder = FrameBuilder::from(Version::V0).with_id(id).with_order(7).with_message(leaf);
		let frame = builder.build().expect("the test frame builds");
		tightbeam::encode(&frame).expect("the test frame encodes")
	}

	/// `bytes` as a backend stores them.
	fn stored(bytes: Vec<u8>) -> Stored {
		Stored::new(bytes, Revision::new([1]))
	}

	#[test]
	fn a_value_builds_a_frame_at_its_row_id_and_the_second_of_the_clock() -> Result<(), StoreError> {
		let clock = ManualClock::default();
		let leaf = Leaf::north(b"north");
		let record = Record::built(&leaf, &clock)?;
		let metadata = record.frame().metadata();
		assert_eq!((metadata.id(), metadata.order()), (&b"north"[..], clock.unix().get() / 1_000));
		assert_eq!((record.frame().version(), record.message()?), (Version::V0, leaf));
		assert_eq!(record.urn(), north_key().urn());
		Ok(())
	}

	tightbeam::tb_cases! {
		fn bytes_that_are_no_frame_of_their_row_are_corrupt(bytes: Vec<u8>) {
			let key = north_key();
			let read = Record::<Leaf>::stored(&key, &stored(bytes));
			assert!(matches!(read, Err(StoreError::Corrupt(urn)) if urn == *key.urn()));
		}
		cases {
			no_der => vec![0x00, 0x01],
			a_frame_of_another_row => framed(b"south", Leaf::north(b"south")),
		}
	}

	#[test]
	fn a_frame_whose_message_names_another_row_is_corrupt_at_its_message() -> Result<(), StoreError> {
		let key = north_key();
		let record = Record::<Leaf>::stored(&key, &stored(framed(b"north", Leaf::north(b"south"))))?;
		assert!(matches!(record.message(), Err(StoreError::Corrupt(urn)) if urn == *key.urn()));
		Ok(())
	}
}
