//! The checks an application runs on each write of a type: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#admission).

use core::error::Error;
use core::fmt;

use tightbeam::marker::{MaybeSend, MaybeSync};

use crate::error::StoreError;
use crate::record::Record;
use crate::storable::Storable;

/// The reason of the refusal that [`NoAdmissions`] would give a write of an
/// admitted type.
const UNCHECKED_REFUSAL: &str =
	"a type marked #[storable(admitted)] takes an admission of its own, which NoAdmissions is not";

/// A check that each `put` and `swap` of `T` runs on its record, before the
/// write.
///
/// - A refusal fails the write with [`StoreError::Refused`], and the
///   transaction stays usable.
/// - The check runs inside the transaction, so it reads in-process state,
///   such as a trust store, and calls no other service.
///
/// A type marked `#[storable(admitted)]` takes one admission in each store
/// of it: [`Store::new`](crate::Store::new).
pub trait Admission<T: Storable>: MaybeSend + MaybeSync {
	/// Admit the write of `record`, or refuse it.
	///
	/// # Errors
	///
	/// - The [`Refusal`] of a record that the application does not take.
	fn admit(&self, record: &Record<T>) -> Result<(), Refusal>;
}

/// Why an [`Admission`] refused a write.
///
/// It reads as its reason, and a [`StoreError`] converts into one, so a check
/// can `?` the decode of its record.
///
/// # Examples
///
/// ```
/// use std::error::Error;
///
/// use tightbeam_store::Refusal;
///
/// let refusal = Refusal::new("the block is signed by no known key");
/// assert_eq!(refusal.to_string(), "the block is signed by no known key");
/// assert!(refusal.source().is_none());
/// ```
#[derive(Debug)]
pub struct Refusal(Box<dyn Error + Send + Sync>);

impl Refusal {
	/// The refusal for `reason`, such as a message or an error of the check.
	pub fn new(reason: impl Into<Box<dyn Error + Send + Sync>>) -> Self {
		Self(reason.into())
	}

	/// The reason of this refusal.
	pub fn reason(&self) -> &(dyn Error + Send + Sync + 'static) {
		self.0.as_ref()
	}

	/// The reason of this refusal, which a caller may downcast to the error
	/// type of its check.
	pub fn into_reason(self) -> Box<dyn Error + Send + Sync> {
		self.0
	}
}

impl From<StoreError> for Refusal {
	/// The refusal for `error`, such as the failed decode of a record.
	fn from(error: StoreError) -> Self {
		Self::new(error)
	}
}

impl fmt::Display for Refusal {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(&self.0, f)
	}
}

impl Error for Refusal {
	fn source(&self) -> Option<&(dyn Error + 'static)> {
		self.0.source()
	}
}

/// The admissions of a catalog that lists no type marked
/// `#[storable(admitted)]`. It admits every write.
///
/// A build that would run it on the writes of an admitted type fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoAdmissions;

impl<T: Storable> Admission<T> for NoAdmissions {
	fn admit(&self, _record: &Record<T>) -> Result<(), Refusal> {
		const { assert!(!T::ADMITTED, "{}", UNCHECKED_REFUSAL) };
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use std::io;

	use super::*;
	use crate::frame_type::FrameType;
	use crate::row_id::RowId;
	use crate::row_key::RowKey;

	/// A signer the check does not know, for want of a key.
	#[derive(Debug)]
	struct UnknownSigner(io::Error);

	impl fmt::Display for UnknownSigner {
		fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
			f.write_str("an unknown signer")
		}
	}

	impl Error for UnknownSigner {
		fn source(&self) -> Option<&(dyn Error + 'static)> {
			Some(&self.0)
		}
	}

	#[test]
	fn a_refusal_reads_as_its_reason_and_keeps_its_source() {
		let refusal = Refusal::new(UnknownSigner(io::Error::other("no known key")));
		let source = refusal.source().map(ToString::to_string);
		assert_eq!(
			(refusal.to_string().as_str(), source.as_deref()),
			("an unknown signer", Some("no known key"))
		);
	}

	#[test]
	fn a_refusal_hands_back_its_reason() {
		let refusal = Refusal::new(UnknownSigner(io::Error::other("no known key")));
		let borrowed = refusal.reason().is::<UnknownSigner>();
		let owned = refusal.into_reason().downcast::<UnknownSigner>().is_ok();
		assert_eq!((borrowed, owned), (true, true));
	}

	#[test]
	fn a_store_error_is_a_refusal() {
		let key = RowKey::new(FrameType::from_static("chain-block"), RowId::from(*b"42")).expect("the key builds");
		let refusal = Refusal::from(StoreError::Corrupt(key.urn().clone()));
		let read = matches!(refusal.reason().downcast_ref::<StoreError>(), Some(StoreError::Corrupt(_)));
		assert!(read);
	}
}
