//! The errors of the store.

use core::error::Error;
use core::fmt;

use tightbeam::urn::{Urn, UrnValidationError};
use tightbeam::{Errorizable, TightBeamError};

use crate::admission::Refusal;
use crate::driver::DriverError;
use crate::frame_type::FrameType;
use crate::owner::Owner;
use crate::row_key::RowKey;
use crate::schema::Field;

/// A refusal or a failure of the store.
#[derive(Debug, Errorizable)]
#[non_exhaustive]
pub enum StoreError {
	/// A row id holds 0 bytes, or more than 512.
	#[error("a row id holds {0} bytes, outside 1 to 512")]
	RowIdLength(usize),

	/// A sort key of the KV port holds 0 bytes, or more than 621.
	#[error("a sort key holds {0} bytes, outside 1 to 621")]
	SortKeyLength(usize),

	/// A URN is no store URN, such as one of another NID or with no row id part.
	#[error("the URN names no store row: {0}")]
	#[from]
	Urn(UrnValidationError),

	/// A store URN in another spelling: an NID not in lowercase, or an r-,
	/// q-, or f-component.
	#[error("the URN spells a store URN another way: its NID is not lowercase, or it holds an r-, q-, or f-component")]
	NonCanonicalUrn,

	/// The row id part of a store URN is no lowercase hex of 1 to 512 bytes.
	#[error("the row id of the URN is no lowercase hex of 1 to 512 bytes")]
	UrnRowId,

	/// A store URN names a row of another table.
	#[error("the URN names a row of table {found}, not {expected}")]
	ForeignTable {
		/// The table the caller asked for.
		expected: FrameType,
		/// The table the URN names.
		found: String,
	},

	/// A frame carries a value of more than 100 bytes in a field that holds at
	/// most 100.
	#[error("the frame carries a {field} value of {length} bytes, past 100")]
	FieldLength {
		/// The field of the value.
		field: Field,
		/// The length of the value, in bytes.
		length: usize,
	},

	/// A frame carries more values in a field than it holds.
	#[error("the frame carries more than 32 values of {field}")]
	FieldCount {
		/// The field of the values.
		field: Field,
	},

	/// A frame does not build, encode, or decode as the type, or its metadata
	/// does not project.
	#[error("the frame does not build, decode, or project: {0}")]
	Frame(TightBeamError),

	/// The `metadata.id` of a frame is not the row id of its message.
	#[error("the metadata id of the frame is not the row id of its message")]
	FrameId,

	/// A put found a row at its key, and left it in place.
	#[error("a row exists at {0}")]
	Exists(Urn<'static>),

	/// A row that the transaction relied on moved: a stale guard, a changed
	/// confirmation, or a competing commit.
	#[error("a competing write moved {0}, which the transaction relied on")]
	Conflict(ConflictKey),

	/// The [`Admission`](crate::Admission) of the type refused a write, which
	/// wrote nothing.
	#[error("the admission of the type refused the write of {urn}: {refusal}")]
	Refused {
		/// The row of the write.
		urn: Urn<'static>,
		/// Why the admission refused it.
		refusal: Refusal,
	},

	/// The backend holds the claim of another owner on a table of the catalog.
	///
	/// After a rename of the crate or type of `claimant`,
	/// [`Store::reclaim`](crate::Store::reclaim) moves the claim to it.
	#[error("the table {table} belongs to {holder}, not {claimant}: after a rename, Store::reclaim moves it")]
	Claimed {
		/// The table.
		table: FrameType,
		/// The owner that the claim of the backend names.
		holder: String,
		/// The owner that the catalog of the store names.
		claimant: Owner,
	},

	/// The backend holds the claim of the owner of a table of the catalog
	/// under the other admitted mark, so an admission checked no row of the
	/// table, or would check none from now on.
	///
	/// After the owner gains or drops `#[storable(admitted)]`,
	/// [`Store::reclaim`](crate::Store::reclaim), called from the new version,
	/// moves the claim to the new mark. Two types of one owner in two
	/// programs, such as a copy in another module, are a clash that no
	/// reclaim settles.
	#[error("the backend claims the table {table} with admitted {admitted}, and the catalog does not: after a change of the mark, Store::reclaim moves it")]
	Marked {
		/// The table.
		table: FrameType,
		/// Whether the claim of the backend marks the owner admitted.
		admitted: bool,
	},

	/// A guard of another transaction, or of another row than the write.
	#[error("the guard is of another transaction or another row")]
	ForeignGuard,

	/// A call of the transaction failed, or a caller dropped it, so the
	/// transaction does no more work.
	#[error("an earlier call of the transaction failed or was dropped, so it does no more work")]
	Poisoned,

	/// The backend holds another layout or schema version.
	#[error("the backend holds another layout or schema: {0}")]
	Layout(Box<dyn Error + Send + Sync>),

	/// The backend answered bytes at a row that are no frame of that row.
	#[error("the backend answered bytes at {0} that are no frame of that row")]
	Corrupt(Urn<'static>),

	/// A get of the backend answered another count of rows than it asked for.
	#[error("a get of {asked} rows answered {answered}")]
	Batch {
		/// The rows of the get.
		asked: usize,
		/// The answers of the backend.
		answered: usize,
	},

	/// The backend failed, or ended the transaction.
	#[error("{0}")]
	#[from]
	Driver(DriverError),

	/// The trace of the store refused one of its events, which only an
	/// injected fault does.
	#[error("the trace refused a store event: {0}")]
	Trace(TightBeamError),
}

impl StoreError {
	/// The conflict at the row `key`, or at a row the backend does not name.
	pub(crate) fn conflict(key: Option<&RowKey>) -> Self {
		Self::Conflict(ConflictKey(key.map(|key| key.urn().clone())))
	}

	/// Whether the work that met this error may run again: after a conflict,
	/// or after the backend aborted the transaction.
	pub(crate) fn retries(&self) -> bool {
		matches!(self, Self::Conflict(_) | Self::Driver(DriverError::Aborted(_)))
	}
}

/// The row of a [`StoreError::Conflict`], when the backend names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictKey(Option<Urn<'static>>);

impl ConflictKey {
	/// The URN of the row, or `None` when the backend does not name it.
	pub fn urn(&self) -> Option<&Urn<'static>> {
		self.0.as_ref()
	}
}

impl fmt::Display for ConflictKey {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match &self.0 {
			Some(urn) => write!(f, "{urn}"),
			None => f.write_str("a row the backend does not name"),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::row_id::RowId;

	/// The URN of the leaf `x`.
	fn leaf_urn() -> Urn<'static> {
		RowKey::new(FrameType::from_static("colony-leaf"), RowId::from(*b"x"))
			.expect("the key builds")
			.urn()
			.clone()
	}

	/// The claim of the leaf table by the seed, refused to the leaf.
	fn claimed() -> StoreError {
		let table = FrameType::from_static("colony-leaf");
		StoreError::Claimed {
			table,
			holder: String::from("colony::Seed"),
			claimant: Owner::from_static("colony::Leaf"),
		}
	}

	tightbeam::tb_cases! {
		fn conflicts_and_aborts_alone_retry((error, retries): (StoreError, bool)) {
			assert_eq!(error.retries(), retries);
		}
		cases {
			conflict => (StoreError::conflict(None), true),
			aborted => (StoreError::Driver(DriverError::aborted("a deadlock")), true),
			failed => (StoreError::Driver(DriverError::failed("a lost connection")), false),
			exists => (StoreError::Exists(leaf_urn()), false),
			poisoned => (StoreError::Poisoned, false),
			foreign_guard => (StoreError::ForeignGuard, false),
			refused => (StoreError::Refused { urn: leaf_urn(), refusal: Refusal::new("an unknown signer") }, false),
			claimed => (claimed(), false),
			marked => (StoreError::Marked { table: FrameType::from_static("colony-leaf"), admitted: true }, false),
		}
	}

	tightbeam::tb_cases! {
		fn a_refusal_and_a_claim_name_what_to_do((error, text): (StoreError, &'static str)) {
			let source = error.source().map(ToString::to_string);
			assert_eq!((error.to_string().as_str(), source), (text, None));
		}
		cases {
			/// The reason prints once, in the message, and is no source.
			refused => (
				StoreError::Refused { urn: leaf_urn(), refusal: Refusal::new("an unknown signer") },
				"the admission of the type refused the write of urn:tightbeam:store:colony-leaf:78: an unknown signer",
			),
			claimed => (
				claimed(),
				"the table colony-leaf belongs to colony::Seed, not colony::Leaf: after a rename, Store::reclaim moves it",
			),
			marked => (
				StoreError::Marked { table: FrameType::from_static("colony-leaf"), admitted: true },
				"the backend claims the table colony-leaf with admitted true, and the catalog does not: after a change of the mark, Store::reclaim moves it",
			),
		}
	}

	tightbeam::tb_cases! {
		fn a_conflict_names_its_row_or_says_it_has_none((key, text): (Option<RowKey>, &'static str)) {
			assert_eq!(StoreError::conflict(key.as_ref()).to_string(), text);
		}
		cases {
			named => (
				Some(RowKey::new(FrameType::from_static("colony-leaf"), RowId::from(*b"x")).expect("the key builds")),
				"a competing write moved urn:tightbeam:store:colony-leaf:78, which the transaction relied on",
			),
			unnamed => (None, "a competing write moved a row the backend does not name, which the transaction relied on"),
		}
	}
}
