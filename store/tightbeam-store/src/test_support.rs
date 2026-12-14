//! What the unit tests share: what they read of a refusal, and a type to store.

use std::panic::{self, UnwindSafe};

use der::Sequence;
use tightbeam::Beamable;

use crate::admission::NoAdmissions;
use crate::catalog::{Catalog, Holds, Tables};
use crate::claim::Claim;
use crate::frame_type::FrameType;
use crate::owner::Owner;
use crate::row_id::RowId;
use crate::storable::Storable;

/// The message that `build` panics with, or `None` when it returns.
///
/// A const constructor panics with a formatted message, so its payload is a
/// `String`. A literal panic carries a `&str`.
pub(crate) fn panic_message<T>(build: impl FnOnce() -> T + UnwindSafe) -> Option<String> {
	let payload = panic::catch_unwind(build).err()?;
	let formatted = payload.downcast_ref::<String>().cloned();
	formatted.or_else(|| payload.downcast_ref::<&str>().map(|message| (*message).to_owned()))
}

/// A leaf, the type that the unit tests store.
#[derive(Beamable, Sequence, Clone, Debug, PartialEq)]
pub(crate) struct Leaf {
	/// The row id of the leaf.
	pub(crate) id: RowId,
	/// The colony of the leaf.
	pub(crate) colony: String,
}

impl Leaf {
	/// The leaf `id` of the colony `north`.
	pub(crate) fn north(id: &'static [u8]) -> Self {
		let id = RowId::try_from(id).expect("a test row id holds 1 to 512 bytes");
		Self { id, colony: String::from("north") }
	}
}

impl Storable for Leaf {
	const FRAME_TYPE: FrameType = FrameType::from_static("colony-leaf");
	const OWNER: Owner = Owner::from_static("tests::Leaf");

	fn row_id(&self) -> RowId {
		self.id.clone()
	}
}

/// The catalog of the unit tests, which holds [`Leaf`].
pub(crate) struct Colony;

impl Catalog for Colony {
	const TABLES: Tables = Tables::new(&[Claim::of::<Leaf>()]);

	type Admissions = NoAdmissions;
}

impl Holds<Leaf> for Colony {}
