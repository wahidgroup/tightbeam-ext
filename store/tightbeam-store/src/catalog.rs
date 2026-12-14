//! The tables one store holds: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#catalogs).

use tightbeam::marker::{MaybeSend, MaybeSync};

use crate::admission::Admission;
use crate::claim::Claim;
use crate::frame_type::FrameType;
use crate::storable::Storable;

/// The refusal of two claims on one table.
const CLASH_REFUSAL: &str = "two types of one catalog claim one table";

/// The refusal of a type whose claim the catalog does not list.
const UNLISTED_REFUSAL: &str = "the catalog does not list the type: no claim names its table, its owner, and its mark";

/// The types one store holds.
///
/// `#[derive(Catalog)]` with `#[catalog(TypeA, TypeB)]` writes this impl and
/// one [`Holds`] impl per type. Two types that claim one table fail to compile.
/// A type marked `#[storable(admitted)]` is listed `TypeA(admitted)`.
///
/// # Examples
///
/// ```
/// use der::Sequence;
/// use tightbeam::Beamable;
/// use tightbeam_store::{Catalog, FrameType, RowId, Storable};
///
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-leaf")]
/// pub struct HiveLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
///
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-seed")]
/// pub struct HiveSeed {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
///
/// #[derive(Catalog)]
/// #[catalog(HiveLeaf, HiveSeed)]
/// pub struct Colony;
///
/// assert!(Colony::TABLES.holds(FrameType::from_static("colony-seed")));
/// assert!(!Colony::TABLES.holds(FrameType::from_static("colony-bark")));
/// ```
///
/// A derived catalog checks its tables even when nothing reads them. Two
/// types on two tables compile:
///
/// ```
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{Catalog, RowId, Storable};
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-leaf")]
/// pub struct HiveLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-seed")]
/// pub struct OtherLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
/// #[derive(Catalog)]
/// #[catalog(HiveLeaf, OtherLeaf)]
/// pub struct Colony;
/// ```
///
/// The same two types on one table do not:
///
/// ```compile_fail
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{Catalog, RowId, Storable};
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-leaf")]
/// pub struct HiveLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-leaf")]
/// pub struct OtherLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
/// #[derive(Catalog)]
/// #[catalog(HiveLeaf, OtherLeaf)]
/// pub struct Colony;
/// ```
///
/// A type marked `#[storable(admitted)]` takes an admission in each store of
/// it, so a list without its mark does not compile:
///
/// ```compile_fail
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{Catalog, RowId, Storable};
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "chain-block", admitted)]
/// pub struct Block {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// }
/// #[derive(Catalog)]
/// #[catalog(Block)]
/// pub struct Explorer;
/// ```
///
/// A hand-written catalog lists the [`Claim`] of each type, and runs the
/// same check once code reads its tables. Two tables build:
///
/// ```
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{RowId, Storable};
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "colony-leaf")]
/// # pub struct HiveLeaf {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "colony-seed")]
/// # pub struct HiveSeed {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// use tightbeam_store::{Catalog, Claim, FrameType, NoAdmissions, Tables};
///
/// pub struct Colony;
///
/// impl Catalog for Colony {
/// 	const TABLES: Tables = Tables::new(&[Claim::of::<HiveLeaf>(), Claim::of::<HiveSeed>()]);
///
/// 	type Admissions = NoAdmissions;
/// }
///
/// assert!(Colony::TABLES.holds(FrameType::from_static("colony-leaf")));
/// ```
///
/// One table twice does not:
///
/// ```compile_fail
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{RowId, Storable};
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "colony-leaf")]
/// # pub struct HiveLeaf {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// use tightbeam_store::{Catalog, Claim, FrameType, NoAdmissions, Tables};
///
/// pub struct Colony;
///
/// impl Catalog for Colony {
/// 	const TABLES: Tables = Tables::new(&[Claim::of::<HiveLeaf>(), Claim::of::<HiveLeaf>()]);
///
/// 	type Admissions = NoAdmissions;
/// }
///
/// assert!(Colony::TABLES.holds(FrameType::from_static("colony-leaf")));
/// ```
pub trait Catalog {
	/// The tables of the types this catalog lists.
	const TABLES: Tables;

	/// The [`Admission`] of each type that this catalog lists as `admitted`,
	/// which [`Store::new`](crate::Store::new) takes: [`NoAdmissions`](crate::NoAdmissions)
	/// when it lists none.
	///
	/// The derive writes a struct named after the catalog, such as
	/// `LedgerAdmissions` for `Ledger`, with one field per admitted type,
	/// named after the type in snake case. An acronym reads as one word, so
	/// `HTTPServer` gives `http_server`.
	type Admissions: MaybeSend + MaybeSync + 'static;
}

/// A catalog that lists the type `T`, whose admissions admit the writes of
/// `T`.
///
/// The derive implements it for each listed type alone. A hand-written impl
/// needs the [`Claim`] of `T` in [`Catalog::TABLES`], or each repository of
/// `T` fails the build. A listed type meets the bound:
///
/// ```
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{Catalog, Holds, RowId, Storable};
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "chain-block")]
/// # pub struct Block {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "chain-tx")]
/// # pub struct Tx {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// # #[derive(Catalog)]
/// # #[catalog(Block)]
/// # pub struct Ledger;
/// fn needs<C: Holds<T>, T: Storable>() {}
///
/// needs::<Ledger, Block>();
/// ```
///
/// A type the catalog does not list does not:
///
/// ```compile_fail
/// # use der::Sequence;
/// # use tightbeam::Beamable;
/// # use tightbeam_store::{Catalog, Holds, RowId, Storable};
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "chain-block")]
/// # pub struct Block {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// # #[storable(frame_type = "chain-tx")]
/// # pub struct Tx {
/// # 	#[storable(id)]
/// # 	pub id: RowId,
/// # }
/// # #[derive(Catalog)]
/// # #[catalog(Block)]
/// # pub struct Ledger;
/// fn needs<C: Holds<T>, T: Storable>() {}
///
/// needs::<Ledger, Tx>();
/// ```
pub trait Holds<T: Storable>: Catalog<Admissions: Admission<T>> {}

/// The tables of one catalog, as the [`Claim`] of each, no two on one table.
#[derive(Clone, Copy, Debug)]
pub struct Tables {
	claims: &'static [Claim],
}

impl Tables {
	/// The tables of `claims`.
	///
	/// # Panics
	///
	/// - Two claims name one table. In a `const` item, the panic is a compile
	///   error.
	pub const fn new(claims: &'static [Claim]) -> Self {
		let mut outer = 0;
		while outer < claims.len() {
			let mut inner = outer + 1;
			while inner < claims.len() {
				if claims[outer].table().same_as(&claims[inner].table()) {
					panic!("{}", CLASH_REFUSAL);
				}

				inner += 1;
			}

			outer += 1;
		}

		Self { claims }
	}

	/// Whether these tables include `frame_type`.
	pub const fn holds(&self, frame_type: FrameType) -> bool {
		self.claim_on(frame_type).is_some()
	}

	/// The claim of the table `frame_type`, or `None` when these tables do not
	/// include it.
	const fn claim_on(&self, frame_type: FrameType) -> Option<Claim> {
		let mut index = 0;
		while index < self.claims.len() {
			let claim = self.claims[index];
			if claim.table().same_as(&frame_type) {
				return Some(claim);
			}

			index += 1;
		}

		None
	}

	/// The frame type of each table, in the order of the list.
	pub(crate) fn frame_types(&self) -> impl Iterator<Item = FrameType> {
		self.claims.iter().map(Claim::table)
	}

	/// The claim of each table, in the order of the list.
	pub(crate) fn claims(&self) -> impl Iterator<Item = Claim> {
		self.claims.iter().copied()
	}

	/// The claim of the table of `T` by `T`, which these tables list.
	///
	/// # Panics
	///
	/// - No claim is that of `T`. In a `const` block, the panic is a compile
	///   error.
	pub(crate) const fn claim_of<T: Storable>(&self) -> Claim {
		let claim = Claim::of::<T>();
		match self.claim_on(T::FRAME_TYPE) {
			Some(listed) if listed.same_as(&claim) => listed,
			_ => panic!("{}", UNLISTED_REFUSAL),
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::owner::Owner;
	use crate::test_support::{panic_message, Leaf};

	const LEAF: FrameType = FrameType::from_static("colony-leaf");
	const SEED: FrameType = FrameType::from_static("colony-seed");
	const BARK: FrameType = FrameType::from_static("colony-bark");
	const OWNER: Owner = Owner::from_static("colony::Leaf");

	/// The claim of the leaf table.
	const LEAVES: Claim = Claim::new(LEAF, OWNER, false);

	/// The claim of the seed table, by an admitted owner.
	const SEEDS: Claim = Claim::new(SEED, Owner::from_static("colony::Seed"), true);

	/// The claim of the bark table.
	const BARKS: Claim = Claim::new(BARK, OWNER, false);

	/// The claim of the table of [`Leaf`] by another owner.
	const IMPOSTOR: Claim = Claim::new(Leaf::FRAME_TYPE, OWNER, Leaf::ADMITTED);

	/// The claim of the table of [`Leaf`] by its owner, under the other mark.
	const REMARKED: Claim = Claim::new(Leaf::FRAME_TYPE, Leaf::OWNER, !Leaf::ADMITTED);

	tightbeam::tb_cases! {
		fn tables_hold_what_they_list((claims, frame_type, held): (&'static [Claim], FrameType, bool)) {
			assert_eq!(Tables::new(claims).holds(frame_type), held);
		}
		cases {
			first => (&[LEAVES, SEEDS], LEAF, true),
			last => (&[LEAVES, SEEDS], SEED, true),
			absent => (&[LEAVES, SEEDS], BARK, false),
			/// A listed table is no prefix match.
			prefix_of_a_listed_table => (&[LEAVES], FrameType::from_static("colony"), false),
			empty => (&[], LEAF, false),
		}
	}

	tightbeam::tb_cases! {
		fn tables_find_the_claim_of_each_table((frame_type, claim): (FrameType, Option<Claim>)) {
			assert_eq!(Tables::new(&[LEAVES, SEEDS]).claim_on(frame_type), claim);
		}
		cases {
			first => (LEAF, Some(LEAVES)),
			last => (SEED, Some(SEEDS)),
			absent => (BARK, None),
		}
	}

	#[test]
	fn tables_list_each_claim_in_order() {
		let claims: Vec<Claim> = Tables::new(&[SEEDS, LEAVES]).claims().collect();
		assert_eq!(claims, [SEEDS, LEAVES]);
	}

	#[test]
	fn tables_claim_the_table_of_a_listed_type() {
		const LISTED: &[Claim] = &[SEEDS, Claim::of::<Leaf>()];
		let claim = Tables::new(LISTED).claim_of::<Leaf>();
		assert_eq!(claim, Claim::of::<Leaf>());
	}

	tightbeam::tb_cases! {
		fn tables_refuse_the_claim_of_an_unlisted_type(claims: &'static [Claim]) {
			let message = panic_message(|| Tables::new(claims).claim_of::<Leaf>());
			assert_eq!(message.as_deref(), Some(UNLISTED_REFUSAL));
		}
		cases {
			no_claim => &[SEEDS],
			/// A type of another owner on the table is an impostor.
			another_owner => &[IMPOSTOR],
			/// So is a type of the owner under the other mark.
			another_mark => &[REMARKED],
		}
	}

	#[test]
	fn tables_list_their_frame_types_in_order() {
		let listed: Vec<FrameType> = Tables::new(&[SEEDS, LEAVES]).frame_types().collect();
		assert_eq!(listed, [SEED, LEAF]);
	}

	tightbeam::tb_cases! {
		fn two_claims_on_one_table_panic(claims: &'static [Claim]) {
			let message = panic_message(|| Tables::new(claims));
			assert_eq!(message.as_deref(), Some(CLASH_REFUSAL));
		}
		cases {
			first_and_second => &[LEAVES, LEAVES, BARKS],
			first_and_third => &[LEAVES, SEEDS, LEAVES],
			second_and_third => &[LEAVES, SEEDS, SEEDS],
			/// One table clashes whatever claims it.
			another_owner_and_mark => &[IMPOSTOR, REMARKED],
		}
	}
}
