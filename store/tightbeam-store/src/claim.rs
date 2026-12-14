//! The owner of each table, as rows of a table of the crate: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#claims).

use der::Sequence;
use tightbeam::Beamable;

use crate::error::StoreError;
use crate::frame_type::FrameType;
use crate::owner::Owner;
use crate::record::Record;
use crate::repository::Repository;
use crate::row_id::RowId;
use crate::storable::Storable;

/// The claim of one table by the type that owns it: the table, the owner,
/// and whether the type is admitted. [`Tables`](crate::Tables) lists one per
/// type of a catalog.
///
/// The first [`begin`](crate::Store::begin) of a store writes the claim of
/// each table that the backend holds none for, and refuses a claim that the
/// backend holds for another owner or under the other admitted mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Claim {
	table: FrameType,
	owner: Owner,
	admitted: bool,
}

impl Claim {
	/// The claim of the table of `T` by `T`.
	pub const fn of<T: Storable>() -> Self {
		Self { table: T::FRAME_TYPE, owner: T::OWNER, admitted: T::ADMITTED }
	}

	/// The claim of `table` by `owner`, admitted or not.
	#[cfg(test)]
	pub(crate) const fn new(table: FrameType, owner: Owner, admitted: bool) -> Self {
		Self { table, owner, admitted }
	}

	/// The table of this claim.
	pub(crate) const fn table(&self) -> FrameType {
		self.table
	}

	/// Whether `self` and `other` claim one table for one owner under one
	/// mark, in a `const` context.
	pub(crate) const fn same_as(&self, other: &Self) -> bool {
		self.table.same_as(&other.table) && self.owner.same_as(&other.owner) && self.admitted == other.admitted
	}

	/// Claim the table among `claims`: write the claim where the backend
	/// holds none, or hold the commit to the claim it holds, which must be
	/// this one.
	///
	/// # Errors
	///
	/// - [`StoreError::Claimed`] -- the backend holds the claim of another owner.
	/// - [`StoreError::Marked`] -- the backend holds the claim of this owner under the other admitted mark.
	/// - [`StoreError::Conflict`] -- a competing claim moved the claim of the table first.
	/// - The errors of the read, the write, and the confirmation of a row.
	pub(crate) async fn stake(&self, claims: &mut Repository<'_, TableClaim>) -> Result<(), StoreError> {
		let guard = claims.load_for_update(self.row_id()).await?;
		let Some(held) = guard.current() else {
			claims.swap(guard, &self.row()).await?;
			return Ok(());
		};

		held.message()?.admits(self)?;
		claims.confirm(guard).await
	}

	/// Move the claim of the table among `claims` to this claim, from any
	/// owner under either mark, or hold the commit to this claim when the
	/// backend holds it, as [`stake`](Self::stake) does.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- a competing claim moved the claim of the table first.
	/// - The errors of the read, the write, and the confirmation of a row.
	pub(crate) async fn retake(&self, claims: &mut Repository<'_, TableClaim>) -> Result<(), StoreError> {
		let guard = claims.load_for_update(self.row_id()).await?;
		let held = guard.current().map(Record::message).transpose()?;
		let row = self.row();
		if held.as_ref() == Some(&row) {
			return claims.confirm(guard).await;
		}

		claims.swap(guard, &row).await?;
		Ok(())
	}

	/// The row id of the claim of the table: the name of the table.
	fn row_id(&self) -> RowId {
		RowId::of_table(self.table)
	}

	/// The row of this claim.
	fn row(&self) -> TableClaim {
		TableClaim { table: self.row_id(), owner: self.owner.to_string(), admitted: self.admitted }
	}
}

/// The row of the claim of one table, in the table [`FrameType::CLAIMS`].
#[derive(Beamable, Sequence, Clone, Debug, PartialEq)]
pub(crate) struct TableClaim {
	/// The name of the table, as the row id.
	table: RowId,
	/// The owner of the table, written `crate::Type`.
	owner: String,
	/// Whether the owner is admitted, so an admission checked each row of the
	/// table.
	admitted: bool,
}

impl Storable for TableClaim {
	const FRAME_TYPE: FrameType = FrameType::CLAIMS;
	const OWNER: Owner = Owner::from_static("tightbeam-store::TableClaim");

	fn row_id(&self) -> RowId {
		self.table.clone()
	}
}

impl TableClaim {
	/// Admit `claim` on the table of this claim, which the backend holds.
	///
	/// # Errors
	///
	/// - [`StoreError::Claimed`] -- this claim names another owner.
	/// - [`StoreError::Marked`] -- this claim names the owner under the other admitted mark.
	fn admits(self, claim: &Claim) -> Result<(), StoreError> {
		let table = claim.table;
		if self.owner != claim.owner.as_str() {
			return Err(StoreError::Claimed { table, holder: self.owner, claimant: claim.owner });
		}
		if self.admitted != claim.admitted {
			return Err(StoreError::Marked { table, admitted: self.admitted });
		}

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use std::io;
	use std::sync::Arc;

	use tightbeam::clock::SystemClock;
	use tightbeam::testing::SetupEnv;
	use tightbeam::trace::TraceCollector;
	use tightbeam::urn::Urn;
	use tightbeam::{exactly, tb_assert_spec, tb_scenario, urn};

	use super::*;
	use crate::admission::NoAdmissions;
	use crate::driver::Driver;
	use crate::events::{Trace, CLAIMED, COMMITTED, CONFLICTED};
	use crate::memory::MemoryDriver;
	use crate::opening::{Opening, Prepared, Purpose};
	use crate::schema::Schema;
	use crate::test_support::Colony;
	use crate::transaction::Transaction;

	const BLOCK: FrameType = FrameType::from_static("chain-block");
	const OWNER: Owner = Owner::from_static("chain::Block");

	/// The claim of the block table by its first owner.
	const LEDGER: Claim = Claim::new(BLOCK, OWNER, false);

	/// The claim of the block table by the owner after a rename.
	const RENAMED: Claim = Claim::new(BLOCK, Owner::from_static("chain::RenamedBlock"), false);

	/// Whether the expectation of a scenario held.
	const HELD: Urn<'static> = urn!("test", "event:store-claim/held");

	/// The claim of the block table that the backend holds, by `owner`, under
	/// the mark `admitted`.
	fn held(owner: &str, admitted: bool) -> TableClaim {
		TableClaim { table: RowId::from(*b"chain-block"), owner: owner.to_owned(), admitted }
	}

	tightbeam::tb_cases! {
		fn a_claim_of_the_owner_under_its_mark_is_admitted(admitted: bool) {
			let claim = Claim::new(BLOCK, OWNER, admitted);
			assert!(held("chain::Block", admitted).admits(&claim).is_ok());
		}
		cases {
			not_admitted => false,
			admitted => true,
		}
	}

	tightbeam::tb_cases! {
		fn a_claim_of_another_owner_is_refused(owner: &'static str) {
			let refused = held(owner, false).admits(&LEDGER);
			let named = matches!(
				refused,
				Err(StoreError::Claimed { table, holder, claimant }) if table == BLOCK && holder == owner && claimant == OWNER
			);
			assert!(named);
		}
		cases {
			another_type => "chain::Header",
			another_crate => "ledger::Block",
			/// An owner is compared whole, not as a prefix.
			a_prefix => "chain::Bloc",
		}
	}

	tightbeam::tb_cases! {
		fn a_claim_under_the_other_mark_is_refused(admitted: bool) {
			let claim = Claim::new(BLOCK, OWNER, !admitted);
			let refused = held("chain::Block", admitted).admits(&claim);
			let named = matches!(refused, Err(StoreError::Marked { table, admitted: held }) if table == BLOCK && held == admitted);
			assert!(named);
		}
		cases {
			/// A type that gains the mark finds rows that no admission checked.
			held_not_admitted => false,
			/// A type that drops the mark would write rows that no admission checks.
			held_admitted => true,
		}
	}

	tightbeam::tb_cases! {
		fn claims_are_one_when_each_part_is((other, same): (Claim, bool)) {
			assert_eq!(LEDGER.same_as(&other), same);
		}
		cases {
			itself => (LEDGER, true),
			another_table => (Claim::new(FrameType::from_static("chain-tx"), OWNER, false), false),
			another_owner => (RENAMED, false),
			another_mark => (Claim::new(BLOCK, OWNER, true), false),
		}
	}

	/// The backend of two programs, with the claims table prepared, and the
	/// proof of the prepare.
	async fn prepared() -> Result<(MemoryDriver, Prepared), StoreError> {
		let driver = MemoryDriver::default();
		let opening = Opening::default();
		let prepare = || async { driver.prepare(&Schema::CURRENT, &FrameType::RESERVED).await?.ready() };
		let prepared = opening.prepared(prepare).await?;
		Ok((driver, prepared))
	}

	/// A transaction of claims on `driver`, recording on `trace`.
	async fn claiming<'s>(
		driver: &MemoryDriver,
		prepared: Prepared,
		trace: &TraceCollector,
	) -> Result<Transaction<'s, Colony>, StoreError> {
		let audit = Trace::on(trace.share()).audit(Purpose::Claim(prepared));
		let txn = driver.begin().await?;
		Ok(Transaction::new(txn, Arc::new(SystemClock), audit, &NoAdmissions))
	}

	tb_assert_spec! {
		pub RaceSpec,
		V(1,0,0): {
			mode: Accept,
			assertions: [
				(HELD, exactly!(1), equals!(true)),
				(CLAIMED, exactly!(1)),
				(COMMITTED, exactly!(0)),
				(CONFLICTED, exactly!(0))
			]
		}
	}

	/// Of two owners that claim one free table at once, the later commit
	/// conflicts, and its next attempt answers `Claimed`. Only the claim that
	/// commits records its event.
	async fn raced(trace: &TraceCollector) -> Result<bool, StoreError> {
		let (driver, prepared) = prepared().await?;
		let mut first = claiming(&driver, prepared, trace).await?;
		let mut second = claiming(&driver, prepared, trace).await?;

		LEDGER.stake(&mut first.claims()).await?;
		RENAMED.stake(&mut second.claims()).await?;
		first.commit().await?;

		let conflicted = second.commit().await;
		let mut again = claiming(&driver, prepared, trace).await?;
		let refused = RENAMED.stake(&mut again.claims()).await;
		Ok(matches!(conflicted, Err(StoreError::Conflict(_))) && matches!(refused, Err(StoreError::Claimed { .. })))
	}

	tb_assert_spec! {
		pub MovedSpec,
		V(1,0,0): {
			mode: Accept,
			assertions: [
				(HELD, exactly!(1), equals!(true)),
				(CLAIMED, exactly!(2))
			]
		}
	}

	/// A claim that finds its own owner holds its commit to that claim, so a
	/// reclaim that commits between them conflicts it, and its next attempt
	/// answers `Claimed`.
	async fn moved(trace: &TraceCollector) -> Result<bool, StoreError> {
		let (driver, prepared) = prepared().await?;
		let mut first = claiming(&driver, prepared, trace).await?;
		LEDGER.stake(&mut first.claims()).await?;
		first.commit().await?;

		let mut staking = claiming(&driver, prepared, trace).await?;
		let mut retaking = claiming(&driver, prepared, trace).await?;
		LEDGER.stake(&mut staking.claims()).await?;
		RENAMED.retake(&mut retaking.claims()).await?;
		retaking.commit().await?;

		let conflicted = staking.commit().await;
		let mut again = claiming(&driver, prepared, trace).await?;
		let refused = LEDGER.stake(&mut again.claims()).await;
		Ok(matches!(conflicted, Err(StoreError::Conflict(_))) && matches!(refused, Err(StoreError::Claimed { .. })))
	}

	tb_assert_spec! {
		pub RetakenSpec,
		V(1,0,0): {
			mode: Accept,
			assertions: [
				(HELD, exactly!(1), equals!(true)),
				(CLAIMED, exactly!(3))
			]
		}
	}

	/// A reclaim that finds its own claim holds its commit to that claim, so
	/// a competing reclaim that commits between them conflicts it, and its
	/// next attempt moves the claim back.
	async fn retaken(trace: &TraceCollector) -> Result<bool, StoreError> {
		let (driver, prepared) = prepared().await?;
		let mut first = claiming(&driver, prepared, trace).await?;
		LEDGER.stake(&mut first.claims()).await?;
		first.commit().await?;

		let mut keeping = claiming(&driver, prepared, trace).await?;
		let mut moving = claiming(&driver, prepared, trace).await?;
		LEDGER.retake(&mut keeping.claims()).await?;
		RENAMED.retake(&mut moving.claims()).await?;
		moving.commit().await?;

		let conflicted = keeping.commit().await;
		let mut again = claiming(&driver, prepared, trace).await?;
		LEDGER.retake(&mut again.claims()).await?;
		again.commit().await?;

		let mut check = claiming(&driver, prepared, trace).await?;
		let held = LEDGER.stake(&mut check.claims()).await;
		Ok(matches!(conflicted, Err(StoreError::Conflict(_))) && held.is_ok())
	}

	/// A scenario per body, whose spec grades whether its expectation held.
	macro_rules! scenarios {
		($($name:ident => ($body:ident, $spec:ident)),+ $(,)?) => {
			$(
				tb_scenario! {
					name: $name,
					spec: $spec,
					environment Bare {
						exec: |SetupEnv { trace, .. }| async move {
							let held = $body(&trace).await.map_err(io::Error::other)?;
							trace.event_with(HELD, &[], held)?;
							Ok(())
						}
					}
				}
			)+
		};
	}

	scenarios! {
		of_two_claims_at_once_the_later_is_refused => (raced, RaceSpec),
		a_reclaim_before_the_commit_of_a_claim_refuses_it => (moved, MovedSpec),
		a_reclaim_before_the_commit_of_a_reclaim_conflicts_it => (retaken, RetakenSpec),
	}
}
