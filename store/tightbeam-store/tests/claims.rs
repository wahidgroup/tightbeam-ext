//! The claims of the tables of a store, on a backend that two programs share.

mod common;

use der::Sequence;
use tightbeam::trace::TraceCollector;
use tightbeam::{exactly, tb_assert_spec, Beamable};
use tightbeam_store::events::{CLAIMED, COMMITTED, CONFIRMED, POISONED, ROLLED_BACK};
use tightbeam_store::{
	Admission, Catalog, MemoryDriver, NoAdmissions, Record, Refusal, RowId, Storable, Store, StoreError,
};

use common::{scenarios, HELD};

/// A block of a chain.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-block")]
struct Block {
	#[storable(id)]
	id: RowId,
	height: u64,
}

/// The block of a program that renamed [`Block`], on its table.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-block")]
struct RenamedBlock {
	#[storable(id)]
	id: RowId,
	height: u64,
}

/// A transaction of a chain.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-tx")]
struct Tx {
	#[storable(id)]
	id: RowId,
}

/// The transaction of another program, on the table of [`Tx`].
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-tx")]
struct PooledTx {
	#[storable(id)]
	id: RowId,
}

#[derive(Catalog)]
#[catalog(Block)]
struct Ledger;

#[derive(Catalog)]
#[catalog(RenamedBlock)]
struct Renamed;

/// A catalog whose first table is free and whose second is the ledger's.
#[derive(Catalog)]
#[catalog(Tx, RenamedBlock)]
struct Exchange;

#[derive(Catalog)]
#[catalog(PooledTx)]
struct Mempool;

/// The program of [`Block`] after its block took an admission.
mod admitted {
	use super::*;

	/// The block of the program, of the owner of [`super::Block`], since a
	/// move between modules keeps the owner.
	#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	#[storable(frame_type = "chain-block", admitted)]
	pub(super) struct Block {
		#[storable(id)]
		pub(super) id: RowId,
		pub(super) height: u64,
	}

	#[derive(Catalog)]
	#[catalog(Block(admitted))]
	pub(super) struct Ledger;

	/// The admission of a block at any height.
	pub(super) struct Heights;

	impl Admission<Block> for Heights {
		fn admit(&self, _block: &Record<Block>) -> Result<(), Refusal> {
			Ok(())
		}
	}

	/// The admissions of the ledger.
	pub(super) fn admissions() -> LedgerAdmissions {
		LedgerAdmissions { block: Box::new(Heights) }
	}
}

/// The URN of the claim of the table `chain-block`.
const BLOCK_CLAIM: &str = "urn:tightbeam:store:tightbeam-claims:636861696e2d626c6f636b";

/// The block `42` at `height`.
fn block(height: u64) -> Block {
	Block { id: RowId::from(*b"42"), height }
}

/// Whether `begun` is the refusal of the table `chain-block`, which
/// `holder` claims, to a catalog that names `claimant`.
fn claimed<T>(begun: &Result<T, StoreError>, holder: &str, claimant: &str) -> bool {
	let Err(StoreError::Claimed { table, holder: found, claimant: named }) = begun else {
		return false;
	};

	table.as_str() == "chain-block" && found == holder && named.as_str() == claimant
}

tb_assert_spec! {
	pub ClaimedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CLAIMED, exactly!(2)),
			(CONFIRMED, exactly!(0)),
			(COMMITTED, exactly!(0)),
			(ROLLED_BACK, exactly!(0))
		]
	}
}

/// The first begin of a catalog whose second table another program claims
/// answers `Claimed`, claims neither table, and runs again at the next
/// begin. A second store of the owner claims nothing again, and a third
/// program claims the free table. The transactions of the claims record the
/// two claims that commit alone.
async fn claimed_by_another(trace: &TraceCollector) -> Result<bool, StoreError> {
	let driver = MemoryDriver::default();
	let ledger: Store<Ledger> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	ledger.begin().await?;

	let exchange: Store<Exchange> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	let refused = exchange.begin().await.map(drop);
	let again_refused = exchange.begin().await.map(drop);

	let again: Store<Ledger> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	again.begin().await?;

	let mempool: Store<Mempool> = Store::new(driver, NoAdmissions).with_trace(trace.share());
	mempool.begin().await?;

	let (holder, claimant) = (Block::OWNER.as_str(), RenamedBlock::OWNER.as_str());
	Ok(claimed(&refused, holder, claimant) && claimed(&again_refused, holder, claimant))
}

tb_assert_spec! {
	pub ReclaimSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CLAIMED, exactly!(2)),
			(COMMITTED, exactly!(3))
		]
	}
}

/// After a rename, a reclaim moves the claim of the table to the new owner,
/// whose next begin reads the rows of the old one. A running store of the
/// old owner keeps writing, its next first begin answers `Claimed`, and a
/// second reclaim writes nothing.
async fn reclaimed(trace: &TraceCollector) -> Result<bool, StoreError> {
	let driver = MemoryDriver::default();
	let running: Store<Ledger> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	let mut txn = running.begin().await?;
	txn.repository::<Block>().put(&block(1)).await?;
	txn.commit().await?;

	let renamed: Store<Renamed> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	let before = renamed.begin().await.map(drop);
	renamed.reclaim::<RenamedBlock>().await?;

	let mut txn = renamed.begin().await?;
	let read = txn.repository::<RenamedBlock>().get(block(1).id).await?;
	txn.commit().await?;

	let mut txn = running.begin().await?;
	txn.repository::<Block>()
		.put(&Block { id: RowId::from(*b"43"), height: 2 })
		.await?;
	txn.commit().await?;

	let restarted: Store<Ledger> = Store::new(driver, NoAdmissions).with_trace(trace.share());
	let after = restarted.begin().await.map(drop);
	renamed.reclaim::<RenamedBlock>().await?;

	let refusals = claimed(&before, Block::OWNER.as_str(), RenamedBlock::OWNER.as_str())
		&& claimed(&after, RenamedBlock::OWNER.as_str(), Block::OWNER.as_str());
	Ok(refusals && read == Some(RenamedBlock { id: RowId::from(*b"42"), height: 1 }))
}

tb_assert_spec! {
	pub FreeReclaimSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CLAIMED, exactly!(1), equals!(BLOCK_CLAIM))
		]
	}
}

/// A reclaim of a table that no program claims claims it, before any begin.
async fn reclaimed_free(trace: &TraceCollector) -> Result<bool, StoreError> {
	let driver = MemoryDriver::default();
	let renamed: Store<Renamed> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	renamed.reclaim::<RenamedBlock>().await?;

	let ledger: Store<Ledger> = Store::new(driver, NoAdmissions).with_trace(trace.share());
	let begun = ledger.begin().await.map(drop);
	Ok(claimed(&begun, RenamedBlock::OWNER.as_str(), Block::OWNER.as_str()))
}

tb_assert_spec! {
	pub MarkedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CLAIMED, exactly!(3)),
			(COMMITTED, exactly!(1))
		]
	}
}

/// Whether `begun` is the refusal of the table `chain-block`, which the
/// backend claims with the admitted mark `admitted`.
fn marked<T>(begun: &Result<T, StoreError>, admitted: bool) -> bool {
	let Err(StoreError::Marked { table, admitted: held }) = begun else {
		return false;
	};

	table.as_str() == "chain-block" && *held == admitted
}

/// A type of one owner under the other admitted mark answers `Marked`, after
/// it gains the mark and after it drops it, until a reclaim moves the claim
/// to its mark. The admitted store then writes.
async fn remarked(trace: &TraceCollector) -> Result<bool, StoreError> {
	let driver = MemoryDriver::default();
	let ledger: Store<Ledger> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	ledger.begin().await?;

	let gained: Store<admitted::Ledger> = Store::new(driver.clone(), admitted::admissions()).with_trace(trace.share());
	let unchecked = gained.begin().await.map(drop);
	gained.reclaim::<admitted::Block>().await?;

	let mut txn = gained.begin().await?;
	txn.repository::<admitted::Block>()
		.put(&admitted::Block { id: RowId::from(*b"42"), height: 1 })
		.await?;
	txn.commit().await?;

	let dropped: Store<Ledger> = Store::new(driver, NoAdmissions).with_trace(trace.share());
	let unmarked = dropped.begin().await.map(drop);
	dropped.reclaim::<Block>().await?;
	dropped.begin().await?;

	Ok(marked(&unchecked, false) && marked(&unmarked, true))
}

tb_assert_spec! {
	pub RefusedClaimSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CLAIMED, exactly!(0)),
			(POISONED, exactly!(0)),
			(ROLLED_BACK, exactly!(0))
		]
	}
}

/// A claim whose event the trace refuses still claims, since a claim records
/// its event after its commit, so another program then finds the table
/// claimed.
async fn refused_claim(trace: &TraceCollector) -> Result<bool, StoreError> {
	let driver = MemoryDriver::default();
	let ledger: Store<Ledger> = Store::new(driver.clone(), NoAdmissions).with_trace(trace.share());
	ledger.begin().await?;

	let renamed: Store<Renamed> = Store::new(driver, NoAdmissions);
	let begun = renamed.begin().await.map(drop);
	Ok(claimed(&begun, Block::OWNER.as_str(), RenamedBlock::OWNER.as_str()))
}

scenarios! {
	a_table_of_another_owner_refuses_the_first_begin => (claimed_by_another, ClaimedSpec),
	a_reclaim_moves_the_claim_once => (reclaimed, ReclaimSpec),
	a_reclaim_of_a_free_table_claims_it => (reclaimed_free, FreeReclaimSpec),
	a_type_under_the_other_mark_refuses_the_first_begin => (remarked, MarkedSpec),
	a_claim_the_trace_refuses_still_claims => (refused_claim, RefusedClaimSpec, CLAIMED),
}
