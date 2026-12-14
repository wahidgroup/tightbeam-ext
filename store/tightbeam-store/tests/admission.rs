//! The admission that a store runs on each write of an admitted type.

mod common;

use core::time::Duration;

use der::Sequence;
use tightbeam::builder::{FrameBuilder, TypeBuilder};
use tightbeam::trace::TraceCollector;
use tightbeam::transport::policy::RestartExponentialBackoff;
use tightbeam::{exactly, tb_assert_spec, Beamable, Version};
use tightbeam_store::events::{COMMITTED, POISONED, RETRIED, WROTE};
use tightbeam_store::{Admission, Catalog, MemoryDriver, Record, Refusal, RowId, Storable, Store, StoreError};

use common::{scenarios, HELD};

/// A block of a chain, which each store admits.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-block", admitted)]
struct Block {
	#[storable(id)]
	id: RowId,
	height: u64,
}

/// A transaction of a chain, which the ledger does not admit.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "chain-tx")]
struct Tx {
	#[storable(id)]
	id: RowId,
}

#[derive(Catalog)]
#[catalog(Block(admitted), Tx)]
struct Ledger;

/// The reason of each refusal of [`AboveGenesis`].
const GENESIS: &str = "the genesis block is built in";

/// The URN of the block `42`.
const GENESIS_URN: &str = "urn:tightbeam:store:chain-block:3432";

/// An admission of blocks above the genesis block alone.
struct AboveGenesis;

impl Admission<Block> for AboveGenesis {
	fn admit(&self, record: &Record<Block>) -> Result<(), Refusal> {
		let block = record.message()?;
		if block.height == 0 {
			return Err(Refusal::new(GENESIS));
		}

		Ok(())
	}
}

/// The block `42` at `height`.
fn block(height: u64) -> Block {
	Block { id: RowId::from(*b"42"), height }
}

/// A store of the ledger on a fresh memory driver, recording on `trace`, that
/// admits blocks above the genesis block.
fn ledger(trace: &TraceCollector) -> Store<Ledger> {
	let admissions = LedgerAdmissions { block: Box::new(AboveGenesis) };
	let retry = RestartExponentialBackoff::new(3, Duration::ZERO, None);
	Store::<Ledger>::new(MemoryDriver::default(), admissions)
		.with_trace(trace.share())
		.with_retry(retry)
}

/// Whether `answer` is the refusal of the genesis block `42`.
fn refused<T>(answer: &Result<T, StoreError>) -> bool {
	let Err(StoreError::Refused { urn, refusal }) = answer else {
		return false;
	};

	urn.to_string() == GENESIS_URN && refusal.to_string() == GENESIS
}

tb_assert_spec! {
	pub RefusedPutSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(2)),
			(COMMITTED, exactly!(1)),
			(POISONED, exactly!(0))
		]
	}
}

/// A put that the admission refuses, from a value or from a built frame,
/// writes nothing, and the transaction goes on to write a block it admits and
/// a type it does not check, and commits.
async fn refused_put(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = ledger(trace);
	let mut txn = store.begin().await?;
	let from_value = txn.repository::<Block>().put(&block(0)).await;

	let builder = FrameBuilder::from(Version::V0).with_id(b"42").with_message(block(0));
	let frame = builder.build().map_err(StoreError::Frame)?;
	let from_frame = txn.repository::<Block>().put(frame).await;
	let unwritten = txn.repository::<Block>().get(block(0).id).await?;

	txn.repository::<Block>().put(&block(1)).await?;
	txn.repository::<Tx>().put(&Tx { id: RowId::from(*b"7") }).await?;
	txn.commit().await?;

	let mut txn = store.begin().await?;
	let read = txn.repository::<Block>().get(block(1).id).await?;
	let refusals = refused(&from_value) && refused(&from_frame);
	Ok(refusals && unwritten.is_none() && read == Some(block(1)))
}

tb_assert_spec! {
	pub RefusedSwapSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(2)),
			(POISONED, exactly!(0))
		]
	}
}

/// A swap that the admission refuses keeps the row it guards, and a swap of
/// a later guard that it admits commits.
async fn refused_swap(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = ledger(trace);
	let mut txn = store.begin().await?;
	txn.repository::<Block>().put(&block(1)).await?;
	txn.commit().await?;

	let mut txn = store.begin().await?;
	let mut blocks = txn.repository::<Block>();
	let guard = blocks.load_for_update(block(1).id).await?;
	let swapped = blocks.swap(guard, &block(0)).await;
	let kept = blocks.get(block(1).id).await?;
	let guard = blocks.load_for_update(block(1).id).await?;

	blocks.swap(guard, &block(2)).await?;
	txn.commit().await?;

	let mut txn = store.begin().await?;
	let read = txn.repository::<Block>().get(block(2).id).await?;
	Ok(refused(&swapped) && kept == Some(block(1)) && read == Some(block(2)))
}

tb_assert_spec! {
	pub NotRetriedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(0)),
			(WROTE, exactly!(0))
		]
	}
}

/// Work whose put the admission refuses runs once and answers the refusal.
async fn not_retried(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = ledger(trace);
	let answered = store
		.retry(|txn| Box::pin(async move { txn.repository::<Block>().put(&block(0)).await }))
		.await;
	Ok(refused(&answered))
}

scenarios! {
	a_refused_put_writes_nothing_and_keeps_the_transaction => (refused_put, RefusedPutSpec),
	a_refused_swap_keeps_the_row => (refused_swap, RefusedSwapSpec),
	a_refusal_does_not_retry => (not_retried, NotRetriedSpec),
}
