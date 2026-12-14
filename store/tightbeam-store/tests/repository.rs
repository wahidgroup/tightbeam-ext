//! The typed row path of a store on the backend that ships with it.

use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::io;

use der::Sequence;
use tightbeam::builder::{FrameBuilder, TypeBuilder};
use tightbeam::compress::ZstdCompression;
use tightbeam::testing::{FaultModel, ScenarioConfig, SetupEnv};
use tightbeam::trace::TraceCollector;
use tightbeam::transport::policy::RestartExponentialBackoff;
use tightbeam::urn::Urn;
use tightbeam::{bps, exactly, tb_assert_spec, tb_scenario, urn, Beamable, TightBeamError, Version};
use tightbeam_store::events::{COMMITTED, CONFIRMED, CONFLICTED, POISONED, RETRIED, ROLLED_BACK, WROTE};
use tightbeam_store::{Catalog, MemoryDriver, Repository, RowId, Storable, Store, StoreError, Transaction};
use tokio::time::{pause, Instant};

/// A leaf of a colony.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "colony-leaf")]
struct Leaf {
	#[storable(id)]
	id: RowId,
	colony: String,
}

/// A seed, on a table of its own.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[storable(frame_type = "colony-seed")]
struct Seed {
	#[storable(id)]
	id: RowId,
}

/// A deed, which every frame signs.
#[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
#[beam(nonrepudiable)]
#[storable(frame_type = "colony-deed")]
struct Deed {
	#[storable(id)]
	id: RowId,
}

#[derive(Catalog)]
#[catalog(Leaf, Seed, Deed)]
struct Colony;

/// Whether the expectation of a scenario held.
const HELD: Urn<'static> = urn!("test", "event:store-repository/held");

/// The URN of the leaf `north`.
const NORTH_URN: &str = "urn:tightbeam:store:colony-leaf:6e6f727468";

/// The row id `north`.
fn north() -> RowId {
	RowId::from(*b"north")
}

/// The leaf `north` of `colony`.
fn leaf(colony: &str) -> Leaf {
	Leaf { id: north(), colony: colony.to_owned() }
}

/// The seed `north`.
fn seed() -> Seed {
	Seed { id: north() }
}

/// A store of the colony on a fresh memory driver, recording on `trace`, whose
/// retries wait no time.
fn colony(trace: &TraceCollector) -> Store<Colony> {
	let retry = RestartExponentialBackoff::new(3, Duration::ZERO, None);
	Store::from(MemoryDriver::default()).with_trace(trace.share()).with_retry(retry)
}

/// Commit `leaf` in a transaction of its own.
async fn seeded(store: &Store<Colony>, leaf: &Leaf) -> Result<(), StoreError> {
	let mut txn = store.begin().await?;
	txn.repository::<Leaf>().put(leaf).await?;
	txn.commit().await
}

/// Swap `leaf` over its row in a transaction of its own.
async fn rival(store: &Store<Colony>, leaf: &Leaf) -> Result<(), StoreError> {
	let mut txn = store.begin().await?;
	let mut leaves = txn.repository::<Leaf>();
	let guard = leaves.load_for_update(&leaf.id).await?;

	leaves.swap(guard, leaf).await?;
	txn.commit().await
}

/// A trace whose fault model refuses every record of `event`, as a sink that
/// fails does.
fn refusing(event: Urn<'static>) -> TraceCollector {
	let refused = || TightBeamError::ChannelClosed;
	let model = FaultModel::default().with_event_fault(event, refused, bps!(10000));
	TraceCollector::new().with_fault_model(model)
}

/// A scenario per body: the body runs on the trace of the scenario, which
/// refuses the event that follows the spec, if any, and the spec grades
/// whether its expectation held.
macro_rules! scenarios {
	($($name:ident => ($body:ident, $spec:ident $(, $refused:ident)?)),+ $(,)?) => {
		$(
			tb_scenario! {
				name: $name,
				config: scenarios!(@config $spec $(, $refused)?),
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
	(@config $spec:ident) => {
		ScenarioConfig::builder().with_spec($spec::latest()).build()
	};
	(@config $spec:ident, $refused:ident) => {
		ScenarioConfig::builder().with_spec($spec::latest()).with_trace(refusing($refused)).build()
	};
}

tb_assert_spec! {
	pub RoundTripSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(1), equals!(NORTH_URN)),
			(COMMITTED, exactly!(1))
		]
	}
}

/// A put commits a row that a later get reads back, and its URN names the row.
async fn round_trip(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	let urn = txn.repository::<Leaf>().put(&leaf("north")).await?;

	txn.commit().await?;

	let mut txn = store.begin().await?;
	let read = txn.repository::<Leaf>().get(north()).await?;
	let named = Leaf::FRAME_TYPE.row_id_of(&urn)?;
	Ok(read == Some(leaf("north")) && named == north())
}

tb_assert_spec! {
	pub ExistsSpec,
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

/// A second put of a row id answers `Exists` with its URN, and the
/// transaction goes on to write and commit.
async fn exists(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	let urn = txn.repository::<Leaf>().put(&leaf("north")).await?;
	let taken = txn.repository::<Leaf>().put(&leaf("south")).await;

	txn.repository::<Seed>().put(&seed()).await?;
	txn.commit().await?;

	Ok(matches!(taken, Err(StoreError::Exists(found)) if found == urn))
}

/// A plain frame of a deed, which must be signed.
async fn plain_deed(txn: &mut Transaction<'_, Colony>) -> Result<Urn<'static>, StoreError> {
	txn.repository::<Deed>().put(&Deed { id: north() }).await
}

/// A frame of the leaf `north` under the id `id`, built by `steps`.
async fn framed(
	txn: &mut Transaction<'_, Colony>,
	id: &[u8],
	steps: impl FnOnce(FrameBuilder<Leaf>) -> FrameBuilder<Leaf>,
) -> Result<Urn<'static>, StoreError> {
	let builder = FrameBuilder::from(Version::V1).with_id(id).with_message(leaf("north"));
	let frame = steps(builder).build().map_err(StoreError::Frame)?;
	txn.repository::<Leaf>().put(frame).await
}

/// A frame whose `metadata.id` is not the row id of its leaf.
async fn other_id(txn: &mut Transaction<'_, Colony>) -> Result<Urn<'static>, StoreError> {
	framed(txn, b"south", |builder| builder).await
}

/// A frame whose `metadata.id` holds 513 bytes.
async fn long_id(txn: &mut Transaction<'_, Colony>) -> Result<Urn<'static>, StoreError> {
	framed(txn, &[0xab; 513], |builder| builder).await
}

/// A frame of a leaf with a compressed body, which the store does not open.
async fn compressed(txn: &mut Transaction<'_, Colony>) -> Result<Urn<'static>, StoreError> {
	framed(txn, b"north", |builder| builder.with_compression(ZstdCompression::default())).await
}

tb_assert_spec! {
	pub RefusedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(0)),
			(COMMITTED, exactly!(1)),
			(POISONED, exactly!(0))
		]
	}
}

/// A scenario per input that a put refuses: it writes nothing, and the
/// transaction commits after it.
macro_rules! refused {
	($($name:ident => ($input:ident, $refusal:pat)),+ $(,)?) => {
		$(
			tb_scenario! {
				name: $name,
				spec: RefusedSpec,
				environment Bare {
					exec: |SetupEnv { trace, .. }| async move {
						let store = colony(&trace);
						let mut txn = store.begin().await.map_err(io::Error::other)?;
						let refused = $input(&mut txn).await;
						txn.commit().await.map_err(io::Error::other)?;

						trace.event_with(HELD, &[], matches!(refused, Err($refusal)))?;
						Ok(())
					}
				}
			}
		)+
	};
}

refused! {
	a_plain_put_of_a_signed_type_is_refused => (plain_deed, StoreError::Frame(TightBeamError::MissingProtection { .. })),
	a_frame_of_another_row_id_is_refused => (other_id, StoreError::FrameId),
	a_frame_of_a_long_id_is_refused => (long_id, StoreError::RowIdLength(513)),
	a_compressed_frame_is_refused => (compressed, StoreError::Frame(TightBeamError::OpaqueBody(_))),
}

tb_assert_spec! {
	pub CompetingSwapSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(COMMITTED, exactly!(2))
		]
	}
}

/// Whether `swapped` is a conflict at the row `north`.
fn conflicted_at_north<T>(swapped: &Result<T, StoreError>) -> bool {
	let Err(StoreError::Conflict(key)) = swapped else {
		return false;
	};

	key.urn().map(ToString::to_string).as_deref() == Some(NORTH_URN)
}

/// Of two transactions that swap one row, present or absent, the later swap
/// answers `Conflict` with the URN of the row.
async fn competing_swap(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut absent = store.begin().await?;
	let guard = absent.repository::<Leaf>().load_for_update(north()).await?;

	seeded(&store, &leaf("north")).await?;

	let inserted = absent.repository::<Leaf>().swap(guard, &leaf("west")).await;
	let mut present = store.begin().await?;
	let guard = present.repository::<Leaf>().load_for_update(north()).await?;

	rival(&store, &leaf("south")).await?;

	let swapped = present.repository::<Leaf>().swap(guard, &leaf("east")).await;
	Ok(conflicted_at_north(&inserted) && conflicted_at_north(&swapped))
}

tb_assert_spec! {
	pub WriteSkewSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CONFIRMED, exactly!(2)),
			(COMMITTED, exactly!(3)),
			(CONFLICTED, exactly!(1))
		]
	}
}

/// Two transactions each confirm the row the other writes, and write their
/// own: the second commit answers `Conflict`.
async fn write_skew(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let south = Leaf { id: RowId::from(*b"south"), colony: String::from("south") };

	seeded(&store, &leaf("north")).await?;
	seeded(&store, &south).await?;

	let mut first = store.begin().await?;
	let mut second = store.begin().await?;
	let relied = first.repository::<Leaf>().load_for_update(&south.id).await?;
	first.repository::<Leaf>().confirm(relied).await?;

	let relied = second.repository::<Leaf>().load_for_update(north()).await?;
	second.repository::<Leaf>().confirm(relied).await?;

	let own = first.repository::<Leaf>().load_for_update(north()).await?;
	first.repository::<Leaf>().swap(own, &leaf("east")).await?;

	let own = second.repository::<Leaf>().load_for_update(&south.id).await?;
	second.repository::<Leaf>().swap(own, &south).await?;

	first.commit().await?;
	Ok(matches!(second.commit().await, Err(StoreError::Conflict(_))))
}

tb_assert_spec! {
	pub RetrySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(1), equals!(1usize)),
			(COMMITTED, exactly!(3))
		]
	}
}

/// Work that meets a conflict on its first attempt runs again, and commits
/// on the second.
async fn retried(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	seeded(&store, &leaf("north")).await?;

	let (store, attempts) = (&store, &AtomicUsize::new(0));
	let ran = store
		.retry(|txn| {
			Box::pin(async move {
				let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
				let guard = txn.repository::<Leaf>().load_for_update(north()).await?;
				if attempt == 1 {
					rival(store, &leaf("rival")).await?;
				}

				txn.repository::<Leaf>().swap(guard, &leaf("mine")).await?;
				Ok::<_, StoreError>(attempt)
			})
		})
		.await?;

	let mut txn = store.begin().await?;
	let read = txn.repository::<Leaf>().get(north()).await?;
	Ok(ran == 2 && read == Some(leaf("mine")))
}

tb_assert_spec! {
	pub CommitRetrySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(1)),
			(CONFLICTED, exactly!(1))
		]
	}
}

/// Work whose commit meets a conflict on a confirmed row runs again, and
/// commits on the second attempt.
async fn retried_at_commit(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	seeded(&store, &leaf("north")).await?;

	let (store, attempts) = (&store, &AtomicUsize::new(0));
	let ran = store
		.retry(|txn| {
			Box::pin(async move {
				let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
				let guard = txn.repository::<Leaf>().load_for_update(north()).await?;
				txn.repository::<Leaf>().confirm(guard).await?;
				if attempt == 1 {
					rival(store, &leaf("rival")).await?;
				}

				txn.repository::<Seed>().put(&seed()).await?;
				Ok::<_, StoreError>(attempt)
			})
		})
		.await?;

	let mut txn = store.begin().await?;
	Ok(ran == 2 && txn.repository::<Seed>().get(north()).await? == Some(seed()))
}

tb_assert_spec! {
	pub RollbackSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(ROLLED_BACK, exactly!(2)),
			(COMMITTED, exactly!(0))
		]
	}
}

/// A rollback, and an `Err` that `finish` takes, discard every write.
async fn rolled_back(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	txn.repository::<Leaf>().put(&leaf("north")).await?;
	txn.rollback().await?;

	let mut txn = store.begin().await?;
	txn.repository::<Seed>().put(&seed()).await?;

	let finished = txn.finish(Err::<(), _>(StoreError::Poisoned)).await;

	let mut txn = store.begin().await?;
	let leaf_read = txn.repository::<Leaf>().get(north()).await?;
	let seed_read = txn.repository::<Seed>().get(north()).await?;
	Ok(matches!(finished, Err(StoreError::Poisoned)) && leaf_read.is_none() && seed_read.is_none())
}

/// The error of work that its caller refuses.
#[derive(Debug)]
enum Work {
	/// The store refused.
	Store(#[expect(dead_code, reason = "the scenario reads only the refusal of the work")] StoreError),
	/// The work refused.
	Refused,
}

impl From<StoreError> for Work {
	fn from(error: StoreError) -> Self {
		Self::Store(error)
	}
}

tb_assert_spec! {
	pub NoRetrySpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(0)),
			(ROLLED_BACK, exactly!(2))
		]
	}
}

/// Work that its caller refuses, and a put of a taken row id, each run once.
async fn not_retried(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let north = &leaf("north");
	seeded(&store, north).await?;

	let attempts = &AtomicUsize::new(0);
	let refused = store
		.retry(|_| {
			Box::pin(async move {
				attempts.fetch_add(1, Ordering::SeqCst);
				Err::<(), _>(Work::Refused)
			})
		})
		.await;

	let taken = store
		.retry(|txn| Box::pin(async move { txn.repository::<Leaf>().put(north).await }))
		.await;

	let refused_once = matches!(refused, Err(Work::Refused)) && attempts.load(Ordering::SeqCst) == 1;
	Ok(refused_once && matches!(taken, Err(StoreError::Exists(_))))
}

tb_assert_spec! {
	pub LastConflictSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(2))
		]
	}
}

/// Work that meets a conflict on every attempt answers the last conflict
/// after the retries of the policy, each after its delay on the store clock.
/// The clock is paused, so the delays take no wall time.
async fn last_conflict(trace: &TraceCollector) -> Result<bool, StoreError> {
	pause();

	let retry = RestartExponentialBackoff::new(2, Duration::from_millis(10), None);
	let store = colony(trace).with_retry(retry);
	seeded(&store, &leaf("north")).await?;

	let (store, attempts) = (&store, &AtomicUsize::new(0));
	let started = Instant::now();
	let conflicted = store
		.retry(|txn| {
			Box::pin(async move {
				attempts.fetch_add(1, Ordering::SeqCst);
				let guard = txn.repository::<Leaf>().load_for_update(north()).await?;
				rival(store, &leaf("rival")).await?;
				txn.repository::<Leaf>().swap(guard, &leaf("mine")).await
			})
		})
		.await;

	let waited = started.elapsed() >= Duration::from_millis(30);
	let tried = attempts.load(Ordering::SeqCst) == 3;
	Ok(matches!(conflicted, Err(StoreError::Conflict(_))) && tried && waited)
}

tb_assert_spec! {
	pub PoisonedSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true))
		]
	}
}

/// The error of the first remove past the cap of `MemoryKv`, which fails in
/// the backend and poisons the transaction of `leaves`.
async fn exhaust(leaves: &mut Repository<'_, Leaf>) -> Option<StoreError> {
	for index in 0..10_000_u32 {
		if let Err(error) = leaves.remove(RowId::from(index.to_be_bytes())).await {
			return Some(error);
		}
	}

	None
}

/// A call that the backend fails, here a write past the cap of `MemoryKv`,
/// poisons the transaction: each later call answers `Poisoned` before it does
/// anything, also a confirm of an own write and a put of a frame it would
/// refuse, and nothing commits. The store records on no trace, so the trace
/// holds no event of each write.
async fn poisoned(_trace: &TraceCollector) -> Result<bool, StoreError> {
	let store: Store<Colony> = Store::from(MemoryDriver::default());
	let mut txn = store.begin().await?;
	let mut leaves = txn.repository::<Leaf>();
	leaves.put(&leaf("north")).await?;

	let guard = leaves.load_for_update(north()).await?;
	let failed = exhaust(&mut leaves).await;
	let read = leaves.get(north()).await;
	let confirmed = leaves.confirm(guard).await;
	let inadmissible = other_id(&mut txn).await;
	let committed = txn.commit().await;

	let mut txn = store.begin().await?;
	let kept = txn.repository::<Leaf>().get(north()).await?;

	let calls = matches!(read, Err(StoreError::Poisoned))
		&& matches!(confirmed, Err(StoreError::Poisoned))
		&& matches!(inadmissible, Err(StoreError::Poisoned));
	let refused = matches!(failed, Some(StoreError::Driver(_))) && matches!(committed, Err(StoreError::Poisoned));
	Ok(calls && refused && kept.is_none())
}

/// Work that confirms a stale guard of its own write after a failed call
/// answers `Poisoned` once. The confirm answers no `Conflict` that would run
/// the work again.
async fn poisoned_work(_trace: &TraceCollector) -> Result<bool, StoreError> {
	let retry = RestartExponentialBackoff::new(3, Duration::ZERO, None);
	let store: Store<Colony> = Store::from(MemoryDriver::default()).with_retry(retry);
	let attempts = &AtomicUsize::new(0);
	let answered = store
		.retry(|txn| {
			Box::pin(async move {
				attempts.fetch_add(1, Ordering::SeqCst);
				let mut leaves = txn.repository::<Leaf>();
				leaves.put(&leaf("north")).await?;

				let stale = leaves.load_for_update(north()).await?;
				let swapped = leaves.load_for_update(north()).await?;
				leaves.swap(swapped, &leaf("south")).await?;

				let failed = exhaust(&mut leaves).await;
				leaves.confirm(stale).await?;
				Ok::<_, StoreError>(failed.is_some())
			})
		})
		.await;

	Ok(matches!(answered, Err(StoreError::Poisoned)) && attempts.load(Ordering::SeqCst) == 1)
}

tb_assert_spec! {
	pub ForeignGuardSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true))
		]
	}
}

/// A guard spent in another transaction, or on a write of another row,
/// answers `ForeignGuard`.
async fn foreign_guard(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	seeded(&store, &leaf("north")).await?;

	let mut reader = store.begin().await?;
	let mut writer = store.begin().await?;
	let swapped_guard = reader.repository::<Leaf>().load_for_update(north()).await?;
	let confirmed_guard = reader.repository::<Leaf>().load_for_update(north()).await?;
	let swapped = writer.repository::<Leaf>().swap(swapped_guard, &leaf("south")).await;
	let confirmed = writer.repository::<Leaf>().confirm(confirmed_guard).await;

	let guard = reader.repository::<Leaf>().load_for_update(north()).await?;
	let south = Leaf { id: RowId::from(*b"south"), colony: String::from("south") };
	let other_row = reader.repository::<Leaf>().swap(guard, &south).await;

	let foreign = |answer: &Result<_, StoreError>| matches!(answer, Err(StoreError::ForeignGuard));
	Ok(foreign(&swapped) && matches!(confirmed, Err(StoreError::ForeignGuard)) && foreign(&other_row))
}

tb_assert_spec! {
	pub GuardLivesSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(COMMITTED, exactly!(2))
		]
	}
}

/// A guard lives while a second repository of its transaction writes, and
/// its swap then commits.
async fn guard_lives(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	seeded(&store, &leaf("north")).await?;

	let mut txn = store.begin().await?;
	let guard = txn.repository::<Leaf>().load_for_update(north()).await?;
	txn.repository::<Seed>().put(&seed()).await?;

	let held = guard.current().map(|record| record.message()).transpose()?;
	txn.repository::<Leaf>().swap(guard, &leaf("south")).await?;
	txn.commit().await?;

	Ok(held == Some(leaf("north")))
}

tb_assert_spec! {
	pub OwnWritesSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(CONFIRMED, exactly!(2))
		]
	}
}

/// A confirmation of a row this transaction wrote holds when the guard was
/// loaded after the last write, or holds what the first write replaced, and
/// conflicts otherwise.
async fn own_writes(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	let mut leaves = txn.repository::<Leaf>();
	let absent = leaves.load_for_update(north()).await?;

	leaves.put(&leaf("north")).await?;

	let replaced = leaves.confirm(absent).await;
	let stale = leaves.load_for_update(north()).await?;
	let swapped = leaves.load_for_update(north()).await?;

	leaves.swap(swapped, &leaf("south")).await?;

	let before_the_swap = leaves.confirm(stale).await;

	let after_the_swap = leaves.load_for_update(north()).await?;
	let after = leaves.confirm(after_the_swap).await;
	Ok(replaced.is_ok() && matches!(before_the_swap, Err(StoreError::Conflict(_))) && after.is_ok())
}

tb_assert_spec! {
	pub OwnReadsSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(4))
		]
	}
}

/// A transaction reads its own writes: two types under one row id are two
/// rows with two URNs, and a removed row reads as absent and removes again.
async fn own_reads(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	let leaf_urn = txn.repository::<Leaf>().put(&leaf("north")).await?;
	let seed_urn = txn.repository::<Seed>().put(&seed()).await?;
	let leaf_read = txn.repository::<Leaf>().get(north()).await?;
	let seed_read = txn.repository::<Seed>().get(north()).await?;

	txn.repository::<Leaf>().remove(north()).await?;
	txn.repository::<Leaf>().remove(north()).await?;

	let removed = txn.repository::<Leaf>().get(north()).await?;
	let kept = txn.repository::<Seed>().get(north()).await?;

	let both = leaf_read == Some(leaf("north")) && seed_read == Some(seed()) && leaf_urn != seed_urn;
	Ok(both && removed.is_none() && kept == Some(seed()))
}

scenarios! {
	a_put_round_trips_through_get => (round_trip, RoundTripSpec),
	a_taken_row_id_answers_exists_and_keeps_the_transaction => (exists, ExistsSpec),
	a_swap_after_a_competing_swap_conflicts => (competing_swap, CompetingSwapSpec),
	write_skew_fails_the_second_commit => (write_skew, WriteSkewSpec),
	a_retry_commits_after_a_conflict => (retried, RetrySpec),
	a_retry_commits_after_a_conflict_at_the_commit => (retried_at_commit, CommitRetrySpec),
	a_rollback_discards_every_write => (rolled_back, RollbackSpec),
	refusals_do_not_retry => (not_retried, NoRetrySpec),
	the_last_conflict_surfaces_after_each_delay => (last_conflict, LastConflictSpec),
	a_failed_call_poisons_the_transaction => (poisoned, PoisonedSpec),
	poisoned_work_does_not_run_again => (poisoned_work, PoisonedSpec),
	a_guard_of_another_transaction_or_row_is_refused => (foreign_guard, ForeignGuardSpec),
	a_guard_lives_across_repositories => (guard_lives, GuardLivesSpec),
	own_writes_confirm_as_their_guards_hold => (own_writes, OwnWritesSpec),
	a_transaction_reads_its_own_writes => (own_reads, OwnReadsSpec),
	a_write_the_trace_refuses_poisons_the_transaction => (refused_event, RefusedEventSpec, WROTE),
	a_commit_the_trace_refuses_still_commits_once => (refused_commit, RefusedCommitSpec, COMMITTED),
	a_conflict_the_trace_refuses_still_retries => (retried_at_commit, RefusedConflictSpec, CONFLICTED),
	a_rollback_the_trace_refuses_still_discards => (rolled_back, RefusedRollbackSpec, ROLLED_BACK),
}

tb_assert_spec! {
	pub RefusedEventSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(WROTE, exactly!(0)),
			(POISONED, exactly!(1))
		]
	}
}

/// A write whose event the trace refuses fails and poisons the transaction,
/// so the store does no work that its trace could not record.
async fn refused_event(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let mut txn = store.begin().await?;
	let refused = txn.repository::<Leaf>().put(&leaf("north")).await;
	let after = txn.repository::<Leaf>().get(north()).await;

	drop(txn);

	let mut txn = store.begin().await?;
	let read = txn.repository::<Leaf>().get(north()).await?;
	let poisoned = matches!(refused, Err(StoreError::Trace(_))) && matches!(after, Err(StoreError::Poisoned));
	Ok(poisoned && read.is_none())
}

tb_assert_spec! {
	pub RefusedCommitSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(COMMITTED, exactly!(0)),
			(RETRIED, exactly!(0))
		]
	}
}

/// Work whose commit event the trace refuses commits once and answers `Ok`,
/// since the event reports a commit the backend already settled.
async fn refused_commit(trace: &TraceCollector) -> Result<bool, StoreError> {
	let store = colony(trace);
	let attempts = &AtomicUsize::new(0);
	let committed = store
		.retry(|txn| {
			Box::pin(async move {
				attempts.fetch_add(1, Ordering::SeqCst);
				txn.repository::<Leaf>().put(&leaf("north")).await
			})
		})
		.await;

	let mut txn = store.begin().await?;
	let read = txn.repository::<Leaf>().get(north()).await?;
	Ok(committed.is_ok() && attempts.load(Ordering::SeqCst) == 1 && read == Some(leaf("north")))
}

tb_assert_spec! {
	pub RefusedConflictSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(RETRIED, exactly!(1)),
			(CONFLICTED, exactly!(0))
		]
	}
}

tb_assert_spec! {
	pub RefusedRollbackSpec,
	V(1,0,0): {
		mode: Accept,
		assertions: [
			(HELD, exactly!(1), equals!(true)),
			(ROLLED_BACK, exactly!(0)),
			(COMMITTED, exactly!(0))
		]
	}
}
