//! A store of the types of one catalog on one backend: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use core::time::Duration;
use std::sync::Arc;

use tightbeam::clock::{Clock, SystemClock};
use tightbeam::marker::MaybeSendFuture;
use tightbeam::transport::policy::{CoreRetryPolicy, DecorrelatedJitter, RestartExponentialBackoff};

#[cfg(feature = "instrument")]
use tightbeam::trace::TraceCollector;

use crate::catalog::{Catalog, Holds};
use crate::driver::Driver;
use crate::error::StoreError;
use crate::events::{Gate, Trace};
use crate::frame_type::FrameType;
use crate::opening::{Claimed, Opening, Prepared, Purpose};
use crate::schema::Schema;
use crate::scope::Scope;
use crate::storable::Storable;
use crate::transaction::{Settled, Transaction};

/// The retries of the default policy of [`Store::retry`].
const RETRIES: usize = 3;

/// The delay before the first retry of the default policy, which doubles per
/// retry.
const FIRST_DELAY: Duration = Duration::from_millis(10);

/// The types of the catalog `C` on one backend.
///
/// The first [`begin`](Self::begin) prepares the tables of `C` on the
/// backend, then claims each one for its owner, once for each store. A
/// failed or dropped step runs again at the next `begin`, and the claims run
/// under the retry policy of the store.
///
/// # Examples
///
/// ```
/// use der::Sequence;
/// use tightbeam::Beamable;
/// use tightbeam_store::{Catalog, MemoryDriver, NoAdmissions, RowId, Storable, Store, StoreError};
///
/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
/// #[storable(frame_type = "colony-leaf")]
/// pub struct HiveLeaf {
/// 	#[storable(id)]
/// 	pub id: RowId,
/// 	pub colony: String,
/// }
///
/// #[derive(Catalog)]
/// #[catalog(HiveLeaf)]
/// pub struct Colony;
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), StoreError> {
/// let store: Store<Colony> = Store::new(MemoryDriver::default(), NoAdmissions);
/// let leaf = HiveLeaf { id: RowId::from(*b"leaf-42"), colony: String::from("north") };
///
/// let mut txn = store.begin().await?;
/// let urn = txn.repository::<HiveLeaf>().put(&leaf).await?;
/// txn.commit().await?;
///
/// let mut txn = store.begin().await?;
/// assert_eq!(txn.repository::<HiveLeaf>().get(&leaf.id).await?, Some(leaf));
/// assert_eq!(urn.to_string(), "urn:tightbeam:store:colony-leaf:6c6561662d3432");
/// # Ok(())
/// # }
/// ```
pub struct Store<C: Catalog> {
	driver: Arc<dyn Driver>,
	clock: Arc<dyn Clock>,
	retry: Arc<dyn CoreRetryPolicy>,
	opening: Opening,
	trace: Trace,
	admissions: C::Admissions,
}

impl<C: Catalog> Store<C> {
	/// The store of `C` on `driver`, which runs `admissions` on each write of
	/// an admitted type: [`NoAdmissions`](crate::NoAdmissions) for a catalog
	/// that lists none. It orders its frames on the system clock, and retries
	/// 3 times after 10 ms doubled per retry and jittered.
	///
	/// # Examples
	///
	/// A catalog that lists an admitted type takes one [`Admission`] of it,
	/// in a struct named after the catalog:
	///
	/// ```
	/// use der::Sequence;
	/// use tightbeam::Beamable;
	/// use tightbeam_store::{Admission, Catalog, MemoryDriver, Record, Refusal, RowId, Storable, Store};
	///
	/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	/// #[storable(frame_type = "chain-block", admitted)]
	/// pub struct Block {
	/// 	#[storable(id)]
	/// 	pub id: RowId,
	/// 	pub height: u64,
	/// }
	///
	/// #[derive(Catalog)]
	/// #[catalog(Block(admitted))]
	/// pub struct Ledger;
	///
	/// /// Blocks above the genesis block alone.
	/// struct AboveGenesis;
	///
	/// impl Admission<Block> for AboveGenesis {
	/// 	fn admit(&self, record: &Record<Block>) -> Result<(), Refusal> {
	/// 		let block = record.message()?;
	/// 		if block.height == 0 {
	/// 			return Err(Refusal::new("the genesis block is built in"));
	/// 		}
	///
	/// 		Ok(())
	/// 	}
	/// }
	///
	/// let admissions = LedgerAdmissions { block: Box::new(AboveGenesis) };
	/// let store = Store::<Ledger>::new(MemoryDriver::default(), admissions);
	/// ```
	///
	/// A store of such a catalog takes its admissions, so none skips them:
	///
	/// ```compile_fail
	/// # use der::Sequence;
	/// # use tightbeam::Beamable;
	/// # use tightbeam_store::{Catalog, MemoryDriver, NoAdmissions, RowId, Storable, Store};
	/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	/// # #[storable(frame_type = "chain-block", admitted)]
	/// # pub struct Block {
	/// # 	#[storable(id)]
	/// # 	pub id: RowId,
	/// # }
	/// # #[derive(Catalog)]
	/// # #[catalog(Block(admitted))]
	/// # pub struct Ledger;
	/// let store = Store::<Ledger>::new(MemoryDriver::default(), NoAdmissions);
	/// ```
	///
	/// [`Admission`]: crate::Admission
	pub fn new(driver: impl Driver, admissions: C::Admissions) -> Self {
		let backoff = RestartExponentialBackoff::new(RETRIES, FIRST_DELAY, Some(Box::new(DecorrelatedJitter)));
		Self {
			driver: Arc::new(driver),
			clock: Arc::new(SystemClock),
			retry: Arc::new(backoff),
			opening: Opening::default(),
			trace: Trace::default(),
			admissions,
		}
	}

	/// This store, which orders the frames it builds and sleeps between
	/// retries on `clock`, in place of the system clock.
	///
	/// [`SystemClock`] parks the thread in each sleep in a build without the
	/// `tokio` feature of tightbeam.
	#[must_use]
	pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
		self.clock = clock;
		self
	}

	/// This store, which retries work by `policy` in place of the default.
	#[must_use]
	pub fn with_retry(mut self, policy: impl CoreRetryPolicy + 'static) -> Self {
		self.retry = Arc::new(policy);
		self
	}

	/// This store, which records its events on `trace`.
	#[cfg(feature = "instrument")]
	#[must_use]
	pub fn with_trace(mut self, trace: TraceCollector) -> Self {
		self.trace = Trace::on(trace);
		self
	}

	/// A new transaction, which sees every commit before it.
	///
	/// # Errors
	///
	/// - [`StoreError::Layout`] -- the backend holds another layout or schema version.
	/// - [`StoreError::Claimed`] -- another owner claims a table of the catalog.
	/// - [`StoreError::Marked`] -- the owner of a table claims it under the other admitted mark.
	/// - [`StoreError::Conflict`] -- competing stores claimed a table at each attempt of the claims.
	/// - [`StoreError::Driver`] -- the backend failed, or lost a race to prepare its tables.
	pub async fn begin(&self) -> Result<Transaction<'_, C>, StoreError> {
		let claimed = self.claimed().await?;
		self.open(Purpose::Work(claimed)).await
	}

	/// Move the claim of the table of `T` to `T`, from whichever owner holds
	/// it under either admitted mark, after a rename of the crate or type of
	/// `T`, or after `T` gains or drops the mark. A claim that is already
	/// that of `T` stays as it is, and holds the commit, so a competing
	/// reclaim that moves it first conflicts this one, which then runs again.
	///
	/// - It moves the claim from any owner and either mark, so ship the call
	///   with the change, in the new version alone: on
	///   [`StoreError::Claimed`] that names the old owner of `T` as its
	///   `holder`, or on [`StoreError::Marked`]. An old version without the
	///   call answers the refusal and stops, so the claim moves once.
	/// - Never call it for a table of another program, nor for a type of the
	///   same owner that another program lists, such as a copy in another
	///   module: the two would move the claim back and forth.
	/// - After `T` gains the mark, the rows that the table already holds,
	///   and those that a running store of the old version writes, passed no
	///   admission.
	/// - It prepares the tables first, then runs in a transaction of its own
	///   under the retry policy, so a store whose first [`begin`](Self::begin)
	///   answered `Claimed` or `Marked` can reclaim.
	/// - A running store of the old version keeps writing until it restarts,
	///   and its next first `begin` answers `Claimed` or `Marked`.
	///
	/// # Errors
	///
	/// - [`StoreError::Conflict`] -- competing claims of the table moved it at each attempt.
	/// - [`StoreError::Layout`], [`StoreError::Driver`] -- the prepare or the backend failed, as at [`begin`](Self::begin).
	///
	/// # Examples
	///
	/// After a rename of `Block` to `RenamedBlock`, the store takes the table
	/// back from the old name alone:
	///
	/// ```
	/// use der::Sequence;
	/// use tightbeam::Beamable;
	/// use tightbeam_store::{Catalog, MemoryDriver, NoAdmissions, RowId, Storable, Store, StoreError};
	///
	/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	/// #[storable(frame_type = "chain-block")]
	/// pub struct Block {
	/// 	#[storable(id)]
	/// 	pub id: RowId,
	/// }
	///
	/// #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	/// #[storable(frame_type = "chain-block")]
	/// pub struct RenamedBlock {
	/// 	#[storable(id)]
	/// 	pub id: RowId,
	/// }
	///
	/// #[derive(Catalog)]
	/// #[catalog(Block)]
	/// pub struct Ledger;
	///
	/// #[derive(Catalog)]
	/// #[catalog(RenamedBlock)]
	/// pub struct Renamed;
	///
	/// # #[tokio::main(flavor = "current_thread")]
	/// # async fn main() -> Result<(), StoreError> {
	/// let driver = MemoryDriver::default();
	/// Store::<Ledger>::new(driver.clone(), NoAdmissions).begin().await?;
	///
	/// let store = Store::<Renamed>::new(driver, NoAdmissions);
	/// match store.begin().await {
	/// 	Ok(txn) => txn.rollback().await?,
	/// 	Err(StoreError::Claimed { holder, .. }) if holder == Block::OWNER.as_str() => {
	/// 		store.reclaim::<RenamedBlock>().await?;
	/// 	}
	/// 	Err(error) => return Err(error),
	/// }
	///
	/// store.begin().await?;
	/// # Ok(())
	/// # }
	/// ```
	pub async fn reclaim<T: Storable>(&self) -> Result<(), StoreError>
	where
		C: Holds<T>,
	{
		let claim = const { C::TABLES.claim_of::<T>() };
		let prepared = self.prepared().await?;
		let purpose = Purpose::Reclaim(prepared);
		self.repeat(purpose, move |txn| {
			Box::pin(async move { claim.retake(&mut txn.claims()).await })
		})
		.await
	}

	/// The answer of `work` in a transaction that commits after an `Ok` and
	/// rolls back after an `Err`.
	///
	/// - The work runs again, in a new transaction, after an attempt that met
	///   [`StoreError::Conflict`] or an abort of the backend, at the begin, in
	///   any call, or at the commit, up to the retries of the policy.
	/// - Each retry waits the delay of the policy on the store clock.
	/// - A retry reruns the whole work, so the work changes nothing outside
	///   its transaction.
	///
	/// # Errors
	///
	/// - The error of the last attempt of `work`.
	/// - The errors of [`begin`](Self::begin) and [`Transaction::commit`].
	/// - [`StoreError::Trace`] -- the trace refused a retry event, so the work did not run again.
	///
	/// # Examples
	///
	/// The work borrows what outlives the borrow of the store, and runs in a
	/// spawned task. The closure goes straight into the call, which gives it
	/// its signature:
	///
	/// ```
	/// # use der::Sequence;
	/// # use tightbeam::Beamable;
	/// # use tightbeam_store::{Catalog, RowId, Storable};
	/// # #[derive(Beamable, Sequence, Storable, Clone, Debug, PartialEq)]
	/// # #[storable(frame_type = "colony-leaf")]
	/// # pub struct HiveLeaf {
	/// # 	#[storable(id)]
	/// # 	pub id: RowId,
	/// # }
	/// # #[derive(Catalog)]
	/// # #[catalog(HiveLeaf)]
	/// # pub struct Colony;
	/// use std::sync::Arc;
	///
	/// use tightbeam_store::{MemoryDriver, NoAdmissions, Store, StoreError};
	///
	/// # #[tokio::main(flavor = "current_thread")]
	/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
	/// let store: Arc<Store<Colony>> = Arc::new(Store::new(MemoryDriver::default(), NoAdmissions));
	/// let task = tokio::spawn(async move {
	/// 	let leaf = &HiveLeaf { id: RowId::from(*b"leaf-42") };
	/// 	store.retry(|txn| Box::pin(async move { txn.repository::<HiveLeaf>().put(leaf).await })).await
	/// });
	///
	/// assert_eq!(task.await??.to_string(), "urn:tightbeam:store:colony-leaf:6c6561662d3432");
	/// # Ok(())
	/// # }
	/// ```
	pub async fn retry<'s, R, E: From<StoreError>>(
		&'s self,
		work: impl for<'t> FnMut(&'t mut Transaction<'s, C>) -> MaybeSendFuture<'t, Result<R, E>>,
	) -> Result<R, E> {
		let claimed = self.claimed().await?;
		self.repeat(Purpose::Work(claimed), work).await
	}

	/// Where the rows of the backend are reachable from.
	pub fn scope(&self) -> Scope {
		self.driver.scope()
	}

	/// The answer of `work` for `purpose`, run again under the retry policy
	/// as [`retry`](Self::retry) runs it.
	///
	/// # Errors
	///
	/// - The errors of [`retry`](Self::retry), but those of the first `begin`.
	async fn repeat<'s, R, E: From<StoreError>>(
		&'s self,
		purpose: Purpose,
		mut work: impl for<'t> FnMut(&'t mut Transaction<'s, C>) -> MaybeSendFuture<'t, Result<R, E>>,
	) -> Result<R, E> {
		let audit = self.trace.audit(purpose);
		let mut retry = 0;
		loop {
			let error = match self.attempt(purpose, &mut work).await {
				Settled::Done(answer) => return answer,
				Settled::Retry(error) => error,
			};

			if retry >= self.retry.max_attempts() {
				return Err(error);
			}

			let delay = Duration::from_millis(self.retry.delay_ms(retry));
			retry += 1;

			audit.gate(Gate::Retried(retry)).map_err(StoreError::Trace)?;
			self.clock.sleep(delay).await;
		}
	}

	/// One attempt of `work` for `purpose`.
	async fn attempt<'s, R, E: From<StoreError>>(
		&'s self,
		purpose: Purpose,
		work: &mut impl for<'t> FnMut(&'t mut Transaction<'s, C>) -> MaybeSendFuture<'t, Result<R, E>>,
	) -> Settled<R, E> {
		match self.open(purpose).await {
			Ok(mut txn) => {
				let answer = work(&mut txn).await;
				txn.settle(answer).await
			}
			Err(error) if error.retries() => Settled::Retry(error.into()),
			Err(error) => Settled::Done(Err(error.into())),
		}
	}

	/// A new transaction on the backend for `purpose`, past the step that
	/// the purpose needs.
	///
	/// # Errors
	///
	/// - [`StoreError::Driver`] -- the backend failed.
	async fn open(&self, purpose: Purpose) -> Result<Transaction<'_, C>, StoreError> {
		let txn = self.driver.begin().await?;
		let audit = self.trace.audit(purpose);
		Ok(Transaction::new(txn, Arc::clone(&self.clock), audit, &self.admissions))
	}

	/// The proof that the backend holds the reserved tables and the tables of
	/// `C` for the current schema, prepared once. A refusal undoes nothing,
	/// since the prepare depends on the schema alone.
	///
	/// # Errors
	///
	/// - [`StoreError::Layout`] -- the backend holds another layout or schema version.
	/// - [`StoreError::Driver`] -- the backend failed, or lost a race to prepare its tables.
	async fn prepared(&self) -> Result<Prepared, StoreError> {
		let prepare = || async {
			let tables: Vec<FrameType> = FrameType::RESERVED.into_iter().chain(C::TABLES.frame_types()).collect();
			self.driver.prepare(&Schema::CURRENT, &tables).await?.ready()
		};

		self.opening.prepared(prepare).await
	}

	/// The proof that the store claimed each table of `C` for its owner,
	/// once, in one transaction under the retry policy. A refusal rolls back
	/// every claim.
	///
	/// # Errors
	///
	/// - The errors of [`begin`](Self::begin).
	async fn claimed(&self) -> Result<Claimed, StoreError> {
		let prepared = self.prepared().await?;
		let claim = |prepared| self.repeat(Purpose::Claim(prepared), |txn| Box::pin(Self::stake(txn)));
		self.opening.claimed(prepared, claim).await
	}

	/// Stake each claim of `C` in `txn`.
	///
	/// # Errors
	///
	/// - The errors of [`Claim::stake`](crate::claim::Claim::stake).
	async fn stake(txn: &mut Transaction<'_, C>) -> Result<(), StoreError> {
		let mut claims = txn.claims();
		for claim in C::TABLES.claims() {
			claim.stake(&mut claims).await?;
		}

		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use std::io;

	use tightbeam::testing::SetupEnv;
	use tightbeam::urn::Urn;
	use tightbeam::{exactly, tb_assert_spec, tb_scenario, urn};

	use super::*;
	use crate::admission::NoAdmissions;
	use crate::driver::Prepared;
	use crate::events::RETRIED;
	use crate::memory::MemoryDriver;
	use crate::storable::Storable;
	use crate::test_support::{Colony, Leaf};

	/// Whether the first begin of a store refused the backend.
	const REFUSED: Urn<'static> = urn!("test", "event:store/refused-layout");

	tb_assert_spec! {
		pub LayoutSpec,
		V(1,0,0): {
			mode: Accept,
			assertions: [
				(REFUSED, exactly!(1), equals!(true)),
				(RETRIED, exactly!(0))
			]
		}
	}

	// A backend that holds the layout record of another schema refuses the
	// first begin of a store with `Layout`, and a reclaim too, and work on it
	// does not retry.
	tb_scenario! {
		name: a_backend_of_another_schema_refuses_the_first_begin,
		spec: LayoutSpec,
		environment Bare {
			exec: |SetupEnv { trace, .. }| async move {
				let driver = MemoryDriver::default();
				let prepared = driver.prepare(&Schema::FOREIGN, &[Leaf::FRAME_TYPE]).await.map_err(io::Error::other)?;
				let store: Store<Colony> = Store::new(driver, NoAdmissions).with_trace(trace.share());
				let begun = store.begin().await;
				let reclaimed = store.reclaim::<Leaf>().await;
				let retried = store.retry(|_| Box::pin(async { Ok::<_, StoreError>(()) })).await;

				let layout = |answer: &Result<_, StoreError>| matches!(answer, Err(StoreError::Layout(_)));
				let refused = matches!(begun, Err(StoreError::Layout(_))) && layout(&reclaimed) && layout(&retried);
				trace.event_with(REFUSED, &[], matches!(prepared, Prepared::Ready) && refused)?;
				Ok(())
			}
		}
	}
}
