//! A store of the types of one catalog on one backend: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#transactions).

use core::marker::PhantomData;
use core::time::Duration;
use std::sync::Arc;

use tightbeam::clock::{Clock, SystemClock};
use tightbeam::marker::MaybeSendFuture;
use tightbeam::transport::policy::{CoreRetryPolicy, DecorrelatedJitter, RestartExponentialBackoff};
use tokio::sync::OnceCell;

#[cfg(feature = "instrument")]
use tightbeam::trace::TraceCollector;

use crate::catalog::Catalog;
use crate::driver::Driver;
use crate::error::StoreError;
use crate::events::{Audit, Event};
use crate::frame_type::FrameType;
use crate::schema::Schema;
use crate::scope::Scope;
use crate::transaction::{Settled, Transaction};

/// The retries of the default policy of [`Store::retry`].
const RETRIES: usize = 3;

/// The delay before the first retry of the default policy, which doubles per
/// retry.
const FIRST_DELAY: Duration = Duration::from_millis(10);

/// The types of the catalog `C` on one backend.
///
/// The first [`begin`](Self::begin) prepares the tables of `C` on the
/// backend, once for each store. A failed or dropped prepare runs again at
/// the next `begin`.
///
/// # Examples
///
/// ```
/// use der::Sequence;
/// use tightbeam::Beamable;
/// use tightbeam_store::{Catalog, MemoryDriver, RowId, Storable, Store, StoreError};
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
/// let store: Store<Colony> = Store::from(MemoryDriver::default());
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
pub struct Store<C> {
	driver: Arc<dyn Driver>,
	clock: Arc<dyn Clock>,
	retry: Arc<dyn CoreRetryPolicy>,
	prepared: OnceCell<()>,
	audit: Audit,
	catalog: PhantomData<fn() -> C>,
}

impl<C: Catalog, D: Driver> From<D> for Store<C> {
	/// The store of `C` on `driver`, on the system clock, with 3 retries
	/// after 10 ms doubled per retry and jittered.
	fn from(driver: D) -> Self {
		let backoff = RestartExponentialBackoff::new(RETRIES, FIRST_DELAY, Some(Box::new(DecorrelatedJitter)));
		Self {
			driver: Arc::new(driver),
			clock: Arc::new(SystemClock),
			retry: Arc::new(backoff),
			prepared: OnceCell::new(),
			audit: Audit::default(),
			catalog: PhantomData,
		}
	}
}

impl<C: Catalog> Store<C> {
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
		self.audit = Audit::on(trace);
		self
	}

	/// A new transaction, which sees every commit before it.
	///
	/// # Errors
	///
	/// - [`StoreError::Layout`] -- the backend holds another layout or schema version.
	/// - [`StoreError::Driver`] -- the backend failed, or lost a race to prepare its tables.
	pub async fn begin(&self) -> Result<Transaction<'_, C>, StoreError> {
		self.prepared.get_or_try_init(|| self.prepare()).await?;
		let txn = self.driver.begin().await?;
		Ok(Transaction::new(txn, Arc::clone(&self.clock), self.audit.clone()))
	}

	/// The answer of `work` in a transaction that commits after an `Ok` and
	/// rolls back after an `Err`.
	///
	/// - The work runs again, in a new transaction, after an attempt that met
	///   [`StoreError::Conflict`] or an abort of the backend, in any call or at
	///   the commit, up to the retries of the policy.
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
	/// use tightbeam_store::{MemoryDriver, Store, StoreError};
	///
	/// # #[tokio::main(flavor = "current_thread")]
	/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
	/// let store: Arc<Store<Colony>> = Arc::new(Store::from(MemoryDriver::default()));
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
		mut work: impl for<'t> FnMut(&'t mut Transaction<'s, C>) -> MaybeSendFuture<'t, Result<R, E>>,
	) -> Result<R, E> {
		let mut retry = 0;
		loop {
			let error = match self.attempt(&mut work).await {
				Settled::Done(answer) => return answer,
				Settled::Retry(error) => error,
			};

			if retry >= self.retry.max_attempts() {
				return Err(error);
			}

			let delay = Duration::from_millis(self.retry.delay_ms(retry));
			retry += 1;

			self.audit.record(Event::Retried(retry)).map_err(StoreError::Trace)?;
			self.clock.sleep(delay).await;
		}
	}

	/// Where the rows of the backend are reachable from.
	pub fn scope(&self) -> Scope {
		self.driver.scope()
	}

	/// One attempt of `work`.
	async fn attempt<'s, R, E: From<StoreError>>(
		&'s self,
		work: &mut impl for<'t> FnMut(&'t mut Transaction<'s, C>) -> MaybeSendFuture<'t, Result<R, E>>,
	) -> Settled<R, E> {
		match self.begin().await {
			Ok(mut txn) => {
				let answer = work(&mut txn).await;
				txn.settle(answer).await
			}
			Err(error) if error.retries() => Settled::Retry(error.into()),
			Err(error) => Settled::Done(Err(error.into())),
		}
	}

	/// Prepare the tables of `C` for the current schema.
	///
	/// # Errors
	///
	/// - The errors of [`begin`](Self::begin).
	async fn prepare(&self) -> Result<(), StoreError> {
		let tables: Vec<FrameType> = C::TABLES.frame_types().collect();
		self.driver.prepare(&Schema::CURRENT, &tables).await?.ready()
	}
}

#[cfg(test)]
mod tests {
	use std::io;

	use tightbeam::testing::SetupEnv;
	use tightbeam::urn::Urn;
	use tightbeam::{exactly, tb_assert_spec, tb_scenario, urn};

	use super::*;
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
	// first begin of a store with `Layout`, and work on it does not retry.
	tb_scenario! {
		name: a_backend_of_another_schema_refuses_the_first_begin,
		spec: LayoutSpec,
		environment Bare {
			exec: |SetupEnv { trace, .. }| async move {
				let driver = MemoryDriver::default();
				let prepared = driver.prepare(&Schema::FOREIGN, &[Leaf::FRAME_TYPE]).await.map_err(io::Error::other)?;
				let store: Store<Colony> = Store::from(driver).with_trace(trace.share());
				let begun = store.begin().await;
				let retried = store.retry(|_| Box::pin(async { Ok::<_, StoreError>(()) })).await;

				let refused = matches!(begun, Err(StoreError::Layout(_))) && matches!(retried, Err(StoreError::Layout(_)));
				trace.event_with(REFUSED, &[], matches!(prepared, Prepared::Ready) && refused)?;
				Ok(())
			}
		}
	}
}
