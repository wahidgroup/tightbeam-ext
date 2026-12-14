//! The steps that open a store, each once: [docs/store.md](https://github.com/wahidgroup/tightbeam-ext/blob/master/docs/store.md#claims).

use core::future::Future;

use tokio::sync::OnceCell;

use crate::error::StoreError;

/// The steps that open a store: prepare the tables of the backend, then
/// claim the tables of the catalog. Each step runs once, and a step that
/// fails or that its caller drops runs again at the next call.
#[derive(Debug, Default)]
pub(crate) struct Opening {
	prepared: OnceCell<Prepared>,
	claimed: OnceCell<Claimed>,
}

/// The proof that a store prepared the tables of its backend.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Prepared(());

/// The proof that a store claimed each table of its catalog.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Claimed(());

/// What a transaction of a store is for, past the step it needs. It decides
/// the events that the transaction records.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Purpose {
	/// Work of the application, which records each event.
	Work(Claimed),
	/// The claims of the first `begin`, which record each claim alone.
	Claim(Prepared),
	/// The move of the claim of one table, which records the move alone.
	Reclaim(Prepared),
}

impl Opening {
	/// The proof that `prepare` ran and answered `Ok`, once.
	///
	/// # Errors
	///
	/// - The error of `prepare`, which runs again at the next call.
	pub(crate) async fn prepared<F>(&self, prepare: impl FnOnce() -> F) -> Result<Prepared, StoreError>
	where
		F: Future<Output = Result<(), StoreError>>,
	{
		let prepared = self
			.prepared
			.get_or_try_init(|| async { prepare().await.map(|()| Prepared(())) });
		prepared.await.copied()
	}

	/// The proof that `claim` ran past `prepared` and answered `Ok`, once.
	///
	/// # Errors
	///
	/// - The error of `claim`, which runs again at the next call.
	pub(crate) async fn claimed<F>(
		&self,
		prepared: Prepared,
		claim: impl FnOnce(Prepared) -> F,
	) -> Result<Claimed, StoreError>
	where
		F: Future<Output = Result<(), StoreError>>,
	{
		let claimed = self
			.claimed
			.get_or_try_init(|| async { claim(prepared).await.map(|()| Claimed(())) });
		claimed.await.copied()
	}
}
