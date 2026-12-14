#![doc = include_str!("../README.md")]

// Each Rust sample of docs/store.md compiles as a doctest of this crate.
#[cfg(doctest)]
#[doc = include_str!("../../../docs/store.md")]
mod docs_store {}

mod admission;
mod catalog;
mod claim;
mod driver;
mod error;
#[cfg(feature = "instrument")]
pub mod events;
#[cfg(not(feature = "instrument"))]
mod events;
mod frame_type;
mod guarded;
mod indexed;
mod kv;
mod memory;
mod opening;
mod owner;
mod record;
mod repository;
mod row_id;
mod row_key;
mod schema;
mod scope;
mod selection;
mod storable;
mod store;
mod transaction;
mod urn_spec;

#[cfg(test)]
mod test_support;
#[cfg(feature = "testing")]
pub mod testing;

pub use admission::{Admission, NoAdmissions, Refusal};
pub use catalog::{Catalog, Holds, Tables};
pub use claim::Claim;
pub use driver::{
	CommitOutcome, ConfirmOutcome, Driver, DriverError, DriverFuture, DriverTxn, InsertOutcome, Prepared,
	RemoveOutcome, Revision, Row, RowTxnFuture, SwapOutcome,
};
pub use error::{ConflictKey, StoreError};
pub use frame_type::FrameType;
pub use guarded::Guarded;
pub use indexed::Indexed;
pub use kv::{Entry, Key, KeyRange, KvValue, OrderedKv, OrderedKvTxn, Partition, Stored, TxnFuture};
pub use memory::{MemoryDriver, MemoryKv};
pub use owner::Owner;
pub use record::{IntoRecord, Record};
pub use repository::Repository;
pub use row_id::RowId;
pub use row_key::RowKey;
pub use schema::{Cardinality, Field, FieldKind, FieldValue, Projection, Protection, RecipientKey, Role, Schema};
pub use scope::Scope;
pub use selection::Direction;
pub use storable::Storable;
pub use store::Store;
pub use tightbeam_store_derive::{Catalog, Storable};
pub use transaction::Transaction;

#[doc(inline)]
pub use tightbeam::marker::{MaybeSend, MaybeSendFuture, MaybeSync};
