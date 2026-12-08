//! A [`Store`](a2c_api::Store) on top of the [Toasty] ORM.
//!
//! Toasty talks to several databases through one API. Each of them is behind
//! a cargo feature of this crate, and the scheme of the connection URL picks
//! the one to use:
//!
//! | Feature | URL |
//! |---|---|
//! | `sqlite` (default) | `sqlite:<path>`, `sqlite::memory:` |
//! | `postgresql` | `postgresql://…`, `postgres://…` |
//! | `mysql` | `mysql://…` |
//! | `mariadb` | `mariadb://…` |
//! | `turso` | `turso:<path>`, `turso::memory:` |
//!
//! ```no_run
//! # async fn example() -> toasty::Result<()> {
//! use a2c_store_toasty::ToastyStore;
//!
//! let store = ToastyStore::connect("sqlite:./acme.db").await?;
//! store.migrate().await?;
//! # Ok(())
//! # }
//! ```
//!
//! Toasty runs on [Tokio], so unlike the `Store` trait this implementation
//! needs a Tokio runtime.
//!
//! # Schema
//!
//! [`migrate`](ToastyStore::migrate) creates the store's tables, and on a
//! database made by an earlier version of this crate, brings them up to date.
//! The migrations ship with the crate, one history for each database, and
//! Toasty records the ones it applied in the table `__toasty_migrations`.
//! They create tables without a prefix, so they are of no use to a [`Db`]
//! built with a table name prefix: for one,
//! [`push_schema`](ToastyStore::push_schema) creates the tables, and keeping
//! them up to date is left to you.
//!
//! # JSON columns
//!
//! What the store never looks into, such as an account's key, is kept as
//! JSON. The column holding it is of the database's `json` type if every
//! enabled database has one, which SQLite and Turso do not: with the `sqlite`
//! or `turso` feature enabled it is plain text, on every database.
//!
//! The two layouts do not read each other's tables, so settle on the features
//! before creating a database. For `json` columns that means turning the
//! default features off.
//!
//! [Toasty]: https://github.com/tokio-rs/toasty
//! [Tokio]: https://tokio.rs

#[macro_use]
mod macros;
mod migrations;
mod row;
mod store;

pub use toasty;
use toasty::{Db, ModelSet};

/// A [`Store`](a2c_api::Store) that keeps the server's state in a database
/// reached through Toasty.
///
/// Cloning is cheap: clones share one connection pool.
#[derive(Clone)]
pub struct ToastyStore {
    db: Db,
}

impl ToastyStore {
    /// Connects to the database at `url` with Toasty's default settings.
    ///
    /// The feature of the URL's scheme has to be enabled. To set anything
    /// else, such as the pool size or a table name prefix, build the [`Db`]
    /// yourself and pass it to [`new`](Self::new).
    pub async fn connect(url: impl AsRef<str>) -> toasty::Result<Self> {
        let db = Db::builder()
            .models(Self::models())
            .connect(url.as_ref())
            .await?;
        Ok(Self::new(db))
    }

    /// Wraps a database handle, which must have been built with
    /// [`models`](Self::models).
    ///
    /// ```no_run
    /// # async fn example() -> toasty::Result<()> {
    /// use a2c_store_toasty::{ToastyStore, toasty::Db};
    ///
    /// let db = Db::builder()
    ///     .models(ToastyStore::models())
    ///     .table_name_prefix("acme_")
    ///     .max_pool_size(8)
    ///     .connect("postgresql://acme@localhost/acme")
    ///     .await?;
    /// let store = ToastyStore::new(db);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// The models of the store's tables, for [`toasty::Builder::models`].
    ///
    /// [`toasty::Builder::models`]: toasty::db::Builder::models
    #[must_use]
    pub fn models() -> ModelSet {
        toasty::models!(
            row::NonceRow,
            row::AccountRow,
            row::OrderRow,
            row::AuthorizationRow,
            row::ChallengeRow,
            row::CertificateRow,
        )
    }

    /// Brings the database's tables up to date with this version of the
    /// crate, creating them if there are none, and returns how many
    /// migrations it applied.
    ///
    /// Each migration runs in a transaction. Should one fail, the ones
    /// before it stay applied and the ones after it are not attempted.
    ///
    /// # Errors
    ///
    /// Besides the database's own errors, it fails without changing anything
    /// if the [`Db`] has a table name prefix, or is of a database the crate
    /// has no migrations for. The tables must not have been created by
    /// [`push_schema`](Self::push_schema): the first migration creates them
    /// and would find them there.
    pub async fn migrate(&self) -> toasty::Result<usize> {
        let unprefixed = self
            .db
            .schema()
            .db
            .tables
            .iter()
            .all(|table| migrations::TABLES.contains(&table.name.as_str()));
        if !unprefixed {
            return Err(toasty::Error::unsupported_feature(
                "the store's migrations do not apply to tables with a name prefix",
            ));
        }
        let capability = self.db.capability();
        let Some(set) = migrations::for_database(capability) else {
            return Err(toasty::Error::unsupported_feature(format!(
                "the store has no migrations for {}",
                capability.driver_name
            )));
        };
        Ok(set.apply(&self.db).await?.applied())
    }

    /// Creates the store's tables and indexes, as they are in this version
    /// of the crate.
    ///
    /// This is for a database that has none of them yet: it fails if a table
    /// already exists. Unlike [`migrate`](Self::migrate), it honors a table
    /// name prefix, but it records nothing that later migrations could build
    /// on: tables it creates are never migrated.
    pub async fn push_schema(&self) -> toasty::Result<()> {
        self.db.push_schema().await
    }

    /// The underlying database handle.
    #[must_use]
    pub fn db(&self) -> &Db {
        &self.db
    }
}

impl std::fmt::Debug for ToastyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToastyStore").finish_non_exhaustive()
    }
}
