//! The migrations that create and update the store's tables, one history per
//! database. `generate-migrations.sh` writes them.
//!
//! The SQL depends on the layout of the JSON columns as well (see the crate
//! documentation), so there is a set of histories for each layout, and the
//! enabled features pick one.

use toasty::{db::Capability, migration::MigrationSet};

/// The tables the migrations create, by their unprefixed names.
pub const TABLES: &[&str] = &[
    "accounts",
    "authorizations",
    "certificates",
    "challenges",
    "nonces",
    "orders",
];

/// The migrations for the database `capability` describes, if there are any.
pub fn for_database(capability: &Capability) -> Option<&'static MigrationSet> {
    sets::ALL
        .iter()
        .find(|(driver, _)| *driver == capability.driver_name)
        .map(|(_, set)| set)
}

#[cfg(any(feature = "sqlite", feature = "turso"))]
mod sets {
    use toasty::migration::MigrationSet;

    pub static ALL: &[(&str, MigrationSet)] = &[
        (
            "SQLite",
            toasty::embed_migrations!("migrations/text/sqlite"),
        ),
        ("Turso", toasty::embed_migrations!("migrations/text/turso")),
        (
            "PostgreSQL",
            toasty::embed_migrations!("migrations/text/postgresql"),
        ),
        ("MySQL", toasty::embed_migrations!("migrations/text/mysql")),
        (
            "MariaDB",
            toasty::embed_migrations!("migrations/text/mariadb"),
        ),
    ];
}

#[cfg(not(any(feature = "sqlite", feature = "turso")))]
mod sets {
    use toasty::migration::MigrationSet;

    pub static ALL: &[(&str, MigrationSet)] = &[
        (
            "PostgreSQL",
            toasty::embed_migrations!("migrations/json/postgresql"),
        ),
        ("MySQL", toasty::embed_migrations!("migrations/json/mysql")),
        (
            "MariaDB",
            toasty::embed_migrations!("migrations/json/mariadb"),
        ),
    ];
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    /// `TABLES` names the tables of the models.
    #[tokio::test]
    async fn tables_are_the_models() {
        let store = crate::ToastyStore::connect("sqlite::memory:")
            .await
            .unwrap();
        let mut tables: Vec<_> = store
            .db()
            .schema()
            .db
            .tables
            .iter()
            .map(|table| table.name.as_str())
            .collect();
        tables.sort_unstable();
        assert_eq!(tables, TABLES);
    }
}
