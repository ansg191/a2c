//! The migrations that create and update the store's tables, one history per
//! database. `generate-migrations.sh` writes them.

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
    ALL.iter()
        .find(|(driver, _)| *driver == capability.driver_name)
        .map(|(_, set)| set)
}

static ALL: &[(&str, MigrationSet)] = &[
    ("SQLite", toasty::embed_migrations!("migrations/sqlite")),
    ("Turso", toasty::embed_migrations!("migrations/turso")),
    (
        "PostgreSQL",
        toasty::embed_migrations!("migrations/postgresql"),
    ),
    ("MySQL", toasty::embed_migrations!("migrations/mysql")),
    ("MariaDB", toasty::embed_migrations!("migrations/mariadb")),
];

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
