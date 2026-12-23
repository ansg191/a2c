//! Puts the configured parts together and serves them.

mod ca;
mod error;
mod redacted;
mod validator;

use std::{io, pin::Pin, sync::Arc, time::Duration};

use a2c_api::CaHandler;
use a2c_challenge::CombinedValidator;
use a2c_service::{HousekeepingReport, Service};
use a2c_store_toasty::ToastyStore;
use axum::Router;
use tokio::{net::TcpListener, time::MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use tracing::info;

pub use self::{error::StartError, redacted::Redacted};
use crate::{
    config::{CaConfig, ServerConfig},
    housekeeping,
};

/// One housekeeping run of the service, whatever its CA.
type Housekeep = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<HousekeepingReport, a2c_service::Error>> + Send>>
        + Send
        + Sync,
>;

/// A server ready to serve: its database is migrated, and its CA and
/// validators are set up.
///
/// The CA's type is chosen at run time by `[ca] type`, so the service is
/// kept only as its routes and its housekeeping, which do not name it.
pub struct Server {
    router: Router,
    housekeep: Housekeep,
    housekeeping_interval: Duration,
    migrations_applied: usize,
}

impl Server {
    /// Connects to the database and brings its schema up to date, loads the
    /// CA and sets up the validators. Binds nothing.
    pub async fn start(config: &ServerConfig) -> Result<Self, StartError> {
        let base_path = config.base_path()?;
        let store = ToastyStore::connect(&config.database.url)
            .await
            .map_err(|error| StartError::Connect(Redacted::new(error, &config.database.url)))?;
        let applied = store
            .migrate()
            .await
            .map_err(|error| StartError::Migrate(Redacted::new(error, &config.database.url)))?;
        info!(applied, "database schema up to date");

        let validator = validator::build(&config.challenges).map_err(StartError::Validator)?;
        let service_config = config.service_config();
        let (router, housekeep) = match &config.ca {
            CaConfig::Local(local) => {
                let ca = ca::local(local).await?;
                let service = Arc::new(Service::new(store, ca, validator, service_config));
                (router(&service), housekeep(service))
            }
            CaConfig::Msicpr(msicpr) => {
                let ca = ca::msicpr(msicpr).await?;
                let service = Arc::new(Service::new(store, ca, validator, service_config));
                (router(&service), housekeep(service))
            }
        };
        let router = if base_path.is_empty() {
            router
        } else {
            Router::new().nest(&base_path, router)
        };
        Ok(Self {
            router,
            housekeep,
            housekeeping_interval: config.housekeeping_interval,
            migrations_applied: applied,
        })
    }

    /// How many migrations [`start`](Self::start) applied: none if the
    /// schema was already up to date.
    pub fn migrations_applied(&self) -> usize {
        self.migrations_applied
    }

    /// The ACME API, under the path of `service.base_url`.
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    /// Serves the API on `listener` and runs housekeeping on its schedule,
    /// until `shutdown` is cancelled. Requests in progress are finished
    /// first.
    ///
    /// Challenge validations still running are not waited for: their
    /// challenges stay `processing` until the authorization expires.
    pub async fn serve(self, listener: TcpListener, shutdown: CancellationToken) -> io::Result<()> {
        let mut interval = tokio::time::interval(self.housekeeping_interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let housekeeping = tokio::spawn(housekeeping::run(
            interval,
            shutdown.clone(),
            self.housekeep,
        ));

        let served = axum::serve(listener, self.router)
            .with_graceful_shutdown(shutdown.clone().cancelled_owned())
            .await;
        // Also when serving failed: housekeeping stops with the server.
        shutdown.cancel();
        if let Err(error) = housekeeping.await
            && error.is_panic()
        {
            std::panic::resume_unwind(error.into_panic());
        }
        served
    }
}

/// The service with the CA `C`, as [`Server::start`] puts it together.
type AcmeService<C> = Service<ToastyStore, C, CombinedValidator>;

/// The routes of `service`.
fn router<C>(service: &Arc<AcmeService<C>>) -> Router
where
    C: CaHandler + 'static,
{
    a2c_axum::router(Arc::clone(service))
}

/// The housekeeping of `service`, without its CA type.
fn housekeep<C>(service: Arc<AcmeService<C>>) -> Housekeep
where
    C: CaHandler + 'static,
{
    Box::new(move || {
        let service = Arc::clone(&service);
        Box::pin(async move { service.housekeeping().await })
    })
}
