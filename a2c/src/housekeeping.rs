//! Runs [`Service::housekeeping`](a2c_service::Service::housekeeping) on a
//! schedule.

use std::future::Future;

use a2c_service::HousekeepingReport;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// The message logged after each successful run.
pub const DONE: &str = "housekeeping done";

/// When the next run is due.
pub trait Ticker: Send {
    /// Completes when the next run is due.
    fn tick(&mut self) -> impl Future<Output = ()> + Send;
}

impl Ticker for tokio::time::Interval {
    async fn tick(&mut self) {
        // The inherent method, not this one.
        tokio::time::Interval::tick(self).await;
    }
}

/// Calls `housekeep` each time `ticker` ticks, until `shutdown` is
/// cancelled.
///
/// A run that has started is finished before shutting down, so no store
/// call is abandoned part way. A failed run is logged and does not stop the
/// schedule.
pub async fn run<T, F, Fut>(mut ticker: T, shutdown: CancellationToken, housekeep: F)
where
    T: Ticker,
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = Result<HousekeepingReport, a2c_service::Error>> + Send,
{
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            () = ticker.tick() => {}
        }
        debug!("housekeeping run starting");
        match housekeep().await {
            Ok(report) => {
                for failure in &report.ca_failures {
                    warn!(error = %failure, "housekeeping failed to ask the CA about an order");
                }
                info!(
                    nonces_deleted = report.nonces_deleted,
                    authorizations_expired = report.authorizations_expired,
                    orders_expired = report.orders_expired,
                    certificates_issued = report.certificates_issued,
                    issuances_rejected = report.issuances_rejected,
                    ca_failures = report.ca_failures.len(),
                    "{DONE}"
                );
            }
            Err(error) => {
                let source = error.source.as_ref().map(ToString::to_string);
                error!(%error, source, "housekeeping failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use a2c_proto::{ErrorType, Problem};
    use tokio::sync::{Notify, mpsc};

    use super::*;

    /// One message, one tick. A closed channel never ticks again.
    impl Ticker for mpsc::Receiver<()> {
        async fn tick(&mut self) {
            if self.recv().await.is_none() {
                std::future::pending::<()>().await;
            }
        }
    }

    const DEADLINE: Duration = Duration::from_secs(5);

    fn counting(
        runs: &Arc<AtomicUsize>,
    ) -> impl Fn() -> std::future::Ready<Result<HousekeepingReport, a2c_service::Error>> + Send + 'static
    {
        let runs = Arc::clone(runs);
        move || {
            runs.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(HousekeepingReport::default()))
        }
    }

    async fn wait_for(runs: &AtomicUsize, count: usize) {
        tokio::time::timeout(DEADLINE, async {
            while runs.load(Ordering::SeqCst) < count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the runs should happen");
    }

    #[tokio::test]
    async fn runs_once_per_tick() {
        let (ticks, ticker) = mpsc::channel(8);
        let runs = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run(ticker, shutdown.clone(), counting(&runs)));
        for _ in 0..3 {
            ticks.send(()).await.unwrap();
        }
        wait_for(&runs, 3).await;
        // No tick, no run.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(runs.load(Ordering::SeqCst), 3);

        shutdown.cancel();
        tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stops_while_waiting() {
        let (_ticks, ticker) = mpsc::channel(1);
        let runs = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run(ticker, shutdown.clone(), counting(&runs)));
        shutdown.cancel();
        tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn finishes_a_run_before_stopping() {
        let (ticks, ticker) = mpsc::channel(1);
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let housekeep = {
            let (started, release, finished) = (
                Arc::clone(&started),
                Arc::clone(&release),
                Arc::clone(&finished),
            );
            move || {
                let (started, release, finished) = (
                    Arc::clone(&started),
                    Arc::clone(&release),
                    Arc::clone(&finished),
                );
                async move {
                    started.notify_one();
                    release.notified().await;
                    finished.fetch_add(1, Ordering::SeqCst);
                    Ok(HousekeepingReport::default())
                }
            }
        };
        let task = tokio::spawn(run(ticker, shutdown.clone(), housekeep));
        ticks.send(()).await.unwrap();
        tokio::time::timeout(DEADLINE, started.notified())
            .await
            .unwrap();

        shutdown.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!task.is_finished(), "the run in progress should be awaited");
        release.notify_one();
        tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
        assert_eq!(finished.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn keeps_going_after_a_failure() {
        let (ticks, ticker) = mpsc::channel(8);
        let runs = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let housekeep = {
            let runs = Arc::clone(&runs);
            move || {
                let run = runs.fetch_add(1, Ordering::SeqCst);
                std::future::ready(if run == 0 {
                    Err(Problem::new(ErrorType::ServerInternal, "the store is down").into())
                } else {
                    Ok(HousekeepingReport::default())
                })
            }
        };
        let task = tokio::spawn(run(ticker, shutdown.clone(), housekeep));
        ticks.send(()).await.unwrap();
        ticks.send(()).await.unwrap();
        wait_for(&runs, 2).await;
        shutdown.cancel();
        tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_first_interval_tick_is_immediate() {
        let mut interval = tokio::time::interval(Duration::from_hours(1));
        tokio::time::timeout(Duration::from_secs(1), Ticker::tick(&mut interval))
            .await
            .expect("the first tick should not wait for the period");
    }
}
