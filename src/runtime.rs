//! Process-level admission shared by the listeners and maintenance jobs.
use tokio::sync::oneshot;

/// Run a long job on its own named thread. The blocking pool sizes query
/// concurrency; a repack, reconcile or mirror poll must not take its workers.
/// A panic or a failed thread start closes the channel.
pub fn dedicated<T: Send + 'static>(
    name: &str,
    job: impl FnOnce() -> T + Send + 'static,
) -> oneshot::Receiver<T> {
    let (done, result) = oneshot::channel();
    let runtime = tokio::runtime::Handle::try_current().ok();
    let started = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            // Same context as a blocking-pool worker for code that needs a handle.
            let _context = runtime.as_ref().map(|runtime| runtime.enter());
            let _ = done.send(job());
        });
    if let Err(error) = started {
        tracing::error!(%error, thread = name, "starting maintenance thread failed");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedicated_jobs_do_not_need_a_blocking_pool_worker() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            // The only pool worker is busy, as during a long query.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || held.recv());
            let name = dedicated("rirrd-test", || {
                // The runtime context is available as on a pool worker.
                tokio::runtime::Handle::current();
                std::thread::current().name().map(str::to_owned)
            });
            assert_eq!(name.await.unwrap().as_deref(), Some("rirrd-test"));
            assert!(dedicated("rirrd-test", || panic!("lost")).await.is_err());
            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
        });
    }
}
