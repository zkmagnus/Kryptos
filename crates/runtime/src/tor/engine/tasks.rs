//! Task ownership for the direct engine, using Arti's public runtime adapter.
//!
//! Scheduler cancellation only clears a pending timer. Every detached task
//! spawned through Arti's runtime also needs an engine-owned abort handle, so
//! manager references retained by housekeeping tasks cannot outlive shutdown.

use std::future::Future;
use std::sync::{Arc, Mutex};

use futures_util::task::{FutureObj, Spawn, SpawnError};
use tokio::task::AbortHandle;
use tor_rtcompat::{Blocking, CompoundRuntime, JoinSetProvider, PreferredRuntime};

pub(super) type Runtime = CompoundRuntime<
    TaskSpawner,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
    PreferredRuntime,
>;

/// Shared by runtime clones, independently of the engine's owning handle.
#[derive(Clone)]
pub(super) struct TaskSpawner {
    delegate: PreferredRuntime,
    executor: tokio::runtime::Handle,
    tasks: Arc<Mutex<Option<Vec<AbortHandle>>>>,
}

/// The sole owner of permission to keep the engine's detached tasks alive.
pub(super) struct TaskOwner {
    tasks: Arc<Mutex<Option<Vec<AbortHandle>>>>,
}

impl TaskOwner {
    pub(super) fn new() -> std::io::Result<(Self, Runtime)> {
        let delegate = PreferredRuntime::current()?;
        let executor = tokio::runtime::Handle::try_current().map_err(std::io::Error::other)?;
        let tasks = Arc::new(Mutex::new(Some(Vec::new())));
        let spawner = TaskSpawner {
            delegate: delegate.clone(),
            executor,
            tasks: Arc::clone(&tasks),
        };
        let runtime = CompoundRuntime::new(
            spawner,
            delegate.clone(),
            delegate.clone(),
            delegate.clone(),
            delegate.clone(),
            delegate.clone(),
            delegate,
        );
        Ok((Self { tasks }, runtime))
    }

    /// Reject further spawns and request cancellation of every existing task.
    /// Futures release their resources when Tokio next polls the cancellation.
    pub(super) fn shutdown(&self) {
        let mut guard = self
            .tasks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tasks) = guard.take() {
            for task in tasks {
                task.abort();
            }
        }
    }
}

impl Drop for TaskOwner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl Spawn for TaskSpawner {
    fn spawn_obj(&self, future: FutureObj<'static, ()>) -> Result<(), SpawnError> {
        let mut guard = self.tasks.lock().map_err(|_| SpawnError::shutdown())?;
        let tasks = guard.as_mut().ok_or_else(SpawnError::shutdown)?;
        // Completed tasks must not accumulate for the lifetime of the node.
        tasks.retain(|task| !task.is_finished());
        // Keep the registry locked until the handle is recorded: shutdown must
        // neither miss a concurrent spawn nor permit a spawn after it closes.
        tasks.push(self.executor.spawn(future).abort_handle());
        Ok(())
    }

    fn status(&self) -> Result<(), SpawnError> {
        let guard = self.tasks.lock().map_err(|_| SpawnError::shutdown())?;
        guard.as_ref().map(|_| ()).ok_or_else(SpawnError::shutdown)
    }
}

impl Blocking for TaskSpawner {
    type ThreadHandle<T: Send + 'static> = <PreferredRuntime as Blocking>::ThreadHandle<T>;

    fn spawn_blocking<F, T>(&self, f: F) -> Self::ThreadHandle<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.delegate.spawn_blocking(f)
    }

    fn reenter_block_on<F>(&self, future: F) -> F::Output
    where
        F: Future,
        F::Output: Send + 'static,
    {
        self.delegate.reenter_block_on(future)
    }

    fn blocking_io<F, T>(&self, f: F) -> impl Future<Output = T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.delegate.blocking_io(f)
    }
}

impl JoinSetProvider for TaskSpawner {
    type JoinSet<T: Send + Sync + 'static> = <PreferredRuntime as JoinSetProvider>::JoinSet<T>;

    fn new_join_set<T>(&self) -> Self::JoinSet<T>
    where
        T: Send + Sync + 'static,
    {
        self.delegate.new_join_set()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::time::Duration;
    use tor_rtcompat::SpawnExt;

    #[tokio::test]
    async fn shutdown_cancels_pending_tasks_and_rejects_surviving_runtime_clones() {
        let (owner, runtime) = TaskOwner::new().unwrap();
        let retained_resource = Arc::new(());
        let resource = Arc::downgrade(&retained_resource);
        let (started, running) = tokio::sync::oneshot::channel();
        runtime
            .spawn(async move {
                let _ = started.send(());
                std::future::pending::<()>().await;
                drop(retained_resource);
            })
            .unwrap();
        running.await.unwrap();
        drop(owner);
        assert!(runtime.spawn(async {}).is_err());
        tokio::time::timeout(Duration::from_secs(2), async {
            while resource.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("engine task resources must be dropped after shutdown");
    }

    #[tokio::test]
    async fn startup_failure_cancels_tasks_even_before_their_first_poll() {
        let resource = Arc::new(());
        let probe = Arc::downgrade(&resource);
        let (owner, runtime) = TaskOwner::new().unwrap();
        runtime
            .spawn(async move {
                std::future::pending::<()>().await;
                drop(resource);
            })
            .unwrap();
        // Mimics an early return while constructing a later manager.
        drop(owner);
        drop(runtime);
        tokio::time::timeout(Duration::from_secs(2), async {
            while probe.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a failed constructor must not leak an earlier task");
    }
}
