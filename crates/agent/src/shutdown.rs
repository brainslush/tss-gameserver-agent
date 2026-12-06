//! A one-way shutdown signal: one trigger, any number of waiters.

use tokio::sync::watch;

/// Sets the signal. Dropping it without triggering leaves the signal unset for good.
#[derive(Debug)]
pub struct ShutdownTrigger(watch::Sender<bool>);

impl ShutdownTrigger {
    /// Sets the signal; later calls do nothing.
    pub fn trigger(&self) {
        self.0.send_replace(true);
    }
}

/// Waits for the signal. Clones wait for the same trigger.
#[derive(Clone, Debug)]
pub struct Shutdown(watch::Receiver<bool>);

impl Shutdown {
    /// A trigger and its signal, not yet set.
    #[must_use]
    pub fn new() -> (ShutdownTrigger, Self) {
        let (tx, rx) = watch::channel(false);
        (ShutdownTrigger(tx), Self(rx))
    }

    /// Returns once the signal is set, at once if it already is. Never returns if the
    /// trigger was dropped unset.
    pub async fn wait(&mut self) {
        if self.0.wait_for(|set| *set).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether the signal is set.
    #[must_use]
    pub fn is_set(&self) -> bool {
        *self.0.borrow()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn wait_returns_after_trigger_and_at_once_after() {
        let (trigger, mut shutdown) = Shutdown::new();
        let mut other = shutdown.clone();
        assert!(!shutdown.is_set());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), shutdown.wait())
                .await
                .is_err()
        );
        trigger.trigger();
        trigger.trigger();
        assert!(shutdown.is_set());
        tokio::time::timeout(Duration::from_secs(1), shutdown.wait())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), other.wait())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), shutdown.wait())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_trigger_never_fires() {
        let (trigger, mut shutdown) = Shutdown::new();
        drop(trigger);
        assert!(
            tokio::time::timeout(Duration::from_secs(60), shutdown.wait())
                .await
                .is_err()
        );
        assert!(!shutdown.is_set());
    }
}
