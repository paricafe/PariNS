//! One checker belongs to the management process, not to DNS generations.
use super::Shared;
use std::{sync::Arc, time::Duration};

pub(super) async fn run(shared: Arc<Shared>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let updates = shared.observation.updates.clone();
    loop {
        if *stop.borrow() {
            return;
        }
        if let Some(saved) = &shared.observation.snapshot().saved
            && !*stop.borrow()
            && updates.due(saved.updates.auto_check)
        {
            updates.perform_check(saved.revision, &saved.updates).await;
        }
        tokio::select! {
            _ = stop.changed() => {},
            _ = updates.notify.notified() => {},
            _ = tokio::time::sleep(Duration::from_secs(1)) => {},
        }
    }
}
