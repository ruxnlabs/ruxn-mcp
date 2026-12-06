//! Background TTL reaper for temporary throwaway VMs and idle screen sessions.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ruxn_api::PowerAction;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::local_screen::LocalScreenPool;
use crate::providers::guesthouse::GuesthouseProvider;
use crate::transport::TransportPool;

pub(crate) fn spawn_reaper(
    guesthouse: GuesthouseProvider,
    local_pool: Arc<LocalScreenPool>,
    pool: Arc<TransportPool>,
    deadlines: Arc<Mutex<HashMap<String, Instant>>>,
    interval: Duration,
) -> Option<JoinHandle<()>> {
    tokio::runtime::Handle::try_current().ok().map(|_| {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                local_pool.reap_idle().await;
                pool.reap_idle().await;
                reap_once(&guesthouse, &local_pool, &pool, &deadlines).await;
            }
        })
    })
}

pub(crate) async fn reap_once(
    guesthouse: &GuesthouseProvider,
    local_pool: &LocalScreenPool,
    pool: &TransportPool,
    deadlines: &Mutex<HashMap<String, Instant>>,
) {
    let now = Instant::now();
    let expired: Vec<String> = {
        let guard = deadlines.lock().await;
        guard
            .iter()
            .filter(|(_, dl)| **dl <= now)
            .map(|(id, _)| id.clone())
            .collect()
    };
    for id in expired {
        local_pool.evict(&id).await;
        pool.evict(&id).await;
        let _ = guesthouse.power(&id, PowerAction::Off).await;
        let _ = guesthouse.delete_target(&id).await;
        deadlines.lock().await.remove(&id);
    }
}
