//! Background reaper for copies whose time is up and idle screen sessions.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::{JoinHandle, JoinSet};

use crate::leases::{Claim, Leases};
use crate::local_screen::LocalScreenPool;
use crate::providers::guesthouse::GuesthouseProvider;
use crate::providers::guesthouse_copy::Gone;
use crate::transport::TransportPool;

/// How many copies are removed at once. The rest have their turn in the next pass.
const AT_ONCE: usize = 8;

pub(crate) fn spawn_reaper(
    guesthouse: GuesthouseProvider,
    local_pool: Arc<LocalScreenPool>,
    pool: Arc<TransportPool>,
    leases: Arc<Leases>,
    interval: Duration,
) -> Option<JoinHandle<()>> {
    tokio::runtime::Handle::try_current().ok().map(|_| {
        tokio::spawn(async move {
            let mut passes = JoinSet::new();
            loop {
                tokio::time::sleep(interval).await;
                local_pool.reap_idle().await;
                pool.reap_idle().await;
                // One that hangs on a copy has that locked, and the next leaves it alone.
                while passes.try_join_next().is_some() {}
                let (guesthouse, leases) = (guesthouse.clone(), leases.clone());
                let (local_pool, pool) = (local_pool.clone(), pool.clone());
                passes.spawn(async move {
                    reap_once(&guesthouse, &local_pool, &pool, &leases).await;
                });
            }
        })
    })
}

/// Removes each copy whose time is up, those of processes that have ended among them. Each is
/// forgotten only once it is gone, or Guesthouse has said that its lease has ended. They are removed
/// beside each other, so that none has to wait for one that can't be.
pub(crate) async fn reap_once(
    guesthouse: &GuesthouseProvider,
    local_pool: &Arc<LocalScreenPool>,
    pool: &Arc<TransportPool>,
    leases: &Arc<Leases>,
) {
    let mut removals = JoinSet::new();
    for claim in leases
        .paths()
        .iter()
        .filter_map(|path| leases.claim(path))
        .take(AT_ONCE)
    {
        let (guesthouse, leases) = (guesthouse.clone(), leases.clone());
        let (local_pool, pool) = (local_pool.clone(), pool.clone());
        removals.spawn(async move {
            // The id can be another machine's, which somebody is looking at.
            if let Some(id) = &claim.lease.id
                && guesthouse.has_lease(id, &claim.lease.token).await
            {
                local_pool.evict(id).await;
                pool.evict(id).await;
            }
            remove(&guesthouse, &leases, claim).await;
        });
    }
    while removals.join_next().await.is_some() {}
}

async fn remove(guesthouse: &GuesthouseProvider, leases: &Leases, claim: Claim) {
    match guesthouse.remove_copy(&claim.lease).await {
        Ok(Gone::Yes) => leases.done(claim),
        Ok(Gone::NeverSeen) if claim.lease.is_given_up() => leases.done(claim),
        Ok(Gone::Elsewhere) if claim.lease.never_tells() => leases.done(claim),
        Ok(Gone::NeverSeen | Gone::Elsewhere) => leases.put_off(&claim),
        Err(why) => {
            let name = &claim.lease.name;
            tracing::warn!("the copy '{name}' is not removed yet: {why}");
            leases.put_off(&claim);
        }
    }
}
