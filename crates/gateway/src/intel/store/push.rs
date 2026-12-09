//! The queue of the gateway's own bans waiting to be pushed to CrowdSec.

use super::{IntelStore, MAX_PUSH_QUEUE, PushedBan};

impl IntelStore {
    /// Whether a CrowdSec push task takes the gateway's bans (`[crowdsec] push`).
    pub fn set_push(&self, on: bool) {
        self.push_enabled
            .store(on, std::sync::atomic::Ordering::Relaxed);
        if !on {
            self.lock_push().clear();
        }
    }

    fn lock_push(&self) -> std::sync::MutexGuard<'_, std::collections::VecDeque<PushedBan>> {
        self.push_queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues a ban of the gateway's own for the push (when one runs).
    pub fn queue_push(&self, ban: PushedBan) {
        if !self.push_enabled.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let mut q = self.lock_push();
        if q.len() >= MAX_PUSH_QUEUE {
            q.pop_front();
        }
        q.push_back(ban);
    }

    /// Up to `max` queued bans, oldest first.
    pub fn take_push(&self, max: usize) -> Vec<PushedBan> {
        let mut q = self.lock_push();
        let n = q.len().min(max);
        q.drain(..n).collect()
    }

    /// Puts bans a failed push took back at the front (within the cap).
    pub fn requeue_push(&self, bans: Vec<PushedBan>) {
        let mut q = self.lock_push();
        for b in bans.into_iter().rev() {
            if q.len() >= MAX_PUSH_QUEUE {
                break;
            }
            q.push_front(b);
        }
    }
}
