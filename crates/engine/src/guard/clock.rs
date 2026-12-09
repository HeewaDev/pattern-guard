//! The guard's clock: event time or system time, in Unix seconds.

use std::time::{Instant, SystemTime};

pub(super) enum Clock {
    Event {
        max: f64,
    },
    /// Seconds since `start`, plus `offset` (where a restored snapshot's clock resumes).
    System {
        start: Instant,
        offset: f64,
    },
}

impl Clock {
    /// `event_secs`: the event's Unix timestamp (ignored by the system clock).
    pub(super) fn now(&mut self, event_secs: f64) -> f64 {
        match self {
            Clock::Event { max } => {
                if event_secs > *max {
                    *max = event_secs;
                }
                *max
            }
            Clock::System { start, offset } => *offset + start.elapsed().as_secs_f64(),
        }
    }

    /// The current reading without an event; `None` before the first event.
    pub(super) fn reading(&self) -> Option<f64> {
        match self {
            Clock::Event { max } => max.is_finite().then_some(*max),
            Clock::System { start, offset } => Some(*offset + start.elapsed().as_secs_f64()),
        }
    }
}

pub(super) fn unix_secs(t: SystemTime) -> f64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
