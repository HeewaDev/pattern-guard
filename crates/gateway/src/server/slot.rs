//! The per-IP counts: open connections per peer address, and requests in flight per
//! resolved client address, one slot at a time, given back on drop.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::state::State;

/// Which per-IP count a [`Slot`] holds.
#[derive(Clone, Copy)]
pub(super) enum Count {
    /// Open connections per peer address (`Runtime::conns`).
    Connections,
    /// Requests being handled per resolved client address (`Runtime::in_flight`).
    InFlight,
}

/// One unit of a per-IP count, given back on drop. A map entry exists only while its
/// count is above zero, so the maps are bounded by the connections that are open.
pub(super) struct Slot {
    state: Arc<State>,
    ip: IpAddr,
    count: Count,
}

fn counts(state: &State, count: Count) -> &std::sync::Mutex<HashMap<IpAddr, u32>> {
    match count {
        Count::Connections => &state.runtime.conns,
        Count::InFlight => &state.runtime.in_flight,
    }
}

impl Slot {
    /// Takes a slot for `ip` unless it already holds `limit`.
    pub(super) fn acquire(
        state: &Arc<State>,
        ip: IpAddr,
        count: Count,
        limit: u32,
    ) -> Option<Slot> {
        let mut g = counts(state, count)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let c = g.entry(ip).or_default();
        if *c >= limit {
            if *c == 0 {
                g.remove(&ip);
            }
            return None;
        }
        *c += 1;
        Some(Slot {
            state: state.clone(),
            ip,
            count,
        })
    }
}

/// A connection's slot of `limits.max_connections_per_ip`, given back when the last copy
/// is dropped. Each request of the connection carries a copy in its extensions, so a
/// WebSocket tunnel (`proxy/tunnel.rs`) keeps the slot for its whole life: hyper ends the
/// connection's task when it hands the connection over to the tunnel.
#[derive(Clone)]
pub(crate) struct ConnectionSlot {
    pub(super) _slot: Arc<Slot>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut g = counts(&self.state, self.count)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get_mut(&self.ip) {
            *c -= 1;
            if *c == 0 {
                g.remove(&self.ip);
            }
        }
    }
}
