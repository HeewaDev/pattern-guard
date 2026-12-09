//! What sampled responses held: the data classes of a route, and its sensitivity.

use super::Inventory;
use crate::hardening::classify::{self, Class};
use crate::observability::apispec::ApiSpec;

impl Inventory {
    /// Records what a sampled response of `route` held (bits of [`Class`]). A label never
    /// adds a route, so sampled 404 pages can't fill probation: for a route not recorded
    /// yet (a buffered response is classified before its request is recorded) it waits
    /// among `MAX_PENDING_LABELS` and applies when evidence adds the route.
    pub(crate) fn label(&self, route: &str, classes: u8) {
        let mut g = self.lock();
        let t = &mut *g;
        let classes = classes & classify::ALL_BITS;
        if !t.routes.contains(route) && !t.probation.contains(route) {
            match t.pending.get_mut(route) {
                Some((bits, n)) => {
                    *bits |= classes;
                    *n += 1;
                }
                None => {
                    t.pending.put(route.to_string(), (classes, 1));
                }
            }
            return;
        }
        let r = match t.routes.peek_mut(route) {
            Some(r) => Some(r),
            None => t.probation.peek_mut(route),
        };
        if let Some(r) = r {
            r.data_classes |= classes & classify::ALL_BITS;
            r.responses_classified += 1;
        }
    }

    /// The most sensitive kind of data `route` (`METHOD /template`, see
    /// [`Inventory::route_of`]) has returned in a sampled response: what risk scoring and
    /// BOLA detection read. Routes on probation count too (their labels come from the
    /// application's responses, which a scanner can't make up).
    pub fn sensitivity(&self, route: &str) -> Option<Class> {
        let g = self.lock();
        let bits = g
            .routes
            .peek(route)
            .or_else(|| g.probation.peek(route))
            .map_or(0, |r| r.data_classes);
        Class::most_sensitive(bits)
    }

    /// [`Inventory::sensitivity`] of the route a request goes to: its method and path (the
    /// query is ignored), templated as discovery does against `spec` (`/api/cards/7` →
    /// `/api/cards/{n}`, see [`Inventory::route_of`]).
    pub fn sensitivity_of(
        &self,
        method: &str,
        path: &str,
        spec: Option<&ApiSpec>,
    ) -> Option<Class> {
        self.sensitivity(&self.route_of(method, path, spec))
    }
}
