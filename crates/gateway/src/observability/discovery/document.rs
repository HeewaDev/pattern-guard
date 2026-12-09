//! The `/inventory` document.

use serde_json::{Map, Value, json};

use super::record::split_key;
use crate::hardening::classify::Class;
use crate::observability::apispec::ApiSpec;
use crate::observability::inventory::{Inventory, ParamStat, Route, ValueType, auth};
use crate::state::State;

/// The `/inventory` document.
pub fn inventory_json(state: &State) -> String {
    let c = state.compiled();
    inventory_document(&state.learned.inventory, c.api_spec.as_deref()).to_string()
}

fn param_json(key: &str, p: &ParamStat) -> Value {
    let (loc, name) = split_key(key);
    let types: Map<String, Value> = ValueType::ALL
        .iter()
        .zip(p.types)
        .filter(|(_, n)| *n > 0)
        .map(|(t, n)| (t.as_str().to_string(), n.into()))
        .collect();
    json!({
        "name": name, "in": loc, "type": p.main_type().as_str(), "types": types,
        "seen": p.seen, "first_seen": p.first_seen, "last_seen": p.last_seen,
    })
}

/// What the sampled responses of a route held: `classified` responses, the `classes`
/// found (least sensitive first) and the most sensitive one (`sensitivity`, or null).
pub(super) fn data_json(r: &Route) -> Value {
    let classes: Vec<&str> = Class::in_bits(r.data_classes)
        .into_iter()
        .map(Class::as_str)
        .collect();
    json!({
        "classified": r.responses_classified,
        "classes": classes,
        "sensitivity": Class::most_sensitive(r.data_classes).map(Class::as_str),
    })
}

/// The inventory as JSON: `routes` (confirmed ones first, each tier most requested
/// first), `count`, `confirmed` and `probation`, and with a spec, each route's `spec`
/// status and the spec's operations and zombies.
pub(crate) fn inventory_document(inv: &Inventory, spec: Option<&ApiSpec>) -> Value {
    let mut routes = inv.snapshot();
    routes.sort_by_key(|(_, r)| (!r.confirmed, std::cmp::Reverse(r.stats.requests)));
    let count = routes.len();
    let confirmed = routes.iter().filter(|(_, r)| r.confirmed).count();
    let items: Vec<Value> = routes
        .iter()
        .map(|(key, r)| {
            let (method, template) = key.split_once(' ').unwrap_or(("", key.as_str()));
            let mut item = json!({
                "route": key,
                "method": method,
                "template": template,
                "confirmed": r.confirmed,
                "stats": r.stats,
                "auth": {
                    "with": r.auth_with,
                    "without": r.sampled - r.auth_with.min(r.sampled),
                    "schemes": auth::names(r.auth_schemes),
                },
                "params": r.params.iter().map(|(k, p)| param_json(k, p)).collect::<Vec<_>>(),
                "data": data_json(r),
            });
            if let Some(spec) = spec {
                let op = r
                    .documented_by(spec, method, template)
                    .and_then(|i| spec.operation(i));
                item["spec"] = match op {
                    Some(op) => json!({"status": "documented", "path": op.path}),
                    None if r.confirmed => json!({"status": "shadow"}),
                    None if r.stats.served == 0 => json!({"status": "unserved"}),
                    None => json!({"status": "unconfirmed"}),
                };
            }
            item
        })
        .collect();
    let mut doc = json!({
        "routes": items,
        "count": count,
        "confirmed": confirmed,
        "probation": count - confirmed,
        "observing_since": inv.observing_since(),
    });
    if let Some(spec) = spec {
        let uses = inv.operations();
        let mut zombies: Vec<String> = spec
            .operations()
            .iter()
            .map(|op| op.key())
            .filter(|k| uses.get(k).is_some_and(|u| u.zombie))
            .collect();
        zombies.sort();
        let used = spec
            .operations()
            .iter()
            .filter(|op| uses.get(&op.key()).is_some_and(|u| u.last_used.is_some()))
            .count();
        doc["spec"] = json!({
            "version": spec.version,
            "operations": spec.operations().len(),
            "used": used,
            "zombies": zombies,
        });
    }
    doc
}
