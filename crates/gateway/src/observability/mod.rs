//! What the gateway reports: Prometheus metrics, the JSON decision log, the API inventory
//! and API discovery against the application's OpenAPI description.

pub mod analytics;
pub mod apispec;
pub mod discovery;
pub mod eventlog;
pub mod inventory;
pub mod jsonwalk;
pub mod metrics;
pub mod recent;
pub mod template;
