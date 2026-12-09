//! The quiet API's names and numbers: user agents, activity by hour, rates, the app's and
//! the portal's routes, the suppliers, and the paths the secrets scanner tries.

use crate::sim::clients::JAVA_CLIENT;

/// Every install of the mobile app sends this.
pub(super) const DART: &str = "Dart/3.13 (dart:io)";
/// An outdated Chrome, as secrets scanners like to claim.
pub(super) const SCANNER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36";

/// Relative activity per hour of the day (the simulation starts at midnight).
pub(super) const DAY: [f64; 24] = [
    0.35, 0.2, 0.12, 0.08, 0.08, 0.12, 0.3, 0.6, 0.9, 1.1, 1.2, 1.3, 1.4, 1.3, 1.2, 1.2, 1.3, 1.4,
    1.5, 1.6, 1.6, 1.4, 1.0, 0.6,
];
/// Staff portal sessions started per hour of the day.
pub(super) const STAFF: [f64; 24] = [
    0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 3.0, 4.0, 4.0, 4.0, 3.0, 4.0, 4.0, 4.0, 3.0, 2.0, 1.0,
    1.0, 0.5, 0.0, 0.0, 0.0,
];
pub(super) const APP_SESSIONS_PER_DAY: f64 = 1100.0;
pub(super) const APP_USERS: usize = 600;
pub(super) const STAFF_MEMBERS: usize = 15;
pub(super) const PROBE_EVERY: f64 = 60.0;

/// Requests at app start, a few milliseconds apart.
pub(super) const APP_START: [&str; 5] = [
    "/v2/user/profile",
    "/v2/countries/popular",
    "/v2/content/screen-messages",
    "/v2/config/app",
    "/v2/notifications/unread",
];

pub(super) struct Supplier {
    pub(super) ua: &'static str,
    pub(super) route: &'static str,
    pub(super) per_day: f64,
}

pub(super) const SUPPLIERS: [Supplier; 3] = [
    Supplier {
        ua: "okhttp/4.9.1",
        route: "/webhooks/supplier",
        per_day: 30.0,
    },
    Supplier {
        ua: "Go-http-client/2.0",
        route: "/webhooks/payments",
        per_day: 45.0,
    },
    Supplier {
        ua: JAVA_CLIENT.ua,
        route: "/webhooks/logistics",
        per_day: 25.0,
    },
];

pub(super) const SECRET_DIRS: [&str; 7] =
    ["", "/api", "/app", "/backend", "/v2", "/admin", "/config"];
pub(super) const SECRET_FILES: [&str; 14] = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.backup",
    ".env.dev",
    ".git/config",
    ".aws/credentials",
    "config.json",
    "secrets.json",
    ".npmrc",
    ".claude/settings.json",
    ".cursor/mcp.json",
    "docker-compose.yml",
    ".vscode/sftp.json",
];

pub(super) const PORTAL_ASSETS: [&str; 3] = [
    "/portal/static/app.3f9a1c.js",
    "/portal/static/app.3f9a1c.css",
    "/portal/static/logo.svg",
];
