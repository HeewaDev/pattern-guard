//! The word lists and the alphabet the decoys are built from: each deployment picks its
//! own from them.

pub(super) const AREAS: &[&str] = &[
    "admin",
    "manage",
    "staff",
    "backoffice",
    "console",
    "ops",
    "portal",
];
pub(super) const WORDS: &[&str] = &[
    "reports",
    "exports",
    "billing",
    "invoices",
    "accounts",
    "users",
    "audit",
    "settings",
    "metrics",
    "sync",
    "config",
    "orders",
    "payments",
    "tokens",
    "jobs",
    "queue",
    "logs",
    "uploads",
    "imports",
    "integrations",
    "webhooks",
    "partners",
    "inventory",
    "customers",
    "refunds",
    "payouts",
    "credentials",
    "sessions",
];
pub(super) const APIS: &[&str] = &[
    "/api/internal/",
    "/api/v1/internal/",
    "/internal/api/",
    "/api/private/",
    "/api/v2/admin/",
];
pub(super) const DIRS: &[&str] = &[
    "backup", "staging", "old", "dev", "test", "export", "archive", "tmp", "private", "legacy",
    "beta", "debug",
];
/// The key starts with a service and an environment (`svc_live_`, `int-prod-`): no real
/// provider's prefix, so secret scanners don't take it for one.
pub(super) const KEY_SERVICES: &[&str] = &[
    "api", "svc", "int", "key", "tok", "app", "srv", "sys", "core", "gw", "acct", "data",
];
pub(super) const KEY_ENVS: &[&str] = &["live", "prod", "prd", "main"];
pub(super) const FIELDS: &[&str] = &[
    "website",
    "homepage",
    "company",
    "fax",
    "phone2",
    "nickname",
    "address2",
    "middle_name",
    "referral",
    "url",
];
pub(super) const FORM_IDS: &[&str] = &["form-", "frm-", "f-", "form_", "newsletter-", "signup-"];
/// The comment is a lead, an endpoint phrase (`{e}`) and a key phrase (`{k}`). Never
/// `--` (it would end the comment early).
pub(super) const COMMENT_LEADS: &[&str] = &[
    "TODO: remove before release.",
    "FIXME:",
    "NOTE:",
    "debug:",
    "staging config:",
    "internal:",
    "temp:",
];
pub(super) const COMMENT_ENDPOINTS: &[&str] = &[
    "Internal API: {e}",
    "internal endpoint {e}",
    "api={e}",
    "endpoint {e}",
    "base url {e}",
];
pub(super) const COMMENT_KEYS: &[&str] = &[
    "(X-Api-Key: {k})",
    "auth: Bearer {k}",
    "key={k}",
    "token {k}",
    "Authorization: Bearer {k}",
    "api_key={k}",
];
pub(super) const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
