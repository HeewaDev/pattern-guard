//! The application's API description (`[api] spec`), read as far as API discovery needs
//! it: the operations (method + path template), the base paths they are served under,
//! and the query parameters and request-body fields each one declares.
//!
//! OpenAPI 3.0 and 3.1 and Swagger 2.0, as JSON or YAML. Only the parts used are read, so
//! a document with keywords this reader doesn't know still loads. Local `$ref`s
//! (`#/components/...`, `#/definitions/...`) are followed; external ones make the part
//! they point to unknown, and an unknown part never raises an alert.
//!
//! Bounded: the file is at most `MAX_FILE_BYTES`, a YAML document at most `MAX_NODES`
//! values (aliases expanded and anchored copies included, so an alias bomb is refused), at
//! most `MAX_OPERATIONS` operations. Matching a template takes time linear in its length
//! per operation tried, and templates longer than `MAX_MATCH_BYTES` aren't matched (the
//! inventory cuts them at the same length).

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;

mod find;
mod load;
mod operation;
#[cfg(test)]
mod tests;
mod yaml;

pub use operation::Operation;

const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_NODES: usize = 2_000_000;
/// Text a YAML document may expand to (scalars and keys, aliases counted at their full
/// size): twice the largest file, so anchors save typing but can't multiply memory.
const MAX_YAML_BYTES: usize = 2 * MAX_FILE_BYTES as usize;
const MAX_YAML_DEPTH: usize = 256;
const MAX_OPERATIONS: usize = 20_000;
/// Body schemas are read this deep; deeper fields are accepted unseen.
const MAX_SCHEMA_DEPTH: usize = 4;
const MAX_REF_HOPS: usize = 32;
/// Longest template matched (`inventory::MAX_TEMPLATE`): a longer one is documented by
/// nothing.
const MAX_MATCH_BYTES: usize = 512;
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Each loaded spec gets its own id, so cached matches of an older one are recognised.
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A loaded API description.
#[derive(Debug)]
pub struct ApiSpec {
    /// Changes with every load (also of the same file).
    pub id: u64,
    /// `openapi` / `swagger` version as written.
    pub version: String,
    bases: Vec<Vec<String>>,
    ops: Vec<Operation>,
    /// Operation indexes by method.
    by_method: HashMap<String, Vec<usize>>,
}
