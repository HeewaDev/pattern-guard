//! The accounts, headers and query parameters that carry credentials, as every operation
//! and login reads them.

use hyper::http::request::Parts;

use super::{AccountKey, Operations};
use crate::policy::fields::{Field, hash};

impl Operations {
    /// The accounts a request presents in a credential: the `header:` and `cookie:`
    /// identifiers of every operation and login, whatever their route, each hashed as its
    /// definition hashes it, and whether a browser attaches that credential by itself (a
    /// cookie, cached Basic / Digest / Negotiate / NTLM credentials), also to a request a
    /// third party makes it send. Query, form and JSON identifiers are left out, because a
    /// client can put anyone's account name in them.
    pub fn credential_accounts(&self, parts: &Parts) -> Vec<(AccountKey, bool)> {
        let ops = (self.ops.iter()).filter_map(|op| Some((op.id, &op.name, op.account.as_ref()?)));
        let logins = (self.logins.iter()).map(|l| (l.id, &l.name, &l.account));
        let mut out: Vec<(AccountKey, bool)> = Vec::new();
        for (definition, name, field) in ops.chain(logins) {
            if let Some((v, ambient)) = field.credential(parts) {
                let key = AccountKey {
                    definition,
                    hash: hash(name, &v),
                };
                if !out.iter().any(|(k, _)| *k == key) {
                    out.push((key, ambient));
                }
            }
        }
        out
    }

    /// The headers the `header:` identifiers of every operation and login read
    /// (credentials, which `[block_response]` keeps from a shadow sandbox).
    pub fn credential_headers(&self) -> Vec<&str> {
        let ops = self.ops.iter().filter_map(|op| op.account.as_ref());
        let fields = ops.chain(self.logins.iter().map(|l| &l.account));
        let mut out: Vec<&str> = Vec::new();
        for f in fields {
            if let Field::Header(h) = f {
                if !out.contains(&h.as_str()) {
                    out.push(h);
                }
            }
        }
        out
    }

    /// The query parameters the `query:` identifiers of every operation and login read
    /// (kept from a shadow sandbox, like [`credential_headers`](Self::credential_headers)).
    pub fn credential_query_params(&self) -> Vec<&str> {
        let ops = self.ops.iter().filter_map(|op| op.account.as_ref());
        let fields = ops.chain(self.logins.iter().map(|l| &l.account));
        let mut out: Vec<&str> = Vec::new();
        for f in fields {
            if let Field::Query(q) = f {
                if !out.contains(&q.as_str()) {
                    out.push(q);
                }
            }
        }
        out
    }
}
