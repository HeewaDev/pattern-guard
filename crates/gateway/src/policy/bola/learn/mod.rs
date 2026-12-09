//! Ownership learning: the object ids in a user's own successful responses, each in
//! its resource namespace (`names.rs`), so ids of one resource never vouch for another.
//!
//! * **JSON bodies** (a content type naming JSON, not compressed): the scalars of
//!   id-like fields (`id`, `_id`, `*_id`, `*Id`, `uuid`, `*_uuid`, and lists of them:
//!   `ids`, `*_ids`, `*Ids`) anywhere in the document, read in one pass without building
//!   a tree, within its JSON caps (depth 32, 1 000 items per object or array) and
//!   `bola.max_response_bytes`. A truncated body gives the ids before the cut. Only ids
//!   in a namespace of a configured endpoint are kept, and one response adds at most
//!   half a Bloom generation (`Limits::per_response`).
//! * **Created objects**: the id in the `Location` of a `POST` / `PUT` answered `201
//!   Created` (the template parameter when it is a configured endpoint, else every
//!   id-like path segment in the namespace of the segment before it). A redirect's
//!   `Location` (3xx) teaches nothing: a `return_to`-style parameter would hand over any
//!   id.
//! * **Objects that name their owner**: when the answer to an object access names the
//!   user (their verified user claim) in an owner field near its top (`owner`,
//!   `user_id`, `customer`, `created_by`, …, or `id` / `username` / `email` of such an
//!   object; not inside arrays), the object was the user's own, and the access no longer
//!   counts. This is what spares a client that opens its objects without listing them
//!   first (a cached list, a deep link).
//!
//! Only answers to the user's own requests teach: not the answer to an access of an
//! object that isn't (yet) theirs, which names someone else's objects, nor one to a
//! request that raised a signal, unless it names the user as the owner.
//!
//! The body is read as it streams to the client ([`Tee`]): nothing waits, and the ids
//! are recorded before the last byte is handed on, so the client's next request already
//! sees them. All readers together hold at most `store::MAX_TEED_BYTES`; past that a
//! response is read only as far as it got.

mod ids;
mod tee;
#[cfg(test)]
mod tests;
mod walk;

pub use ids::{id_like_segment, is_word, normalize};
pub use tee::{Sink, Tee, learnable};
pub use walk::{Landing, Scan, json_ids, scan, scan_in};

/// Most ids collected from one response: what one response may add at the largest
/// `max_ids_per_user` (`Limits::per_response`).
pub const MAX_IDS_PER_RESPONSE: usize = 2_048;
