//! The decodings of one window that the indicators run on: the value's own (comments
//! removed, Log4j lookups resolved), UTF-7, look-alike characters folded, base64 and
//! `data:` URI documents.

use crate::decode::{
    base64_variants, decode, decode_iis, decode_keep_case, fold_html_lookalikes,
    fold_path_lookalikes, utf7_decode,
};
use crate::indicators::AttackClass::{self, *};
use crate::inspect::Inspector;
use crate::markup;

/// One window's decodings.
pub(super) struct Variants {
    /// The window decoded: URL, `%u`, entity and escape decoding, lower-cased, white space
    /// collapsed.
    pub(super) decoded: String,
    /// The window decoded with its case and white space kept: UTF-7, base64, `data:` URIs,
    /// split script schemes, shell commands and protocol lines are read from it.
    pub(super) kept_case: String,
    /// The decodings tried, in order: comments removed, comments as a space, Log4j lookups
    /// resolved, `decoded`; UTF-7 and look-alike folds; base64 decodings and `data:` URI
    /// documents.
    pub(super) variants: Vec<String>,
    /// How many of `variants` are the value's own decodings (not UTF-7, folds or base64).
    pub(super) n_basic: usize,
    /// How many of `variants` come before the base64 decodings and `data:` URI documents.
    pub(super) n_plain: usize,
    /// The window read as a path otherwise than `decoded`: with look-alike dots and slashes
    /// folded, as the IIS 4/5 decoder read it (`decode::decode_iis`), and that folded. For
    /// the path a file API opens only.
    pub(super) path_readings: Vec<String>,
}

impl Inspector {
    /// The decodings of `raw` (one window; with `form`, `+` is a space), `decoded` being
    /// its decoded form. A script scheme that only reads as one once tabs and line breaks
    /// are dropped (`ja&tab;vascript:`) is added to the scores (`add`) as it is found.
    pub(super) fn variants(
        &self,
        raw: &str,
        form: bool,
        decoded: String,
        add: &mut impl FnMut(AttackClass, &'static str, f64),
    ) -> Variants {
        // Log4j lookups resolved as Log4j resolves them (`lookup/`)
        let resolved = crate::lookup::resolve(&decoded).unwrap_or_else(|| decoded.clone());
        let mut variants = vec![
            self.comments.replace_all(&decoded, "").into_owned(),
            self.comments.replace_all(&decoded, " ").into_owned(),
            resolved,
            decoded.clone(),
        ];
        // the value's own decodings (not base64, UTF-7 or look-alike folds of it)
        let n_basic = variants.len();
        // Payloads hidden in base64 (whole values or fragments).
        let kept_case = decode_keep_case(raw, form);
        // UTF-7 (`+ADw-script+AD4-`)
        if let Some(u7) = utf7_decode(&kept_case) {
            variants.push(decode(&u7, false));
        }
        // look-alike brackets and quotes folded to HTML syntax (`＜script＞`, `¼script¾`)
        if let Some(folded) = fold_html_lookalikes(&decoded) {
            variants.push(folded);
        }
        // look-alike dots and slashes and `0x2e`-style hex folded to a path (`．．∕`)
        let path_folded = fold_path_lookalikes(&decoded);
        variants.extend(path_folded.clone());
        // browsers drop tabs and newlines inside URL schemes (`ja&tab;vascript:`)
        let squeezed: String = kept_case
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect::<String>()
            .to_lowercase();
        let split_scheme = ["javascript:", "vbscript:"]
            .iter()
            .any(|s| squeezed.contains(s) && !decoded.contains(s));
        if split_scheme {
            add(CrossSiteScripting, "js_uri_split", 7.0);
        }
        let n_plain = variants.len();
        variants.extend(base64_variants(&kept_case));
        // HTML and script documents in base64 `data:` URIs (`data:text/html;base64,…`)
        variants.extend(markup::data_uri_documents(&kept_case));
        let iis = decode_iis(raw, form, &decoded);
        let iis_folded = iis.as_deref().and_then(fold_path_lookalikes);
        Variants {
            decoded,
            kept_case,
            variants,
            n_basic,
            n_plain,
            path_readings: [path_folded, iis, iis_folded]
                .into_iter()
                .flatten()
                .collect(),
        }
    }
}
