//! The indicator set run on every decoding of a window: by the combined automaton or one
//! regex at a time, without the indicators a value's location or a cleared look-alike
//! leaves out, a Java serialized object scored by the classes it names, and tags read as
//! a browser reads them.

use std::time::Instant;

use super::context::{NO_URL_ANALYSIS, PATH_EXEMPT};
use super::noise::{PHP_WORDS, SPELLED_BY_NOISE};
use super::variants::Variants;
use crate::indicators::AttackClass::{self, *};
use crate::inspect::Inspector;
use crate::inspect::inert::{
    graphql_where_variables, inert_script_uris, inert_svg_drawing, is_table_row,
};
use crate::inspect::limits::SET_BUDGET;
use crate::inspect::scan::Scan;
use crate::java_serial::{Streams, Verdict};
use crate::markup;
use crate::noise::random_text;
use crate::sql::PUNCTUATION_ONLY;

impl Inspector {
    /// Indexes of the indicators matching `v`. The combined `RegexSet` is fastest on
    /// ordinary text, but on random-looking input (many distinct characters, little
    /// repetition) its lazy DFA keeps building new states and falls back to a slow engine:
    /// ~8 ms for 8 KiB of random punctuation instead of ~20 µs for prose. One regex at a
    /// time stays under ~0.4 ms there. Both give the same matches; only the speed differs.
    pub(in crate::inspect) fn indicator_matches(
        &self,
        v: &str,
        per_regex: bool,
        jndi_only: bool,
    ) -> Vec<usize> {
        if per_regex {
            self.each
                .iter()
                .enumerate()
                .filter(|(i, r)| (!jndi_only || self.jndi_only[*i]) && r.is_match(v))
                .map(|(i, _)| i)
                .collect()
        } else {
            self.set.matches(v).into_iter().collect()
        }
    }

    /// Runs the indicators on every decoding in `found` (each distinct one once) and adds
    /// what they find; the combined automaton's time counts against the request's budget.
    pub(super) fn match_indicators(
        &self,
        scan: &Scan,
        location: &str,
        found: &Variants,
        jndi_only: bool,
        java: &Streams,
        add: &mut impl FnMut(AttackClass, &'static str, f64),
    ) {
        let (variants, n_basic) = (&found.variants, found.n_basic);
        let per_regex = scan.set_time.get() >= SET_BUDGET || variants.iter().any(|v| diverse(v));
        let started = (!per_regex).then(Instant::now);
        // random text whose quotes break out into no SQL (`Sql::random_quotes`), read
        // once a punctuation-only SQL indicator matched; random text, read once an
        // indicator it spells matched (`noise.rs`)
        let mut random_quotes = None;
        let mut random = None;
        let mut spelled = |name: &str, v: &str, php_word: bool| {
            SPELLED_BY_NOISE.contains(&name)
                && *random.get_or_insert_with(|| random_text(&found.decoded))
                && !self.said_in_noise(name, v, php_word)
        };
        for (vi, v) in variants.iter().enumerate() {
            // identical variants (no comments, no lookups: the usual case) are scanned once
            if variants[..vi].contains(v) {
                continue;
            }
            let mut read_markup = None;
            let matched = self.indicator_matches(v, per_regex, jndi_only);
            let php_word = matched.iter().any(|&i| PHP_WORDS.contains(&self.meta[i].1));
            for idx in matched {
                if jndi_only && !self.jndi_only[idx] {
                    continue;
                }
                if self.paranoia[idx] > scan.limits.paranoia {
                    continue;
                }
                let (class, name, w) = self.meta[idx];
                // JS property names and `onx=` alone in a URL path are page names
                // (`/javascript-manual/document.cookie`), not code
                if location == "path" && PATH_EXEMPT.contains(&name) {
                    continue;
                }
                // the client's own address or origin (`Origin: http://localhost:3000`):
                // URL indicators don't apply there
                if matches!(class, Ssrf | RemoteFileInclusion)
                    && location.starts_with("header:")
                    && NO_URL_ANALYSIS.contains(&location)
                {
                    continue;
                }
                // the local address a browser reports it was stopped from reaching: the
                // URL analyser scores it (`analysers.rs`)
                if name == "internal_url" && scan.in_csp_report(location) {
                    continue;
                }
                // a Markdown table row (`| id | name |`): cells between pipes, not a
                // pipeline into `id`
                if name == "shell_chain" && is_table_row(v) {
                    continue;
                }
                // `javascript:void(0)`, the link of countless buttons that analytics record
                // as the clicked link: a script URI that runs nothing calls nothing
                if name == "js_uri_call" && inert_script_uris(v) {
                    continue;
                }
                // an SVG of shapes alone (`data:image/svg+xml,<svg …><path d="…"/></svg>`,
                // a button's icon in a click tracker's record) runs and loads nothing, no
                // more than a `<div>` does
                if name == "dangerous_tag" && inert_svg_drawing(v) {
                    continue;
                }
                // `<p><img src="a.png"><br>`, a rich-text body: in a request body (JSON,
                // form, multipart, XML), a quote that ends an attribute of the value's own
                // tag breaks out of nothing; only one in text, outside every tag, does
                // (`"><svg …`). URLs, cookies and headers carry no rich text, and there
                // any quote before `>` and a tag still counts.
                if matches!(name, "html_breakout" | "attribute_breakout_handler")
                    && (location.starts_with("body") || location.starts_with("json"))
                {
                    let m = read_markup.get_or_insert_with(|| markup::read(v));
                    let breakout = if name == "html_breakout" {
                        markup::tag_breakout(v, m)
                    } else {
                        markup::attribute_breakout(v, m)
                    };
                    if !breakout {
                        continue;
                    }
                }
                // `query q($where: Filter) { items(where: $where) }`: a GraphQL variable
                // that happens to be called `where`, not Mongo's `$where` key
                if name == "mongo_where" && graphql_where_variables(v) {
                    continue;
                }
                // `"#`, `"/*`, `"@>"`, `"||x=` in a bot manager's sensor string or a binary
                // body: random text spells a quote before a comment or an operator by
                // chance. There they count only when a quote breaks out into SQL that
                // carries SQL (`"||1=1--`, `' or x=`, `'/**/union/**/select`).
                if class == SqlInjection
                    && PUNCTUATION_ONLY.contains(&name)
                    && (name != "quote_tautology" || !self.sql.quote_logic_word(v))
                    && *random_quotes.get_or_insert_with(|| self.sql.random_quotes(&found.decoded))
                {
                    continue;
                }
                // `$(ar)`, `` `rm ?l2…` ``, `<?=`, `@{[`, `<x/onabc=` in random text: there
                // they count only beside a word of their language (`noise.rs`)
                if spelled(name, v, php_word) {
                    continue;
                }
                // A Java serialized object (`rO0AB…`) is scored by the classes it names:
                // an application's own objects pass, a gadget chain's classes block, and a
                // stream that can't be read whole keeps the signature's weight. At paranoia
                // 2, and for a signature only a further decoding shows, any object does.
                if name == "java_serialized_object" && vi < n_basic && scan.limits.paranoia < 2 {
                    match java.verdict() {
                        Verdict::Ordinary => continue,
                        Verdict::Gadget => {
                            add(JavaInjection, "java_serialized_gadget", 9.0);
                            continue;
                        }
                        Verdict::Unreadable => {}
                    }
                }
                add(class, name, w);
                // a header never holds shell command substitution legitimately
                // (Shellshock-era payloads in User-Agent, Referer, X-Forwarded-For)
                if name.starts_with("backtick_command") && location.starts_with("header:") {
                    add(CommandInjection, "header_command_substitution", 4.0);
                }
            }
            // tags and attributes as a browser's tokenizer reads them
            if !jndi_only && v.contains('<') {
                let m = read_markup.get_or_insert_with(|| markup::read(v));
                for (name, w) in markup::indicators(v, m) {
                    if !spelled(name, v, false) {
                        add(CrossSiteScripting, name, w);
                    }
                }
            }
        }
        if let Some(t) = started {
            scan.set_time.set(scan.set_time.get() + t.elapsed());
        }
    }
}

/// Long and made of many different characters: the shape that makes the combined
/// indicator automaton slow (prose of the same length uses far fewer characters).
fn diverse(v: &str) -> bool {
    if v.len() < 256 {
        return false;
    }
    let mut seen = [false; 256];
    let mut distinct = 0;
    for b in v.bytes() {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
            if distinct >= 40 {
                return true;
            }
        }
    }
    false
}
