//! SQL injection: numeric contexts, fragments, time probes, look-alike quotes, comments
//! for spaces (and a command in backticks glued to a host).

use pattern_guard_waf::Inspector;

use crate::harness::*;

/// A numeric context broken out into a comparison on a column.
#[test]
fn sql_numeric_context_with_a_column_comparison() {
    let w = Inspector::new();
    for attack in [
        "1 OR username='admin'",
        "1 OR id=5",
        "-1 OR is_admin=true",
        "5 OR email LIKE '%@%'",
        "1 OR username IS NOT NULL",
        "1) OR (role='admin'",
        "0 OR id IN (SELECT id FROM users)",
        "1 || role<>'user'",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "50 or 60 people attended",
        "1 or 2 tickets",
        "10 or more items",
        "2 or kids on top",
        "3 and people in town",
        "1 and up",
        "100 or so",
        "4 or 5 like this",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}

/// SQL fragments that are attacks as a whole value, time-based probes, MySQL scientific
/// notation, catalog names and look-alike quotes; everyday phrases stay clean.
#[test]
fn sql_fragments_time_probes_and_lookalike_quotes() {
    let w = Inspector::new();
    for attack in [
        "OR x=x",
        "AND deleted = 0)",
        "ORDER BY 3--",
        "' group by password having 1=1--",
        "select pg_sleep",
        "'; WAITFOR DELAY '0:0:5'--",
        "information_schema",
        "' or '1′='1",
        "%u2019 or %u2019a%u2019=%u2019a",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "or best offer",
        "and so on",
        "order by date",
        "group by size please",
        "And then x = 5",
        "it’s John’s car, isn’t it?",
        "Rock’n’roll ’92",
        "the year 2.e is odd",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}

/// Red-team harness (tools/redteam, 2026-11-29): a column comparison after a number with
/// SQL comments for spaces (`1/**/OR/**/hidden=1` scored 2 where `1 OR hidden=1` scores 7),
/// and a command in backticks glued to the host it follows (`127.0.0.1`id``, 4, like
/// Markdown inline code).
#[test]
fn comment_spaced_column_breakout_and_glued_backticks() {
    let w = Inspector::new();
    for attack in [
        "1/**/OR/**/hidden=1",
        "1/**/or/**/role='admin'",
        "0/*x*/or/*y*/is_admin=true",
        "1 /*!50000OR*/ hidden=1",
        "127.0.0.1`id`",
        "127.0.0.1`whoami`",
        "example.com` uname `",
        "x=`id`",
    ] {
        assert!(value_score(&w, attack) >= BLOCK, "{attack}");
    }
    for benign in [
        "O'Brien",
        "Use `id` to print your user id, or `ls` to list files.",
        "In MySQL quote names with backticks: SELECT users.`id` FROM users",
        "1/2 or more cups /* serves four */",
        "see http://example.com/*/index or docs",
        "price 10 or less",
        "a /* comment */ in C code, or an rlike b",
    ] {
        assert!(value_score(&w, benign) < BLOCK, "{benign}");
    }
}
