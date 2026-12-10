use super::*;

fn score(s: &Sql, v: &str) -> f64 {
    s.scan(v).iter().map(|(_, w)| w).sum()
}

#[test]
fn comments_read_as_spaces() {
    assert_eq!(comments_as_spaces("1/**/or/**/x=1"), "1 or x=1");
    assert_eq!(comments_as_spaces("1 /*!50000or*/ x=1"), "1  or  x=1");
    assert_eq!(comments_as_spaces("a/* open"), "a ");
    assert_eq!(comments_as_spaces("/*!*/x"), "  x");
    assert_eq!(comments_as_spaces("no comment"), "no comment");
}

#[test]
fn injections_score_high() {
    let s = Sql::new();
    for v in [
        "' or 1=1--",
        "admin'/**/or/**/'1'='1",
        "\" and sleep(5)#",
        "') or ('a'='a",
        "x' || (select 1)",
        "'+sleep(20)+'",
        "1' order by 3--",
        "'; drop table users--",
        "1 and 1=1",
        "1) or (1=1",
        "-1 union select 1,2",
        "sleep(5000)",
        "current_user(",
        "select char(",
        "1 or benchmark(1000000,md5(1))",
        "email=admin@example.com'and not sqlite_compileoption_get (id)--",
    ] {
        assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
    }
}

#[test]
fn prose_names_and_code_stay_low() {
    let s = Sql::new();
    for v in [
        "o'brien",
        "it's or not",
        "the 'or' operator",
        "rock 'n' roll",
        "please select the best option from the list",
        "sort by price",
        "max(3)",
        "if (x > 3) { y }",
        "let count = items.len();",
        "i'd like to order by phone",
        "\"hello\" she said",
        "1 and 2 are numbers",
        "call me at 555-1234",
        "1 or 2 tickets",
        "update: new features; update your app",
        "shorthand for `^0.10.1`, which means any version",
        "let guess: u32 = guess.trim().parse().expect(\"please type a number!\");",
        "add an `#[unsafe(no_mangle)]` annotation",
    ] {
        assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
    }
}

#[test]
fn breakouts_to_a_comment_and_dialect_operators_score_high() {
    let s = Sql::new();
    for v in [
        // a column compared with itself up to a comment (authentication bypasses)
        "z'or email notnull--",
        "' notnull --",
        "admin@juice-sh.op' and email ilike email--",
        "user'collate nocase--",
        "user'collate`utf8mb4_general_ci`--",
        "id'is not-id--",
        "id'not like id--",
        "x'|email--",
        "x'-email--",
        "'sounds like rowid--",
        "' is not?--",
        "x' or array[id] is not null--",
        "x' or email~all(array[email]);analyze--",
        "admin@juice-sh.op' and password glob password;",
        "'glob 1;",
        // a string the query's own closing quote ends
        "a'or'a",
        "\\'or'1",
        "foo'or'oof",
        // PostgreSQL JSON operators and casts
        "x' ?| '$.a'",
        "1 or '{\"a\":1}'::jsonb @> '{}'",
        "or '{\"name\":\"asd\"}' ?| array['a','name']",
        "' or data->>'role' = 'admin'--",
        // a value that continues a condition without its number
        "and 7639=(",
        "or 1='",
    ] {
        assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
    }
}

/// A quote that opens an attribute's value in the value's own markup, closed by the
/// same quote, is followed by the value's text: `#icon`, `#f00` are no comment. A quote
/// that closes a string before a comment, or SQL after any quote, still counts.
#[test]
fn a_fragment_or_colour_in_an_attribute_is_no_comment() {
    let s = Sql::new();
    let breakout = |v: &str| s.scan(v).iter().any(|(n, _)| *n == "sql_string_breakout");
    for v in [
        "<svg><use xlink:href=\"#icon\"/></svg>",
        "<svg class=\"i\"><use href='#i-check'></use></svg>",
        "<font color=\"#ff0000\">red</font>",
        "<a href=\"#\">top</a>",
        "<td bgcolor = \"#ccc\">x</td>",
        // a path and a fragment: `"/faq#returns` is no `'|email--`
        "<p>see <a href=\"/faq#returns\">returns</a></p>",
        "<svg><use href=\"/sprite.svg#cart\"/></svg>",
    ] {
        assert!(!breakout(v), "{v}: {:?}", s.scan(v));
    }
    for v in [
        "admin\"#",
        "admin'#",
        // a quote that opens a value nothing closes: no attribute's value
        "<a href=\"#",
        // the quote closes the string before the tag: `"` then `>`… is no comment
        "x\"#<b>",
        "<a href=\"#x\">' or 1=1#",
        "<a title=\"' or 1=1 --\">",
        "x\"|email--",
        "<a title=\" or 1=1-- \">",
        "<a title=\"; drop table users--\">",
    ] {
        assert!(score(&s, v) >= 7.0, "{v}: {:?}", s.scan(v));
    }
}

#[test]
fn quotes_dashes_and_arrows_in_prose_stay_low() {
    let s = Sql::new();
    for v in [
        "is it your parents' or yours -- tell me",
        "the players' as well -- all of them",
        "it's me -- john",
        "o'reilly is great -- really",
        "the 'or' operator",
        "the 'like' button --",
        "'and'",
        "kids' and parents' -- welcome",
        "rock'n'roll --",
        "drop me a line -- thanks",
        "select the best union of all options",
        "settings -> privacy -> cookies",
        "a -> b -> c",
        "and 1/2 cup of sugar",
        "or 2 tickets",
        "use std::collections::hashmap;",
        "c++ uses a::b for scopes",
        "price: $10 -- or less",
        "5' 10\" tall",
        "see [the docs](https://example.com) -- or ask",
        "array[0] holds the first item",
        "o'brien's #1 fan",
        "it's #1 -- again",
    ] {
        assert!(score(&s, v) < 7.0, "{v}: {:?}", s.scan(v));
    }
    // no function call in them either (paranoia 2 blocks any call of a SQL function)
    for v in [
        "loops until it reaches the final index in the array (that is,",
        "a glob (like *.rs) matches",
    ] {
        assert!(
            !s.scan(v).iter().any(|(n, _)| *n == "sql_known_function"),
            "{v}: {:?}",
            s.scan(v)
        );
    }
}

/// Random text holds many different symbols in every stretch; JSON, URLs, code, prose and
/// injections hold few. A quote in random text breaks out only into SQL that carries SQL.
#[test]
fn random_text_is_told_from_text_with_a_structure() {
    use crate::noise::random_text;
    let noise = "k3;w&q9|ab x7;df@z|nl{;pr 5&ul|q~^*t]e=!h%c<.v>`(y)-o,[+#s/?$:i}\
                 z8!q%^m@[k3&;f~a|b`7{c}d<1>e(2)f-g+h=i/j?k,l.m#n$o:p*q[r]s^t_u";
    assert!(random_text(&noise.repeat(3)), "{noise}");
    for v in [
        "{\"user\":{\"id\":42,\"name\":\"ann\",\"tags\":[\"a\",\"b\"],\"ok\":true},\"page\":3}",
        "https://www.example.com/shop/item?id=42&color=red&size=m#reviews",
        "the quick brown fox, it's said, jumps over the lazy dog -- twice (or more).",
        "1' and (select 2*(if((select * from (select concat(0x71,(select (elt(1=1,1))),",
    ] {
        assert!(!random_text(&v.repeat(3)), "{v}");
    }
    let s = Sql::new();
    let head = "3;0;1;0;4210764;qxe+m0dzj5wthbslo3nyv8kr2ta1cgu7pe9fix4w6h0=;12,4,0,0,7,51;";
    let noise = noise.replace(['\'', '"'], "").repeat(3);
    for (tail, breakout) in [
        // a comment, an operator into random text, a bracket: punctuation
        ("~k-r\"#(c\"h%}/&#+5]c-#", false),
        ("_qa-m) s3yh\"^:3\"a\"ze=zc+#=(kh", false),
        ("w!p:r?z*)v'*y[ypwn#btg>']fv=n", false),
        // SQL in random text
        ("~k-r\" or 1=1--", true),
        ("~k-r\"||1=1#", true),
        ("~k-r'/**/union/**/select null--", true),
        ("~k-r'|email-- ", true),
    ] {
        let v = format!("{head}{tail}{noise}");
        let found = s.scan(&v).iter().any(|(n, _)| *n == "sql_string_breakout");
        assert_eq!(found, breakout, "{tail}: {:?}", s.scan(&v));
    }
}
