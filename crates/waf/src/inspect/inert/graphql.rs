//! GraphQL variables called `$where`, which are not Mongo's `$where`.

/// Whether `v` (decoded, lower-cased) is a GraphQL operation in which every `$where` is a
/// variable: declared with a type in the operation's variable list
/// (`query offers($id: ID!, $where: OfferFilter) {`) or passed as an argument after it
/// (`offers(where: $where)`). Mongo's `$where` is an object key with JavaScript after it
/// (`{"$where": "…"}`, `{$where: function…}`, `x[$where]=`), which neither of those is.
pub(in crate::inspect) fn graphql_where_variables(v: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let t = v.trim_start();
    let Some(rest) = ["query", "mutation", "subscription"]
        .iter()
        .find_map(|k| t.strip_prefix(k))
        .filter(|r| r.starts_with(|c: char| c.is_whitespace() || c == '('))
    else {
        return false;
    };
    // the variable list: `(` after the operation's name, up to the first `)`
    let Some(open) = rest.find('(') else {
        return false;
    };
    if !rest[..open].trim().chars().all(word) {
        return false;
    }
    let list_start = v.len() - rest.len() + open;
    let Some(list_end) = v[list_start..].find(')').map(|n| list_start + n) else {
        return false;
    };
    let mut variable = false;
    for (i, _) in v.match_indices("$where") {
        let after = &v[i + "$where".len()..];
        if after.starts_with(word) {
            continue; // another name (`$whereabouts`)
        }
        let before = v[..i].trim_end();
        let declared =
            i < list_end && before.ends_with(['(', ',', '!', ']']) && graphql_type_then_end(after);
        let passed = i > list_end
            && before.ends_with(':')
            && after.trim_start().starts_with([',', ')', '}']);
        if !declared && !passed {
            return false;
        }
        variable = true;
    }
    variable
}

/// `: Type`, `: [Type!]!` and what may follow a variable's type: `,` `)`, a default value
/// (`=`), a directive (`@`) or the next variable (`$`).
fn graphql_type_then_end(s: &str) -> bool {
    let Some(t) = s.trim_start().strip_prefix(':') else {
        return false;
    };
    let mut t = t.trim_start();
    let mut lists = 0;
    while let Some(r) = t.strip_prefix('[') {
        lists += 1;
        t = r.trim_start();
    }
    if !t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return false;
    }
    t = t
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
        .trim_start();
    t = t.strip_prefix('!').unwrap_or(t).trim_start();
    for _ in 0..lists {
        let Some(r) = t.strip_prefix(']') else {
            return false;
        };
        t = r.trim_start();
        t = t.strip_prefix('!').unwrap_or(t).trim_start();
    }
    t.starts_with([',', ')', '=', '@', '$'])
}
