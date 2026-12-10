//! Scoring a value: the commands a shell would run in it, where each stands, and which
//! of them a shell would run to an attacker's end.

use super::chars::file_chars;
use super::command::Command;
use super::words::{PROBES, WINDOWS, WINDOWS_LONG};
use super::{Shell, command_line};

/// Where a shell may start or end a command. `;`, `|`, `&` and a line break always
/// separate commands; parentheses and braces only where the shell grammar makes them
/// open or close one (see [`Shell::scan`]). Backticks are left to the regex indicators:
/// Markdown uses them for inline code.
const SEPARATORS: &[char] = &[';', '\n', '|', '&', '(', ')', '{', '}'];

/// A command in a value and where it stands.
struct Found {
    c: Command,
    /// the value starts with it
    at_value_start: bool,
    /// the number of the segment it starts (between separators)
    segment: usize,
    /// the command that starts its segment, not one in backticks inside it
    main: bool,
    /// its output goes into a pipe
    piped: bool,
    /// only separators and blanks before it
    leading: bool,
    /// only separators, blanks, closing brackets or a comment after it
    last: bool,
    /// it ends a subshell or substitution
    closed: bool,
    /// it has a long flag (`--version`)
    long_flag: bool,
    /// it follows the value's start, or the one word a field holds, and a separator
    /// (`| id`, `127.0.0.1;pwd`, `127.0.0.1\nid`), or it is the whole of a substitution
    /// glued to that word (`127.0.0.1`pwd``)
    appended: bool,
    /// it has arguments and its segment is a command line (`super::command_line`)
    line: bool,
}

/// How a value starts, for a command line appended to it (see [`Found::appended`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    /// with a separator
    Blank,
    /// with one word of the kind a field holds, then a separator
    Word,
    /// otherwise
    Other,
}

/// Whether the command `name` alone is a probe: one of [`PROBES`] or a Windows tool (no
/// English words on those lists).
fn probe(name: &str) -> bool {
    PROBES.contains(&name) || WINDOWS.contains(&name) || WINDOWS_LONG.contains(&name)
}

/// One word of the kind a field passed to a command holds: an address, a host or file
/// name, a number (`127.0.0.1`, `example.com`, `photo.jpg`, `42`). File-name characters
/// with a digit or a dot, no `=` (`a=1&b` is a query string).
fn field_word(w: &str) -> bool {
    w.len() <= 255
        && file_chars(w)
        && !w.contains('=')
        && w.bytes().any(|b| b.is_ascii_digit() || b == b'.')
}

/// An address, a host name or a number (`127.0.0.1`, `example.com`, `::1`, `42`): letters,
/// digits, `.`, `-`, `_` and `:`, with a digit or a dot.
fn host_word(w: &str) -> bool {
    w.len() <= 255
        && w.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        && w.bytes().any(|b| b.is_ascii_digit() || b == b'.')
}

/// Whether a segment has a long flag (`--version`): prose writes `--` with spaces
/// around it.
fn long_flag(segment: &str) -> bool {
    segment.split_whitespace().any(|w| {
        w.strip_prefix("--")
            .is_some_and(|f| f.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()))
    })
}

impl Shell {
    /// Shell indicators for one decoded, lowercased value.
    pub(crate) fn scan(&self, value: &str) -> Vec<(&'static str, f64)> {
        let mut out = Vec::new();
        if self.windows_for.is_match(value) {
            out.push(("windows_for_loop", 7.0));
        }
        if self.windows_if.is_match(value) {
            out.push(("windows_if_command", 7.0));
        } else if self.windows_if_weak.is_match(value) {
            out.push(("windows_if_weak", 2.0));
        }
        if self.fork_bomb(value) {
            out.push(("shell_fork_bomb", 7.0));
        }

        // A sensitive file named through wildcards or a class (`/etc/pa[s]swd`) counts
        // with a command: a class is normalised away below, before the arguments are read.
        let (norm, obfuscated_names, mut glob_file) = self.normalize(value);
        let mut obfuscated = false;
        let mut chained = false;
        let mut at_start = false;
        let mut args = false;
        let mut dangerous = false;
        // a chained command with a shell's arguments, or its own (`;perf -v`, `;sleep 5`,
        // `;net view`), or on its own (`;ps`)
        let mut chained_shellish = false;
        // a dangerous command run through another (`time sh -c whoami`, `nohup bash -i`)
        let mut wrapped_dangerous = false;
        let mut globbed = false;
        let mut commands = 0;
        let mut shell_like = 0;
        let mut rest = norm.as_str();
        // a redirection glued to a word (`cat<<<id`) is split off it only when there is one
        let redirections = norm.contains('<') || norm.contains('>');
        let mut first = true;
        // Whether the segment starts where a shell reads a command: at the value's start,
        // after `;`, `|`, `&` or a line break, inside `$(…)`, `<(…)` or `>(…)`, and inside
        // a subshell `(…)` or a group `{ …; }` that itself starts where a command does.
        // Not after `)` or `}` (only a separator may follow them), nor inside the
        // parentheses of a call (`f(x)`, `node(id: $id)`). A brace elsewhere is part of a
        // word (`{}`, `id}`, `x { id }`): in GraphQL, JSON and code braces are of that kind.
        let mut at_command = true;
        // subshells and substitutions open, which a `)` may close
        let mut open = 0usize;
        // the commands found, segment by segment (`index`)
        let mut found: Vec<Found> = Vec::new();
        let mut index = 0usize;
        // whether all segments so far were blank (with `$` or a backtick) and their
        // separators `;`, `&`, `|`, `(` or a line break
        let mut lead = true;
        // What the value starts with, when a command line may follow it to the value's
        // end: nothing (`| id`, `& sleep 5`) or the one word a field holds (`127.0.0.1`,
        // `example.com`, `photo.jpg`), then `;`, `|`, `&` or a line break.
        let mut start = Start::Other;
        // whether every segment after the first, so far, was blank (`&&`, `;\n`)
        let mut gap = true;
        // the separator before the segment
        let mut before = None;
        loop {
            let (raw_segment, after, next) = {
                let b = rest.as_bytes();
                let mut from = 0;
                // parentheses glued to a word (`f(x)`, `print('a')` in a quoted argument)
                let mut glued = 0usize;
                loop {
                    let Some(j) = rest[from..].find(SEPARATORS) else {
                        break (rest, None, None);
                    };
                    // (separators are ASCII)
                    let i = from + j;
                    let blank = || b[..i].iter().all(u8::is_ascii_whitespace);
                    let separates = match b[i] {
                        // a group opens with `{` as a word of its own where a command
                        // starts, and closes with `}` where the next command would start
                        b'{' => {
                            at_command
                                && blank()
                                && b.get(i + 1).is_some_and(u8::is_ascii_whitespace)
                        }
                        b'}' => at_command && blank(),
                        // a call's parentheses are part of a word: a shell would refuse
                        // them, so they come from code or from a quoted argument the
                        // normaliser took the quotes from (`python -c "print('x')"`)
                        b'(' if i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_') => {
                            glued += 1;
                            false
                        }
                        b')' if glued > 0 => {
                            glued -= 1;
                            false
                        }
                        // `2>&1`, `<&3`, `&>/tmp/x`: part of a redirection
                        b'&' if (i > 0 && matches!(b[i - 1], b'<' | b'>'))
                            || b.get(i + 1) == Some(&b'>') =>
                        {
                            false
                        }
                        _ => true,
                    };
                    if separates {
                        break (&rest[..i], Some(b[i]), Some(&rest[i + 1..]));
                    }
                    from = i + 1;
                }
            };
            // `$(` opens a command like `(`: drop the `$` left at the end of the segment
            let segment = raw_segment.strip_suffix('$').unwrap_or(raw_segment);
            // `cat $(…)`, `diff <(…) …`: a substitution in an argument
            let expansion = raw_segment.ends_with(['$', '<', '>']);
            let command = if at_command {
                self.command(segment, redirections)
            } else {
                None
            };
            // PowerShell runs a parenthesised pipeline as an argument (`iex (iwr …)`)
            let powershell = command.as_ref().is_some_and(|c| {
                WINDOWS.contains(&c.name.as_str()) || WINDOWS_LONG.contains(&c.name.as_str())
            });
            // Whether the command ends where a shell ends one: a separator, the value's
            // end, the `)` of an open subshell or substitution, or a substitution in its
            // arguments. Not a `(` (`id (x)`, `x = (`: a syntax error in a shell) nor a
            // `)` that nothing opened.
            let ends = match after {
                Some(b')') => open > 0,
                Some(b'(') => expansion || powershell,
                _ => true,
            };
            if after == Some(b')') {
                open = open.saturating_sub(1);
            }
            let next_at_command = match after {
                Some(b';' | b'\n' | b'|' | b'&' | b'{') => true,
                Some(b'(') => {
                    let opens =
                        expansion || powershell || (at_command && segment.trim().is_empty());
                    open += usize::from(opens);
                    opens
                }
                _ => false,
            };
            // A line that holds one word (`\n  id\n`) is an item of a list: the fields of a
            // GraphQL query, a word list. A command on its own counts after `;`, `|` or
            // `&` (`;id;`), or written to hide its name (`\n/b?n/wh?ami`).
            let own_line = !first
                && norm.as_bytes()[norm.len() - rest.len() - 1] == b'\n'
                && matches!(after, None | Some(b'\n'));
            if first {
                start = match segment.trim() {
                    _ if !after.is_some_and(|a| b";|&\n".contains(&a)) => Start::Other,
                    "" => Start::Blank,
                    w if field_word(w) => Start::Word,
                    _ => Start::Other,
                };
            }
            // the segment follows that start (and blank segments only)
            let appended = !first && start != Start::Other && gap;
            // A command alone on the value's last line counts after that start
            // (`127.0.0.1\nid`): a list has more than one item before it.
            let appended_line = appended && next.is_none_or(|n| n.trim().is_empty());
            let command = command.filter(|c| {
                let list_item = own_line
                    && c.bare
                    && !c.globbed
                    && !c.after_empty
                    && !obfuscated_names.contains(&c.name);
                ends && (!list_item || (appended_line && probe(&c.name)))
            });
            // Inside backticks a shell runs a command too. Markdown uses them for inline
            // code, so there only a command hidden behind wildcards counts, or one whose
            // substitution follows a separator with no space (`;`cat<<<id``): its output
            // is run as a command, and prose puts a space before a code span.
            // (or inside a parameter expansion: `${`id`}`), or one glued to the address, host
            // or number the value starts with, with nothing after it but a comment
            // (`127.0.0.1`id``, `example.com`ls -la` #`): the shell runs it to build that
            // argument, and the value is that word and one command line.
            let mut ticks = segment.split('`');
            let glued = first
                && ticks.next().is_some_and(|w| host_word(w.trim_start()))
                && ticks.next().is_some()
                && ticks.next().is_some_and(|t| {
                    let rest = t.trim_start();
                    rest.is_empty() || (rest.starts_with('#') && rest.len() < t.len())
                });
            let substituted = (!first && at_command && segment.starts_with('`'))
                || segment.split('`').next().is_some_and(|s| s.ends_with("${"))
                || glued;
            let in_backticks = segment
                .split('`')
                .skip(1)
                .step_by(2)
                .enumerate()
                .filter_map(|(k, s)| {
                    self.command(s, redirections)
                        .filter(|c| c.globbed || (k == 0 && substituted))
                        .map(|c| (c, k == 0 && glued))
                });
            // nothing before the command but separators and blanks (`;id`, `| id`, `$(id)`)
            let leading = lead;
            lead = lead
                && raw_segment
                    .bytes()
                    .all(|b| b.is_ascii_whitespace() || b"$`".contains(&b))
                && after.is_none_or(|a| a.is_ascii_whitespace() || b";&|(".contains(&a));
            // nothing after it but separators, blanks, closing brackets or a comment
            // (only read where there is a command: random text has many segments)
            let last = (command.is_some() || segment.contains('`'))
                && next.is_none_or(|n| {
                    let n =
                        n.trim_start_matches(|c: char| c.is_whitespace() || ";&|)`}".contains(c));
                    n.is_empty() || n.starts_with('#')
                });
            // its output goes into a pipe (`|`, not `||`)
            let piped = after == Some(b'|') && !next.is_some_and(|n| n.starts_with('|'));
            // it is the whole of a subshell or substitution (`(sh)0>/dev/tcp/…`, `x$(id)x`),
            // not the last command in one (`(…;w)` in random characters)
            let closed = before == Some(b'(') && after == Some(b')') && ends;
            if let Some(c) = command {
                found.push(Found {
                    line: c.has_args && command_line(segment),
                    c,
                    at_value_start: first,
                    segment: index,
                    main: true,
                    piped,
                    leading,
                    last,
                    closed,
                    long_flag: long_flag(segment),
                    appended,
                });
            }
            found.extend(in_backticks.map(|(c, whole)| Found {
                c,
                at_value_start: false,
                segment: index,
                main: false,
                piped: false,
                leading,
                last,
                closed: false,
                long_flag: false,
                appended: whole && last,
                line: false,
            }));
            if !first {
                gap &= segment.trim().is_empty();
            }
            index += 1;
            first = false;
            at_command = next_at_command;
            before = after;
            match next {
                Some(n) => rest = n,
                None => break,
            }
        }
        // random text spells short names between separators (`(ss)`, `;w>j|`, `&ar;`):
        // there only a command an injection runs counts (`Shell::runs_in_noise`)
        let random = !found.is_empty() && crate::noise::random_text(value);
        if random {
            found.retain(|f| self.runs_in_noise(&f.c, f.closed));
        }
        // Which commands a shell would run to an attacker's end. A bare command whose
        // output is piped into something that is not a command (`brand|cat|facet`,
        // `…|fetch|_load_|…`, fields of a beacon) shows nothing and does nothing; at the
        // value's end the pipe goes on into the application's own text (`a|id|`).
        // A command of one or two letters inside other text (`…|w|…`, `…;w>j|…`,
        // `…;ps>ycc&…`, `…;id x7&…` in random characters) is a command only next to another
        // one (`;id;whoami`), at the value's start (`;ps`, `| id`, `$(id)`), at its end
        // (`127.0.0.1 | id`, `x;id>/tmp/x`) or as the whole of a subshell or substitution
        // (`(sh)0>/dev/tcp/…`), unless an argument names a system directory (`…;cd /tmp;…`).
        // Random text (a bot manager's sensor string, a binary body) holds such names
        // everywhere, glued to a `<` or `>` and whatever follows, or split by quotes
        // (`"w"`, `p"s`); what it never spells is `/tmp` or `/etc/passwd`.
        let short = |f: &Found| {
            f.main
                && f.c.name.len() <= 2
                && !f.c.globbed
                && !f.c.after_empty
                && !f.c.wrapped
                && !f.c.system_path
        };
        // In random text every neighbour is noise: there a short command with arguments
        // counts in a segment that is a command line (`…;sh -c id;…`).
        let solid = |f: &Found| {
            !short(f) || f.at_value_start || f.leading || f.last || f.closed || (random && f.line)
        };
        // per segment: 1 = it starts with a command, 2 = one that counts on its own
        let mut mains = vec![0u8; index + 1];
        for f in found.iter().filter(|f| f.main) {
            mains[f.segment] = 1 | if solid(f) { 2 } else { 0 };
        }
        let counts = |f: &Found| {
            let next = mains[f.segment + 1];
            let before = f.segment.checked_sub(1).map_or(0, |i| mains[i]);
            let piped_ok = !(f.main && f.c.bare && f.piped) || f.last || next & 1 != 0;
            let short_ok = solid(f) || (next | before) & 2 != 0;
            piped_ok && short_ok
        };
        let counted: Vec<&Found> = found.iter().filter(|f| counts(f)).collect();
        // The whole value is one command line after a separator, or after the one word a
        // field holds (or substituted into it): `| dir`, `& sleep 5`, `\nid`,
        // `127.0.0.1;pwd`, `127.0.0.1\nid`, `photo.jpg&net view`, `127.0.0.1`pwd``, the
        // shape of a value made to be appended to a command (`ping $host`). The command
        // reads like one: a shell's arguments or its own, or a probe on its own; and its
        // output goes nowhere (`| id |` is a table row).
        let whole_line = match counted[..] {
            [f] => {
                f.appended
                    && f.last
                    && !f.piped
                    && (f.c.has_args
                        || f.long_flag
                        || f.c.own_args
                        || (f.c.bare && probe(&f.c.name)))
            }
            _ => false,
        };
        for f in counted {
            let (c, at_value_start, long_flag) = (&f.c, f.at_value_start, f.long_flag);
            commands += 1;
            // a command that reads like one: shell arguments, none at all, or a
            // name spelt to hide it (not `cat and dog`, `echo of the past`). A word alone
            // after an assignment is how the fields of a query string end (`&c15=card
            // view`, `&br=north local`): with nothing to work on, only a probe is a
            // command line there.
            let bare = c.bare && (!c.after_assignment || probe(&c.name));
            if c.has_args || bare || c.globbed || c.after_empty {
                shell_like += 1;
            }
            if at_value_start {
                at_start = true;
            } else {
                chained = true;
            }
            args |= c.has_args;
            globbed |= c.globbed;
            glob_file |= c.glob_file;
            obfuscated |= c.after_empty
                || obfuscated_names.contains(&c.name)
                || (c.wrapper.as_ref()).is_some_and(|w| obfuscated_names.contains(w));
            // A sentence may start with a command word ("rm -rf is dangerous") and
            // user agents list "; java 1.8.0": only a command after a separator,
            // with shell arguments or on its own (`;sh`), counts as dangerous.
            dangerous |= !at_value_start
                && (c.has_args || c.bare)
                && self.dangerous.contains(c.name.as_str());
            chained_shellish |=
                !at_value_start && (c.has_args || c.bare || long_flag || c.own_args);
            wrapped_dangerous |=
                c.wrapped && (c.has_args || c.bare) && self.dangerous.contains(c.name.as_str());
        }
        if commands == 0 {
            return out;
        }
        if chained {
            out.push(("shell_chained_command", 5.0));
            // `;ps`, `&& id`: a value that starts by ending a command is made to be
            // appended to one (`ping $host`), when the command is on its own or has a
            // shell's arguments (`;top Something else` is prose). Not any `|`: a Markdown
            // table row starts so; a `|`, `&` or line break when the value is one command
            // line after it.
            let lead = norm.trim_start();
            let leading = lead.starts_with(';') || lead.starts_with("&&") || lead.starts_with("||");
            if (leading && chained_shellish) || (whole_line && start == Start::Blank) {
                out.push(("shell_leading_separator", 2.0));
            } else if whole_line {
                out.push(("shell_appended_command", 2.0));
            }
        } else if at_start {
            out.push(("shell_command_word", 3.0));
        }
        if args {
            out.push(("shell_command_args", 3.0));
        }
        if dangerous {
            out.push(("shell_dangerous_command", 2.0));
        }
        // nobody writes `time sh -c` or `watch -n 1 sh -i` in prose
        if wrapped_dangerous {
            out.push(("shell_wrapped_command", 2.0));
        }
        // three commands that read like commands: `;id;uname -a;ls /`, not a sentence
        // with clauses that start with command words (`cat and dog; echo of the past |
        // more`)
        if shell_like >= 3 {
            out.push(("shell_command_sequence", 2.0));
        }
        // Nobody types `/u?r/b?n/i?` for `id` or `/e*c/pa*wd` for `/etc/passwd` except to
        // get past a filter that looks for the plain names.
        if globbed {
            out.push(("shell_glob_command", 4.0));
        }
        if glob_file {
            out.push(("shell_glob_file", 4.0));
        }
        // Nor `'wh'oami`, `c$@at`, `curl$u`, `{,ifconfig}` or `c=cat;$c`: the command
        // name split or built so that a filter for it doesn't see it.
        if obfuscated {
            out.push(("shell_obfuscated_command", 4.0));
        }
        out
    }
}
