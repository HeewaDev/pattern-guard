//! A small MySQL-flavoured SQL engine for the shop's vulnerable product query.
//!
//! It covers what injections into a `WHERE … = <input>` clause use: comments (`/* */`,
//! versioned `/*!50000 … */`, `-- `, `#`), MySQL whitespace, single- and double-quoted
//! strings, hex literals, `OR` / `||` / `AND` / `&&` / `NOT` / `!`, comparisons
//! (`= <=> <> != < > <= >= LIKE IS IN BETWEEN`), arithmetic, common functions,
//! `UNION [ALL] SELECT … [FROM table] [WHERE …]`, `ORDER BY n`, `LIMIT`. Table names are
//! case-sensitive, as with MySQL on Linux. Anything outside this subset is a syntax
//! error, so the simulation errs towards "not exploited".

mod eval;
mod lexer;
mod parser;
#[cfg(test)]
mod tests;

use eval::{Row, cmp_values, eval, table};
use lexer::lex;
use parser::{Expr, Parser};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Num(f64),
    Str(String),
}

impl Value {
    fn num(&self) -> Option<f64> {
        match self {
            Value::Null => None,
            Value::Num(n) => Some(*n),
            Value::Str(s) => Some(leading_number(s)),
        }
    }

    fn truthy(&self) -> Option<bool> {
        self.num().map(|n| n != 0.0)
    }

    pub fn render(&self) -> String {
        match self {
            Value::Null => "NULL".into(),
            Value::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => format!("{n:.0}"),
            Value::Num(n) => format!("{n}"),
            Value::Str(s) => s.clone(),
        }
    }
}

fn bool_val(b: Option<bool>) -> Value {
    match b {
        None => Value::Null,
        Some(b) => Value::Num(if b { 1.0 } else { 0.0 }),
    }
}

/// MySQL's string-to-number conversion: the longest numeric prefix, else 0.
fn leading_number(s: &str) -> f64 {
    let t = s.trim_start();
    let mut end = 0;
    let b = t.as_bytes();
    if end < b.len() && (b[end] == b'-' || b[end] == b'+') {
        end += 1;
    }
    let digits_start = end;
    while end < b.len() && b[end].is_ascii_digit() {
        end += 1;
    }
    if end < b.len() && b[end] == b'.' {
        end += 1;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
    }
    if end == digits_start {
        return 0.0;
    }
    t[..end].parse().unwrap_or(0.0)
}

#[derive(Debug)]
pub struct SqlError(pub String);

fn syntax(near: &str) -> SqlError {
    let near: String = near.chars().take(40).collect();
    SqlError(format!(
        "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '{near}' at line 1"
    ))
}

/// A query result: the rows of the first two columns are what the shop page shows.
#[derive(Debug)]
pub struct Rows {
    pub columns: usize,
    pub rows: Vec<Vec<Value>>,
}

/// Runs one statement against the shop's tables.
pub fn query(sql: &str) -> Result<Rows, SqlError> {
    let toks = lex(sql)?;
    let mut p = Parser {
        src: sql,
        toks,
        pos: 0,
    };
    let stmt = p.stmt()?;
    let empty_cols: [&'static str; 0] = [];
    let mut out: Vec<Vec<Value>> = Vec::new();
    let mut width = None;
    for (sel, distinct) in &stmt.selects {
        let t = match &sel.from {
            Some(name) => Some(
                table(name)
                    .ok_or_else(|| SqlError(format!("Table 'shop.{name}' doesn't exist")))?,
            ),
            None => None,
        };
        let (columns, rows): (&[&'static str], Vec<Vec<Value>>) = match &t {
            Some(t) => (&t.columns, t.rows.clone()),
            None => (&empty_cols, vec![vec![]]),
        };
        let mut part = Vec::new();
        for values in &rows {
            let row = Row { columns, values };
            if let Some(f) = &sel.filter {
                if eval(f, &row, "where clause")?.truthy() != Some(true) {
                    continue;
                }
            }
            if sel.star {
                if t.is_none() {
                    return Err(SqlError("No tables used".into()));
                }
                part.push(values.clone());
            } else {
                part.push(
                    sel.items
                        .iter()
                        .map(|e| eval(e, &row, "field list"))
                        .collect::<Result<_, _>>()?,
                );
            }
        }
        let w = if sel.star {
            columns.len()
        } else {
            sel.items.len()
        };
        match width {
            None => width = Some(w),
            Some(x) if x != w => {
                return Err(SqlError(
                    "The used SELECT statements have a different number of columns".into(),
                ));
            }
            _ => {}
        }
        out.extend(part);
        if *distinct {
            let mut seen: Vec<Vec<Value>> = Vec::new();
            out.retain(|r| {
                if seen.contains(r) {
                    false
                } else {
                    seen.push(r.clone());
                    true
                }
            });
        }
    }
    let width = width.unwrap_or(0);
    for (e, desc) in stmt.order.iter().rev() {
        let idx = match e {
            Expr::Lit(Value::Num(n)) if n.fract() == 0.0 && *n >= 1.0 && (*n as usize) <= width => {
                *n as usize - 1
            }
            Expr::Lit(Value::Num(n)) => {
                return Err(SqlError(format!(
                    "Unknown column '{}' in 'order clause'",
                    Value::Num(*n).render()
                )));
            }
            Expr::Col(c) => match ["name", "price"].iter().position(|x| x == c) {
                Some(i) if i < width => i,
                _ => return Err(SqlError(format!("Unknown column '{c}' in 'order clause'"))),
            },
            // other expressions sort by a constant: order unchanged
            _ => continue,
        };
        out.sort_by(|a, b| {
            let o = cmp_values(&a[idx], &b[idx]).unwrap_or(std::cmp::Ordering::Equal);
            if *desc { o.reverse() } else { o }
        });
    }
    if let Some((off, n)) = stmt.limit {
        out = out.into_iter().skip(off).take(n).collect();
    }
    Ok(Rows {
        columns: width,
        rows: out,
    })
}
