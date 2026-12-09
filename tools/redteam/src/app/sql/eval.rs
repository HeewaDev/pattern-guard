//! Evaluation: the shop's tables, expressions over a row, and MySQL's functions.

use super::parser::Expr;
use super::{SqlError, Value, bool_val};
use crate::app::data;

// ---------------------------------------------------------------- evaluation

pub(super) struct Table {
    pub(super) columns: Vec<&'static str>,
    pub(super) rows: Vec<Vec<Value>>,
}

pub(super) fn table(name: &str) -> Option<Table> {
    match name {
        "products" => Some(Table {
            columns: vec!["id", "name", "price", "hidden"],
            rows: data::PRODUCTS
                .iter()
                .map(|(id, n, p, h)| {
                    vec![
                        Value::Num(*id as f64),
                        Value::Str(n.to_string()),
                        Value::Num(*p),
                        Value::Num(*h as f64),
                    ]
                })
                .collect(),
        }),
        "users" => Some(Table {
            columns: vec!["id", "username", "password_hash", "email"],
            rows: data::USERS
                .iter()
                .map(|(id, u, h, e)| {
                    vec![
                        Value::Num(*id as f64),
                        Value::Str(u.to_string()),
                        Value::Str(h.to_string()),
                        Value::Str(e.to_string()),
                    ]
                })
                .collect(),
        }),
        _ => None,
    }
}

pub(super) const VERSION: &str = "8.0.36-0ubuntu0.22.04.1";

pub(super) struct Row<'a> {
    pub(super) columns: &'a [&'static str],
    pub(super) values: &'a [Value],
}

pub(super) fn cmp_values(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    match (a, b) {
        (Value::Null, _) | (_, Value::Null) => None,
        (Value::Str(x), Value::Str(y)) => Some(x.to_lowercase().cmp(&y.to_lowercase())),
        _ => a.num()?.partial_cmp(&b.num()?),
    }
}

pub(super) fn like(s: &str, pat: &str) -> bool {
    fn go(s: &[char], p: &[char]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some('%') => (0..=s.len()).any(|k| go(&s[k..], &p[1..])),
            Some('_') => !s.is_empty() && go(&s[1..], &p[1..]),
            Some('\\') if p.len() > 1 => s.first() == Some(&p[1]) && go(&s[1..], &p[2..]),
            Some(c) => s.first() == Some(c) && go(&s[1..], &p[1..]),
        }
    }
    let s: Vec<char> = s.to_lowercase().chars().collect();
    let p: Vec<char> = pat.to_lowercase().chars().collect();
    go(&s, &p)
}

pub(super) fn eval(e: &Expr, row: &Row, clause: &str) -> Result<Value, SqlError> {
    Ok(match e {
        Expr::Lit(v) => v.clone(),
        Expr::Col(c) => match row.columns.iter().position(|x| x == c) {
            Some(i) => row.values[i].clone(),
            None => return Err(SqlError(format!("Unknown column '{c}' in '{clause}'"))),
        },
        Expr::Var(v) => match v.as_str() {
            "version" | "global.version" | "session.version" => Value::Str(VERSION.into()),
            "hostname" => Value::Str("demo-shop".into()),
            "datadir" => Value::Str("/var/lib/mysql/".into()),
            _ => return Err(SqlError(format!("Unknown system variable '{v}'"))),
        },
        Expr::Not(x) => bool_val(eval(x, row, clause)?.truthy().map(|b| !b)),
        Expr::Neg(x) => match eval(x, row, clause)?.num() {
            Some(n) => Value::Num(-n),
            None => Value::Null,
        },
        Expr::Bin(op, a, b) => {
            let (x, y) = (eval(a, row, clause)?, eval(b, row, clause)?);
            match *op {
                "or" => bool_val(match (x.truthy(), y.truthy()) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                }),
                "and" => bool_val(match (x.truthy(), y.truthy()) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                }),
                "xor" => bool_val(match (x.truthy(), y.truthy()) {
                    (Some(p), Some(q)) => Some(p != q),
                    _ => None,
                }),
                "<=>" => bool_val(Some(match (&x, &y) {
                    (Value::Null, Value::Null) => true,
                    (Value::Null, _) | (_, Value::Null) => false,
                    _ => cmp_values(&x, &y) == Some(std::cmp::Ordering::Equal),
                })),
                "=" | "!=" | "<" | ">" | "<=" | ">=" => {
                    use std::cmp::Ordering::*;
                    bool_val(cmp_values(&x, &y).map(|o| match *op {
                        "=" => o == Equal,
                        "!=" => o != Equal,
                        "<" => o == Less,
                        ">" => o == Greater,
                        "<=" => o != Greater,
                        _ => o != Less,
                    }))
                }
                _ => match (x.num(), y.num()) {
                    (Some(p), Some(q)) => match *op {
                        "+" => Value::Num(p + q),
                        "-" => Value::Num(p - q),
                        "*" => Value::Num(p * q),
                        "/" if q != 0.0 => Value::Num(p / q),
                        "%" if q != 0.0 => Value::Num(p % q),
                        _ => Value::Null,
                    },
                    _ => Value::Null,
                },
            }
        }
        Expr::Like(a, p, neg) => {
            let (x, y) = (eval(a, row, clause)?, eval(p, row, clause)?);
            if x == Value::Null || y == Value::Null {
                Value::Null
            } else {
                bool_val(Some(like(&x.render(), &y.render()) != *neg))
            }
        }
        Expr::Is(a, what, neg) => {
            let x = eval(a, row, clause)?;
            let r = match what {
                None => x == Value::Null,
                Some(t) => x.truthy() == Some(*t),
            };
            bool_val(Some(r != *neg))
        }
        Expr::In(a, list, neg) => {
            let x = eval(a, row, clause)?;
            let mut found = false;
            for item in list {
                if cmp_values(&x, &eval(item, row, clause)?) == Some(std::cmp::Ordering::Equal) {
                    found = true;
                }
            }
            if x == Value::Null {
                Value::Null
            } else {
                bool_val(Some(found != *neg))
            }
        }
        Expr::Between(a, lo, hi, neg) => {
            let x = eval(a, row, clause)?;
            let (l, h) = (eval(lo, row, clause)?, eval(hi, row, clause)?);
            match (cmp_values(&x, &l), cmp_values(&x, &h)) {
                (Some(p), Some(q)) => bool_val(Some(
                    (p != std::cmp::Ordering::Less && q != std::cmp::Ordering::Greater) != *neg,
                )),
                _ => Value::Null,
            }
        }
        Expr::Func(name, args) => {
            let vals: Vec<Value> = args
                .iter()
                .map(|a| eval(a, row, clause))
                .collect::<Result<_, _>>()?;
            func(name, &vals)?
        }
    })
}

fn func(name: &str, v: &[Value]) -> Result<Value, SqlError> {
    let arg = |i: usize| v.get(i).cloned().unwrap_or(Value::Null);
    let s = |i: usize| arg(i).render();
    let n = |i: usize| arg(i).num().unwrap_or(0.0);
    let null_in = v.contains(&Value::Null);
    Ok(match name {
        "version" => Value::Str(VERSION.into()),
        "database" | "schema" => Value::Str("shop".into()),
        "user" | "current_user" | "system_user" | "session_user" => {
            Value::Str("shop@localhost".into())
        }
        "concat" if null_in => Value::Null,
        "concat" => Value::Str(v.iter().map(Value::render).collect()),
        "concat_ws" => Value::Str(
            v.iter()
                .skip(1)
                .filter(|x| **x != Value::Null)
                .map(Value::render)
                .collect::<Vec<_>>()
                .join(&s(0)),
        ),
        "char" => Value::Str(
            v.iter()
                .filter_map(|x| x.num())
                .filter_map(|c| char::from_u32(c as u32))
                .collect(),
        ),
        "sleep" | "benchmark" => Value::Num(0.0),
        "length" | "char_length" | "character_length" if null_in => Value::Null,
        "length" | "char_length" | "character_length" => Value::Num(s(0).chars().count() as f64),
        "ascii" | "ord" => Value::Num(s(0).chars().next().map_or(0.0, |c| c as u32 as f64)),
        "lower" | "lcase" => Value::Str(s(0).to_lowercase()),
        "upper" | "ucase" => Value::Str(s(0).to_uppercase()),
        "substring" | "substr" | "mid" => {
            let chars: Vec<char> = s(0).chars().collect();
            let start = (n(1) as i64).max(1) as usize - 1;
            let len = if v.len() > 2 {
                n(2).max(0.0) as usize
            } else {
                chars.len()
            };
            Value::Str(chars.iter().skip(start).take(len).collect())
        }
        "hex" => Value::Str(
            s(0).bytes()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .concat(),
        ),
        "if" => {
            if arg(0).truthy() == Some(true) {
                arg(1)
            } else {
                arg(2)
            }
        }
        "ifnull" => {
            if arg(0) == Value::Null {
                arg(1)
            } else {
                arg(0)
            }
        }
        "coalesce" => v
            .iter()
            .find(|x| **x != Value::Null)
            .cloned()
            .unwrap_or(Value::Null),
        _ => return Err(SqlError(format!("FUNCTION shop.{name} does not exist"))),
    })
}
