//! The parser: statements, `SELECT`s and expressions, by precedence.

use super::lexer::Tok;
use super::{SqlError, Value, syntax};

// ---------------------------------------------------------------- parser

#[derive(Debug, Clone)]
pub(super) enum Expr {
    Lit(Value),
    Col(String),
    Var(String),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Like(Box<Expr>, Box<Expr>, bool),
    Is(Box<Expr>, Option<bool>, bool),
    In(Box<Expr>, Vec<Expr>, bool),
    Between(Box<Expr>, Box<Expr>, Box<Expr>, bool),
    Func(String, Vec<Expr>),
}

#[derive(Debug)]
pub(super) struct Select {
    pub(super) star: bool,
    pub(super) items: Vec<Expr>,
    pub(super) from: Option<String>,
    pub(super) filter: Option<Expr>,
}

#[derive(Debug)]
pub(super) struct Stmt {
    pub(super) selects: Vec<(Select, bool)>, // (select, distinct union before it)
    pub(super) order: Vec<(Expr, bool)>,
    pub(super) limit: Option<(usize, usize)>,
}

pub(super) struct Parser<'a> {
    pub(super) src: &'a str,
    pub(super) toks: Vec<(Tok, usize)>,
    pub(super) pos: usize,
}

const RESERVED: &[&str] = &[
    "select", "from", "where", "union", "all", "distinct", "order", "by", "limit", "offset", "and",
    "or", "not", "like", "is", "in", "between", "null", "true", "false", "asc", "desc", "xor",
    "div", "mod", "as",
];

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|(t, _)| t)
    }

    fn err(&self) -> SqlError {
        match self.toks.get(self.pos) {
            Some((_, at)) => syntax(&self.src[*at..]),
            None => syntax(""),
        }
    }

    fn word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word { lower, .. }) if lower == w)
    }

    fn eat_word(&mut self, w: &str) -> bool {
        if self.word(w) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn op(&self, o: &str) -> bool {
        matches!(self.peek(), Some(Tok::Op(x)) if *x == o)
    }

    fn eat_op(&mut self, o: &str) -> bool {
        if self.op(o) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_word(&mut self, w: &str) -> Result<(), SqlError> {
        if self.eat_word(w) {
            Ok(())
        } else {
            Err(self.err())
        }
    }

    fn expect_op(&mut self, o: &str) -> Result<(), SqlError> {
        if self.eat_op(o) {
            Ok(())
        } else {
            Err(self.err())
        }
    }

    pub(super) fn stmt(&mut self) -> Result<Stmt, SqlError> {
        let mut selects = vec![(self.select()?, false)];
        while self.eat_word("union") {
            let distinct = !self.eat_word("all");
            self.eat_word("distinct");
            selects.push((self.select()?, distinct));
        }
        let mut order = Vec::new();
        if self.eat_word("order") {
            self.expect_word("by")?;
            loop {
                let e = self.expr()?;
                let desc = if self.eat_word("desc") {
                    true
                } else {
                    self.eat_word("asc");
                    false
                };
                order.push((e, desc));
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        let mut limit = None;
        if self.eat_word("limit") {
            let a = self.uint()?;
            limit = Some(if self.eat_op(",") {
                (a, self.uint()?)
            } else if self.eat_word("offset") {
                (self.uint()?, a)
            } else {
                (0, a)
            });
        }
        self.eat_op(";");
        if self.pos != self.toks.len() {
            return Err(self.err());
        }
        Ok(Stmt {
            selects,
            order,
            limit,
        })
    }

    fn uint(&mut self) -> Result<usize, SqlError> {
        match self.peek() {
            Some(Tok::Num(n)) if *n >= 0.0 && n.fract() == 0.0 => {
                let n = *n as usize;
                self.pos += 1;
                Ok(n)
            }
            _ => Err(self.err()),
        }
    }

    fn select(&mut self) -> Result<Select, SqlError> {
        // `UNION (SELECT …)` is valid MySQL
        if self.eat_op("(") {
            let s = self.select()?;
            self.expect_op(")")?;
            return Ok(s);
        }
        self.expect_word("select")?;
        self.eat_word("all");
        self.eat_word("distinct");
        let mut star = false;
        let mut items = Vec::new();
        if self.eat_op("*") {
            star = true;
        } else {
            loop {
                items.push(self.expr()?);
                // `expr AS alias` or `expr alias`
                let bare_alias = matches!(self.peek(), Some(Tok::Word { lower, .. }) if !RESERVED.contains(&lower.as_str()));
                if self.eat_word("as") || bare_alias {
                    self.alias()?;
                }
                if !self.eat_op(",") {
                    break;
                }
            }
        }
        let mut from = None;
        if self.eat_word("from") {
            match self.peek().cloned() {
                Some(Tok::Word { raw, lower }) if !RESERVED.contains(&lower.as_str()) => {
                    self.pos += 1;
                    // `shop.users`
                    if self.eat_op(".") {
                        match self.peek().cloned() {
                            Some(Tok::Word { raw, .. }) => {
                                self.pos += 1;
                                from = Some(raw);
                            }
                            _ => return Err(self.err()),
                        }
                    } else {
                        from = Some(raw);
                    }
                }
                _ => return Err(self.err()),
            }
        }
        let filter = if self.eat_word("where") {
            Some(self.expr()?)
        } else {
            None
        };
        Ok(Select {
            star,
            items,
            from,
            filter,
        })
    }

    fn alias(&mut self) -> Result<(), SqlError> {
        match self.peek() {
            Some(Tok::Word { .. }) | Some(Tok::Str(_)) => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err()),
        }
    }

    fn expr(&mut self) -> Result<Expr, SqlError> {
        let mut l = self.and_expr()?;
        loop {
            if self.eat_word("or") || self.eat_op("||") {
                l = Expr::Bin("or", Box::new(l), Box::new(self.and_expr()?));
            } else if self.eat_word("xor") {
                l = Expr::Bin("xor", Box::new(l), Box::new(self.and_expr()?));
            } else {
                return Ok(l);
            }
        }
    }

    fn and_expr(&mut self) -> Result<Expr, SqlError> {
        let mut l = self.not_expr()?;
        while self.eat_word("and") || self.eat_op("&&") {
            l = Expr::Bin("and", Box::new(l), Box::new(self.not_expr()?));
        }
        Ok(l)
    }

    fn not_expr(&mut self) -> Result<Expr, SqlError> {
        if self.eat_word("not") {
            return Ok(Expr::Not(Box::new(self.not_expr()?)));
        }
        self.cmp_expr()
    }

    fn cmp_expr(&mut self) -> Result<Expr, SqlError> {
        let l = self.add_expr()?;
        for op in ["<=>", "<=", ">=", "<>", "!=", "=", "<", ">"] {
            if self.eat_op(op) {
                let r = self.add_expr()?;
                let op: &'static str = if op == "<>" { "!=" } else { op };
                return Ok(Expr::Bin(op, Box::new(l), Box::new(r)));
            }
        }
        if self.eat_word("is") {
            let neg = self.eat_word("not");
            let what = if self.eat_word("null") {
                None
            } else if self.eat_word("true") {
                Some(true)
            } else if self.eat_word("false") {
                Some(false)
            } else {
                return Err(self.err());
            };
            return Ok(Expr::Is(Box::new(l), what, neg));
        }
        let neg = self.eat_word("not");
        if self.eat_word("like") {
            return Ok(Expr::Like(Box::new(l), Box::new(self.add_expr()?), neg));
        }
        if self.eat_word("in") {
            self.expect_op("(")?;
            let mut list = vec![self.expr()?];
            while self.eat_op(",") {
                list.push(self.expr()?);
            }
            self.expect_op(")")?;
            return Ok(Expr::In(Box::new(l), list, neg));
        }
        if self.eat_word("between") {
            let lo = self.add_expr()?;
            self.expect_word("and")?;
            let hi = self.add_expr()?;
            return Ok(Expr::Between(Box::new(l), Box::new(lo), Box::new(hi), neg));
        }
        if neg {
            return Err(self.err());
        }
        Ok(l)
    }

    fn add_expr(&mut self) -> Result<Expr, SqlError> {
        let mut l = self.mul_expr()?;
        loop {
            if self.eat_op("+") {
                l = Expr::Bin("+", Box::new(l), Box::new(self.mul_expr()?));
            } else if self.eat_op("-") {
                l = Expr::Bin("-", Box::new(l), Box::new(self.mul_expr()?));
            } else {
                return Ok(l);
            }
        }
    }

    fn mul_expr(&mut self) -> Result<Expr, SqlError> {
        let mut l = self.unary()?;
        loop {
            if self.eat_op("*") {
                l = Expr::Bin("*", Box::new(l), Box::new(self.unary()?));
            } else if self.eat_op("/") || self.eat_word("div") {
                l = Expr::Bin("/", Box::new(l), Box::new(self.unary()?));
            } else if self.eat_op("%") || self.eat_word("mod") {
                l = Expr::Bin("%", Box::new(l), Box::new(self.unary()?));
            } else {
                return Ok(l);
            }
        }
    }

    fn unary(&mut self) -> Result<Expr, SqlError> {
        if self.eat_op("-") {
            return Ok(Expr::Neg(Box::new(self.unary()?)));
        }
        if self.eat_op("+") {
            return self.unary();
        }
        if self.eat_op("!") {
            return Ok(Expr::Not(Box::new(self.unary()?)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Expr, SqlError> {
        let Some(t) = self.peek().cloned() else {
            return Err(self.err());
        };
        self.pos += 1;
        match t {
            Tok::Num(n) => Ok(Expr::Lit(Value::Num(n))),
            Tok::Str(s) => Ok(Expr::Lit(Value::Str(s))),
            Tok::Var(v) => Ok(Expr::Var(v)),
            Tok::Op("(") => {
                let e = self.expr()?;
                self.expect_op(")")?;
                Ok(e)
            }
            Tok::Word { lower, .. } => match lower.as_str() {
                "null" => Ok(Expr::Lit(Value::Null)),
                "true" => Ok(Expr::Lit(Value::Num(1.0))),
                "false" => Ok(Expr::Lit(Value::Num(0.0))),
                w if RESERVED.contains(&w) => {
                    self.pos -= 1;
                    Err(self.err())
                }
                _ if self.op("(") => {
                    self.pos += 1;
                    let mut args = Vec::new();
                    if !self.eat_op(")") {
                        loop {
                            if self.eat_op("*") {
                                args.push(Expr::Lit(Value::Num(1.0)));
                            } else {
                                args.push(self.expr()?);
                            }
                            if self.eat_op(")") {
                                break;
                            }
                            self.expect_op(",")?;
                        }
                    }
                    Ok(Expr::Func(lower, args))
                }
                _ => {
                    // `table.column`
                    if self.eat_op(".") {
                        match self.peek().cloned() {
                            Some(Tok::Word { lower, .. }) => {
                                self.pos += 1;
                                return Ok(Expr::Col(lower));
                            }
                            _ => return Err(self.err()),
                        }
                    }
                    Ok(Expr::Col(lower))
                }
            },
            Tok::Op(_) => {
                self.pos -= 1;
                Err(self.err())
            }
        }
    }
}
