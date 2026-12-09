//! NoSQL injection, with the patterns built from the shared operator list.

use super::AttackClass::*;
use super::{Indicator, built, i};

const MONGO_OPS: &str =
    r"(ne|eq|gt|gte|lt|lte|in|nin|regex|exists|where|expr|or|and|not|nor|elemmatch|function)";

pub(super) fn nosql() -> Vec<Indicator> {
    let mongo_bracket = format!(r#"\[\s*\${MONGO_OPS}\s*\]|"\${MONGO_OPS}"\s*:|^\${MONGO_OPS}$"#);
    // `$or: [`, `{$gt: ''}`, `'$ne': 1`: a query operator as an object key in JavaScript
    // or Mongo shell syntax (unquoted or single-quoted), followed by a value. (Analytics
    // properties such as `$set`, `$browser` and JSON Schema's `$ref` are not operators.)
    let mongo_key =
        format!(r#"(^|[\s{{,(\[;])'?\${MONGO_OPS}'?\s*:\s*([\[{{'"\d/-]|true\b|false\b|null\b)"#);
    vec![
        // ---- NoSQL injection ----
        built(NoSqlInjection, "mongo_operator", 7.0, mongo_bracket),
        i(NoSqlInjection, "mongo_where", 8.0, r#"\$where\b"#),
        built(NoSqlInjection, "mongo_operator_key", 7.0, mongo_key),
        // `db.users.insert({…})`, `db.x.update({…}, {$set: …})`, `db.dropDatabase()`: a
        // Mongo shell call that writes, deletes or runs code. Other clients called `db`
        // (Prisma, Sequelize, SQLAlchemy's `db.session.remove()`) take no Mongo document or
        // update operator there.
        i(
            NoSqlInjection,
            "mongo_shell_write",
            7.0,
            r#"\bdb\s*(\.\s*[a-z_$][\w$]*|\.\s*getcollection\s*\(\s*['"][^'"]{0,64}['"]\s*\)|\[\s*['"][^'"]{0,64}['"]\s*\])\s*\.\s*(insert(one|many)?\s*\(\s*[\[{]|update(one|many)?\s*\(\s*\{[^;]{0,120}\$(set|unset|inc|push|pull|pullall|addtoset|rename|mul|min|max|currentdate|setoninsert|where)\b|(replaceone|findandmodify|findoneand(update|replace|delete)|bulkwrite|remove)\s*\(\s*[\[{]|delete(one|many)\s*\(\s*\{\s*\}|drop\s*\(\s*\)|mapreduce\s*\(\s*function\b|renamecollection\s*\()|\bdb\s*\.\s*(dropdatabase|eval|runcommand|admincommand|createuser|dropuser|dropallusers|grantrolestouser|getsiblingdb|shutdownserver|loadserverscripts|copydatabase|fsynclock)\s*\("#,
        ),
        // `do{d=new Date()}while(d-s<5000)`, `while(Date.now()-t<5000){}`: a loop that
        // waits on the clock, the time-based probe of server-side JavaScript (`$where`,
        // mapReduce, `eval`)
        i(
            NoSqlInjection,
            "js_busy_wait",
            7.0,
            r"\bdo\s*\{[^{}]{0,120}(new\s+date\(|date\s*\.\s*now\s*\(|\.gettime\s*\()[^{}]{0,120}\}\s*while\s*\(|\bwhile\s*\([^){]{0,100}(new\s+date\(|date\s*\.\s*now\s*\(|\.gettime\s*\(|performance\s*\.\s*now\s*\()|(new\s+date\(|date\s*\.\s*now\s*\()[^{}]{0,120}\bwhile\s*\(\s*[\w$.]+\s*-\s*[\w$.]+",
        ),
    ]
}
